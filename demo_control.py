#!/usr/bin/env python3
"""
Control service for the live demo (sflow_dashboard.py): lets the dashboard
  * start / stop the attack (hping3 on the chosen bots: SYN, ICMP or UDP flood, any rate),
  * prevent it through ONOS intents when the detector raises an alert:
      block    - withdraw the attacker <-> server HostToHostIntent: the attacker's
                 packets no longer match any rule and are dropped at its first switch;
      redirect - withdraw it and add a PointToPointIntent that rewrites the attacker's
                 packets to the honeypot (Hyder & Fatima 2021, intent-based MTD);
    and release the host again (manually, or after the quarantine time),
  * lifecycle  - detect -> respond -> recover, following the mitigation strategy of
                 Yungaicela-Naula et al. 2023 (IEEE Access 11, Fig. 2 and 3): every detector
                 window each connection gets a criticality mstate = 1/(1+e^-(g-eta)), g =
                 alerted windows among the last W; mstate > alpha -> block it, permanently
                 with probability mstate (roulette wheel), else temporarily; a temporary block
                 is recovered after tbsteps windows, a permanent one after tau seconds, and a
                 host that still attacks is detected and blocked again,
  * show what normal users experience (request success rate and page load time).

The intent calls are the same as in intent_ddos_app.py.  Every action is timed: how
long ONOS takes to withdraw / install the intent (Hyder & Fatima's flow-injection time).
JSON API on port 8012 (CORS open, the page is served by sFlow-RT on :8008):
  GET  /state
  POST /attack   {"type": "syn|icmp|udp", "bots": ["att1", ...], "pps": 1000 | 0 (=max)}
  POST /stop
  POST /mode     {"mode": "off|block|redirect|lifecycle", "quarantine": 60,
                  "lc": {"W": 5, "eta": 3, "alpha": 0.2, "tbsteps": 20, "tau": 60}}
  POST /block    {"host": "att1", "action": "block|redirect"}
  POST /release  {"host": "att1" | "all"}
For the copy of the dashboard hosted on GitHub Pages (another origin, so it cannot read
sFlow-RT or the detectors directly), this service also passes their data through:
  GET  /proxy/sflow/<sFlow-RT REST path>   e.g. /proxy/sflow/activeflows/ALL/dd_src/json
  GET  /proxy/det/capture | /proxy/det/onos  detector status
  GET  /proxy/topo                           the dashboard's map (topo.json)
  GET  /proxy/onos/devices | links | hosts | intents   ONOS's own view (REST, logged in)
"""
import csv
import json
import math
import os
import random
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8012
APP_ID = 'org.onosproject.cli'          # app id of the connectivity intents
# Yungaicela-Naula et al. 2023 used eta = 3, alpha = 0.2, tbsteps = 20, tau = 10 min.
# W is ours: our detector raises at most one alert per connection per window, so g counts
# alerted windows among the last W (with g <= 1, mstate could never pass alpha).  tau is
# shortened so a recovery can be shown in a live demo.
LC_DEFAULTS = {'W': 5, 'eta': 3.0, 'alpha': 0.2, 'tbsteps': 20, 'tau': 60, 'seed': 7}
HPING = {'syn': ['hping3', '-S', '-p', '80'],
         'icmp': ['hping3', '-1'],
         'udp': ['hping3', '--udp', '-p', '53']}


class DemoControl:
    def __init__(self, net, onos, hosts, srv_ip, detector_ports, client_logs,
                 legit, attackers):
        self.net, self.onos, self.HOSTS = net, onos, hosts
        self.srv_ip = srv_ip
        self.det_ports = detector_ports
        self.client_logs = client_logs          # host -> csv path
        self.legit, self.attackers = legit, attackers
        self.ip2name = {v[0]: k for k, v in hosts.items()}
        self.lock = threading.RLock()
        self.procs = {}                         # bot -> Popen
        self.attack = None                      # {'type','bots','pps','start'}
        self.mode = 'off'
        self.quarantine = 60
        self.blocked = {}                       # host -> {...}
        self.pending = set()                    # hosts being blocked right now
        self.events = []                        # [{'t','kind','text'}]
        self.episode = None                     # kpis of the current / last attack
        self.seen_alerts = set()
        self.onos_hosts = {}
        self.running = True
        self.topo_path = None                   # set by sflow_dashboard.py
        # lifecycle (detect -> respond -> recover) state
        self.lc = dict(LC_DEFAULTS)
        self.rng = random.Random(self.lc['seed'])   # fixed seed: the demo is repeatable
        self.lc_hist = {}                       # host -> last W window flags (0/1)
        self.lc_temp = {}                       # TemporarilyBlocked[]: host -> windows left
        self.lc_perm = {}                       # PermanentlyBlocked[]: host -> blocked at
        self.lc_score = {}                      # host -> (g, mstate) of the last window
        self.lc_last_t = None                   # last detector window processed
        self.lc_recovered = set()               # hosts recovered in this episode
        threading.Thread(target=self._loop, daemon=True).start()

    # ------------------------------------------------------------------ helpers
    def ev(self, kind, text):
        with self.lock:
            self.events.append({'t': time.time(), 'kind': kind, 'text': text})
            self.events = self.events[-200:]
        print('[%s] %s' % (time.strftime('%H:%M:%S'), text), flush=True)

    def load_onos_hosts(self):
        js = self.onos.get('/hosts') or {}
        m = {}
        for h in js.get('hosts', []):
            ip = next((i for i in h.get('ipAddresses', []) if '.' in i), None)
            loc = (h.get('locations') or [{}])[0]
            if ip:
                m[ip] = {'id': h['id'], 'mac': h['mac'], 'dev': loc.get('elementId'),
                         'port': loc.get('port')}
        self.onos_hosts = m

    def find_pair_intent(self, ip_a, ip_b):
        a, b = self.onos_hosts[ip_a]['id'].lower(), self.onos_hosts[ip_b]['id'].lower()
        js = self.onos.get('/intents') or {}
        for it in js.get('intents', []):
            if it.get('type') == 'HostToHostIntent':
                res = {r.lower() for r in it.get('resources', [])}
                if {a, b} <= res:
                    return it
        return None

    def intent_state(self, app, key):
        js = self.onos.get('/intents/%s/%s' % (urllib.parse.quote(app, safe=''),
                                                urllib.parse.quote(str(key), safe='')))
        return (js or {}).get('state')

    def delete_intent(self, app, key):
        self.onos.req('DELETE', '/intents/%s/%s' % (urllib.parse.quote(app, safe=''),
                                                     urllib.parse.quote(str(key), safe='')))

    # ------------------------------------------------------------------ attack
    def start_attack(self, typ, bots, pps):
        self.stop_attack(log=False)
        typ = typ if typ in HPING else 'syn'
        bots = [b for b in bots if b in self.attackers] or list(self.attackers)
        rate = ['--flood'] if not pps else ['-i', 'u%d' % max(1, int(1e6 / pps))]
        for b in bots:
            cmd = HPING[typ] + rate + [self.srv_ip]
            self.procs[b] = self.net[b].popen(cmd, stdout=subprocess.DEVNULL,
                                              stderr=subprocess.DEVNULL)
        with self.lock:
            self.attack = {'type': typ, 'bots': bots, 'pps': pps, 'start': time.time()}
            self.episode = {'start': time.time(), 'end': None, 'detect': None,
                            'mitigate': {}, 'type': typ, 'bots': bots, 'recover': {},
                            'restored': None, 'reblocks': 0, 'legit_blocked': 0}
            self.lc_recovered = set()
        self.ev('attack', '%s flood started from %s (%s pkt/s each)'
                % (typ.upper(), ', '.join(bots), pps or 'max'))

    def stop_attack(self, log=True):
        for p in self.procs.values():
            try:
                p.terminate()
            except Exception:
                pass
        self.procs = {}
        subprocess.call('pkill -f hping3', shell=True)
        with self.lock:
            was = self.attack
            self.attack = None
            if self.episode and self.episode['end'] is None and was:
                self.episode['end'] = time.time()
                if not self.blocked:
                    self.episode['restored'] = self.episode['end']
        if log and was:
            self.ev('stop', 'attack stopped')

    # ------------------------------------------------------------------ prevention
    def mitigate(self, host, action, reason, extra=None):
        ip = self.HOSTS[host][0]
        with self.lock:
            if host in self.blocked or host in self.pending or host == 'srv':
                return
            self.pending.add(host)
        try:
            self._mitigate(host, ip, action, reason, extra or {})
        finally:
            with self.lock:
                self.pending.discard(host)

    def _mitigate(self, host, ip, action, reason, extra):
        if not self.onos_hosts.get(ip) or not self.onos_hosts.get(self.srv_ip):
            self.load_onos_hosts()
        it = self.find_pair_intent(ip, self.srv_ip)
        t0 = time.time()
        if it:
            self.delete_intent(it['appId'], it['key'])           # withdraw
        rkey = None
        if action == 'redirect':
            rkey = self.redirect(ip)
        state = None
        while it and time.time() - t0 < 5:                     # until rules are gone
            state = self.intent_state(it['appId'], it['key'])
            if state in (None, 'WITHDRAWN'):
                break
            time.sleep(0.05)
        if rkey:
            while time.time() - t0 < 5:
                if self.intent_state(APP_ID, rkey) == 'INSTALLED':
                    break
                time.sleep(0.05)
        waited = time.time() - t0
        with self.lock:
            self.blocked[host] = {'action': action, 'since': time.time(), 'reason': reason,
                                  'intent': it and (it['appId'], it['key']),
                                  'redirect_key': rkey, 'onos_ms': waited * 1000,
                                  'legit': host in self.legit}
            self.blocked[host].update(extra)
            if self.episode and self.episode['end'] is None:
                self.episode['mitigate'].setdefault(host, time.time())
            if self.episode and host in self.legit:
                self.episode['legit_blocked'] = self.episode.get('legit_blocked', 0) + 1
        lc = extra.get('lc')
        kind = {'temp': 'tblock', 'perm': 'pblock'}.get(lc, 'block' if action == 'block'
                                                         else 'redirect')
        what = ('blocked' if action == 'block' else 'redirected to honeypot') if not lc else \
            ('%sblocked %s' % ('RE-' if extra.get('reblock') else '',
                               'temporarily (%d windows)' % self.lc['tbsteps'] if lc == 'temp'
                               else 'permanently (%ss)' % self.lc['tau']))
        self.ev(kind, '%s %s (%s)%s - ONOS done in %.0f ms%s'
                % (what, host, ip, '' if not lc else ' g=%d, mstate=%.2f' % (extra['g'],
                   extra['mstate']), waited * 1000, '' if host not in self.legit else
                   '  [legitimate user: false positive]'))

    def redirect(self, ip):
        a, hp = self.onos_hosts.get(ip), self.onos_hosts.get(self.HOSTS['hpot'][0])
        if not a or not hp:
            return None
        body = {'type': 'PointToPointIntent', 'appId': APP_ID, 'priority': 200,
                'selector': {'criteria': [
                    {'type': 'ETH_TYPE', 'ethType': '0x800'},
                    {'type': 'ETH_SRC', 'mac': a['mac']},
                    {'type': 'IPV4_DST', 'ip': self.srv_ip + '/32'}]},
                'treatment': {'instructions': [
                    {'type': 'L2MODIFICATION', 'subtype': 'ETH_DST', 'mac': hp['mac']},
                    {'type': 'L3MODIFICATION', 'subtype': 'IPV4_DST',
                     'ip': self.HOSTS['hpot'][0]}]},
                'ingressPoint': {'device': a['dev'], 'port': a['port']},
                'egressPoint': {'device': hp['dev'], 'port': hp['port']}}
        code, _, hdr = self.onos.req('POST', '/intents', body)
        if code not in (200, 201):
            body.pop('treatment')
            code, _, hdr = self.onos.req('POST', '/intents', body)
        loc = (hdr or {}).get('Location', '')
        return urllib.parse.unquote(loc.rstrip('/').split('/')[-1]) if loc else None

    def release(self, host, kind='release', why=''):
        with self.lock:
            b = self.blocked.pop(host, None)
            self.lc_temp.pop(host, None)
            self.lc_perm.pop(host, None)
            self.lc_hist.pop(host, None)       # start the score again from zero
        if not b:
            return
        if b.get('redirect_key'):
            for _ in range(2):                                    # withdraw, purge
                self.delete_intent(APP_ID, b['redirect_key'])
                time.sleep(0.2)
        if b.get('intent'):
            self.delete_intent(*b['intent'])                      # purge the withdrawn one
            time.sleep(0.2)
        ip = self.HOSTS[host][0]
        self.onos.req('POST', '/intents', {'type': 'HostToHostIntent', 'appId': APP_ID,
                                           'priority': 100,
                                           'one': self.onos_hosts[ip]['id'],
                                           'two': self.onos_hosts[self.srv_ip]['id']})
        with self.lock:
            ep = self.episode
            if kind == 'recover':
                self.lc_recovered.add(host)
                if ep:
                    ep.setdefault('recover', {})[host] = time.time()
            if ep and ep['end'] and not self.blocked and not self.pending \
                    and ep.get('restored') is None:
                ep['restored'] = time.time()       # every host is reachable again
        self.ev(kind, '%s %s%s: connectivity intent restored'
                % ('recovered' if kind == 'recover' else 'released', host, why))

    # ------------------------------------------------------------------ background
    def _detector(self, src):
        try:
            with urllib.request.urlopen('http://127.0.0.1:%d/status' % self.det_ports[src],
                                        timeout=1) as r:
                return json.load(r)
        except Exception:
            return None

    def _loop(self):
        while self.running:
            try:
                self._tick()
            except Exception as e:                                # keep serving
                print('control loop:', e, flush=True)
            time.sleep(0.5)

    def _tick(self):
        st = self._detector('capture') or self._detector('onos')
        if st:
            for al in st.get('alerts', []):
                k = (round(al['detect_ts'], 3), al['src'], al['dst'])
                if k in self.seen_alerts:
                    continue
                self.seen_alerts.add(k)
                other = al['dst'] if al['src'] == self.srv_ip else al['src']
                host = self.ip2name.get(other)
                with self.lock:
                    ep = self.episode
                    if ep and ep['detect'] is None and ep['end'] is None:
                        ep['detect'] = al['detect_ts']
                        self.ev('detect', 'detector flagged %s - %.1f s after the attack '
                                'started' % (host or other, al['detect_ts'] - ep['start']))
                if host and self.mode in ('block', 'redirect'):
                    threading.Thread(target=self.mitigate,
                                     args=(host, self.mode, 'alert'), daemon=True).start()
            if self.mode == 'lifecycle':
                self._lifecycle(st)
        if self.quarantine:
            for h, b in list(self.blocked.items()):
                if b.get('lc'):
                    continue                    # lifecycle blocks use their own timers
                if time.time() - b['since'] > self.quarantine:
                    self.release(h)

    def _lifecycle(self, st):
        """One IPS step per new detector window: Fig. 2 for every connection to the
        server, then Fig. 3's recovery of permanent blocks (per host, after tau)."""
        wins = [w['t'] for w in st.get('windows', [])]
        if not wins:
            return
        if self.lc_last_t is None:              # just switched on: start from now
            self.lc_last_t = wins[-1]
            return
        for t in [x for x in wins if x > self.lc_last_t]:
            self.lc_last_t = t
            flagged = set()
            for al in st.get('alerts', []):
                if abs(al['detect_ts'] - t) < 1e-6:
                    other = al['dst'] if al['src'] == self.srv_ip else al['src']
                    if other in self.ip2name:
                        flagged.add(self.ip2name[other])
            self._ips_step(flagged)

    def _ips_step(self, flagged):
        c, now, todo = self.lc, time.time(), []
        with self.lock:
            for h in self.HOSTS:
                if h in ('srv', 'hpot') or h in self.pending:
                    continue
                if h in self.lc_perm:                                  # Fig. 2: no action
                    if now - self.lc_perm[h] >= c['tau']:              # Fig. 3: recover
                        self.lc_perm[h] = float('inf')             # once, not every step
                        todo.append(('recover', h, ' after %ss permanent block' % c['tau']))
                    continue
                if h in self.lc_temp:                                  # count down
                    self.lc_temp[h] -= 1
                    if self.lc_temp[h] == 0:
                        self.lc_temp[h] = -1
                        todo.append(('recover', h, ' after %d windows temporary block'
                                     % c['tbsteps']))
                    continue
                if h in self.blocked:                   # blocked by hand: leave it alone
                    continue
                hist = self.lc_hist.setdefault(h, [])
                hist.append(1 if h in flagged else 0)
                del hist[:-int(c['W'])]
                g = sum(hist)
                m = 1.0 / (1.0 + math.exp(-(g - c['eta'])))
                self.lc_score[h] = (g, m)
                if m <= c['alpha']:
                    continue                                           # non-critical
                perm = self.rng.random() < m                           # roulette wheel
                if perm:
                    self.lc_perm[h] = now
                else:
                    self.lc_temp[h] = int(c['tbsteps'])
                self.lc_hist[h] = []
                re = h in self.lc_recovered
                if re and self.episode:
                    self.episode['reblocks'] = self.episode.get('reblocks', 0) + 1
                todo.append(('block', h, {'lc': 'perm' if perm else 'temp', 'g': g,
                                          'mstate': m, 'reblock': re}))
        for what, h, arg in todo:
            if what == 'block':
                threading.Thread(target=self.mitigate, args=(h, 'block', 'lifecycle', arg),
                                 daemon=True).start()
            else:
                threading.Thread(target=self.release, args=(h, 'recover', arg),
                                 daemon=True).start()

    def users(self):
        """Per legitimate user, over the last 10 s: share of successful requests and
        mean page load time (from legit_client.py's logs)."""
        now, out, hist = time.time(), {}, []
        for h, path in self.client_logs.items():
            rows = []
            try:
                with open(path) as f:
                    for r in csv.DictReader(f):
                        rows.append((float(r['t_start']), int(r['ok']), float(r['latency_ms'])))
            except (OSError, ValueError, KeyError):
                pass
            rec = [r for r in rows if now - r[0] < 10]
            out[h] = {'requests': len(rec),
                      'ok_pct': 100.0 * sum(r[1] for r in rec) / len(rec) if rec else None,
                      'latency_ms': (sum(r[2] for r in rec if r[1]) /
                                     max(1, sum(r[1] for r in rec))) if rec else None}
            hist += [r for r in rows if now - r[0] < 300]
        hist.sort()
        series = []                     # 5-second buckets for the chart
        for t in range(int(now) - 300, int(now) + 1, 5):
            b = [r for r in hist if t - 5 <= r[0] < t]
            if b:
                okb = [r for r in b if r[1]]
                series.append([t, 100.0 * len(okb) / len(b),
                               sum(r[2] for r in okb) / len(okb) if okb else None])
        return out, series

    def state(self):
        users, series = self.users()
        with self.lock:
            ep = dict(self.episode) if self.episode else None
            if ep:
                ep['mitigate'] = dict(ep['mitigate'])
                ep['detect_delay_s'] = (ep['detect'] - ep['start']) if ep['detect'] else None
                first_m = min(ep['mitigate'].values()) if ep['mitigate'] else None
                ep['mitigate_delay_s'] = (first_m - ep['start']) if first_m else None
                ep['recover'] = dict(ep.get('recover') or {})
                ep['restore_delay_s'] = (ep['restored'] - ep['end']) \
                    if ep.get('restored') and ep['end'] else None
            blocked = {h: {k: v for k, v in b.items() if k != 'intent'}
                       for h, b in self.blocked.items()}
            for h, b in blocked.items():
                if b.get('lc') == 'temp' and self.lc_temp.get(h, 0) > 0:
                    b['windows_left'] = self.lc_temp[h]
                if b.get('lc') == 'perm' and self.lc_perm.get(h, math.inf) < math.inf:
                    b['recover_at'] = self.lc_perm[h] + self.lc['tau']
            return {'now': time.time(), 'attack': self.attack, 'mode': self.mode,
                    'quarantine': self.quarantine, 'lc': self.lc,
                    'lc_score': {h: {'g': g, 'mstate': m} for h, (g, m)
                                 in self.lc_score.items()},
                    'blocked': blocked,
                    'events': self.events[-60:], 'episode': ep,
                    'users': users, 'user_series': series,
                    'attackers': self.attackers, 'legit': self.legit}

    # ------------------------------------------------------------------ http
    def serve(self, port=PORT):
        ctl = self

        class H(BaseHTTPRequestHandler):
            def _send(self, code, obj, raw=None):
                body = raw if raw is not None else json.dumps(obj).encode()
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Access-Control-Allow-Origin', '*')
                self.send_header('Access-Control-Allow-Headers', 'Content-Type')
                self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
                # a public https page (GitHub Pages) calling localhost: Chrome's
                # Private Network Access preflight wants this header
                self.send_header('Access-Control-Allow-Private-Network', 'true')
                self.send_header('Cache-Control', 'no-store')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self):
                self._send(204, {})

            def _fetch(self, url):
                try:
                    with urllib.request.urlopen(url, timeout=3) as r:
                        return self._send(200, None, r.read())
                except Exception as e:
                    return self._send(502, {'error': str(e)})

            def do_GET(self):
                p = self.path
                if p.startswith('/proxy/sflow/'):
                    return self._fetch('http://127.0.0.1:8008/' + p[len('/proxy/sflow/'):])
                if p.startswith('/proxy/det/'):
                    src = p[len('/proxy/det/'):].split('?')[0]
                    if src in ctl.det_ports:
                        return self._fetch('http://127.0.0.1:%d/status' % ctl.det_ports[src])
                    return self._send(404, {'error': 'unknown detector'})
                if p.startswith('/proxy/onos/'):
                    what = p[len('/proxy/onos/'):].split('?')[0]
                    if what in ('devices', 'links', 'hosts', 'intents'):
                        js = ctl.onos.get('/' + what)
                        return self._send(200 if js is not None else 502,
                                          js if js is not None else {'error': 'ONOS'})
                    return self._send(404, {'error': 'unknown'})
                if p.startswith('/proxy/topo'):
                    try:
                        return self._send(200, None, open(ctl.topo_path, 'rb').read())
                    except (OSError, TypeError):
                        return self._send(404, {'error': 'no topo.json'})
                self._send(200, ctl.state())

            def do_POST(self):
                n = int(self.headers.get('Content-Length') or 0)
                try:
                    req = json.loads(self.rfile.read(n) or b'{}')
                except ValueError:
                    return self._send(400, {'error': 'bad json'})
                p = self.path.rstrip('/')
                if p == '/attack':
                    ctl.start_attack(req.get('type', 'syn'), req.get('bots') or [],
                                     int(req.get('pps', 1000)))
                elif p == '/stop':
                    ctl.stop_attack()
                elif p == '/mode':
                    m = req.get('mode', 'off')
                    old = ctl.mode
                    ctl.mode = m if m in ('off', 'block', 'redirect', 'lifecycle') else 'off'
                    if 'quarantine' in req:
                        ctl.quarantine = int(req['quarantine'])
                    for k, v in (req.get('lc') or {}).items():
                        if k in LC_DEFAULTS:
                            ctl.lc[k] = type(LC_DEFAULTS[k])(v)
                    if ctl.mode == 'lifecycle' and old != 'lifecycle':
                        ctl.lc_last_t = None
                        ctl.lc_hist = {}
                        ctl.rng = random.Random(ctl.lc['seed'])
                    ctl.ev('mode', 'prevention: %s%s' % (ctl.mode, '' if ctl.mode == 'off'
                           else ' (W=%(W)d, eta=%(eta)g, alpha=%(alpha)g, tbsteps=%(tbsteps)d,'
                           ' tau=%(tau)ss)' % ctl.lc if ctl.mode == 'lifecycle'
                           else ' (release after %ss)' % ctl.quarantine
                           if ctl.quarantine else ' (until released)'))
                elif p == '/block':
                    h = req.get('host')
                    if h in ctl.HOSTS:
                        threading.Thread(target=ctl.mitigate, args=(
                            h, req.get('action', 'block'), 'manual'), daemon=True).start()
                elif p == '/release':
                    hs = list(ctl.blocked) if req.get('host') == 'all' else [req.get('host')]
                    for h in hs:
                        threading.Thread(target=ctl.release, args=(h,), daemon=True).start()
                else:
                    return self._send(404, {'error': 'unknown'})
                self._send(200, {'ok': True})

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer(('0.0.0.0', port), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv

    def shutdown(self):
        self.running = False
        self.stop_attack(log=False)
        for h in list(self.blocked):
            self.release(h)
