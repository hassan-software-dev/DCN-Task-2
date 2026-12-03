#!/usr/bin/env python3
"""
Intent-based DDoS detection and mitigation on ONOS (ONOS only, REST API, Python stdlib).

Intent-based networking loop:
  1. TRANSLATE  the high-level policy (policy.json) into ONOS intents:
                every pair of hosts gets a HostToHostIntent (connectivity intent).
  2. ACTIVATE   ONOS compiles the intents into OpenFlow rules on the switches.
  3. ASSURE     we poll the flow counters that ONOS keeps for those intent flows and
                check that the policy still holds:
                  - rate rule:    packets/s from each source to a protected server
                  - entropy rule: normalised entropy of destination addresses
                                  (Mousavi & St-Hilaire, ICNC 2015)
  4. ACT        when a source violates the policy we change the intents:
                  block    -> withdraw the attacker <-> server intent (traffic dropped
                              at the attacker's ingress switch)
                  redirect -> withdraw it and submit a PointToPointIntent that sends the
                              attacker to the honeypot (moving-target style,
                              Hyder & Fatima, IEEE Access 2021)
                  monitor  -> detect and log only
                After quarantine_s the original intent is restored.

Usage:
  python3 intent_ddos_app.py --mode block --log-dir results/test
"""
import argparse
import base64
import csv
import json
import math
import os
import signal
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

APP_ID = 'org.onosproject.cli'      # an always-present ONOS app id used for our intents


# --------------------------------------------------------------------------- ONOS REST
class Onos:
    def __init__(self, url, user, password):
        self.base = url.rstrip('/') + '/onos/v1'
        self.auth = 'Basic ' + base64.b64encode(f'{user}:{password}'.encode()).decode()

    def req(self, method, path, body=None, timeout=5):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, method=method)
        r.add_header('Authorization', self.auth)
        r.add_header('Accept', 'application/json')
        if data is not None:
            r.add_header('Content-Type', 'application/json')
        try:
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                raw = resp.read()
                try:
                    js = json.loads(raw) if raw else None
                except ValueError:
                    js = None
                return resp.status, js, resp.headers
        except urllib.error.HTTPError as e:
            try:
                msg = e.read().decode(errors='ignore')[:300]
            except Exception:
                msg = ''
            return e.code, {'error': msg}, e.headers
        except Exception as e:        # connection refused, timeout ...
            return 0, {'error': str(e)}, {}

    def get(self, path):
        code, js, _ = self.req('GET', path)
        return js if code == 200 else None


def norm_mac(m):
    return (m or '').lower()


def crit(flow, ctype):
    for c in flow.get('selector', {}).get('criteria', []):
        if c.get('type') == ctype:
            return c
    return None


# --------------------------------------------------------------------------- app
class IntentDDoSApp:
    def __init__(self, args, policy):
        self.a = args
        self.p = policy
        self.onos = Onos(args.onos, args.user, args.password)
        self.mode = args.mode or policy.get('action', 'block')
        self.protect_ips = set(policy['protect'])
        self.max_pps = float(args.threshold or policy['max_pps_per_source'])
        self.consec = int(policy.get('consecutive_polls', 2))
        self.h_thr = float(policy.get('entropy_threshold', 0.35))
        self.min_total = float(policy.get('min_total_pps', 3000))
        self.quarantine = float(args.quarantine or policy.get('quarantine_s', 60))
        self.poll = float(policy.get('poll_interval_s', 0.5))
        self.honeypot_ip = policy.get('honeypot')
        self.whitelist = set(policy.get('whitelist', []))

        self.hosts = {}          # mac -> {ip, dev, port, id}
        self.ip2mac = {}
        self.pair_key = {}       # frozenset(hostIdA, hostIdB) -> (key, state)
        self.blocked = {}        # attacker mac -> {'until', 'pair', 'redirect_key'}
        self.over = {}           # attacker mac -> consecutive polls above threshold
        self.prev = {}           # flow id -> (packets, t)
        self.flow_rate = {}      # flow id -> last computed pps
        self.entropy_alarm = False
        self.running = True

        os.makedirs(args.log_dir, exist_ok=True)
        self.ev_f = open(os.path.join(args.log_dir, 'events.csv'), 'w', newline='')
        self.ev = csv.writer(self.ev_f)
        self.ev.writerow(['time', 'event', 'src', 'dst', 'value', 'detail'])
        self.st_f = open(os.path.join(args.log_dir, 'stats.csv'), 'w', newline='')
        self.st = csv.writer(self.st_f)
        self.st.writerow(['time', 'total_pps', 'entropy', 'n_flows', 'poll_ms',
                          'top_src', 'top_src_pps_to_protected', 'rates_json'])

    # ----------------------------------------------------------------- logging
    def event(self, name, src='', dst='', value='', detail=''):
        t = time.time()
        self.ev.writerow(['%.3f' % t, name, src, dst, value, detail])
        self.ev_f.flush()
        print('[%s] %-14s %s %s %s %s' % (time.strftime('%H:%M:%S'), name, src, dst,
                                           value, detail), flush=True)

    # ----------------------------------------------------------------- hosts
    def load_hosts(self):
        js = self.onos.get('/hosts') or {}
        hosts = {}
        for h in js.get('hosts', []):
            if not h.get('locations') or not h.get('ipAddresses'):
                continue
            ip = next((i for i in h['ipAddresses'] if '.' in i), None)
            if not ip:
                continue
            loc = h['locations'][0]
            mac = norm_mac(h['mac'])
            hosts[mac] = {'ip': ip, 'dev': loc['elementId'], 'port': str(loc['port']),
                          'id': h['id']}
        self.hosts = hosts
        self.ip2mac = {v['ip']: m for m, v in hosts.items()}
        return len(hosts)

    def wait_for_hosts(self, expect, timeout=120):
        t0 = time.time()
        while time.time() - t0 < timeout:
            n = self.load_hosts()
            if n >= expect:
                self.event('hosts_found', value=n)
                return True
            time.sleep(1)
        self.event('hosts_timeout', value=self.load_hosts())
        return False

    def name(self, mac):
        h = self.hosts.get(mac)
        return h['ip'] if h else mac

    # ----------------------------------------------------------------- intents
    def refresh_intents(self):
        js = self.onos.get('/intents') or {}
        m = {}
        for it in js.get('intents', []):
            if it.get('type') != 'HostToHostIntent':
                continue
            res = it.get('resources', [])
            if len(res) == 2:
                m[frozenset(r.lower() for r in res)] = (it['key'], it.get('state'),
                                                        it.get('appId'))
        self.pair_key = m

    def host_intent_body(self, ida, idb):
        return {'type': 'HostToHostIntent', 'appId': APP_ID, 'priority': 100,
                'one': ida, 'two': idb}

    def submit_host_intent(self, ida, idb):
        code, js, _ = self.onos.req('POST', '/intents', self.host_intent_body(ida, idb))
        return code in (200, 201)

    def delete_intent(self, key, app=APP_ID):
        app_s = urllib.parse.quote(app, safe='')
        key_s = urllib.parse.quote(str(key), safe='')
        code, _, _ = self.onos.req('DELETE', f'/intents/{app_s}/{key_s}')
        return code in (200, 204)

    def ensure_connectivity(self):
        """Translate the connectivity intent: every host pair gets a HostToHostIntent,
        except pairs currently blocked by the DDoS policy."""
        self.refresh_intents()
        blocked_pairs = {b['pair'] for b in self.blocked.values()}
        macs = sorted(self.hosts)
        added = 0
        for i in range(len(macs)):
            for j in range(i + 1, len(macs)):
                ida = self.hosts[macs[i]]['id'].lower()
                idb = self.hosts[macs[j]]['id'].lower()
                pair = frozenset((ida, idb))
                if pair in blocked_pairs:
                    continue
                cur = self.pair_key.get(pair)
                if cur and cur[1] not in ('WITHDRAWN', 'WITHDRAWING', 'FAILED'):
                    continue
                if cur:                                    # purge stale intent first
                    self.delete_intent(cur[0], cur[2] or APP_ID)
                if self.submit_host_intent(self.hosts[macs[i]]['id'],
                                           self.hosts[macs[j]]['id']):
                    added += 1
        return added

    def wait_installed(self, timeout=60):
        t0 = time.time()
        while time.time() - t0 < timeout:
            self.refresh_intents()
            states = [v[1] for v in self.pair_key.values()]
            if states and all(s == 'INSTALLED' for s in states):
                return True
            time.sleep(1)
        return False

    # ----------------------------------------------------------------- flow statistics
    def collect(self):
        """Return {(src_mac, dst_key): pps} measured at each source's ingress switch.
        dst_key is a MAC, or 'ip:<addr>' for flows matched on IPv4 destination."""
        t_req = time.time()
        js = self.onos.get('/flows') or {}
        poll_ms = (time.time() - t_req) * 1000
        flows = js.get('flows', [])
        loc = {(h['dev'], h['port']): m for m, h in self.hosts.items()}
        rates = {}
        now = time.time()
        for f in flows:
            inp = crit(f, 'IN_PORT')
            if not inp:
                continue
            src = loc.get((f.get('deviceId'), str(inp.get('port'))))
            if not src:
                continue                                   # not a host-facing port
            es = crit(f, 'ETH_SRC')
            if es and norm_mac(es.get('mac')) != src:
                continue
            ed = crit(f, 'ETH_DST')
            ipd = crit(f, 'IPV4_DST')
            if ed:
                dst = norm_mac(ed.get('mac'))
            elif ipd:
                dst = 'ip:' + ipd.get('ip', '').split('/')[0]
            else:
                continue                                   # ARP/LLDP punt rules etc.
            fid = f.get('id')
            pk = float(f.get('packets', 0))
            ts = float(f.get('lastSeen', 0)) / 1000.0 or now
            if fid in self.prev:
                p0, t0 = self.prev[fid]
                if ts > t0 and pk >= p0:
                    self.flow_rate[fid] = (pk - p0) / (ts - t0)
                elif pk < p0:
                    self.flow_rate[fid] = 0.0
            self.prev[fid] = (pk, ts)
            r = self.flow_rate.get(fid, 0.0)
            rates[(src, dst)] = rates.get((src, dst), 0.0) + r
        return rates, len(flows), poll_ms

    def collect_sflow(self):
        """Same output as collect(), but rates come from sFlow-RT packet samples
        (Giotis et al. 2014: sFlow for monitoring, OpenFlow/ONOS for mitigation)."""
        t_req = time.time()
        try:
            url = self.a.sflow.rstrip('/') + '/activeflows/ALL/ddos_pairs/json?maxFlows=200'
            with urllib.request.urlopen(url, timeout=3) as r:
                data = json.loads(r.read())
        except Exception as e:
            data = []
        poll_ms = (time.time() - t_req) * 1000
        compact = {m.replace(':', ''): m for m in self.hosts}
        rates = {}
        for fl in data:
            parts = fl.get('key', '').lower().split(',')
            if len(parts) != 2:
                continue
            s, d = compact.get(parts[0]), compact.get(parts[1])
            if not s or not d:
                continue
            # sFlow is enabled only on the user-facing edge switches (a1, a2, e1), so a
            # packet towards the server is sampled once, at its source's edge switch
            rates[(s, d)] = rates.get((s, d), 0.0) + float(fl.get('value', 0))
        return rates, len(data), poll_ms

    def to_protected(self, dst):
        if dst.startswith('ip:'):
            return dst[3:] in self.protect_ips
        h = self.hosts.get(dst)
        return bool(h and h['ip'] in self.protect_ips)

    @staticmethod
    def entropy(rates, n_hosts):
        per_dst = {}
        for (_s, d), r in rates.items():
            per_dst[d] = per_dst.get(d, 0.0) + r
        tot = sum(per_dst.values())
        if tot <= 0 or n_hosts < 2:
            return tot, 1.0
        h = -sum((v / tot) * math.log2(v / tot) for v in per_dst.values() if v > 0)
        return tot, h / math.log2(n_hosts)

    # ----------------------------------------------------------------- mitigation
    def mitigate(self, att, victim, rate):
        h_att, h_vic = self.hosts[att], self.hosts[victim]
        pair = frozenset((h_att['id'].lower(), h_vic['id'].lower()))
        self.refresh_intents()
        cur = self.pair_key.get(pair)
        t_start = time.time()
        if cur:
            self.delete_intent(cur[0], cur[2] or APP_ID)
        entry = {'until': time.time() + self.quarantine, 'pair': pair,
                 'redirect_key': None, 'victim': victim}
        self.blocked[att] = entry

        if self.mode == 'redirect':
            hp_mac = self.ip2mac.get(self.honeypot_ip)
            if hp_mac:
                entry['redirect_key'] = self.redirect(att, victim, hp_mac)

        # confirm the intent is really withdrawn (flows removed from the switches)
        ok = False
        while time.time() - t_start < 5:
            self.refresh_intents()
            c = self.pair_key.get(pair)
            if c is None or c[1] == 'WITHDRAWN':
                ok = True
                break
            time.sleep(0.05)
        self.event('mitigated' if ok else 'mitigate_slow', self.name(att),
                   self.name(victim), '%.0f' % rate,
                   '%s in %.3f s' % (self.mode, time.time() - t_start))

    def redirect(self, att, victim, hp_mac):
        a, hp, v = self.hosts[att], self.hosts[hp_mac], self.hosts[victim]
        body = {
            'type': 'PointToPointIntent', 'appId': APP_ID, 'priority': 200,
            'selector': {'criteria': [
                {'type': 'ETH_TYPE', 'ethType': '0x800'},
                {'type': 'ETH_SRC', 'mac': a['id'].split('/')[0]},
                {'type': 'IPV4_DST', 'ip': v['ip'] + '/32'}]},
            'treatment': {'instructions': [
                {'type': 'L2MODIFICATION', 'subtype': 'ETH_DST',
                 'mac': hp['id'].split('/')[0]},
                {'type': 'L3MODIFICATION', 'subtype': 'IPV4_DST', 'ip': hp['ip']}]},
            'ingressPoint': {'device': a['dev'], 'port': a['port']},
            'egressPoint': {'device': hp['dev'], 'port': hp['port']},
        }
        code, _, hdr = self.onos.req('POST', '/intents', body)
        if code not in (200, 201):                       # retry without header rewrite
            body.pop('treatment')
            code, _, hdr = self.onos.req('POST', '/intents', body)
        loc = hdr.get('Location', '') if hdr else ''
        key = urllib.parse.unquote(loc.rstrip('/').split('/')[-1]) if loc else None
        self.event('redirect' if code in (200, 201) else 'redirect_fail',
                   self.name(att), self.honeypot_ip, code, key or '')
        return key

    def release(self, att):
        b = self.blocked.pop(att, None)
        if not b:
            return
        if b.get('redirect_key'):
            self.delete_intent(b['redirect_key'])
            time.sleep(0.2)
            self.delete_intent(b['redirect_key'])        # second DELETE purges
        self.over[att] = 0
        self.ensure_connectivity()
        self.event('unblocked', self.name(att), self.name(b['victim']))

    # ----------------------------------------------------------------- main loop
    def run(self):
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)
        self.event('start', detail='mode=%s monitor=%s threshold=%.0f pps quarantine=%.0fs'
                   % (self.mode, self.a.monitor, self.max_pps, self.quarantine))
        self.wait_for_hosts(self.a.expect_hosts)
        n = self.ensure_connectivity()
        self.event('intents_submitted', value=n)
        ok = self.wait_installed()
        self.event('intents_installed' if ok else 'intents_not_all_installed',
                   value=len(self.pair_key))
        if self.a.ready_file:
            open(self.a.ready_file, 'w').write('ready\n')

        while self.running:
            t_loop = time.time()
            if self.a.monitor == 'sflow':
                rates, nflows, poll_ms = self.collect_sflow()
            else:
                rates, nflows, poll_ms = self.collect()
            total, hn = self.entropy(rates, len(self.hosts))

            # rate rule (per source towards protected servers)
            per_src = {}
            for (s, d), r in rates.items():
                if self.to_protected(d):
                    vic = d if not d.startswith('ip:') else self.ip2mac.get(d[3:], d)
                    if s not in per_src or r > per_src[s][0]:
                        per_src[s] = (r, vic)
            top = max(per_src.items(), key=lambda kv: kv[1][0], default=None)

            # entropy rule (attack onset)
            alarm = total > self.min_total and hn < self.h_thr
            if alarm and not self.entropy_alarm:
                self.event('entropy_alarm', value='%.3f' % hn,
                           detail='total=%.0f pps' % total)
            if not alarm and self.entropy_alarm:
                self.event('entropy_clear', value='%.3f' % hn)
            self.entropy_alarm = alarm

            for s, (r, vic) in per_src.items():
                if s in self.blocked or self.hosts.get(s, {}).get('ip') in self.whitelist:
                    continue
                if r > self.max_pps:
                    self.over[s] = self.over.get(s, 0) + 1
                    if self.over[s] == self.consec:
                        self.event('detected', self.name(s), self.name(vic), '%.0f' % r,
                                   'rate>%.0f for %d polls' % (self.max_pps, self.consec))
                        if self.mode in ('block', 'redirect') and vic in self.hosts:
                            self.mitigate(s, vic, r)
                else:
                    self.over[s] = 0

            for s in [s for s, b in self.blocked.items() if time.time() >= b['until']]:
                self.release(s)

            self.st.writerow(['%.3f' % t_loop, '%.1f' % total, '%.4f' % hn, nflows,
                              '%.1f' % poll_ms,
                              self.name(top[0]) if top else '',
                              '%.1f' % top[1][0] if top else 0,
                              json.dumps({'%s>%s' % (self.name(s), self.name(d) if not
                                                     d.startswith('ip:') else d):
                                          round(r, 1) for (s, d), r in rates.items()
                                          if r > 1})])
            self.st_f.flush()
            time.sleep(max(0.0, self.poll - (time.time() - t_loop)))
        self.shutdown()

    def stop(self, *_):
        self.running = False

    def shutdown(self):
        for s in list(self.blocked):
            self.release(s)
        self.event('stop')
        self.ev_f.close()
        self.st_f.close()


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description='Intent-based DDoS defence for ONOS')
    ap.add_argument('--policy', default=os.path.join(here, 'policy.json'))
    ap.add_argument('--mode', choices=['monitor', 'block', 'redirect'])
    ap.add_argument('--threshold', type=float, help='override max_pps_per_source')
    ap.add_argument('--quarantine', type=float, help='override quarantine_s')
    ap.add_argument('--monitor', choices=['onos', 'sflow'], default='onos',
                    help='where traffic rates come from (mitigation is always ONOS intents)')
    ap.add_argument('--sflow', default='http://127.0.0.1:8008')
    ap.add_argument('--onos', default='http://127.0.0.1:8181')
    ap.add_argument('--user', default='onos')
    ap.add_argument('--password', default='rocks')
    ap.add_argument('--expect-hosts', type=int, default=9)
    ap.add_argument('--log-dir', default=os.path.join(here, 'results', 'manual'))
    ap.add_argument('--ready-file')
    args = ap.parse_args()
    policy = json.load(open(args.policy))
    IntentDDoSApp(args, policy).run()


if __name__ == '__main__':
    sys.exit(main())
