#!/usr/bin/env python3
"""
Reproduces the simulation of Tsobdjou, Pierre & Quintero (IEEE TNSM 2022, Sec. IV-C)
on our Mininet + ONOS network, with detection only (no mitigation).

Paper set-up                           Here
------------------------------------   ---------------------------------------------
6 legitimate clients, 3 attackers      u1, u2, u3, ext1 legitimate; att1-att3 attackers
2 web servers (Apache), 1 detector     web server srv (python http.server on port 80);
  on the server-LAN switch               detector on the server switch sv1
legit: httperf, exp. inter-arrival 1 s legit_client.py, same traffic model
attack: hping3 ICMP flood / SYN flood  hping3 ICMP flood / SYN flood
6 min run, attack 4th-5th minute       360 s run, attack 180 s - 240 s
N = 20, dT = 4 s, k = 12, j = 5        same defaults
5 repetitions, mean of the metrics     --runs 5

Two detectors run side by side on the same traffic:
  capture  packets copied from the switch ports (faithful to the paper)
  onos     ONOS flow-rule counters read over the REST API (SDN-native variant)
The capture detector also records trace.csv, which analyze_detection.py replays to
redo the paper's sweeps over k, j and dT (Figs. 4-6) without re-running Mininet.

  sudo python3 run_detection.py --suite check            # 1 short SYN run  (~3 min)
  sudo python3 run_detection.py --suite paper --runs 5   # 5 ICMP + 5 SYN   (~65 min)
  sudo python3 run_detection.py --suite paper --runs 3   # quicker           (~40 min)
  add --topo campus to use the three-tier campus instead of AT&T (the default)
then
  python3 analyze_detection.py [--topo campus]
"""
import argparse
import importlib
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from mininet.log import setLogLevel                                    # noqa: E402
from run_experiments import (ONOS, log, onos_setup, wait_devices,      # noqa: E402
                             clear_intents, DockerStats)

# --topo picks the network; both use the same host names and addresses
TOPOLOGIES = {'att': 'topology_zoo',     # AT&T North America, Internet Topology Zoo
              'campus': 'topology'}      # Cisco three-tier enterprise campus
TOPO = None                               # module, set in main()
HOSTS, SWITCHES, SERVER_SWITCH = {}, {}, None
SRV_IP = '10.0.0.100'
LEGIT = ['u1', 'u2', 'u3', 'ext1']
ATTACKERS = ['att1', 'att2', 'att3']
APP_ID = 'org.onosproject.cli'
DASH = None                               # sflow_dashboard module when --dashboard


def load_topology(name):
    global TOPO, HOSTS, SWITCHES, SERVER_SWITCH, SRV_IP
    TOPO = importlib.import_module(TOPOLOGIES[name])
    HOSTS, SWITCHES = TOPO.HOSTS, TOPO.SWITCHES
    SERVER_SWITCH = getattr(TOPO, 'SERVER_SWITCH', 'sv1')
    SRV_IP = HOSTS['srv'][0]


def discover_hosts(net):
    for h in net.hosts:
        h.cmd('ping -c1 -W2 %s >/dev/null 2>&1' % (SRV_IP if h.name != 'srv'
                                                   else HOSTS['hpot'][0]))
    time.sleep(2)


def rtt_check(net, path):
    """Measured ping RTT from every host to the server, next to the RTT the link
    delays predict (topology_zoo only) -> shows the emulated network runs at real speeds."""
    exp = TOPO.expected_rtt_ms() if hasattr(TOPO, 'expected_rtt_ms') else {}
    rows = ['host,location,measured_rtt_ms,expected_rtt_ms']
    for h in sorted(HOSTS):
        if h == 'srv':
            continue
        out = net[h].cmd('ping -c 10 -i 0.2 -q %s' % SRV_IP)
        avg = ''
        for line in out.splitlines():
            if 'min/avg' in line:
                avg = line.split('=')[1].split('/')[1].strip()
        e = exp.get(h)
        rows.append('%s,%s,%s,%s' % (h, HOSTS[h][4].replace(',', ''), avg,
                                     '' if e is None else '%.1f' % e))
        log('   RTT %-5s -> srv  measured %s ms%s' % (
            h, avg or '?', '' if e is None else '  (expected %.1f ms)' % e))
    open(path, 'w').write('\n'.join(rows) + '\n')

HPING = {'icmp': 'hping3 -1 -i u%d %s',          # ICMP echo flood
         'syn': 'hping3 -S -p 80 -i u%d %s'}     # TCP SYN flood on the web port


# --------------------------------------------------------------------------- ONOS intents
def install_intents(expect, timeout=90):
    """Connectivity intent for every host pair (same as the IBN app's TRANSLATE step)."""
    t0 = time.time()
    hosts = []
    while time.time() - t0 < timeout:
        js = ONOS.get('/hosts') or {}
        hosts = [h for h in js.get('hosts', []) if h.get('ipAddresses')]
        if len(hosts) >= expect:
            break
        time.sleep(1)
    log('ONOS knows %d hosts' % len(hosts))
    ids = sorted(h['id'] for h in hosts)
    for i in range(len(ids)):
        for k in range(i + 1, len(ids)):
            ONOS.req('POST', '/intents', {'type': 'HostToHostIntent', 'appId': APP_ID,
                                          'priority': 100, 'one': ids[i], 'two': ids[k]})
    while time.time() - t0 < timeout:
        js = ONOS.get('/intents') or {}
        st = [it.get('state') for it in js.get('intents', [])]
        if st and all(s == 'INSTALLED' for s in st):
            log('%d intents INSTALLED' % len(st))
            return True
        time.sleep(1)
    log('WARNING: not all intents installed')
    return False


def server_switch_ports(net):
    """The server switch's port facing the protected web server -> where the capture
    detector listens (the honeypot's port is left out, so traffic redirected there
    by the prevention step no longer counts as reaching the server)."""
    sw = net[SERVER_SWITCH]
    return sorted(b.name for a, b in net['srv'].connectionsTo(sw))


# --------------------------------------------------------------------------- one run
def start_detector(rdir, source, ifaces, params, extra=()):
    os.makedirs(rdir, exist_ok=True)
    ready = os.path.join(rdir, 'ready')
    if os.path.exists(ready):
        os.remove(ready)
    cmd = [sys.executable, os.path.join(HERE, 'detect_ddos.py'), '--source', source,
           '--log-dir', rdir, '--ready-file', ready,
           '--device', 'of:%016x' % SWITCHES[SERVER_SWITCH]]
    for k, v in params.items():
        cmd += ['--' + k, str(v)]
    for ifc in ifaces if source == 'capture' else []:
        cmd += ['--iface', ifc]
    cmd += list(extra)
    p = subprocess.Popen(cmd, stdout=open(os.path.join(rdir, 'detector.log'), 'w'),
                         stderr=subprocess.STDOUT)
    for _ in range(100):
        if os.path.exists(ready):
            return p
        if p.poll() is not None:
            break
        time.sleep(0.1)
    log('WARNING: %s detector did not start, see %s/detector.log' % (source, rdir))
    return p


def stop(p):
    if p and p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=15)
        except subprocess.TimeoutExpired:
            p.kill()


def run_one(net, rdir, attack, duration, a_start, a_end, rate, params, ifaces):
    os.makedirs(rdir, exist_ok=True)
    for h in LEGIT + ATTACKERS:
        net[h].cmd('pkill -f legit_client.py; pkill -f hping3')
    stats = DockerStats(os.path.join(rdir, 'onos_cpu.csv'))
    stats.start()

    def extra(src):
        return ['--status-port', str(DASH.STATUS_PORTS[src])] if DASH else []
    dets = {'capture': start_detector(os.path.join(rdir, 'capture'), 'capture', ifaces,
                                      params, extra('capture')),
            'onos': start_detector(os.path.join(rdir, 'onos'), 'onos', ifaces, params,
                                   extra('onos'))}
    t0 = time.time()
    for i, h in enumerate(LEGIT):
        net[h].cmd('python3 %s/legit_client.py --url http://%s/ --mean 1 --duration %d '
                   '--seed %d --log %s/client_%s.csv > /dev/null 2>&1 &'
                   % (HERE, SRV_IP, duration, int(t0) + i, rdir, h))
    meta = {'t0': t0, 'attack': attack, 'duration': duration, 'rate_pps_per_attacker':
            int(1e6 / rate), 'attackers': [HOSTS[a][0] for a in ATTACKERS],
            'legit': [HOSTS[h][0] for h in LEGIT], 'server': SRV_IP, 'params': params,
            'capture_ifaces': ifaces}
    if attack:
        time.sleep(max(0, t0 + a_start - time.time()))
        meta['attack_start'] = time.time()
        for a in ATTACKERS:
            net[a].cmd((HPING[attack] % (rate, SRV_IP)) + ' > /dev/null 2>&1 &')
        log('   %s flood started (%d pkt/s per attacker)' % (attack, int(1e6 / rate)))
        time.sleep(max(0, t0 + a_end - time.time()))
        for a in ATTACKERS:
            net[a].cmd('pkill -f hping3')
        meta['attack_end'] = time.time()
        log('   flood stopped')
    time.sleep(max(0, t0 + duration - time.time()))
    for d in dets.values():
        stop(d)
    stats.stop_ev.set()
    for h in LEGIT:
        net[h].cmd('pkill -f legit_client.py')
    json.dump(meta, open(os.path.join(rdir, 'meta.json'), 'w'), indent=1)
    for src in dets:
        try:
            n = sum(1 for _ in open(os.path.join(rdir, src, 'alerts.csv'))) - 1
            log('   %-7s detector: %d alerts' % (src, n))
        except OSError:
            pass
    time.sleep(3)


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--topo', choices=sorted(TOPOLOGIES), default='att',
                    help='att = AT&T North America (Topology Zoo), campus = three-tier')
    ap.add_argument('--suite', choices=['check', 'paper'], default='check')
    ap.add_argument('--attack', choices=['icmp', 'syn', 'both'], default='both',
                    help='paper suite: which floods to run (paper: ICMP for the sweeps, '
                    'SYN for Table III)')
    ap.add_argument('--runs', type=int, default=5)
    ap.add_argument('--duration', type=int, default=360)
    ap.add_argument('--attack-start', type=int, default=180)
    ap.add_argument('--attack-end', type=int, default=240)
    ap.add_argument('--interval-us', type=int, default=1000,
                    help='hping3 -i u<value>: 1000 = 1000 pkt/s per attacker')
    ap.add_argument('--N', type=int, default=20)
    ap.add_argument('--k', type=float, default=12)
    ap.add_argument('--j', type=float, default=5)
    ap.add_argument('--dT', type=float, default=4)
    ap.add_argument('--out', help='default: results/detection/<topo>')
    ap.add_argument('--dashboard', action='store_true',
                    help='live sFlow-RT dashboard during the runs (sFlow on every switch '
                    'adds some CPU load; leave it off for the final measurements)')
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit('run with sudo')
    load_topology(a.topo)
    a.out = a.out or os.path.join(HERE, 'results', 'detection', a.topo)
    os.makedirs(a.out, exist_ok=True)
    params = {'N': a.N, 'k': a.k, 'j': a.j, 'dT': a.dT}

    setLogLevel('warning')
    subprocess.call('mn -c >/dev/null 2>&1', shell=True)
    log('configuring ONOS (fwd off, flow stats every 1 s) ...')
    onos_setup(1)
    clear_intents()
    log('topology: %s (%d switches)' % (getattr(TOPO, 'NAME', a.topo), len(SWITCHES)))
    net = TOPO.build_net()
    net.start()
    try:
        wait_devices(len(SWITCHES))
        log('discovering hosts ...')
        discover_hosts(net)
        install_intents(len(HOSTS))
        loss = net.pingAll(timeout=2)
        log('pingall loss %s %%' % loss)
        rtt_check(net, os.path.join(a.out, 'rtt_check.csv'))
        if a.dashboard:
            global DASH
            import sflow_dashboard
            if sflow_dashboard.setup(net, a.topo, TOPO):
                DASH = sflow_dashboard
        ifaces = server_switch_ports(net)
        log('detector listens on %s' % ', '.join(ifaces))
        net['srv'].cmd('mkdir -p /tmp/www && head -c 2048 /dev/urandom | base64 > '
                       '/tmp/www/index.html && cd /tmp/www && '
                       'nohup python3 -m http.server 80 > /dev/null 2>&1 &')
        time.sleep(1)

        if a.suite == 'check':
            log('check run: 150 s, SYN flood 100-130 s')
            run_one(net, os.path.join(a.out, 'check'), 'syn', 150, 100, 130,
                    a.interval_us, params, ifaces)
            log('done -> %s/check.  Next: python3 analyze_detection.py --topo %s --check'
                % (a.out, a.topo))
            return
        attacks = ['icmp', 'syn'] if a.attack == 'both' else [a.attack]
        for r in range(1, a.runs + 1):
            for atk in attacks:
                log('run %d/%d  %s flood' % (r, a.runs, atk))
                run_one(net, os.path.join(a.out, '%s_r%d' % (atk, r)), atk, a.duration,
                        a.attack_start, a.attack_end, a.interval_us, params, ifaces)
        log('all done.  Next: python3 analyze_detection.py --topo %s' % a.topo)
    finally:
        if DASH:
            DASH.disable_sflow(net)
        net['srv'].cmd('pkill -f "http.server 80"')
        for h in LEGIT + ATTACKERS:
            net[h].cmd('pkill -f legit_client.py; pkill -f hping3')
        net.stop()


if __name__ == '__main__':
    main()
