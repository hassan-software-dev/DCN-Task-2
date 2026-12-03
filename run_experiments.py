#!/usr/bin/env python3
"""
Runs every experiment of the intent-based DDoS project and stores raw results in
results/<suite>/<scenario>_r<run>/ next to this file.

  sudo python3 run_experiments.py --suite check          # 1 short sanity run (~2 min)
  sudo python3 run_experiments.py --suite main           # S1..S5            (~8 min)
  sudo python3 run_experiments.py --suite compare        # ONOS vs sFlow-RT   (~5 min)
  sudo python3 run_experiments.py --suite all --runs 3   # everything x3      (~40 min)

Scenarios (all measured from the legitimate external user ext1 -> web server srv):
  S1 baseline         no attack
  S2 attack_nodefense att1+att2+att3 SYN-flood srv; app only monitors
  S3 attack_block     same attack; app withdraws attacker<->server intents
  S4 attack_redirect  same attack; app redirects attackers to the honeypot
  S5 false_positive   no attack; u1 sends heavy small-packet UDP just below threshold
Compare suite (attack_block with different monitoring back-ends, after Giotis 2014):
  onos-poll1s, onos-poll5s, sflow-1in64, sflow-1in256
"""
import argparse
import json
import os
import subprocess
import sys
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from mininet.log import setLogLevel, info          # noqa: E402
from topology import build_net, HOSTS, SWITCHES    # noqa: E402
from intent_ddos_app import Onos                   # noqa: E402

ONOS = Onos('http://127.0.0.1:8181', 'onos', 'rocks')
SFLOW_URL = 'http://127.0.0.1:8008'
SRV_IP = HOSTS['srv'][0]
HPOT_IP = HOSTS['hpot'][0]
ATTACKERS = ['att1', 'att2', 'att3']
EDGE_SWITCHES = ['a1', 'a2', 'e1']        # sFlow agents (user-facing edge)

DURATION = 80          # s per run
ATTACK_START = 15      # s after start
ATTACK_END = 60
HPING_INTERVAL = 'u100'   # ~10 000 SYN/s per attacker


def log(msg):
    print('[%s] %s' % (time.strftime('%H:%M:%S'), msg), flush=True)


# --------------------------------------------------------------------------- ONOS
def onos_setup(poll_s):
    for app in ('org.onosproject.fwd', 'org.onosproject.ifwd'):
        ONOS.req('DELETE', '/applications/%s/active' % app)
    for app in ('org.onosproject.openflow', 'org.onosproject.proxyarp',
                'org.onosproject.hostprovider'):
        code, _, _ = ONOS.req('POST', '/applications/%s/active' % app)
        if code not in (200, 201, 204):
            log('WARNING: could not activate %s (HTTP %s)' % (app, code))
    set_poll(poll_s)


def set_poll(poll_s):
    comp = 'org.onosproject.provider.of.flow.impl.OpenFlowRuleProvider'
    code, js, _ = ONOS.req('POST', '/configuration/' + comp,
                           {'flowPollFrequency': str(int(poll_s))})
    if code not in (200, 201, 204):
        log('WARNING: could not set flowPollFrequency (HTTP %s %s). In the ONOS CLI run:'
            ' cfg set %s flowPollFrequency %d' % (code, js, comp, poll_s))
    else:
        log('ONOS flowPollFrequency = %ss' % poll_s)


def wait_devices(n, timeout=90):
    t0 = time.time()
    while time.time() - t0 < timeout:
        js = ONOS.get('/devices') or {}
        up = [d for d in js.get('devices', []) if d.get('available')]
        if len(up) >= n:
            log('ONOS sees %d switches' % len(up))
            return True
        time.sleep(2)
    log('WARNING: ONOS sees only %d of %d switches' % (len(up), n))
    return False


def clear_intents():
    js = ONOS.get('/intents') or {}
    for it in js.get('intents', []):
        for _ in range(2):                         # withdraw, then purge
            ONOS.req('DELETE', '/intents/%s/%s' % (
                urllib.request.quote(it['appId'], safe=''),
                urllib.request.quote(str(it['key']), safe='')))
            time.sleep(0.05)


# --------------------------------------------------------------------------- sFlow
def sflow_up():
    try:
        urllib.request.urlopen(SFLOW_URL + '/version', timeout=2).read()
        return True
    except Exception:
        return False


def sflow_setup(net, sampling):
    if not sflow_up():
        log('starting sFlow-RT container ...')
        subprocess.call('docker rm -f sflow-rt >/dev/null 2>&1', shell=True)
        subprocess.call('docker run -d --name sflow-rt -p 8008:8008 -p 6343:6343/udp '
                        'sflow/sflow-rt >/dev/null', shell=True)
        for _ in range(60):
            if sflow_up():
                break
            time.sleep(2)
    if not sflow_up():
        log('ERROR: sFlow-RT not reachable on %s' % SFLOW_URL)
        return False
    body = json.dumps({'keys': 'macsource,macdestination', 'value': 'frames',
                       't': 1}).encode()
    r = urllib.request.Request(SFLOW_URL + '/flow/ddos_pairs/json', data=body,
                               method='PUT', headers={'Content-Type': 'application/json'})
    urllib.request.urlopen(r, timeout=3).read()
    for s in SWITCHES:
        subprocess.call('ovs-vsctl -- clear bridge %s sflow >/dev/null 2>&1' % s, shell=True)
    for s in EDGE_SWITCHES:
        subprocess.call('ovs-vsctl -- --id=@sf create sflow agent=lo '
                        'target=\\"127.0.0.1:6343\\" header=128 sampling=%d polling=10 '
                        '-- set bridge %s sflow=@sf >/dev/null' % (sampling, s), shell=True)
    log('sFlow enabled on %s, sampling 1-in-%d' % (','.join(EDGE_SWITCHES), sampling))
    return True


def sflow_off():
    for s in SWITCHES:
        subprocess.call('ovs-vsctl -- clear bridge %s sflow >/dev/null 2>&1' % s, shell=True)


# --------------------------------------------------------------------------- helpers
class DockerStats(threading.Thread):
    """Samples ONOS container CPU / memory about once per second."""
    def __init__(self, path):
        super().__init__(daemon=True)
        self.path, self.stop_ev = path, threading.Event()

    def run(self):
        with open(self.path, 'w') as f:
            f.write('time,cpu_percent,mem\n')
            while not self.stop_ev.is_set():
                try:
                    out = subprocess.check_output(
                        ['docker', 'stats', '--no-stream', '--format',
                         '{{.CPUPerc}};{{.MemUsage}}', 'onos'], timeout=10).decode().strip()
                    cpu, mem = out.split(';')
                    f.write('%.3f,%s,%s\n' % (time.time(), cpu.strip('%'),
                                              mem.split('/')[0].strip()))
                    f.flush()
                except Exception:
                    time.sleep(1)


def rx_packets(host):
    return int(host.cmd('cat /sys/class/net/%s-eth0/statistics/rx_packets' % host.name)
               .strip() or 0)


def kill_traffic(net):
    net['srv'].cmd('pkill -f hping3; pkill -f iperf3; pkill -f "ping -D"')


def discover_hosts(net):
    for h in net.hosts:
        h.cmd('ping -c1 -W1 %s >/dev/null 2>&1' % (SRV_IP if h.name != 'srv' else HPOT_IP))
    time.sleep(2)


def start_app(rdir, mode, monitor, threshold=None):
    ready = os.path.join(rdir, 'ready')
    cmd = [sys.executable, os.path.join(HERE, 'intent_ddos_app.py'), '--mode', mode,
           '--monitor', monitor, '--log-dir', rdir, '--ready-file', ready,
           '--expect-hosts', str(len(HOSTS))]
    if threshold:
        cmd += ['--threshold', str(threshold)]
    p = subprocess.Popen(cmd, stdout=open(os.path.join(rdir, 'app.log'), 'w'),
                         stderr=subprocess.STDOUT)
    for _ in range(180):
        if os.path.exists(ready):
            return p
        if p.poll() is not None:
            break
        time.sleep(0.5)
    log('WARNING: app not ready, see %s/app.log' % rdir)
    return p


# --------------------------------------------------------------------------- one run
def run_one(net, rdir, mode, monitor, attack, fp_test, duration=DURATION):
    os.makedirs(rdir, exist_ok=True)
    for f in os.listdir(rdir):
        os.remove(os.path.join(rdir, f))
    kill_traffic(net)
    srv, ext1, u1, u2, u3 = (net[n] for n in ('srv', 'ext1', 'u1', 'u2', 'u3'))

    app = start_app(rdir, mode, monitor)
    stats = DockerStats(os.path.join(rdir, 'onos_cpu.csv'))
    stats.start()

    srv.cmd('iperf3 -s -p 5201 -D; iperf3 -s -p 5202 -D')
    u3.cmd('iperf3 -s -p 5201 -D')
    time.sleep(1)
    rx0 = {'srv': rx_packets(srv), 'hpot': rx_packets(net['hpot'])}

    t0 = time.time()
    ext1.cmd('iperf3 -c %s -p 5201 -t %d -i 1 -J > %s/iperf_ext1.json 2>&1 &'
             % (SRV_IP, duration, rdir))
    ext1.cmd('ping -D -i 0.2 -w %d %s > %s/ping_ext1.txt 2>&1 &' % (duration, SRV_IP, rdir))
    u1.cmd('ping -D -i 0.2 -w %d %s > %s/ping_u1.txt 2>&1 &' % (duration, SRV_IP, rdir))
    u2.cmd('iperf3 -c %s -p 5201 -u -b 2M -t %d > /dev/null 2>&1 &'
           % (HOSTS['u3'][0], duration))                         # background traffic
    if fp_test:                       # heavy legitimate small packets (~2000 pps)
        u1.cmd('iperf3 -c %s -p 5202 -u -b 1.6M -l 100 -t %d -J > %s/iperf_u1_udp.json '
               '2>&1 &' % (SRV_IP, duration, rdir))

    meta = {'t0': t0, 'mode': mode, 'monitor': monitor, 'attack': attack,
            'fp_test': fp_test, 'duration': duration, 'attackers': [],
            'hping_interval': HPING_INTERVAL}
    if attack:
        time.sleep(max(0, t0 + ATTACK_START - time.time()))
        meta['attack_start'] = time.time()
        for a in ATTACKERS:
            net[a].cmd('hping3 -S -p 80 -i %s %s > /dev/null 2>&1 &' % (HPING_INTERVAL, SRV_IP))
            meta['attackers'].append(HOSTS[a][0])
        log('   attack started')
        time.sleep(max(0, (ATTACK_END - ATTACK_START) / 2 - 1))
        js = ONOS.get('/flows')
        json.dump(js, open(os.path.join(rdir, 'flows_during_attack.json'), 'w'))
        json.dump(ONOS.get('/intents'), open(os.path.join(rdir, 'intents_during_attack.json'), 'w'))
        time.sleep(max(0, t0 + ATTACK_END - time.time()))
        for a in ATTACKERS:
            net[a].cmd('pkill -f hping3')
        meta['attack_end'] = time.time()
        log('   attack stopped')
    time.sleep(max(0, t0 + duration + 2 - time.time()))

    meta['rx_packets'] = {'srv': rx_packets(srv) - rx0['srv'],
                          'hpot': rx_packets(net['hpot']) - rx0['hpot']}
    app.terminate()
    try:
        app.wait(timeout=20)
    except subprocess.TimeoutExpired:
        app.kill()
    stats.stop_ev.set()
    kill_traffic(net)
    json.dump(meta, open(os.path.join(rdir, 'meta.json'), 'w'), indent=1)
    time.sleep(3)


# --------------------------------------------------------------------------- suites
MAIN = [  # name, mode, attack, false-positive test
    ('S1_baseline', 'block', False, False),
    ('S2_attack_nodefense', 'monitor', True, False),
    ('S3_attack_block', 'block', True, False),
    ('S4_attack_redirect', 'redirect', True, False),
    ('S5_false_positive', 'block', False, True),
]
COMPARE = [  # name, monitor, onos poll (s), sflow sampling
    ('onos-poll1s', 'onos', 1, None),
    ('onos-poll5s', 'onos', 5, None),
    ('sflow-1in64', 'sflow', 5, 64),
    ('sflow-1in256', 'sflow', 5, 256),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--suite', choices=['check', 'main', 'compare', 'all'], default='main')
    ap.add_argument('--runs', type=int, default=1)
    ap.add_argument('--out', default=os.path.join(HERE, 'results'))
    args = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit('run with sudo')

    setLogLevel('warning')
    subprocess.call('mn -c >/dev/null 2>&1', shell=True)
    log('configuring ONOS ...')
    onos_setup(1)
    clear_intents()
    net = build_net()
    net.start()
    try:
        wait_devices(len(SWITCHES))
        log('discovering hosts ...')
        discover_hosts(net)

        if args.suite == 'check':
            rdir = os.path.join(args.out, 'check')
            app = start_app(os.makedirs(rdir, exist_ok=True) or rdir, 'block', 'onos')
            loss = net.pingAll(timeout=1)
            loss2 = net.pingAll(timeout=1)
            open(os.path.join(rdir, 'pingall.txt'), 'w').write(
                'pingall loss: %s %% then %s %%\n' % (loss, loss2))
            log('pingall packet loss: %s%% then %s%%' % (loss, loss2))
            app.terminate()
            app.wait(timeout=20)
            log('short attack test ...')
            run_one(net, os.path.join(args.out, 'check', 'attack_block'), 'block', 'onos',
                    True, False)
            log('done -> results/check (send me events.csv / app.log)')
            return

        for r in range(1, args.runs + 1):
            if args.suite in ('main', 'all'):
                set_poll(1)
                sflow_off()
                for name, mode, attack, fp in MAIN:
                    log('run %d  %s' % (r, name))
                    run_one(net, os.path.join(args.out, 'main', '%s_r%d' % (name, r)),
                            mode, 'onos', attack, fp)
            if args.suite in ('compare', 'all'):
                for name, monitor, poll, sampling in COMPARE:
                    log('run %d  compare %s' % (r, name))
                    set_poll(poll)
                    if monitor == 'sflow':
                        if not sflow_setup(net, sampling):
                            continue
                    else:
                        sflow_off()
                    run_one(net, os.path.join(args.out, 'compare', '%s_r%d' % (name, r)),
                            'block', monitor, True, False)
                sflow_off()
                set_poll(1)
        log('all done. Now run: python3 plot_results.py')
    finally:
        kill_traffic(net)
        net.stop()


if __name__ == '__main__':
    main()
