#!/usr/bin/env python3
"""
Live sFlow-RT dashboard for the DDoS detection project.

What you see (http://<VM>:8008/app/ddos-dashboard/html/index.html):
  * the network map (AT&T Topology Zoo or campus) with every link coloured by its live
    traffic, measured by sFlow on all Open vSwitch switches;
  * packets per second reaching the web server, per source IP (from sFlow samples);
  * normalised source-IP entropy from three monitors - the packet-capture detector,
    the ONOS flow-statistics detector, and an estimate from sFlow samples - with the
    detector's dynamic threshold delta (Tsobdjou et al. 2022);
  * attack-connection alerts as they are raised, and the top talkers.

sFlow-RT (Docker image sflow/sflow-rt) collects the sFlow datagrams; the dashboard is an
sFlow-RT app (static HTML in sflow-app/ddos-dashboard) that only uses sFlow-RT's standard
REST API (/flow, /activeflows) plus the detectors' JSON status (detect_ddos.py
--status-port 8010 / 8011).

Live demo for the viva (everything up, then the Mininet prompt):
    sudo python3 sflow_dashboard.py --topo att        # or --topo campus
    mininet> att1 hping3 -S -p 80 -i u1000 10.0.0.100 &
    mininet> att2 hping3 -S -p 80 -i u1000 10.0.0.100 &
    mininet> att3 hping3 -S -p 80 -i u1000 10.0.0.100 &
    mininet> sh pkill hping3                           # stop the attack
During experiments:  sudo python3 run_detection.py --dashboard ...
"""
import argparse
import json
import math
import os
import shutil
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

SFLOW_URL = 'http://127.0.0.1:8008'
APP_NAME = 'ddos-dashboard'
APP_SRC = os.path.join(HERE, 'sflow-app', APP_NAME)
APP_RUN = '/var/lib/sflow-apps/' + APP_NAME     # local copy (shared folders and Docker
#                                                 bind mounts do not always mix)
STATUS_PORTS = {'capture': 8010, 'onos': 8011}
CONTROL_PORT = 8012    # demo_control.py (attack / prevention buttons), demo only
SAMPLING = 64          # 1-in-64 packet sampling on every switch port
POLLING = 10           # counter polling interval (s)

# campus layout (x, y in 0..1), drawn like the Cisco three-tier picture
CAMPUS_POS = {'e1': (0.22, 0.17), 'sv1': (0.78, 0.17), 'c1': (0.38, 0.40),
              'c2': (0.62, 0.40), 'd1': (0.38, 0.62), 'd2': (0.62, 0.62),
              'a1': (0.38, 0.84), 'a2': (0.62, 0.84)}


def log(msg):
    print('[%s] %s' % (time.strftime('%H:%M:%S'), msg), flush=True)


def rest(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(SFLOW_URL + path, data=data, method=method,
                                 headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=3) as r:
        return r.read()


def sflow_up():
    try:
        rest('GET', '/version')
        return True
    except Exception:
        return False


# ----------------------------------------------------------------------------- sFlow-RT
def start_sflow_rt():
    """(Re)start the sFlow-RT container with the dashboard app mounted."""
    if os.path.isdir(APP_RUN):
        shutil.rmtree(APP_RUN)
    shutil.copytree(APP_SRC, APP_RUN)
    subprocess.call(['chmod', '-R', 'a+rX', os.path.dirname(APP_RUN)])
    subprocess.call('docker rm -f sflow-rt >/dev/null 2>&1', shell=True)
    rc = subprocess.call('docker run -d --name sflow-rt -p 8008:8008 -p 6343:6343/udp '
                         '-v %s:/sflow-rt/app/%s:ro sflow/sflow-rt >/dev/null'
                         % (APP_RUN, APP_NAME), shell=True)
    if rc != 0:
        log('ERROR: could not start sFlow-RT (docker pull sflow/sflow-rt first)')
        return False
    for _ in range(60):
        if sflow_up():
            log('sFlow-RT is up on :8008')
            return True
        time.sleep(1)
    log('ERROR: sFlow-RT did not answer on %s' % SFLOW_URL)
    return False


def enable_sflow(net, sampling=SAMPLING, polling=POLLING):
    """sFlow agent on every switch, sending to sFlow-RT on localhost."""
    for sw in net.switches:
        subprocess.call('ovs-vsctl -- clear bridge %s sflow >/dev/null 2>&1' % sw.name,
                        shell=True)
        subprocess.call('ovs-vsctl -- --id=@sf create sflow agent=lo '
                        'target=\\"127.0.0.1:6343\\" header=128 sampling=%d polling=%d '
                        '-- set bridge %s sflow=@sf >/dev/null' % (sampling, polling,
                                                                    sw.name), shell=True)
    log('sFlow on %d switches, sampling 1-in-%d' % (len(net.switches), sampling))


def define_flows(srv_ip):
    flows = {
        'dd_src': {'keys': 'ipsource', 'value': 'frames',          # who hits the server
                   'filter': 'ipdestination=%s' % srv_ip},
        'dd_srvout': {'keys': 'ipsource', 'value': 'frames',       # server's own replies
                      'filter': 'ipsource=%s' % srv_ip},
        'dd_in': {'keys': 'inputifindex', 'value': 'bytes'},       # link loads
        'dd_out': {'keys': 'outputifindex', 'value': 'bytes'},
        'dd_pairs': {'keys': 'ipsource,ipdestination', 'value': 'frames'},  # top talkers
    }
    for name, spec in flows.items():
        rest('PUT', '/flow/%s/json' % name, spec)
    log('sFlow-RT flows defined: %s' % ', '.join(flows))


# ----------------------------------------------------------------------------- map
def ofport(intf):
    """OpenFlow port number of a switch interface (what ONOS reports in /links)."""
    try:
        return int(intf.node.ports[intf])
    except (AttributeError, KeyError, TypeError, ValueError):
        tail = intf.name.rsplit('eth', 1)[-1]
        return int(tail) if tail.isdigit() else None


def ifindex(name):
    try:
        return int(open('/sys/class/net/%s/ifindex' % name).read())
    except OSError:
        return None


def switch_positions(topo_name, topo):
    if topo_name == 'campus':
        return dict(CAMPUS_POS)
    lon = {s.lower(): v[2] for s, v in topo.POPS.items()}
    lat = {s.lower(): v[1] for s, v in topo.POPS.items()}
    k = math.cos(math.radians(38))                    # simple equirectangular map
    xs = {s: lon[s] * k for s in lon}
    x0, x1 = min(xs.values()), max(xs.values())
    y0, y1 = min(lat.values()), max(lat.values())
    # dashboard canvas is 1000 x 620: keep the map's aspect ratio
    sx = 0.88 / (x1 - x0)
    sy = sx * 1000 / 620
    return {s: (0.06 + sx * (xs[s] - x0), 0.08 + sy * (y1 - lat[s])) for s in lon}


def write_topology(net, topo_name, topo, path):
    """Map for the dashboard: positions, roles, and the ifIndex of every switch port,
    which sFlow reports in its samples (inputifindex / outputifindex)."""
    pos = switch_positions(topo_name, topo)
    cx = sum(p[0] for p in pos.values()) / len(pos)
    cy = sum(p[1] for p in pos.values()) / len(pos)
    hosts_at = {}
    for h, v in topo.HOSTS.items():
        hosts_at.setdefault(v[2], []).append(h)
    nodes, links = [], []
    for s in topo.SWITCHES:
        nodes.append({'id': s, 'kind': 'switch', 'x': pos[s][0], 'y': pos[s][1],
                      'dpid': 'of:%016x' % topo.SWITCHES[s],
                      'label': (topo.POPS[s.upper()][0] if topo_name == 'att' else s),
                      'server_switch': s == getattr(topo, 'SERVER_SWITCH', 'sv1')})
    for s, hs in hosts_at.items():
        sx, sy = pos[s]
        ang0 = math.atan2(sy - cy, sx - cx)
        for i, h in enumerate(sorted(hs)):
            ang = ang0 + (i - (len(hs) - 1) / 2) * 0.7
            r = 0.075 if topo_name == 'att' else 0.11
            if topo_name == 'campus' and s in ('a1', 'a2'):
                ang = math.pi / 2 + (i - (len(hs) - 1) / 2) * 0.9
            if topo_name == 'campus' and s in ('e1', 'sv1'):
                ang = -math.pi / 2 + (i - (len(hs) - 1) / 2) * 0.95
                r = 0.14
            ip, mac, _s, bw, role = topo.HOSTS[h]
            kind = ('server' if h in ('srv', 'hpot') else
                    'attacker' if h.startswith('att') else 'user')
            nodes.append({'id': h, 'kind': kind, 'ip': ip, 'mac': mac, 'role': role, 'bw': bw,
                          'x': min(0.97, max(0.03, sx + r * math.cos(ang))),
                          'y': min(0.97, max(0.03, sy + r * math.sin(ang)))})
    for link in net.links:
        i1, i2 = link.intf1, link.intf2
        n1, n2 = i1.node.name, i2.node.name
        if n1 not in topo.SWITCHES and n2 not in topo.SWITCHES:
            continue
        entry = {'a': n1, 'b': n2,
                 'a_if': ifindex(i1.name) if n1 in topo.SWITCHES else None,
                 'b_if': ifindex(i2.name) if n2 in topo.SWITCHES else None,
                 'a_port': ofport(i1) if n1 in topo.SWITCHES else None,
                 'b_port': ofport(i2) if n2 in topo.SWITCHES else None,
                 'bw': link.intf1.params.get('bw')}
        links.append(entry)
    doc = {'name': getattr(topo, 'NAME', 'Cisco three-tier campus'), 'topo': topo_name,
           'server_ip': topo.HOSTS['srv'][0], 'status_ports': STATUS_PORTS,
           'control_port': CONTROL_PORT,
           'sampling': SAMPLING, 'nodes': nodes, 'links': links,
           'generated': time.time()}
    with open(path, 'w') as f:
        json.dump(doc, f)
    log('dashboard map: %d nodes, %d links' % (len(nodes), len(links)))


def setup(net, topo_name, topo, restart=True):
    """Start sFlow-RT with the app, enable sFlow, define flows, write the map."""
    if restart or not sflow_up():
        if not start_sflow_rt():
            return False
    write_topology(net, topo_name, topo, os.path.join(APP_RUN, 'html', 'topo.json'))
    enable_sflow(net)
    define_flows(topo.HOSTS['srv'][0])
    ip = subprocess.run("hostname -I | awk '{print $1}'", shell=True,
                        capture_output=True, text=True).stdout.strip() or 'localhost'
    log('DASHBOARD:  http://%s:8008/app/%s/html/index.html   (or http://localhost:8008/'
        'app/%s/html/index.html inside the VM)' % (ip, APP_NAME, APP_NAME))
    return True


def disable_sflow(net):
    for sw in net.switches:
        subprocess.call('ovs-vsctl -- clear bridge %s sflow >/dev/null 2>&1' % sw.name,
                        shell=True)


# ----------------------------------------------------------------------------- demo
def demo(topo_name, params):
    import run_detection as rd
    from mininet.cli import CLI
    from mininet.log import setLogLevel
    setLogLevel('warning')
    rd.load_topology(topo_name)
    subprocess.call('mn -c >/dev/null 2>&1', shell=True)
    log('configuring ONOS (fwd off, flow stats every 1 s) ...')
    rd.onos_setup(1)
    rd.clear_intents()
    log('starting %s' % getattr(rd.TOPO, 'NAME', topo_name))
    net = rd.TOPO.build_net()
    net.start()
    dets = []
    ctl = None
    try:
        rd.wait_devices(len(rd.SWITCHES))
        rd.discover_hosts(net)
        rd.install_intents(len(rd.HOSTS))
        net.pingAll(timeout=2)
        net['srv'].cmd('mkdir -p /tmp/www && head -c 2048 /dev/urandom | base64 > '
                       '/tmp/www/index.html && cd /tmp/www && '
                       'nohup python3 -m http.server 80 > /dev/null 2>&1 &')
        if not setup(net, topo_name, rd.TOPO):
            log('continuing without sFlow-RT')
        ifaces = rd.server_switch_ports(net)
        out = os.path.join(HERE, 'results', 'demo', topo_name)
        for src in ('capture', 'onos'):
            dets.append(rd.start_detector(os.path.join(out, src), src, ifaces, params,
                                          ['--status-port', str(STATUS_PORTS[src])]))
        logs = {}
        for i, h in enumerate(rd.LEGIT):
            logs[h] = os.path.join(out, 'client_%s.csv' % h)
            net[h].cmd('python3 %s/legit_client.py --url http://%s/ --mean 1 '
                       '--duration 86400 --seed %d --log %s > /dev/null 2>&1 &'
                       % (HERE, rd.SRV_IP, i, logs[h]))
        from demo_control import DemoControl
        ctl = DemoControl(net, rd.ONOS, rd.HOSTS, rd.SRV_IP, STATUS_PORTS, logs,
                          list(rd.LEGIT), list(rd.ATTACKERS))
        ctl.topo_path = os.path.join(APP_RUN, 'html', 'topo.json')
        ctl.serve(CONTROL_PORT)
        log('attack / prevention controls on :%d (buttons on the dashboard)' % CONTROL_PORT)
        learn = params['N'] * params['dT']
        print('\n' + '=' * 78)
        print(' Normal users are browsing. The detectors learn normal traffic for %ds;'
              % learn)
        print(' the dashboard shows "armed" when they are ready. Then use the dashboard\'s')
        print(' Attack and Prevention buttons, or type at this prompt, e.g.:')
        for a in rd.ATTACKERS:
            print('   mininet> %s hping3 -S -p 80 -i u1000 %s &' % (a, rd.SRV_IP))
        print('   (ICMP flood: hping3 -1 -i u1000 ...)    stop:  mininet> sh pkill hping3')
        print(' Avoid pingall now: unflagged windows are learned as normal traffic.')
        print(' Detector logs: %s/{capture,onos}/detector.log' % out)
        print('=' * 78 + '\n')
        CLI(net)
    finally:
        if ctl:
            ctl.shutdown()
        for d in dets:
            rd.stop(d)
        subprocess.call('pkill -f hping3; pkill -f legit_client.py', shell=True)
        net['srv'].cmd('pkill -f "http.server 80"')
        disable_sflow(net)
        net.stop()


def main():
    ap = argparse.ArgumentParser(description='sFlow-RT live dashboard + demo network')
    ap.add_argument('--topo', choices=['att', 'campus'], default='att')
    ap.add_argument('--N', type=int, default=20)
    ap.add_argument('--k', type=float, default=12)
    ap.add_argument('--j', type=float, default=5)
    ap.add_argument('--dT', type=float, default=4)
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit('run with sudo')
    demo(a.topo, {'N': a.N, 'k': a.k, 'j': a.j, 'dT': a.dT})


if __name__ == '__main__':
    main()
