#!/usr/bin/env python3
"""
Online DDoS flooding detector for the Mininet + ONOS network
(Tsobdjou, Pierre & Quintero, IEEE TNSM 2022; the five modules are in tsobdjou_detector.py).

Where the traffic comes from (module 1 input), one of:
  --source capture   Passive packet capture on the server switch's host ports, like the
                     paper's detector that "passively analyzes the traffic passing through
                     the switch" of the server LAN.  Raw AF_PACKET socket, stdlib only.
                     Also records every IPv4 packet to trace.csv so the k / j / dT sweeps
                     can be repeated offline on exactly the same traffic.
  --source onos      SDN-native variant: every dT the detector reads the packet counters
                     of the intent flow rules on the server switch through the ONOS REST
                     API.  No packet copies leave the data plane; resolution is limited by
                     ONOS's flow-statistics poll interval (flowPollFrequency).

Detection only: alerts are logged (alerts.csv) for the mitigation step to use.

Examples (inside the VM, while Mininet is running):
  sudo python3 detect_ddos.py --source capture --iface sv1-eth1 --log-dir results/manual_cap
  python3 detect_ddos.py --source onos --device of:0000000000000007 --log-dir results/manual_onos
"""
import argparse
import csv
import json
import os
import select
import signal
import socket
import statistics
import struct
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from tsobdjou_detector import TsobdjouDetector, ConnectionTable   # noqa: E402

ETH_P_ALL = 0x0003


# ----------------------------------------------------------------------------- sources
class PortDown(Exception):
    """The monitored switch port disappeared or went down."""


class CaptureSource:
    """Reads IPv4 packets from one or more interfaces (root namespace)."""

    def __init__(self, ifaces, trace_path=None):
        self.socks = []
        for ifc in ifaces:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
            s.bind((ifc, 0))
            s.setblocking(False)
            self.socks.append(s)
        self.trace = open(trace_path, 'w', buffering=1024 * 1024) if trace_path else None
        if self.trace:
            self.trace.write('ts,src,dst,proto\n')
        self.packets = 0
        self.pending = []

    @staticmethod
    def parse(frame):
        if len(frame) < 34:
            return None
        off = 12
        etype = struct.unpack_from('!H', frame, off)[0]
        if etype == 0x8100:                       # skip one VLAN tag
            off += 4
            etype = struct.unpack_from('!H', frame, off)[0]
        if etype != 0x0800:                       # IPv4 only (ARP/LLDP/IPv6 ignored)
            return None
        ip = off + 2
        if len(frame) < ip + 20:
            return None
        proto = frame[ip + 9]
        return (socket.inet_ntoa(frame[ip + 12:ip + 16]),
                socket.inet_ntoa(frame[ip + 16:ip + 20]), proto)

    def fill(self, table, until):
        """Module 1 (Algorithm 1): read packets into `table` until time `until`.
        A packet read after `until` belongs to the next window (kept in self.pending),
        so live windows match an offline replay of trace.csv exactly."""
        rec = []
        for ts, p in self.pending:
            table.add(p[0], p[1], ts)
        self.pending = []
        while True:
            now = time.time()
            if now >= until:
                break
            r, _, _ = select.select(self.socks, [], [], until - now)
            for s in r:
                for _ in range(2048):              # drain the socket
                    try:
                        frame = s.recv(96)
                    except BlockingIOError:
                        break
                    except OSError as e:           # port went down (Mininet stopped)
                        raise PortDown(str(e))
                    p = self.parse(frame)
                    if p is None:
                        continue
                    ts = time.time()
                    self.packets += 1
                    if self.trace:
                        rec.append('%.6f,%s,%s,%d\n' % (ts, p[0], p[1], p[2]))
                    if ts >= until:
                        self.pending.append((ts, p))
                    else:
                        table.add(p[0], p[1], ts)
        if self.trace and rec:
            self.trace.writelines(rec)

    def close(self):
        for s in self.socks:
            s.close()
        if self.trace:
            self.trace.close()


class OnosSource:
    """Packet counts per (src MAC, dst MAC) from the intent flow rules of one switch."""

    def __init__(self, url, user, password, device):
        from intent_ddos_app import Onos               # REST helper of the main app
        self.onos = Onos(url, user, password)
        self.device = device
        self.prev = {}
        self.mac2ip = {}
        self.poll_ms = []
        self.refresh_hosts()
        self.read()                                    # baseline counters

    def refresh_hosts(self):
        js = self.onos.get('/hosts') or {}
        for h in js.get('hosts', []):
            ip = next((i for i in h.get('ipAddresses', []) if '.' in i), None)
            if ip:
                self.mac2ip[h['mac'].lower()] = ip

    def read(self):
        t = time.time()
        js = self.onos.get('/flows/' + self.device) or {}
        self.poll_ms.append((time.time() - t) * 1000)
        counts = {}
        for f in js.get('flows', []):
            src = dst = None
            for c in f.get('selector', {}).get('criteria', []):
                if c.get('type') == 'ETH_SRC':
                    src = c.get('mac', '').lower()
                elif c.get('type') == 'ETH_DST':
                    dst = c.get('mac', '').lower()
            if src and dst:
                counts[f['id']] = (src, dst, int(f.get('packets', 0)))
        return counts

    def fill(self, table, until):
        time.sleep(max(0.0, until - time.time()))
        cur = self.read()
        now = time.time()
        missing = False
        for fid, (smac, dmac, pk) in cur.items():
            p0 = self.prev.get(fid, (None, None, 0))[2]
            n = pk - p0 if pk >= p0 else pk
            if n > 0:
                s, d = self.mac2ip.get(smac), self.mac2ip.get(dmac)
                if s is None or d is None:
                    missing = True
                    continue
                table.add(s, d, now, n)
        self.prev = cur
        if missing:
            self.refresh_hosts()

    def close(self):
        pass


# ----------------------------------------------------------------------------- status
class Status:
    """Recent windows and alerts, served as JSON for the sFlow-RT dashboard."""

    def __init__(self, meta):
        self.lock = threading.Lock()
        self.meta = meta
        self.windows = deque(maxlen=200)
        self.alerts = deque(maxlen=100)
        self.top = []
        self.last = None

    def add(self, info, table, det):
        w = {'t': info['t_end'], 'phase': info['phase'], 'E': info['entropy'],
             'delta': info['delta'], 'S': info['S'], 'suspicious': info['suspicious'],
             'packets': info['packets'], 'connections': info['connections'],
             'n_learn': len(det.EV) if not det.ready else det.N}
        top = sorted(table.conns.values(), key=lambda c: -c.packets)
        ev, pv = list(det.EV), list(det.PV)
        # everything the "How detection works" tab shows for the latest window
        last = {'t': info['t_end'], 'phase': info['phase'], 'E': info['entropy'],
                'delta': info['delta'], 'S': info['S'], 'suspicious': info['suspicious'],
                'packets': info['packets'], 'k': det.k, 'j': det.j, 'N': det.N,
                'src_count': dict(table.src_count),
                'conns': [[c.src, c.dst, c.F, c.B] for c in top[:20]],
                'EV': ev, 'PV': pv,
                'M': statistics.fmean(ev) if ev else None,
                'sigma': statistics.pstdev(ev) if len(ev) > 1 else None,
                'R': statistics.fmean(pv) if pv else None,
                'd': statistics.pstdev(pv) if len(pv) > 1 else None,
                'alerts': [[a['src'], a['dst'], a['packets']] for a in info['alerts']]}
        with self.lock:
            self.windows.append(w)
            self.top = [[c.src, c.dst, c.packets] for c in top[:8]]
            self.last = last
            for al in info['alerts']:
                self.alerts.append({k: al[k] for k in ('src', 'dst', 'packets',
                                                       'detect_ts', 'entropy', 'delta', 'S')})

    def json(self):
        with self.lock:
            return json.dumps({'meta': self.meta, 'now': time.time(),
                               'windows': list(self.windows), 'alerts': list(self.alerts),
                               'top': self.top, 'last': self.last}).encode()


def serve_status(status, port):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            body = status.json()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Access-Control-Allow-Origin', '*')   # page is on :8008
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(('0.0.0.0', port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ----------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description='Tsobdjou et al. 2022 entropy DDoS detector')
    ap.add_argument('--source', choices=['capture', 'onos'], default='capture')
    ap.add_argument('--iface', action='append', default=[],
                    help='capture interface(s), e.g. sv1-eth1 (repeat for more)')
    ap.add_argument('--no-trace', action='store_true', help='do not write trace.csv')
    ap.add_argument('--device', default='of:0000000000000007', help='ONOS device id '
                    'of the server switch (sv1 = of:0000000000000007)')
    ap.add_argument('--onos', default='http://127.0.0.1:8181')
    ap.add_argument('--user', default='onos')
    ap.add_argument('--password', default='rocks')
    ap.add_argument('--N', type=int, default=20, help='windows used for the thresholds')
    ap.add_argument('--k', type=float, default=12, help='entropy threshold factor')
    ap.add_argument('--j', type=float, default=5, help='connection threshold factor')
    ap.add_argument('--dT', type=float, default=4.0, help='time window in seconds')
    ap.add_argument('--log-dir', default=os.path.join(HERE, 'results', 'detect_manual'))
    ap.add_argument('--ready-file')
    ap.add_argument('--status-port', type=int,
                    help='serve live state as JSON on this port (for the dashboard)')
    a = ap.parse_args()

    os.makedirs(a.log_dir, exist_ok=True)
    if a.source == 'capture':
        if not a.iface:
            sys.exit('--iface is required with --source capture (e.g. --iface sv1-eth1)')
        src = CaptureSource(a.iface, None if a.no_trace else
                            os.path.join(a.log_dir, 'trace.csv'))
    else:
        src = OnosSource(a.onos, a.user, a.password, a.device)

    wf = open(os.path.join(a.log_dir, 'windows.csv'), 'w', newline='')
    ww = csv.writer(wf)
    ww.writerow(['t_end', 'phase', 'packets', 'connections', 'entropy', 'delta', 'S',
                 'suspicious', 'n_alerts', 'conns_json'])
    af = open(os.path.join(a.log_dir, 'alerts.csv'), 'w', newline='')
    aw = csv.writer(af)
    aw.writerow(['detect_ts', 'src', 'dst', 'conn_ts', 'packets', 'entropy', 'delta', 'S'])

    def on_alert(al):                                   # Module 4 output
        aw.writerow(['%.3f' % al['detect_ts'], al['src'], al['dst'],
                     '%.3f' % al['conn_ts'], al['packets'], '%.4f' % al['entropy'],
                     '%.4f' % al['delta'], '%.2f' % al['S']])
        af.flush()
        print('[%s] ALERT attack connection %s -> %s  (%d pkts > S=%.1f, E=%.3f < %.3f)'
              % (time.strftime('%H:%M:%S'), al['src'], al['dst'], al['packets'],
                 al['S'], al['entropy'], al['delta']), flush=True)

    det = TsobdjouDetector(a.N, a.k, a.j, on_alert=on_alert)
    running = [True]
    signal.signal(signal.SIGTERM, lambda *_: running.__setitem__(0, False))
    signal.signal(signal.SIGINT, lambda *_: running.__setitem__(0, False))

    t0 = time.time()
    status = None
    if a.status_port:
        status = Status({'source': a.source, 't0': t0, 'N': a.N, 'k': a.k, 'j': a.j,
                         'dT': a.dT})
        serve_status(status, a.status_port)
    json.dump({'t0': t0, 'source': a.source, 'iface': a.iface, 'device': a.device,
               'N': a.N, 'k': a.k, 'j': a.j, 'dT': a.dT},
              open(os.path.join(a.log_dir, 'detector_meta.json'), 'w'), indent=1)
    print('detector started: source=%s N=%d k=%g j=%g dT=%gs (thresholds ready after %gs)'
          % (a.source, a.N, a.k, a.j, a.dT, a.N * a.dT), flush=True)
    if a.ready_file:
        open(a.ready_file, 'w').write('%.6f\n' % t0)

    w_end = t0 + a.dT
    parent = os.getppid()
    while running[0]:
        if a.ready_file and os.getppid() != parent:          # started by a script that died
            print('parent process gone - stopping', flush=True)
            break
        table = ConnectionTable()
        try:
            src.fill(table, w_end)
        except PortDown as e:
            print('monitored port is down (%s) - Mininet stopped? stopping' % e, flush=True)
            break
        info = det.process_window(table, w_end)
        E = info['entropy']
        ww.writerow(['%.3f' % w_end, info['phase'], info['packets'], info['connections'],
                     '' if E is None else '%.5f' % E,
                     '' if info['delta'] is None else '%.5f' % info['delta'],
                     '' if info['S'] is None else '%.3f' % info['S'],
                     int(info['suspicious']), len(info['alerts']),
                     json.dumps([[c.src, c.dst, c.packets] for c in table.conns.values()])])
        wf.flush()
        if status:
            status.add(info, table, det)
        if info['phase'] == 'init' and det.ready:
            print('thresholds initialised: delta=%.4f S=%.2f' % (det.delta, det.S),
                  flush=True)
        w_end += a.dT
    src.close()
    wf.close()
    af.close()
    if isinstance(src, OnosSource) and src.poll_ms:
        json.dump({'poll_ms_mean': sum(src.poll_ms) / len(src.poll_ms)},
                  open(os.path.join(a.log_dir, 'onos_poll.json'), 'w'))
    print('detector stopped', flush=True)


if __name__ == '__main__':
    main()
