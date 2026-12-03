#!/usr/bin/env python3
"""
Entropy-based DDoS flooding detection with a dynamic threshold.

Implements the five modules of
  L. D. Tsobdjou, S. Pierre, A. Quintero, "An Online Entropy-Based DDoS Flooding
  Attack Detection System With Dynamic Threshold", IEEE TNSM 19(2), 2022.
  https://doi.org/10.1109/TNSM.2022.3142254

  Module 1  features extraction and connections construction  (Algorithm 1)
  Module 2  suspicious activity detection                       (Algorithm 2, eq. 2-3)
  Module 3  attack connections detection                        (Algorithm 3)
  Module 4  alert generation                                    (Algorithm 4)
  Module 5  threshold update                                    (Algorithm 5, eq. 4-5)

This file is pure Python (stdlib only) and does not know where packets come from.
detect_ddos.py feeds it live traffic (packet capture at the server switch, or ONOS
flow statistics); analyze_detection.py feeds it recorded traces to repeat the
paper's parameter sweeps.  Both use exactly the same code path: process_window().
"""
import math
import statistics
from collections import deque


# ----------------------------------------------------------------------------- Module 1
class Connection:
    """Bidirectional connection (src IP, dst IP).  Direction = first packet seen."""
    __slots__ = ('src', 'dst', 'F', 'B', 'first_ts')

    def __init__(self, src, dst, ts):
        self.src, self.dst, self.F, self.B, self.first_ts = src, dst, 0, 0, ts

    @property
    def packets(self):                       # P_i = F + B   (Algorithm 3)
        return self.F + self.B

    @property
    def key(self):                           # direction-free identity, for evaluation
        return frozenset((self.src, self.dst))


class ConnectionTable:
    """Algorithm 1: one table per time window.  Also keeps the per-source packet
    counts needed by eq. (3)."""

    def __init__(self):
        self.conns = {}                      # (src, dst) in first-packet direction
        self.src_count = {}                  # source IP -> packets in this window
        self.total = 0

    def add(self, src, dst, ts, n=1):
        """Add n packets src->dst (n > 1 is used by the ONOS flow-statistics source,
        which only knows packet counts per window, not single packets)."""
        if n <= 0:
            return
        c = self.conns.get((src, dst))
        if c is not None:
            c.F += n
        else:
            c = self.conns.get((dst, src))
            if c is not None:
                c.B += n
            else:
                c = Connection(src, dst, ts)
                c.F = n
                self.conns[(src, dst)] = c
        self.src_count[src] = self.src_count.get(src, 0) + n
        self.total += n

    def __len__(self):
        return len(self.conns)


# ----------------------------------------------------------------------------- Module 2
def normalized_entropy(src_count):
    """Eq. (2) with eq. (3): source IP as the random variable, result in [0, 1].
    With a single source the uncertainty is minimal, so we return 0."""
    total = sum(src_count.values())
    n = len(src_count)
    if total == 0:
        return None
    if n < 2:
        return 0.0
    h = 0.0
    for c in src_count.values():
        p = c / total
        h -= p * math.log2(p)
    return h / math.log2(n)


# ----------------------------------------------------------------------------- detector
class TsobdjouDetector:
    """Online detector.  Call process_window(table, t_end) once per time window."""

    def __init__(self, N=20, k=12, j=5, on_alert=None):
        if N < 2:
            raise ValueError('N must be >= 2 (a standard deviation is needed)')
        self.N, self.k, self.j = N, k, j
        self.EV = deque(maxlen=N)            # last N entropies of legitimate traffic
        self.PV = deque(maxlen=N)            # last N mean packets/connection
        self.delta = None                    # entropy threshold   (eq. 4)
        self.S = None                        # connection threshold (eq. 5)
        self.on_alert = on_alert
        self.windows = 0

    @property
    def ready(self):
        return self.delta is not None

    def _thresholds(self):
        """Eq. (4) and (5): Chebyshev bounds M - k*sigma and R + j*d."""
        M, sigma = statistics.fmean(self.EV), statistics.pstdev(self.EV)
        R, d = statistics.fmean(self.PV), statistics.pstdev(self.PV)
        self.delta = M - self.k * sigma
        self.S = R + self.j * d

    def process_window(self, table, t_end):
        """Run modules 2-5 on one window.  Returns a dict describing the window."""
        self.windows += 1
        E = normalized_entropy(table.src_count)
        info = {'t_end': t_end, 'packets': table.total, 'connections': len(table),
                'entropy': E, 'delta': self.delta, 'S': self.S,
                'phase': 'test' if self.ready else 'init',
                'suspicious': False, 'alerts': []}
        if E is None:                        # empty window: nothing to learn or detect
            info['phase'] = 'empty'
            return info
        PC = table.total / len(table)        # mean packets of a connection

        # --- threshold initialisation (assumption A2: first N windows are legitimate)
        if not self.ready:
            self.EV.append(E)
            self.PV.append(PC)
            if len(self.EV) == self.N:
                self._thresholds()
            info['delta'], info['S'] = self.delta, self.S
            return info

        # --- Module 2: suspicious activity?
        if E < self.delta:
            info['suspicious'] = True
            # --- Module 3: attack connections (P_i > S)
            for c in table.conns.values():
                if c.packets > self.S:
                    # --- Module 4: alert (connection id, connection timestamp, detection time)
                    alert = {'src': c.src, 'dst': c.dst, 'conn_ts': c.first_ts,
                             'detect_ts': t_end, 'packets': c.packets,
                             'entropy': E, 'delta': self.delta, 'S': self.S}
                    info['alerts'].append(alert)
                    if self.on_alert:
                        self.on_alert(alert)
        else:
            # --- Module 5: threshold update (only with legitimate traffic)
            self.EV.append(E)
            self.PV.append(PC)
            self._thresholds()
        return info


# ----------------------------------------------------------------------------- replay
def replay(packets, t0, dT, N=20, k=12, j=5, t_stop=None):
    """Run the detector offline on a recorded trace.
    packets: iterable of (ts, src, dst) or (ts, src, dst, n), sorted by ts.
    Windows are [t0 + i*dT, t0 + (i+1)*dT), exactly as in the online detector.
    Returns one dict per window (see process_window) plus 'conn_keys', which
    evaluate() needs."""
    det = TsobdjouDetector(N, k, j)
    out = []
    w_end = t0 + dT
    table = ConnectionTable()

    def close():
        info = det.process_window(table, w_end)
        info['conn_keys'] = [c.key for c in table.conns.values()]
        out.append(info)

    for rec in packets:
        ts = rec[0]
        if ts < t0:
            continue
        if t_stop is not None and ts >= t_stop:
            break
        while ts >= w_end:
            close()
            table = ConnectionTable()
            w_end += dT
        table.add(rec[1], rec[2], ts, rec[3] if len(rec) > 3 else 1)
    if t_stop is not None:
        while w_end <= t_stop:
            close()
            table = ConnectionTable()
            w_end += dT
    return out


# ----------------------------------------------------------------------------- metrics
def evaluate(windows, attackers, t_attack=None):
    """Paper metrics, eq. (6)-(9), plus detection delay.

    Unit = connection (pair of IPs), as in the paper.  Only connections seen after
    the N initialisation windows are judged.  A connection is 'identified as attack'
    if any window raised an alert for it.  Ground truth: a connection is an attack
    connection if one end is an attacker.
    Also returns the same rates counted per (window, connection), which is stricter.
    t_attack: time of the first attack packet (detection delay = first alert on an
    attack connection - t_attack)."""
    attackers = set(attackers)
    seen, flagged = set(), set()
    w_tp = w_fp = w_tn = w_fn = 0
    first_detect = None
    for w in windows:
        if w['phase'] != 'test':
            continue
        alerted = {frozenset((a['src'], a['dst'])) for a in w['alerts']}
        for key in w.get('conn_keys', ()):
            seen.add(key)
            is_att = bool(key & attackers)
            hit = key in alerted
            if is_att and hit:
                w_tp += 1
            elif is_att:
                w_fn += 1
            elif hit:
                w_fp += 1
            else:
                w_tn += 1
        for a in w['alerts']:
            key = frozenset((a['src'], a['dst']))
            flagged.add(key)
            if key & attackers and first_detect is None:
                first_detect = a['detect_ts']
    TP = sum(1 for c in seen if c & attackers and c in flagged)
    FN = sum(1 for c in seen if c & attackers and c not in flagged)
    FP = sum(1 for c in seen if not c & attackers and c in flagged)
    TN = sum(1 for c in seen if not c & attackers and c not in flagged)

    def ratio(a, b):
        return a / b if b else float('nan')

    res = {'TP': TP, 'FP': FP, 'TN': TN, 'FN': FN,
           'DR': ratio(TP, TP + FN), 'FPR': ratio(FP, FP + TN),
           'Pr': ratio(TP, TP + FP), 'Ac': ratio(TP + TN, TP + TN + FP + FN),
           'DD': (first_detect - t_attack) if (first_detect is not None and
                                              t_attack is not None) else float('nan'),
           'win_DR': ratio(w_tp, w_tp + w_fn), 'win_FPR': ratio(w_fp, w_fp + w_tn)}
    return res
