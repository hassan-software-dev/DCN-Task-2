#!/usr/bin/env python3
"""
Analysis of the detection experiments (run_detection.py), set out like
Tsobdjou, Pierre & Quintero, IEEE TNSM 2022, Sec. IV-C.

  Fig. 4  DR and FPR vs k   (ICMP flood, N=20, dT=4 s, j=5)
  Fig. 5  DR and FPR vs j   (ICMP flood, N=20, dT=4 s, k=12)
  Fig. 6  DR and FPR vs dT  (ICMP flood, N=20, k=12, j=5)
  Table III  DR, FPR, Pr, Ac, DD for the SYN flood (N=20, dT=4 s, k=12, j=5)
plus, for the slides: an entropy/threshold timeline, and the live comparison of the
packet-capture detector with the ONOS flow-statistics detector.

The sweeps replay each run's recorded trace (capture/trace.csv) through the same
detector code, so every parameter value sees exactly the same traffic; each point is
the mean over the runs, as in the paper.

  python3 analyze_detection.py                       # results/detection/*
  python3 analyze_detection.py --check               # the short check run only
"""
import argparse
import csv
import glob
import json
import math
import os
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from tsobdjou_detector import replay, evaluate        # noqa: E402

PAPER_TABLE3 = {'DR': 1.0, 'FPR': 0.0, 'Pr': 1.0, 'Ac': 1.0, 'DD': 7.89}
K_RANGE = list(range(1, 17))
J_RANGE = list(range(1, 14))
DT_RANGE = [1, 2, 3, 4]


# ----------------------------------------------------------------------------- loading
def load_trace(path):
    out = []
    with open(path) as f:
        next(f)
        for line in f:
            p = line.rstrip('\n').split(',')
            if len(p) >= 3:
                out.append((float(p[0]), p[1], p[2]))
    out.sort(key=lambda r: r[0])
    return out


def load_live(ddir):
    """Window dicts of a live detector run, in the format evaluate() expects."""
    alerts = {}
    with open(os.path.join(ddir, 'alerts.csv')) as f:
        for r in csv.DictReader(f):
            alerts.setdefault(r['detect_ts'], []).append(
                {'src': r['src'], 'dst': r['dst'], 'detect_ts': float(r['detect_ts'])})
    wins = []
    with open(os.path.join(ddir, 'windows.csv')) as f:
        for r in csv.DictReader(f):
            conns = json.loads(r['conns_json'] or '[]')
            wins.append({'t_end': float(r['t_end']), 'phase': r['phase'],
                         'entropy': float(r['entropy']) if r['entropy'] else None,
                         'delta': float(r['delta']) if r['delta'] else None,
                         'S': float(r['S']) if r['S'] else None,
                         'suspicious': r['suspicious'] == '1',
                         'conn_keys': [frozenset((c[0], c[1])) for c in conns],
                         'alerts': alerts.get(r['t_end'], [])})
    return wins


class Run:
    def __init__(self, rdir):
        self.dir = rdir
        self.name = os.path.basename(rdir.rstrip('/'))
        self.meta = json.load(open(os.path.join(rdir, 'meta.json')))
        self.attack = self.meta.get('attack')
        self.attackers = set(self.meta['attackers'])
        cap = os.path.join(rdir, 'capture')
        self.cap_meta = json.load(open(os.path.join(cap, 'detector_meta.json')))
        self.trace = load_trace(os.path.join(cap, 'trace.csv'))
        wins = load_live(cap)
        self.t_stop = wins[-1]['t_end'] if wins else None
        self.live = {'capture': wins}
        if os.path.exists(os.path.join(rdir, 'onos', 'windows.csv')):
            self.live['onos'] = load_live(os.path.join(rdir, 'onos'))
        # time of the first attack packet seen at the server switch
        a0 = self.meta.get('attack_start')
        self.t_attack = None
        if a0:
            self.t_attack = next((ts for ts, s, d in self.trace
                                  if ts >= a0 - 1 and (s in self.attackers or
                                                       d in self.attackers)), a0)

    def sweep(self, N=20, k=12, j=5, dT=4):
        t0 = self.cap_meta['t0']
        stop = t0 + math.floor((self.t_stop - t0) / dT) * dT if self.t_stop else None
        w = replay(self.trace, t0, dT, N, k, j, t_stop=stop)
        return evaluate(w, self.attackers, self.t_attack)

    def live_eval(self, src):
        return evaluate(self.live[src], self.attackers, self.t_attack)


def mean(vals):
    v = [x for x in vals if x is not None and not (isinstance(x, float) and math.isnan(x))]
    return statistics.fmean(v) if v else float('nan')


def sd(vals):
    v = [x for x in vals if x is not None and not (isinstance(x, float) and math.isnan(x))]
    return statistics.stdev(v) if len(v) > 1 else 0.0


# ----------------------------------------------------------------------------- figures
def plt_setup():
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    # sized for half of a 16:9 slide, so the paper's figure can sit beside it
    plt.rcParams.update({'font.size': 20, 'axes.titlesize': 20, 'axes.labelsize': 20,
                         'xtick.labelsize': 18, 'ytick.labelsize': 18,
                         'legend.fontsize': 18, 'legend.frameon': False,
                         'axes.spines.top': False, 'axes.spines.right': False,
                         'axes.titlelocation': 'left', 'savefig.dpi': 200,
                         'savefig.bbox': 'tight', 'lines.linewidth': 2.5,
                         'lines.markersize': 8})
    return plt


DR_C, FPR_C = '#1f5fa8', '#d1495b'       # blue / red-pink: safe for deuteranopia


def plot_sweep(plt, xs, rows, xlabel, title, best, path, n_runs):
    fig, ax = plt.subplots(figsize=(6.6, 4.6))
    dr = [100 * mean([r['DR'] for r in rs]) for rs in rows]
    fpr = [100 * mean([r['FPR'] for r in rs]) for rs in rows]
    ax.plot(xs, dr, '-o', color=DR_C, label='Detection rate')
    ax.plot(xs, fpr, '-s', color=FPR_C, markerfacecolor='white',
            label='False positive rate')
    ax.legend(loc='upper center', bbox_to_anchor=(0.45, -0.24), ncol=2,
              handlelength=1.5, columnspacing=1.2)
    if best is not None:
        ax.axvline(best, color='0.6', lw=1, ls='--', zorder=0)
        ax.text(best, 106, ' chosen', color='0.4', fontsize=18, va='center')
    ax.set_xlabel(xlabel)
    ax.set_ylabel('Rate (%)')
    ax.set_ylim(-5, 112)
    ax.set_xticks(xs if len(xs) <= 8 else xs[::2] if xs[0] % 2 == 0 else xs[::3])
    ax.set_title(title)
    ax.margins(x=0.04)
    fig.savefig(path)
    plt.close(fig)


def plot_entropy(plt, run, wins, N, dT, title, path):
    t0 = run.cap_meta['t0']
    t = [w['t_end'] - t0 for w in wins if w['entropy'] is not None]
    e = [w['entropy'] for w in wins if w['entropy'] is not None]
    td = [w['t_end'] - t0 for w in wins if w['delta'] is not None]
    d = [w['delta'] for w in wins if w['delta'] is not None]
    fig, ax = plt.subplots(figsize=(9.5, 4.6))
    a0, a1 = run.meta.get('attack_start'), run.meta.get('attack_end')
    if a0:
        ax.axvspan(a0 - t0, a1 - t0, color='#f4c7b8', alpha=0.6, lw=0, zorder=0)
        ax.text((a0 + a1) / 2 - t0, 1.04, '%s flood' % run.attack.upper(),
                ha='center', va='bottom', fontsize=18)
    ax.axvspan(0, N * dT, color='0.92', lw=0, zorder=0)
    ax.text(N * dT / 2, 1.04, 'learning',
            ha='center', va='bottom', fontsize=18, color='0.35')
    ax.plot(t, e, '-', color=DR_C, lw=2)
    ax.plot(td, d, '--', color='0.25', lw=2)
    ax.text(t[-1], max(e[-12:]) + 0.03, 'entropy E', color=DR_C, ha='right',
            va='bottom', fontsize=18)
    ax.text(td[0], min(d[:12]) - 0.03, 'threshold δ', color='0.25', ha='left',
            va='top', fontsize=18)
    for w in wins:
        if w['alerts']:
            ax.plot(w['t_end'] - t0, w['entropy'], 'v', color=FPR_C, ms=9, zorder=3)
    ax.set_xlabel('Time (s)')
    ax.set_ylabel('Normalised source-IP entropy')
    ax.set_ylim(0, 1.15)
    if any(x < 0 for x in d):
        ax.text(0.01, 0.02, 'δ below 0 not shown', transform=ax.transAxes, ha='left',
                fontsize=18, color='0.4')
    ax.set_title(title)
    ax.margins(x=0.02)
    fig.savefig(path)
    plt.close(fig)


# ----------------------------------------------------------------------------- main
def fmt(v, pct=True):
    if v is None or (isinstance(v, float) and math.isnan(v)):
        return 'n/a'
    return '%.1f %%' % (100 * v) if pct else '%.2f s' % v


def table_rows(label, evs):
    return [label] + ['%s ± %s' % (fmt(mean([e[m] for e in evs]), m != 'DD'),
                                   fmt(sd([e[m] for e in evs]), m != 'DD').replace(' %', '')
                                   .replace(' s', ''))
                      for m in ('DR', 'FPR', 'Pr', 'Ac', 'DD')] + [str(len(evs))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--topo', choices=['att', 'campus'], default='att')
    ap.add_argument('--root', help='default: results/detection/<topo>')
    ap.add_argument('--check', action='store_true', help='analyse results/detection/check')
    ap.add_argument('--no-plots', action='store_true')
    a = ap.parse_args()
    a.root = a.root or os.path.join(HERE, 'results', 'detection', a.topo)

    pattern = 'check' if a.check else '*_r*'
    runs = [Run(d) for d in sorted(glob.glob(os.path.join(a.root, pattern)))
            if os.path.exists(os.path.join(d, 'meta.json'))]
    if not runs:
        sys.exit('no runs found under %s' % a.root)
    out = os.path.join(a.root, 'analysis_check' if a.check else 'analysis')
    os.makedirs(out, exist_ok=True)
    icmp = [r for r in runs if r.attack == 'icmp']
    syn = [r for r in runs if r.attack == 'syn']
    print('runs: %d ICMP, %d SYN' % (len(icmp), len(syn)))

    # --- self-check: live detector == offline replay of its own trace
    for r in runs:
        p = r.cap_meta
        live = r.live_eval('capture')
        rep = r.sweep(p['N'], p['k'], p['j'], p['dT'])
        same = all((live[m] == rep[m]) or (math.isnan(live[m]) and math.isnan(rep[m]))
                   for m in ('TP', 'FP', 'TN', 'FN'))
        print('  %-10s live vs replay: %s   live %s' % (
            r.name, 'identical' if same else 'DIFFERENT (see README)',
            {m: live[m] for m in ('TP', 'FP', 'TN', 'FN')}))

    # --- sweeps on ICMP runs (paper Figs. 4-6); fall back to SYN if no ICMP runs
    sw_runs = icmp or syn
    def pick(xs, rows):
        """Best mean(DR) - mean(FPR); among ties the middle value (robust choice)."""
        score = [mean([e['DR'] for e in rs]) - mean([e['FPR'] for e in rs]) for rs in rows]
        top = max(sc for sc in score if not math.isnan(sc))
        tied = [x for x, sc in zip(xs, score) if abs(sc - top) < 1e-9]
        return tied[(len(tied) - 1) // 2]

    sweeps = {'k': [[r.sweep(k=k, j=5, dT=4) for r in sw_runs] for k in K_RANGE]}
    k_best = pick(K_RANGE, sweeps['k'])
    sweeps['j'] = [[r.sweep(k=k_best, j=j, dT=4) for r in sw_runs] for j in J_RANGE]
    j_best = pick(J_RANGE, sweeps['j'])
    sweeps['dT'] = [[r.sweep(k=k_best, j=j_best, dT=dt) for r in sw_runs]
                    for dt in DT_RANGE]
    dT_best = pick(DT_RANGE, sweeps['dT'])
    print('\ntuned on %s runs: k = %g, j = %g, dT = %g s   (paper: k = 12, j = 5, dT = 4 s)'
          % ('ICMP' if icmp else 'SYN', k_best, j_best, dT_best))
    json.dump({'k': k_best, 'j': j_best, 'dT': dT_best, 'N': 20},
              open(os.path.join(out, 'tuned_params.json'), 'w'), indent=1)
    with open(os.path.join(out, 'sweeps.csv'), 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['parameter', 'value', 'DR_mean', 'FPR_mean', 'Pr_mean', 'Ac_mean',
                    'DD_mean_s', 'win_DR_mean', 'win_FPR_mean', 'runs'])
        for name, xs in (('k', K_RANGE), ('j', J_RANGE), ('dT', DT_RANGE)):
            for x, rs in zip(xs, sweeps[name]):
                w.writerow([name, x] + ['%.4f' % mean([e[m] for e in rs]) for m in
                                        ('DR', 'FPR', 'Pr', 'Ac', 'DD', 'win_DR',
                                         'win_FPR')] + [len(rs)])

    # --- Table III (SYN): live capture, live ONOS, and the paper
    t3 = [['Detector', 'DR', 'FPR', 'Precision', 'Accuracy', 'Detection delay', 'runs']]
    if syn:
        t3.append(table_rows('Packet capture (live)', [r.live_eval('capture') for r in syn]))
        on = [r.live_eval('onos') for r in syn if 'onos' in r.live]
        if on:
            t3.append(table_rows('ONOS flow statistics (live)', on))
        t3.append(table_rows('Packet capture, tuned k=%g j=%g ΔT=%g (replay)'
                             % (k_best, j_best, dT_best),
                             [r.sweep(k=k_best, j=j_best, dT=dT_best) for r in syn]))
    if icmp:
        t3.append(table_rows('Packet capture, ICMP (live)',
                             [r.live_eval('capture') for r in icmp]))
        on = [r.live_eval('onos') for r in icmp if 'onos' in r.live]
        if on:
            t3.append(table_rows('ONOS flow statistics, ICMP (live)', on))
    t3.append(['Tsobdjou et al. 2022, Table III (SYN)', '100 %', '0 %', '100 %',
               '100 %', '7.89 s', '5'])
    with open(os.path.join(out, 'table3.csv'), 'w', newline='') as f:
        csv.writer(f).writerows(t3)
    md = ['| ' + ' | '.join(t3[0]) + ' |', '|' + '---|' * len(t3[0])]
    md += ['| ' + ' | '.join(r) + ' |' for r in t3[1:]]
    open(os.path.join(out, 'table3.md'), 'w').write(
        '\n'.join(md) + '\n\nN = 20, dT = 4 s, k = 12, j = 5; mean ± SD over runs. '
        'Unit = connection (IP pair) seen after the 20 learning windows. '
        'Live rows use the parameters the detector ran with (default: the paper\'s). '
        'The tuned row replays the same SYN traces with k, j, dT chosen on the ICMP '
        'runs, as the paper tuned them before its SYN test.\n')
    print('\n' + '\n'.join(md))

    if not a.no_plots:
        plt = plt_setup()
        n = len(sw_runs)
        lab = 'ICMP' if icmp else 'SYN'
        plot_sweep(plt, K_RANGE, sweeps['k'], 'k (entropy threshold factor)',
                   'Larger k lowers δ; too large misses attacks', k_best,
                   os.path.join(out, 'fig4_k.png'), n)
        plot_sweep(plt, J_RANGE, sweeps['j'], 'j (connection threshold factor)',
                   'Larger j raises S; too large misses attacks', j_best,
                   os.path.join(out, 'fig5_j.png'), n)
        plot_sweep(plt, DT_RANGE, sweeps['dT'], 'Time window ΔT (s)',
                   'Effect of the time window', dT_best,
                   os.path.join(out, 'fig6_dT.png'), n)
        r0 = (syn or icmp)[0]
        p = r0.cap_meta
        plot_entropy(plt, r0, r0.live['capture'], p['N'], p['dT'],
                     'Live detector, k=%g j=%g ΔT=%gs' % (p['k'], p['j'], p['dT']),
                     os.path.join(out, 'fig_entropy_live.png'))
        stop = r0.t_stop
        tw = replay(r0.trace, p['t0'], dT_best, 20, k_best, j_best,
                    t_stop=p['t0'] + math.floor((stop - p['t0']) / dT_best) * dT_best)
        plot_entropy(plt, r0, tw, 20, dT_best,
                     'Tuned, k=%g j=%g ΔT=%gs' % (k_best, j_best, dT_best),
                     os.path.join(out, 'fig_entropy_tuned.png'))
        print('\nfigures (%s flood, mean of %d runs) and tables in %s' % (lab, n, out))


if __name__ == '__main__':
    main()
