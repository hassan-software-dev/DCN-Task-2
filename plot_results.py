#!/usr/bin/env python3
"""
Turns results/ into graphs (results/figures/*.png) and a summary table
(results/summary.csv + results/summary.md).

  python3 plot_results.py            # no sudo needed
"""
import csv
import glob
import json
import os
import re
import statistics as st

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt          # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, 'results')
FIG = os.path.join(RES, 'figures')

# fixed colour per scenario (colour follows the entity, never its rank)
COL = {'S1_baseline': '#257de0', 'S2_attack_nodefense': '#f47230',
       'S3_attack_block': '#00b894', 'S4_attack_redirect': '#f2a600',
       'S5_false_positive': '#ee7fac',
       'onos-poll1s': '#257de0', 'onos-poll5s': '#f47230',
       'sflow-1in64': '#00b894', 'sflow-1in256': '#f2a600'}
LABEL = {'S1_baseline': 'S1 baseline', 'S2_attack_nodefense': 'S2 attack, no defence',
         'S3_attack_block': 'S3 attack, intent block',
         'S4_attack_redirect': 'S4 attack, intent redirect',
         'S5_false_positive': 'S5 heavy legit traffic'}
INK, INK2, GRID = '#1f1f1f', '#6b6b6b', '#e6e6e6'
ATTACKERS = {'10.0.0.61', '10.0.0.62', '10.0.0.63'}

plt.rcParams.update({'font.size': 11, 'axes.edgecolor': INK2, 'axes.labelcolor': INK,
                     'xtick.color': INK2, 'ytick.color': INK2, 'axes.grid': True,
                     'grid.color': GRID, 'axes.spines.top': False,
                     'axes.spines.right': False, 'legend.frameon': False,
                     'lines.linewidth': 2, 'figure.dpi': 150,
                     'axes.axisbelow': True})


# --------------------------------------------------------------------------- loaders
def load_csv(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return list(csv.DictReader(f))


def load_iperf(path):
    try:
        js = json.load(open(path))
        t0 = js['start']['timestamp']['timesecs']
        return [(t0 + iv['sum']['end'], iv['sum']['bits_per_second'] / 1e6)
                for iv in js.get('intervals', [])]
    except Exception:
        return []


PING_RE = re.compile(r'\[(\d+\.\d+)\].*icmp_seq=(\d+).*time=([\d.]+)')


def load_ping(path):
    out = []
    if os.path.exists(path):
        for line in open(path):
            m = PING_RE.search(line)
            if m:
                out.append((float(m.group(1)), int(m.group(2)), float(m.group(3))))
    return out


def load_run(d):
    if not os.path.exists(os.path.join(d, 'meta.json')):
        return None
    r = {'dir': d, 'name': re.sub(r'_r\d+$', '', os.path.basename(d)),
         'meta': json.load(open(os.path.join(d, 'meta.json'))),
         'events': load_csv(os.path.join(d, 'events.csv')),
         'stats': load_csv(os.path.join(d, 'stats.csv')),
         'cpu': load_csv(os.path.join(d, 'onos_cpu.csv')),
         'tput': load_iperf(os.path.join(d, 'iperf_ext1.json')),
         'ping': load_ping(os.path.join(d, 'ping_ext1.txt')),
         'ping_u1': load_ping(os.path.join(d, 'ping_u1.txt'))}
    return r


# --------------------------------------------------------------------------- metrics
def mean(xs):
    return st.mean(xs) if xs else float('nan')


def first_event(r, name, after, attackers_only=True):
    for e in r['events']:
        t = float(e['time'])
        if e['event'] == name and t >= after and (not attackers_only or
                                                  e['src'] in ATTACKERS or name == 'entropy_alarm'):
            return t
    return None


def metrics(r):
    m = r['meta']
    t0 = m['t0']
    a0 = m.get('attack_start', t0 + 15)
    a1 = m.get('attack_end', t0 + 60)
    tp = r['tput']
    pre = [b for t, b in tp if t0 + 2 < t <= a0]
    att = [b for t, b in tp if a0 < t <= a1]
    pings = [p for p in r['ping'] if a0 <= p[0] <= a1]
    expected = (a1 - a0) / 0.2
    out = {'scenario': r['name'], 'run': r['dir'][-1],
           'tput_pre_mbps': mean(pre), 'tput_attack_mbps': mean(att),
           'rtt_attack_ms': mean([p[2] for p in pings]),
           'rtt_p95_attack_ms': (sorted(p[2] for p in pings)[int(.95 * len(pings)) - 1]
                                 if pings else float('nan')),
           'loss_attack_pct': max(0.0, 100 * (1 - len(pings) / expected)),
           'onos_cpu_attack_pct': mean([float(c['cpu_percent']) for c in r['cpu']
                                        if a0 <= float(c['time']) <= a1]),
           'poll_ms': mean([float(s['poll_ms']) for s in r['stats']]),
           'srv_rx_pkts': m.get('rx_packets', {}).get('srv'),
           'hpot_rx_pkts': m.get('rx_packets', {}).get('hpot'),
           'false_positives': sum(1 for e in r['events'] if e['event'] == 'detected'
                                  and e['src'] not in ATTACKERS)}
    if m.get('attack'):
        d = first_event(r, 'detected', a0)
        mi = first_event(r, 'mitigated', a0)
        en = first_event(r, 'entropy_alarm', a0)
        out['detect_s'] = d - a0 if d else None
        out['mitigate_s'] = mi - a0 if mi else None
        out['entropy_detect_s'] = en - a0 if en else None
        rec = None
        base = out['tput_pre_mbps']
        dropped = False
        for t, b in tp:
            if t <= a0:
                continue
            if b < 0.5 * base:
                dropped = True
            if dropped and b >= 0.9 * base:
                rec = t - a0
                break
        out['recovery_s'] = rec
    return out


# --------------------------------------------------------------------------- plots
def shade(ax, r):
    m = r['meta']
    if m.get('attack'):
        ax.axvspan(m['attack_start'] - m['t0'], m['attack_end'] - m['t0'],
                   color='#f3e4da', zorder=0, lw=0)


def finish(fig, ax, name, title, ylabel, xlabel='Time since start (s)'):
    ax.set_title(title, loc='left', color=INK, fontsize=12)
    ax.set_ylabel(ylabel)
    ax.set_xlabel(xlabel)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, name))
    plt.close(fig)


def plot_main(runs):
    first = {}
    for r in runs:
        first.setdefault(r['name'], r)
    order = [k for k in LABEL if k in first and k != 'S5_false_positive']
    if not order:
        return

    # 1 throughput timeline
    fig, ax = plt.subplots(figsize=(9, 4.2))
    for k in order:
        r = first[k]
        xs = [t - r['meta']['t0'] for t, _ in r['tput']]
        ax.plot(xs, [b for _, b in r['tput']], color=COL[k], label=LABEL[k])
    shade(ax, first.get('S2_attack_nodefense', first[order[0]]))
    for k in ('S3_attack_block', 'S4_attack_redirect'):
        if k in first:
            t = first_event(first[k], 'mitigated', first[k]['meta'].get('attack_start', 0))
            if t:
                ax.axvline(t - first[k]['meta']['t0'], color=COL[k], ls=':', lw=1.5)
    ax.set_ylim(bottom=0)
    ax.legend(loc='upper center', bbox_to_anchor=(0.5, -0.18), ncol=4, fontsize=9)
    finish(fig, ax, 'fig1_throughput.png',
           'Legitimate user throughput to the web server (ext1 → srv, TCP)', 'Mbit/s',
           xlabel='Time since start (s)   ·   shaded = attack window, dotted = intent withdrawn')

    # 2 RTT timeline
    fig, ax = plt.subplots(figsize=(9, 4.2))
    for k in order:
        r = first[k]
        ax.plot([p[0] - r['meta']['t0'] for p in r['ping']], [p[2] for p in r['ping']],
                color=COL[k], label=LABEL[k], lw=1.5)
    shade(ax, first.get('S2_attack_nodefense', first[order[0]]))
    ax.set_yscale('log')
    ax.legend(loc='upper center', bbox_to_anchor=(0.5, -0.18), ncol=4, fontsize=9)
    finish(fig, ax, 'fig2_rtt.png', 'Round-trip time to the web server (ext1, ping every 0.2 s)',
           'RTT (ms, log scale)')

    # 3 entropy timeline (Mousavi-style)
    fig, ax = plt.subplots(figsize=(9, 4.2))
    for k in ('S1_baseline', 'S2_attack_nodefense', 'S5_false_positive'):
        if k in first and first[k]['stats']:
            r = first[k]
            ax.plot([float(s['time']) - r['meta']['t0'] for s in r['stats']],
                    [float(s['entropy']) for s in r['stats']], color=COL[k], label=LABEL[k])
    try:
        thr = json.load(open(os.path.join(HERE, 'policy.json')))['entropy_threshold']
        ax.axhline(thr, color=INK2, ls='--', lw=1)
        ax.text(1, thr + 0.02, 'threshold %.2f' % thr, color=INK2, fontsize=9)
    except Exception:
        pass
    if 'S2_attack_nodefense' in first:
        shade(ax, first['S2_attack_nodefense'])
    ax.set_ylim(0, 1.05)
    ax.legend(loc='upper center', bbox_to_anchor=(0.5, -0.18), ncol=3, fontsize=9)
    finish(fig, ax, 'fig3_entropy.png', 'Normalised entropy of destination addresses',
           'Entropy (0–1)')

    # 4 per-source rate seen by the app (S2: monitor only)
    if 'S2_attack_nodefense' in first:
        r = first['S2_attack_nodefense']
        series = {}
        for s in r['stats']:
            t = float(s['time']) - r['meta']['t0']
            for k, v in json.loads(s['rates_json'] or '{}').items():
                src, dst = k.split('>')
                if dst == '10.0.0.100':
                    series.setdefault(src, []).append((t, v))
        fig, ax = plt.subplots(figsize=(9, 4.2))
        palette = ['#257de0', '#f47230', '#00b894', '#f2a600', '#ee7fac', '#008a17']
        for i, (src, pts) in enumerate(sorted(series.items())):
            ax.plot([p[0] for p in pts], [max(1, p[1]) for p in pts], color=palette[i % 6],
                    label=src, lw=1.5)
        try:
            thr = json.load(open(os.path.join(HERE, 'policy.json')))['max_pps_per_source']
            ax.axhline(thr, color=INK2, ls='--', lw=1)
            ax.text(1, thr * 1.1, 'policy limit %d pps' % thr, color=INK2, fontsize=9)
        except Exception:
            pass
        shade(ax, r)
        ax.set_yscale('log')
        ax.set_ylim(1, 1e6)
        ax.legend(loc='upper center', bbox_to_anchor=(0.5, -0.18), ncol=6, fontsize=9)
        finish(fig, ax, 'fig4_source_rates.png',
               'Per-source packet rate towards the server, as measured from ONOS flow counters',
               'packets/s')


def bar(ax, names, vals, errs, colors):
    ax.bar(range(len(names)), vals, yerr=errs, color=colors, width=0.6,
           error_kw={'ecolor': INK2, 'capsize': 4, 'lw': 1})
    ax.set_xticks(range(len(names)))
    ax.set_xticklabels(names, fontsize=9)
    for i, v in enumerate(vals):
        if v == v:
            ax.text(i, v, ' %.1f' % v, ha='center', va='bottom', color=INK, fontsize=9)


def agg(rows, key, field):
    vals = [r[field] for r in rows if r['scenario'] == key and r.get(field) is not None
            and r[field] == r[field]]
    if not vals:
        return float('nan'), 0
    return mean(vals), (st.stdev(vals) if len(vals) > 1 else 0)


def plot_bars(rows):
    keys = [k for k in LABEL if any(r['scenario'] == k for r in rows)]
    if not keys:
        return
    short = [k.split('_')[0] for k in keys]
    for field, fname, title, ylabel in [
            ('tput_attack_mbps', 'fig5_tput_bar.png',
             'Mean legitimate throughput during the attack window', 'Mbit/s'),
            ('rtt_attack_ms', 'fig6_rtt_bar.png', 'Mean RTT during the attack window', 'ms'),
            ('loss_attack_pct', 'fig7_loss_bar.png', 'Ping loss during the attack window', '%')]:
        fig, ax = plt.subplots(figsize=(7, 3.8))
        v = [agg(rows, k, field) for k in keys]
        bar(ax, short, [a for a, _ in v], [b for _, b in v], [COL[k] for k in keys])
        finish(fig, ax, fname, title, ylabel, xlabel='Scenario (S1 baseline · S2 no defence · '
               'S3 block · S4 redirect · S5 heavy legit)')


def plot_compare(rows, runs):
    keys = [k for k in ('onos-poll1s', 'onos-poll5s', 'sflow-1in64', 'sflow-1in256')
            if any(r['scenario'] == k for r in rows)]
    if not keys:
        return
    fig, ax = plt.subplots(figsize=(7, 3.8))
    v = [agg(rows, k, 'detect_s') for k in keys]
    bar(ax, keys, [a for a, _ in v], [b for _, b in v], [COL[k] for k in keys])
    finish(fig, ax, 'fig8_detection_time.png',
           'Time from attack start to detection, by monitoring method', 'seconds',
           xlabel='Monitoring method')
    fig, ax = plt.subplots(figsize=(7, 3.8))
    v = [agg(rows, k, 'mitigate_s') for k in keys]
    bar(ax, keys, [a for a, _ in v], [b for _, b in v], [COL[k] for k in keys])
    finish(fig, ax, 'fig9_mitigation_time.png',
           'Time from attack start to intent withdrawn', 'seconds', xlabel='Monitoring method')
    fig, ax = plt.subplots(figsize=(7, 3.8))
    v = [agg(rows, k, 'onos_cpu_attack_pct') for k in keys]
    bar(ax, keys, [a for a, _ in v], [b for _, b in v], [COL[k] for k in keys])
    finish(fig, ax, 'fig10_onos_cpu.png', 'ONOS controller CPU during the attack',
           '% of one core (docker stats)', xlabel='Monitoring method')


# --------------------------------------------------------------------------- main
def main():
    os.makedirs(FIG, exist_ok=True)
    runs = {}
    for suite in ('main', 'compare', 'check'):
        runs[suite] = [r for r in (load_run(d) for d in
                                   sorted(glob.glob(os.path.join(RES, suite, '*'))))
                       if r]
    rows = [metrics(r) for s in runs.values() for r in s]
    if not rows:
        print('no results found in', RES)
        return
    fields = ['scenario', 'run', 'tput_pre_mbps', 'tput_attack_mbps', 'rtt_attack_ms',
              'rtt_p95_attack_ms', 'loss_attack_pct', 'detect_s', 'entropy_detect_s',
              'mitigate_s', 'recovery_s', 'onos_cpu_attack_pct', 'poll_ms', 'srv_rx_pkts',
              'hpot_rx_pkts', 'false_positives']
    with open(os.path.join(RES, 'summary.csv'), 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
        w.writeheader()
        for r in rows:
            w.writerow({k: ('%.3f' % v if isinstance(v, float) else v)
                        for k, v in r.items()})

    def fmt(v):
        return '–' if v is None or v != v else ('%.2f' % v if isinstance(v, float) else str(v))
    names = []
    for r in rows:
        if r['scenario'] not in names:
            names.append(r['scenario'])
    with open(os.path.join(RES, 'summary.md'), 'w') as f:
        cols = fields[2:]
        f.write('| scenario | n | ' + ' | '.join(cols) + ' |\n')
        f.write('|' + '---|' * (len(cols) + 2) + '\n')
        for n in names:
            sub = [r for r in rows if r['scenario'] == n]
            vals = []
            for c in cols:
                xs = [r.get(c) for r in sub if isinstance(r.get(c), (int, float))
                      and r.get(c) == r.get(c)]
                vals.append(fmt(mean(xs)) if xs else '–')
            f.write('| %s | %d | %s |\n' % (n, len(sub), ' | '.join(vals)))

    plot_main(runs['main'] or runs['check'])
    plot_bars(rows)
    plot_compare(rows, runs['compare'])
    print(open(os.path.join(RES, 'summary.md')).read())
    print('figures written to', FIG)


if __name__ == '__main__':
    main()
