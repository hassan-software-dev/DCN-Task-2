#!/usr/bin/env python3
"""
Record a live demo session for the GitHub Pages copy of the dashboard (replay mode).

Run it in a second VM terminal while `sudo python3 sflow_dashboard.py` is running, then
use the dashboard as in the viva (wait for "armed", launch the attack, auto block ...):
    python3 record_demo.py --seconds 240 --label "AT&T demo, SYN flood + auto block"
It polls the control service once a second (same data the page shows) and writes
docs/session.json.  Then:  python3 make_site.py  and push (see README_detection.md).
"""
import argparse
import json
import os
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
FLOWS = {'dd_src': 'maxFlows=500&minValue=0&aggMode=max',
         'dd_srvout': 'maxFlows=500&minValue=0&aggMode=max',
         'dd_in': 'maxFlows=500&minValue=0&aggMode=max',
         'dd_out': 'maxFlows=500&minValue=0&aggMode=max',
         'dd_pairs': 'maxFlows=8&minValue=0.5&aggMode=max'}


def get(api, path):
    with urllib.request.urlopen(api + path, timeout=3) as r:
        return json.load(r)


def slim_flows(rows, as_map):
    rows = [{'key': f['key'], 'value': round(f['value'], 1)} for f in rows]
    return {f['key']: f['value'] for f in rows} if as_map else rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--api', default='http://localhost:8012')
    ap.add_argument('--seconds', type=int, default=240)
    ap.add_argument('--label', default='Recorded live demo')
    ap.add_argument('--out', default=os.path.join(HERE, 'docs', 'session.json'))
    a = ap.parse_args()
    topo = get(a.api, '/proxy/topo')
    frames, t_end = [], time.time() + a.seconds
    print('recording %d s from %s ... (Ctrl-C stops early and saves)' % (a.seconds, a.api))
    try:
        while time.time() < t_end:
            t = time.time()
            f = {'t': round(t, 3), 'sflow': {}, 'det': {}}
            for name, q in FLOWS.items():
                try:
                    f['sflow'][name] = slim_flows(get(a.api, '/proxy/sflow/activeflows/ALL/%s/json?%s'
                                                      % (name, q)), name in ('dd_in', 'dd_out'))
                except Exception:
                    pass
            for src in ('capture', 'onos'):
                try:
                    d = get(a.api, '/proxy/det/' + src)
                    d['windows'] = d['windows'][-80:]       # what the 5-minute chart shows
                    d['alerts'] = d['alerts'][-30:]
                    f['det'][src] = d
                except Exception:
                    pass
            if len(frames) % 5 == 0:                    # ONOS's view, every 5 s
                try:
                    f['onos'] = {w: get(a.api, '/proxy/onos/' + w)
                                 for w in ('devices', 'links', 'hosts', 'intents')}
                except Exception:
                    pass
            try:
                f['ctl'] = get(a.api, '/state')
            except Exception:
                f['ctl'] = None
            frames.append(f)
            if len(frames) % 15 == 0:
                print('  %d s recorded' % len(frames), flush=True)
            time.sleep(max(0, 1 - (time.time() - t)))
    except KeyboardInterrupt:
        pass
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    doc = {'label': a.label, 'recorded_at': time.strftime('%Y-%m-%d %H:%M'), 'topo': topo,
           'frames': frames}
    with open(a.out, 'w') as fh:
        json.dump(doc, fh, separators=(',', ':'))
    print('saved %s (%d frames, %.1f MB)' % (a.out, len(frames), os.path.getsize(a.out) / 1e6))


if __name__ == '__main__':
    main()
