#!/usr/bin/env python3
"""
Legitimate web client, as in Tsobdjou et al. 2022 (Sec. IV-B): HTTP GET requests whose
inter-arrival times follow an exponential distribution with a mean of 1 s.
(The paper used httperf --period=e1; this is the same traffic model in stdlib Python,
so nothing extra has to be installed in the Mininet hosts.)

  python3 legit_client.py --url http://10.0.0.100/ --mean 1 --duration 360 --log out.csv
"""
import argparse
import random
import time
import urllib.request

ap = argparse.ArgumentParser()
ap.add_argument('--url', default='http://10.0.0.100/')
ap.add_argument('--mean', type=float, default=1.0, help='mean inter-arrival time (s)')
ap.add_argument('--duration', type=float, default=360)
ap.add_argument('--timeout', type=float, default=3)
ap.add_argument('--seed', type=int)
ap.add_argument('--log')
a = ap.parse_args()

rnd = random.Random(a.seed)
log = open(a.log, 'w') if a.log else None
if log:
    log.write('t_start,ok,latency_ms\n')
end = time.time() + a.duration
nxt = time.time()
while True:
    nxt += rnd.expovariate(1.0 / a.mean)
    if nxt >= end:
        break
    time.sleep(max(0.0, nxt - time.time()))
    t = time.time()
    ok = 1
    try:
        with urllib.request.urlopen(a.url, timeout=a.timeout) as r:
            r.read()
    except Exception:
        ok = 0
    if log:
        log.write('%.3f,%d,%.1f\n' % (t, ok, (time.time() - t) * 1000))
        log.flush()
