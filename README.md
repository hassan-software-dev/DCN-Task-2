# Intent-based DDoS defence with ONOS – Task 2

All commands run **inside the Ubuntu VM**, in the shared folder:

```bash
cd /mnt/dcn/code
```

## 0. One-time setup
```bash
sudo bash install_deps.sh        # hping3, iperf3, matplotlib, sFlow-RT image
sudo docker start onos           # if not already running; wait ~1 minute
```
The runner itself deactivates `fwd` (intents now do the forwarding) and activates
`openflow`, `proxyarp` and `hostprovider` through the ONOS REST API.

## 1. Sanity check (~2 min)
```bash
sudo python3 run_experiments.py --suite check
```
Builds the campus topology, installs one HostToHostIntent per host pair, runs pingall
twice and one short attack. **Expected: pingall 0 % loss, and in
`results/check/attack_block/events.csv` the events `detected` and `mitigated` for
10.0.0.61, .62 and .63.** If not, send me `results/check/attack_block/app.log`.

## 2. Full experiments
```bash
sudo python3 run_experiments.py --suite all --runs 3     # ~40 min
python3 plot_results.py                                   # graphs + summary table
```
Use `--suite main` or `--suite compare` to run one part only.

Output: `results/figures/*.png`, `results/summary.md`, `results/summary.csv`.

## Files
| File | What it is |
|---|---|
| `topology.py` | Three-tier campus (core / distribution / access) + server block + internet edge, 8 OVS switches, 9 hosts |
| `policy.json` | The high-level intent: protect 10.0.0.100, max 3000 pps per source, quarantine 60 s |
| `intent_ddos_app.py` | The IBN app: translates policy to ONOS intents, monitors (ONOS flow counters or sFlow-RT), withdraws/redirects intents on violation |
| `run_experiments.py` | Runs all scenarios, collects iperf3 / ping / ONOS CPU / app logs |
| `plot_results.py` | Graphs and summary table |

## Manual demo (for the viva)
Terminal 1: `sudo python3 topology.py`
Terminal 2: `python3 intent_ddos_app.py --mode block`
Terminal 1 (Mininet):
```
mininet> pingall
mininet> pingall
mininet> ext1 ping -c 100 -i 0.2 srv &
mininet> att1 hping3 -S -p 80 -i u100 10.0.0.100 &
```
Watch terminal 2 print `detected` then `mitigated`. In the ONOS GUI the
att1↔srv intent disappears (`onos> intents` shows it WITHDRAWN). Stop the attack with
`mininet> att1 pkill hping3`.

## DDoS detection (Tsobdjou et al. 2022)

Entropy-based detection with a dynamic threshold: see `README_detection.md`.
```bash
sudo python3 run_detection.py --suite check   &&  python3 analyze_detection.py --check
```

## Defence lifecycle: detect → respond → recover

| Stage | Paper | Code |
|---|---|---|
| Detect | Tsobdjou et al., IEEE TNSM 2022 | `tsobdjou_detector.py`, `detect_ddos.py` |
| Respond | Hyder & Fatima, IEEE Access 2021 | `demo_control.py` (Auto block / Auto redirect) |
| Recover | Yungaicela-Naula et al., IEEE Access 2023 | `demo_control.py` (Lifecycle mode) |
| Network | Knight et al., IEEE JSAC 2011 (Topology Zoo) | `topology_zoo.py` |

## Live dashboard

Online: https://hassan-software-dev.github.io/DCN-Task-2/ - switch between **Live from VM**
and **Recorded session** in the bar under the title.

```bash
sudo python3 sflow_dashboard.py --topo att     # then open http://<VM-IP>:8008/app/ddos-dashboard/html/index.html
```
See `README_detection.md`.

All code is in this `code` folder; results are written to `code/results/`.
