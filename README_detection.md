# DDoS detection (Tsobdjou et al., IEEE TNSM 2022) on Mininet + ONOS

Base paper: L. D. Tsobdjou, S. Pierre, A. Quintero, "An Online Entropy-Based DDoS Flooding
Attack Detection System With Dynamic Threshold", IEEE TNSM 19(2):1679-1689, 2022.
https://doi.org/10.1109/TNSM.2022.3142254

Detection only. Mitigation (intent block / redirect, Hyder & Fatima 2021) stays in
`intent_ddos_app.py` and comes next.

## Two topologies (`--topo`)

| `--topo` | Network | Why |
|---|---|---|
| `att` (default) | **AT&T North America backbone** from the Internet Topology Zoo (Knight et al., IEEE JSAC 2011, https://doi.org/10.1109/JSAC.2011.111002; file `data/AttMpls.graphml`): 25 PoPs, 56 links, commercial, 2007-08. Server in New York; users in San Francisco, Atlanta, Washington, Seattle; bots in Los Angeles, Chicago, Dallas. | A real commercial network (20 % topology mark). Link delays = great-circle distance × 1.4 route factor at 200 km/ms, so pings take as long as on the real backbone (model NY–LA 56.7 ms vs 58.9 ms measured; NY–Seattle 55.1 vs 58.7 ms; source: Hats Network looking glass, AS203314, Oct 2026). Backbone links are scaled from 40 Gbit/s (OC-768) to 1 Gbit/s. |
| `campus` | Cisco three-tier enterprise campus (`topology.py`): 2 core, 2 distribution, 2 access, server block, internet edge; 8 switches. | Same hosts and addresses, so the detector is shown to work on both an enterprise LAN and an operator backbone. |

Each run writes `rtt_check.csv` (measured ping RTT from every host to the server, and for
AT&T the RTT the model predicts). Expected RTTs are the delay-shortest path; ONOS intents
take the fewest-hop path, which can be slightly slower.
`python3 topology_zoo.py --plot att_topology.png` draws the map for the slides,
`python3 topology_zoo.py --rtt` prints the expected RTTs.

## Files

| File | What it does |
|---|---|
| `topology_zoo.py` | AT&T Topology Zoo network for Mininet (same interface as `topology.py`), with real link delays, RTT model and map plot. |
| `tsobdjou_detector.py` | The paper's 5 modules: connections (Alg. 1), source-IP normalised entropy (eq. 2-3, Alg. 2), attack connections P > S (Alg. 3), alerts (Alg. 4), dynamic Chebyshev thresholds δ = M − kσ, S = R + jd (eq. 4-5, Alg. 5). Pure Python. |
| `detect_ddos.py` | Online detector. `--source capture`: listens on the server switch sv1's host ports (like the paper's detector on the server-LAN switch) and records `trace.csv`. `--source onos`: reads the intent flow-rule counters of sv1 from the ONOS REST API every ΔT (the SDN-native variant). |
| `legit_client.py` | Legitimate web user: HTTP GET, exponential inter-arrival with a 1 s mean (the paper's httperf model). |
| `run_detection.py` | Runs the paper's experiment: 360 s, ICMP or SYN flood from att1-att3 between 180 s and 240 s, 4 legitimate clients, both detectors side by side. |
| `sflow_dashboard.py` | Live sFlow-RT dashboard: starts sFlow-RT with the app, enables sFlow on all switches, defines the flows, writes the map; `sudo python3 sflow_dashboard.py` runs the whole live demo. |
| `sflow-app/ddos-dashboard/html/index.html` | The dashboard page (an sFlow-RT app; standard REST API + detector status on ports 8010/8011). |
| `analyze_detection.py` | Paper metrics (DR, FPR, precision, accuracy, detection delay), Figs. 4-6 (sweeps over k, j, ΔT), Table III, entropy timelines. |

## How to run (inside the VM)

```bash
cd /mnt/dcn/code
docker start onos                      # wait ~1 min
sudo python3 run_detection.py --suite check          # AT&T, ~4 min test run
python3 analyze_detection.py --check                 # prints the table
sudo python3 run_detection.py --suite paper --runs 5 # ~65 min (use --runs 3 for ~40 min)
python3 analyze_detection.py                         # figures + tables
# the same on the campus network:
sudo python3 run_detection.py --topo campus --suite check
python3 analyze_detection.py --topo campus --check
```

Results: `results/detection/<topo>/<icmp|syn>_r<n>/{capture,onos}/` and
`results/detection/<topo>/analysis/` (`fig4_k.png`, `fig5_j.png`, `fig6_dT.png`,
`fig_entropy_live.png`, `fig_entropy_tuned.png`, `table3.md`, `sweeps.csv`,
`tuned_params.json`).

Manual demo for the viva (Mininet already running, intents installed). On AT&T the server
switch is `ny54` (ports `ny54-eth1`, `ny54-eth2`, ONOS id of:000000000000000d); on the
campus it is `sv1` (of:0000000000000007):
```bash
sudo python3 detect_ddos.py --source capture --iface ny54-eth1 --iface ny54-eth2 \
     --N 20 --k 12 --j 5 --dT 4          # wait 80 s for the thresholds
mininet> att1 hping3 -S -p 80 -i u1000 10.0.0.100 &
```
ALERT lines name each attack connection.

## Live sFlow-RT dashboard

`sflow_dashboard.py` + the sFlow-RT app in `sflow-app/ddos-dashboard/`. sFlow sampling
(1-in-64) is switched on for every Open vSwitch switch; sFlow-RT (Docker `sflow/sflow-rt`)
serves the page at **http://<VM-IP>:8008/app/ddos-dashboard/html/index.html** (from Windows:
use the VM's IP that the script prints; inside the VM: `localhost`). It shows:

- the network map with every link coloured by its live load (sFlow samples by in/out port);
- packets/s reaching the web server per source IP (sFlow);
- source-IP entropy from the packet-capture detector, the ONOS-statistics detector and an
  sFlow estimate, with the dynamic threshold δ and suspicious windows shaded;
- attack-connection alerts (attackers pulse red on the map) and the top talkers.

Viva demo, everything up and a Mininet prompt to attack from:
```bash
sudo python3 sflow_dashboard.py --topo att          # or --topo campus
# open the dashboard, wait until both detectors say "armed" (80 s), then:
mininet> att1 hping3 -S -p 80 -i u1000 10.0.0.100 &
mininet> att2 hping3 -S -p 80 -i u1000 10.0.0.100 &
mininet> att3 hping3 -S -p 80 -i u1000 10.0.0.100 &
mininet> sh pkill hping3
```
During experiments: `sudo python3 run_detection.py --dashboard ...` (sFlow on every switch
costs some CPU, so leave it off for the final measured runs). If VirtualBox uses NAT,
forward ports 8008, 8010 and 8011 to see the page from Windows, or open it in the VM.

## Design notes for the viva

- **Unit of evaluation** = connection (IP pair), as in the paper. A connection seen after
  the 20 learning windows is a true positive if an attacker is one end and some window
  raised an alert for it. `win_DR` / `win_FPR` in `sweeps.csv` count per window instead
  (stricter).
- **Detection delay** = first alert on an attack connection − first attack packet seen
  at the server switch.
- **Sweeps by replay.** The paper re-ran its simulation for every k, j and ΔT. We
  record each run's packets once and replay them through the same detector code, so
  every setting sees identical traffic. `analyze_detection.py` checks, for every run,
  that replaying the trace with the live settings gives exactly the live result.
- **Tuning like the paper.** The paper chose k on ICMP runs (j = 5), then j (with that k),
  then ΔT, and used them for the SYN test. `analyze_detection.py` does the same: best
  mean DR − FPR, with the middle value of a tie. Table III shows the live result with
  the paper's values *and* the SYN traces replayed with the tuned values.
- **Assumptions A1 and A2** from the paper: no spoofed source IPs (we do not use
  `--rand-source`), and the first N windows contain no attack (the attack starts at 180 s,
  after the 80 s learning phase).

## What to expect and to discuss

- On AT&T, the bots are 16-57 ms away from the server, so packets reach the detector
  spread out in time like on a real backbone; on the campus everything is < 1 ms.
- Our network has 4 legitimate clients and 1 server, versus the paper's 6 and 2.
  The server's own replies count as a source, so entropy falls from about 0.85 to about
  0.6 under attack, and k = 12 can be too loose here. The k sweep shows which k works;
  the paper also had to re-tune (k = 4 on CICIDS2017).
- **Threshold poisoning:** Module 5 updates δ and S whenever a window is *not* flagged.
  If the first flood windows are missed, they enter the "legitimate" history, σ grows
  and δ falls (`fig_entropy_live.png` shows this with untuned k). This is a weakness of
  the method, so present it as a limitation.
- **Capture vs ONOS statistics:** the ONOS detector moves no packets to the detector,
  but its counters are refreshed only every `flowPollFrequency` (1 s), so its window
  edges are blurred. Compare the two Table III rows.
- Mininet timings are approximate (one VM, software switches): compare trends and
  ratios with the paper more than absolute seconds.
