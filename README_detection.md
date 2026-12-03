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
| `demo_control.py` | Demo control service on port 8012: attack start/stop (hping3), prevention by ONOS intents (block / redirect / release, timed), normal users' success rate and load time. |
| `record_demo.py` / `make_site.py` | Record a live session for replay; build the GitHub Pages copy in `docs/`. |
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
sudo python3 detect_ddos.py --source capture --iface ny54-eth1 \
     --N 20 --k 12 --j 5 --dT 4          # wait 80 s for the thresholds
mininet> att1 hping3 -S -p 80 -i u1000 10.0.0.100 &
```
ALERT lines name each attack connection.

## Live dashboard: detect, respond, recover

`sflow_dashboard.py` + `demo_control.py` + the sFlow-RT app in `sflow-app/ddos-dashboard/`.
sFlow sampling (1-in-64) runs on every Open vSwitch; sFlow-RT (Docker `sflow/sflow-rt`) serves
the page at **http://<VM-IP>:8008/app/ddos-dashboard/html/index.html**.

```bash
sudo python3 sflow_dashboard.py --topo att          # or --topo campus
```
Then, on the page (dark theme; the ◐ button switches to light for a bright projector):
1. Wait until both detector pills say **armed** (80 s of learning).
2. **Attack** card: pick SYN / ICMP / UDP flood, rate and bots, press **Launch attack**.
   The card shows the exact hping3 command each bot runs.
3. Watch: links to New York light up, bots' packets/s jump, entropy falls below δ, alerts
   appear, the bots pulse red, and the users' success rate and load time get worse.
4. **Prevention** card: **Auto block** withdraws each flagged attacker's intent to the server
   (its packets are dropped at its first switch); **Auto redirect** sends it to the honeypot
   with a PointToPointIntent (Hyder & Fatima 2021). Hosts can also be blocked or released
   by hand. Released hosts get their connectivity intent back.
   **Lifecycle (recover)** adds the recovery stage of Yungaicela-Naula et al. 2023
   (IEEE Access 11, doi 10.1109/ACCESS.2023.3274577, their Fig. 2 and 3): every detector
   window each host gets g = alerted windows among the last W = 5 and
   mstate = 1/(1+e^-(g-η)), η = 3. mstate > α = 0.2 blocks it (from the 2nd alerted window),
   permanently with probability mstate (roulette wheel, fixed seed 7 so the demo repeats),
   otherwise temporarily. A temporary block is recovered after tbsteps = 20 windows, a
   permanent one after τ = 60 s; a host that is still attacking is detected and
   **re-blocked**, a legitimate user hit by a false positive gets back in. Their τ was
   10 min; W is ours (our detector raises at most one alert per connection per window, so
   with g ≤ 1 mstate could never pass α). Change them with
   `curl -XPOST localhost:8012/mode -d '{"mode":"lifecycle","lc":{"tau":120,"tbsteps":10}}'`.
   Limitation: blocking is per source host, so attacks with spoofed (random) source IPs
   are not stopped this way.
5. KPIs: detection delay (attack start → first alert), time to prevent (attack start →
   blocked), **time to recover** (attack end → every host reachable again, with the number
   of recoveries and re-blocks), ONOS intent change time, users' success rate and page
   load time, hosts blocked and false positives (legitimate users blocked).

Tabs at the top of the page:
- **Live dashboard** - everything above. The map's **Graph from: Topology file / ONOS (live)**
  switch draws the network from ONOS's own REST view (`/devices`, `/links`, `/hosts`):
  unavailable switches get a red dashed ring, links in the topology file that ONOS has not
  discovered are red dotted. Drag nodes to rearrange them, drag the background to pan,
  scroll to zoom; **Fit** and **Reset layout** undo it (the layout is remembered).
- **Intents (ONOS)** - every intent with its state; blocked (WITHDRAWN) and redirect
  (PointToPoint) intents first, with what each one means.
- **Defence loop** - the three papers combined into one closed loop (intent → detect →
  score → respond → recover), the step happening now highlighted live, what each paper
  alone misses and how the others fill it, the loop's timings (detect, respond, recover,
  ONOS intent change), users served, wrong blocks / re-blocks, and the limitations.
- **How detection works** - the five modules running on the latest window: connection table,
  source shares and the entropy calculation, P vs S bars and alerts, and the threshold
  history with M, σ, δ, R, d, S, each next to the Python lines that compute it.
- **Papers** - only papers the code implements something from, as the defence lifecycle:
  detect (Tsobdjou et al. 2022), respond (Hyder & Fatima 2021), recover
  (Yungaicela-Naula et al. 2023), and the Internet Topology Zoo (our AT&T network): what
  each did, their results and where they appear here. Add a paper to `PAPERS` in the page when something from it is implemented.

The prompt still works too (`mininet> att1 hping3 -S -p 80 -i u1000 10.0.0.100 &`).
The capture detector listens only on the server's port (`ny54-eth1` / `sv1-eth1`), so
traffic redirected to the honeypot no longer counts as reaching the server.
During experiments `sudo python3 run_detection.py --dashboard ...` shows the monitoring
panels (the Attack and Prevention buttons need the demo). From Windows with VirtualBox
NAT, forward ports **8008, 8010, 8011 and 8012**, or open the page inside the VM.

## Dashboard on GitHub Pages

Site: **https://hassan-software-dev.github.io/DCN-Task-2/** (the `docs/` folder of this repo).

- The bar under the title has a **Data: Live from VM / Recorded session** switch. The page
  remembers the last choice; a first visit tries Live and falls back to Recorded.
- **Live from VM:** with `sudo python3 sflow_dashboard.py` running, all data and the buttons go
  through `demo_control.py` on port 8012 (the "demo address" box, default
  `http://localhost:8012`). Works in the VM's browser, or on Windows after forwarding port
  8012 to the VM. If Chrome or Edge asks to allow access to the local network, click Allow.
- **Recorded session:** a looping recording with the buttons disabled, for anyone without
  the VM (e.g. the instructor). `docs/session.json` is a **simulated sample** until you replace it:
  ```bash
  # terminal 1:  sudo python3 sflow_dashboard.py --topo att
  # terminal 2 (while you run the attack + auto block on the page, ~4 min):
  python3 record_demo.py --seconds 240 --label "AT&T live demo: SYN flood, auto block"
  ```
- **Publish:** after changing the dashboard run `python3 make_site.py`, then
  ```bash
  git add docs record_demo.py make_site.py demo_control.py sflow_dashboard.py sflow-app README_detection.md
  git commit -m "Dashboard on GitHub Pages" && git push
  ```
  Once on GitHub: repo **Settings → Pages → Build and deployment → Source: Deploy from a branch
  → Branch: main, folder: /docs → Save**. The site appears after about a minute. Pages on a
  free account needs a public repo (GitHub Student / Pro allows private).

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

- **Don't run `pingall` (or other big tests) while the detectors are running.** A window
  that is not flagged is learned as normal traffic (Module 5), so a pingall burst widens
  the thresholds; seen in the VM on 3 Dec (δ fell from 0.58 to 0.15).
- **hping3 is slower in the VM than asked.** `-i u100` (10,000 pkt/s) delivered only about
  300-430 pkt/s per bot in the 3 Dec run (VM CPU / timer limits), yet it still raised
  users' ping RTT from 0.2 ms to 149 ms on average. A fixed rate limit (the old app's
  3000 pkt/s per source) never fires at that rate; the entropy method, which looks at
  the *share* of traffic per source against a learned threshold, does. The dashboard shows
  the measured rate, not the requested one.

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
