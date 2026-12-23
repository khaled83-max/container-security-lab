# Docker network IDS | Results summary

## Executive decision

**Keep the detector in shadow mode.** Across the held-out historical sessions, 512 flow alerts produced 5 incident openings (99.02% reduction), including 0 false openings. The detector identified 5/5 labeled attack sources counted separately per capture. The sample is too small to justify automated enforcement.

On the unseen client, false positives were 0.83%. Connect recall was 93.00%; in mixed traffic recall was 91.00% with 1.00% background false positives.

## Architecture

```text
Docker bridge → AF_PACKET reader → bounded queue → flow worker → Schema 3.3 CSV
                                                               ↓
                            frozen LOF q99 scorer ←────────────┘
                                      ↓
                                alerts.jsonl
                                      ↓
read-only Docker inspect → incident correlator → incidents.jsonl → analyst
```

Independent processes communicate through append-only files. The collector does no scoring or container lookup. No stage blocks traffic.

## Phases 1–2 | Baseline and capture quality

- Benign FPR on the initial capture: 2/20 (10.00%).
- Attack alert rate on the initial capture: 694/717 (96.79%).
- Phase 2A recorded 812 kernel drops. Phase 2B accepted 48,127 packets with 0 kernel and 0 queue drops. These are different workloads.
- Phase 2 introduced handshake diagnostics, bounded flow state, bridge promiscuous membership and packet accounting. The early pilot is separate from model evaluation.

## Phase 3 | Frozen UNSW references and Docker candidates

Train: 8,989 benign flows. Validation: 3,000. Test: 3,000. HTTP stress: 600 held out. The seven documented training exceptions reconcile 11 UDP aggregations. Quantiles used validation only. The history-free LOF recommendation followed holdout comparison, making subsequent independent evaluation important.

|Detector|Features|Point|Test FPR|Stress FPR|Fast recall|Slow recall|Mixed recall|BG FPR|
|---|---|---|---:|---:|---:|---:|---:|---:|
|UNSW-IF|full_42|zero|94.40%|91.17%|82.00%|82.00%|85.00%|80.50%|
|UNSW-LR|full_42|zero|37.47%|0.00%|0.00%|0.00%|0.00%|37.50%|
|IF|full_42|zero|19.53%|10.00%|100.00%|100.00%|100.00%|40.50%|
|IF|full_42|q98|2.23%|0.17%|98.00%|41.00%|100.00%|8.00%|
|IF|full_42|q99|1.23%|0.17%|69.00%|12.00%|91.00%|5.00%|
|LOF|full_42|zero|5.20%|77.50%|100.00%|100.00%|100.00%|26.50%|
|LOF|full_42|q98|1.57%|75.67%|100.00%|100.00%|100.00%|12.50%|
|LOF|full_42|q99|0.73%|60.17%|100.00%|100.00%|100.00%|3.50%|
|IF|docker_compact|zero|17.63%|3.67%|100.00%|100.00%|100.00%|36.50%|
|IF|docker_compact|q98|2.30%|0.17%|100.00%|51.00%|100.00%|6.50%|
|IF|docker_compact|q99|1.03%|0.00%|90.00%|13.00%|96.00%|3.50%|
|LOF|docker_compact|zero|5.30%|75.83%|100.00%|100.00%|100.00%|27.00%|
|LOF|docker_compact|q98|1.77%|71.67%|100.00%|100.00%|100.00%|21.00%|
|LOF|docker_compact|q99|0.70%|40.67%|99.00%|100.00%|100.00%|2.50%|
|IF|intrinsic_no_history|zero|16.80%|0.67%|94.00%|62.00%|100.00%|16.00%|
|IF|intrinsic_no_history|q98|1.97%|0.00%|85.00%|1.00%|97.00%|2.00%|
|IF|intrinsic_no_history|q99|0.80%|0.00%|0.00%|0.00%|0.00%|0.50%|
|LOF|intrinsic_no_history|zero|2.73%|1.50%|100.00%|100.00%|100.00%|0.50%|
|LOF|intrinsic_no_history|q98|1.73%|1.00%|100.00%|100.00%|100.00%|0.50%|
|LOF|intrinsic_no_history|q99|0.83%|0.17%|100.00%|100.00%|100.00%|0.00%|

[Detailed ablation and ranking metrics](results/phase3/evaluation_report.md)

## Phase 4 | Unseen clients and detection latency

|Capture|Detector|Recall|FPR|First 10|First 20|RST p50 s|RST p95 s|
|---|---|---:|---:|---:|---:|---:|---:|
|client.csv|LOF q99|—|0.83%|—|—|2.12|2.21|
|client.csv|LOF q98|—|3.33%|—|—|2.12|2.21|
|client.csv|UNSW IF|—|85.00%|—|—|2.12|2.21|
|connect.csv|LOF q99|93.00%|—|100.00%|90.00%|2.32|2.33|
|connect.csv|LOF q98|94.00%|—|100.00%|90.00%|2.32|2.33|
|connect.csv|UNSW IF|76.00%|—|0.00%|0.00%|2.32|2.33|
|mixed.csv|LOF q99|91.00%|1.00%|100.00%|95.00%|2.87|2.87|
|mixed.csv|LOF q98|97.00%|1.00%|100.00%|100.00%|2.87|2.87|
|mixed.csv|UNSW IF|79.00%|69.00%|0.00%|0.00%|2.87|2.87|

Phase 3 attacker median export delays ranged from 24.21 to 31.85 seconds. Phase 4 RST medians ranged from 2.12 to 2.87 seconds. Mixed live alert latency from flow end was 3.18 s median and 3.19 s p95. Cohorts differ; this is descriptive.

[Unseen generalization and fingerprint analysis](results/phase4/generalization_report.md)

## Phase 5A | Incident correlation

Defaults: four anomalous ports with at least four alerts or ten alerts in 60 seconds, 60-second cooldown. Validation alone checked the defaults. Seconds below are flow-end event time from first correlated alert to opening, excluding collection and inference. Flow and alert indices count only the triggering source. Dashes mean not applicable.

|Dataset|Flows|Alerts (attack / benign)|Opened|False|Source recall|Alert #|Flow #|Seconds|Rule|Reduction|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|
|P3 validation|3000|30 (0 / 30)|0|0|—|—|—|—|—|100.00%|
|P3 test|3000|25 (0 / 25)|0|0|—|—|—|—|—|100.00%|
|P3 stress|600|1 (0 / 1)|0|0|—|—|—|—|—|100.00%|
|P3 nmap_fast_1_100|100|100 (100 / 0)|1|0|100.00%|4|4|0.000562|port_sweep|99.00%|
|P3 nmap_slow_1_100|100|100 (100 / 0)|1|0|100.00%|4|4|0.450687|port_sweep|99.00%|
|P3 nmap_with_benign_bg|300|100 (100 / 0)|1|0|100.00%|4|4|0.000073|port_sweep|99.00%|
|P4 client.csv|120|1 (0 / 1)|0|0|—|—|—|—|—|100.00%|
|P4 connect.csv|100|93 (93 / 0)|1|0|100.00%|4|4|0.001357|port_sweep|98.92%|
|P4 mixed.csv|200|92 (91 / 1)|1|0|100.00%|4|4|0.000757|port_sweep|98.91%|

## Phase 5B | Boundary evaluation

|Capture|Role|Detector|Recall|FPR|Alerts|Opened|False|Export p95 s|
|---|---|---|---:|---:|---:|---:|---:|---:|
|benign_soak.csv|benign_soak|LOF q99|—|1.82%|4|0|0|2.973|
|benign_soak.csv|benign_soak|LOF q98|—|3.18%|7|0|0|2.973|
|benign_soak.csv|benign_soak|UNSW IF|—|90.91%|200|1|1|2.973|
|http_enum.csv|attack_http_enum|LOF q99|0.00%|—|0|0|0|2.972|
|http_enum.csv|attack_http_enum|LOF q98|1.67%|—|1|0|0|2.972|
|http_enum.csv|attack_http_enum|UNSW IF|71.67%|—|43|1|0|2.972|
|slow_connect.csv|attack_slow_connect|LOF q99|8.00%|—|4|1|0|2.956|
|slow_connect.csv|attack_slow_connect|LOF q98|8.00%|—|4|1|0|2.956|
|slow_connect.csv|attack_slow_connect|UNSW IF|54.00%|—|27|1|0|2.956|
|udp_scan.csv|attack_udp_scan|LOF q99|100.00%|—|34|1|0|15.732|
|udp_scan.csv|attack_udp_scan|LOF q98|100.00%|—|34|1|0|15.732|
|udp_scan.csv|attack_udp_scan|UNSW IF|52.94%|—|18|1|0|15.732|

[Boundary and timing analysis](results/phase5/boundary_report.md)

## Phase 5C | Operations and limits

- Review openings alongside raw alerts. Isolated anomalies can remain unpromoted. A shared source IP can combine unrelated clients; a container IP can be reassigned.
- Traffic from one lab cannot establish production performance. TCP client fingerprints and workload mix can affect scores. Flow telemetry cannot confirm HTTP paths or status codes; use access logs or WAF telemetry.
- The runner shuts down capture first, drains the scorer, then finalizes incidents. Docker metadata is best effort and enrichment is disabled during historical replay.

## Real-Traffic Out-of-Distribution Field Test (Frozen v1)

[real_benign_20261223T220039Z](results/real_traffic/real_benign_20261223T220039Z/) · All traffic was benign. The single-client LOF model and its q99 threshold stayed frozen.

**Pipeline: PASSED.** `af_packet` received, accepted and exported 15,741 packets (15,741/15,741 reconciled). Zero kernel or queue drops, decode errors or incomplete TCP flows. Shutdown flushed 0 flows. Export delay p50/p95/p99: 2.50 / 3.00 / 3.02 s. Live alert latency min/median/p95/max: 2.09 / 2.82 / 3.29 / 4.43 s. Docker lookup succeeded.

**Model and correlator: three OOD gaps.**

**1. Client and workload shift.** False positives rose to 6.66% (63/946). Alert scores, min/median/max: 0.425 / 1.053 / 137.748.

|Population|Alerts / flows|FPR|Alert score range|
|---|---:|---:|---:|
|k6 keep-alive (:80, >1 s)|10/10|100.00%|102.91–137.75|
|k6 egress HTTPS (`34.49.170.206:443`, service `-`)|2/2|100.00%|39.03–42.40|
|BusyBox wget (`172.18.0.7:80`)|9/60|15.00%|0.43–2.36|
|k6 short (`172.18.0.8:80`, ≤1 s)|42/874|4.81%|0.46–3.73|

wget peaked at 9 alerts in 60 s. The common TCP teardown pattern shifted from curl/Python’s 7/5 source/destination packets (544/1,188 bytes) to 6/6 for wget and short k6 flows (487–488/1,249 bytes; means 81/208). The two HTTPS flows show unmodeled egress, with too few samples to estimate a stable rate.

**2. Single-port false incident.** Two synchronized waves of five k6 keep-alive closures alone triggered `burst` (`min_burst_alerts=10`) after 20.04 s. `port_sweep` required four distinct ports and never fired. Both records refer to incident `c459843064e74e0584414cd7bdbe9b0e`:

|Record|Alerts|Ports|Mean / max score|
|---|---:|---|---:|
|opened|10|80|119.91 / 137.75|
|closed|54|80, 443|24.57 / 137.75|

**3. Ephemeral IP reuse.** According to the run chronology, `real-k6-keepalive` exited with `--rm` and released `172.18.0.8` before lookup. Docker resolved its new owner, `real-k6-short`, misattributing the opening flows.

**Deferred v2 work:** diversify clients and keep-alive training examples, scope egress, gate bursts by port diversity or alert-to-flow ratio, and compare container `StartedAt` with `flow_end` before attribution. Frozen v1 remains in shadow mode; `alerts.jsonl` and `incidents.jsonl` are the handoff to Wazuh and Streamlit.

## Reproduction from the repository root

```bash
.venv/bin/python -B -m unittest discover -s tests -p 'test_phase*.py'
.venv/bin/python -B ml/docker_ids/backtest_incidents.py
.venv/bin/python -B scripts/run_shadow_ids.py --dry-run
# Only after independent captures and their manifest are available:
.venv/bin/python -B ml/docker_ids/eval_phase5.py
.venv/bin/python -B ml/docker_ids/generate_master_summary.py
```
