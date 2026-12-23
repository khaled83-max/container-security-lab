# Docker IDS evaluation — Schema 3.3

## Recommendation: shadow deployment only

Use **LOF / intrinsic_no_history / q99** with a strict threshold of **0.4249302748916354**. It flagged 25/3,000 benign test flows, 1/600 HTTP stress flows and 0/200 mixed background flows. Attack recall: nmap_fast_1_100 100.0%, nmap_slow_1_100 100.0%, nmap_with_benign_bg 100.0%. Log alerts for review; do not automatically block traffic.

The preselected full-feature LOF q99 flagged 361/600 stress flows. This workload shift made the original choice unsuitable. The alternative was selected after comparing holdout results. No holdout was fitted or used to set a quantile, but these results are exploratory for model selection. Confirm the frozen bundle on independently collected sessions before promotion.

### Interpretation and limits

At q99 the history-free Isolation Forest missed every attack flow. The compact forest retained much better fast than slow recall. LOF without history was more stable on these three scenarios. The full and compact LOF stress results suggest sensitivity to repeated-service history in HTTP-only sessions. The frozen UNSW forest raised alarms on most benign traffic; the logistic model flagged DNS and missed the attacks.

The model flagged 9 of 376 legitimate TCP refusals (2.39%). Both benign refusals and most attack probes have one packet each way and end in RST. In this lab the packet lengths and TCP windows sharply separate the two populations. Perfect ranking here may reflect client implementation fingerprints. A single refusal cannot establish intent. Confirm across client stacks and independent workloads. Correlate alerts with repeated behavior before escalating.

The three scenarios share a lab and source. Their flows are correlated; three captures give limited evidence about future attacks. First-row detection can still arrive late. Median attacker export delay in seconds: nmap_fast_1_100: 31.85, nmap_slow_1_100: 30.35, nmap_with_benign_bg: 24.21.

Reproduce from the repository root with `.venv/bin/python -B -m ml.docker_ids.phase3`. Score with `.venv/bin/python -B ml/unsw_nb15/predict.py --model ml/docker_ids/models/docker_lof.joblib --use-model-threshold --input CAPTURE.csv`. Without the flag the default remains zero.

## Data and split audit

The mixed capture passed the gate. All captures have zero kernel/queue drops, decode errors, orphan responses, incomplete TCP flows and missing model inputs. Accepted packet counts reconcile with the exported rows.

- background (172.18.0.8): 2026-12-23 20:01:25.600879+00:00 to 2026-12-23 20:01:44.168367+00:00
- nmap_with_benign_bg (172.18.0.3): 2026-12-23 20:01:27.641470+00:00 to 2026-12-23 20:01:27.644255+00:00

Strict containment: 100%, 0.002785 s.

- background: 200 flows
- nmap_with_benign_bg: 100 flows
- nmap_fast_1_100: 100 flows
- nmap_slow_1_100: 100 flows
- train: 8,989 flows
- validation: 3,000 flows
- test: 3,000 flows
- stress: 600 flows

The 30 main sessions contribute 18 train, 6 validation and 6 test sessions. Three HTTP stress sessions are held out regardless of their original split. Session IDs are unique and disjoint; see `session_audit.json`. Only the 8,989 training flows fit the encoders, scalers and novelty detectors. No imputation was needed.

### UDP aggregation exception

23 main sessions passed directly. Seven training sessions were admitted because their 11 missing flow records match 11 UDP rows with two source packets, consistent with tuple reuse. This is an accounting exception, not packet-level proof of reuse. Original statuses remain unchanged. Shortfall by session:

- `benign_09e4b9dc44ca40b2ba3ce99f0a7c0fc0`: 1
- `benign_2139550ccf2b40c0aeff6263b9dc4728`: 1
- `benign_3bd4635e0d08422eac6ea310f06a62aa`: 1
- `benign_549bab18e3b54b8997b94fbf41cd7bd8`: 1
- `benign_9c97c0a82ff14cba818c399d4868c78c`: 3
- `benign_b762a2025b4546febd2069a42b9f1e6e`: 3
- `benign_e8123906511146dba3b6049722058edf`: 1

## Feature ablation and scoring

- **full_42** (42): `dur`, `proto`, `service`, `state`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `rate`, `sttl`, `dttl`, `sload`, `dload`, `sloss`, `dloss`, `sinpkt`, `dinpkt`, `sjit`, `djit`, `swin`, `stcpb`, `dtcpb`, `dwin`, `tcprtt`, `synack`, `ackdat`, `smean`, `dmean`, `trans_depth`, `response_body_len`, `ct_srv_src`, `ct_state_ttl`, `ct_dst_ltm`, `ct_src_dport_ltm`, `ct_dst_sport_ltm`, `ct_dst_src_ltm`, `is_ftp_login`, `ct_ftp_cmd`, `ct_flw_http_mthd`, `ct_src_ltm`, `ct_srv_dst`, `is_sm_ips_ports`
- **docker_compact** (33): `dur`, `proto`, `service`, `state`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `rate`, `dttl`, `sload`, `dload`, `dloss`, `sinpkt`, `dinpkt`, `sjit`, `djit`, `swin`, `stcpb`, `dtcpb`, `dwin`, `tcprtt`, `synack`, `ackdat`, `smean`, `dmean`, `trans_depth`, `response_body_len`, `ct_srv_src`, `ct_dst_ltm`, `ct_dst_sport_ltm`, `ct_flw_http_mthd`, `ct_src_ltm`
- **intrinsic_no_history** (35): `dur`, `proto`, `service`, `state`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `rate`, `sttl`, `dttl`, `sload`, `dload`, `sloss`, `dloss`, `sinpkt`, `dinpkt`, `sjit`, `djit`, `swin`, `stcpb`, `dtcpb`, `dwin`, `tcprtt`, `synack`, `ackdat`, `smean`, `dmean`, `trans_depth`, `response_body_len`, `ct_state_ttl`, `is_ftp_login`, `ct_ftp_cmd`, `ct_flw_http_mthd`, `is_sm_ips_ports`

Compact exclusions, determined on train only:

- `sttl`: constant (64)
- `sloss`: constant (0)
- `ct_state_ttl`: constant (0)
- `is_ftp_login`: constant (0)
- `ct_ftp_cmd`: constant (0)
- `is_sm_ips_ports`: constant (0)
- `ct_srv_dst`: identical to ct_srv_src
- `ct_src_dport_ltm`: identical to ct_srv_src
- `ct_dst_src_ltm`: identical to ct_dst_ltm

Intrinsic removes exactly the seven cross-flow counters from full. State/TTL, method and FTP command counts describe the current flow. Train-only equality can break under a different workload.

The two frozen UNSW references use their native zero margins. LR uses the class-1 decision margin; IF and novelty LOF use negative decision_function. Prediction is 1 iff score > threshold. Docker models use one-hot categories (unknowns ignored) and standardized numerics. IF: 300 trees, 1,024 samples, seed 42. LOF: 35 Euclidean neighbors, novelty mode. q98/q99 are linear validation quantiles targeting 2%/1% FPR; ties are normal. Thresholds in `metrics.csv` retain full precision.

## False positive rates (%)

Test denominators: tcp - RST: 376; tcp http FIN: 1500; udp dns CON: 749; udp dns INT: 375. BG is the benign portion of the mixed capture.

|Model / features / point|Threshold|Val|Test|HTTP FIN|DNS CON|DNS INT|TCP RST|Stress|BG|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|UNSW-IF / full_42 / zero|0|94.53|94.40|94.93|94.53|95.20|91.22|91.17|80.50|
|UNSW-LR / full_42 / zero|0|37.60|37.47|0.00|100.00|100.00|0.00|0.00|37.50|
|IF / full_42 / zero|0|19.33|19.53|20.80|15.62|23.47|18.35|10.00|40.50|
|IF / full_42 / q98|0.0929840101|2.00|2.23|2.33|0.93|3.47|3.19|0.17|8.00|
|IF / full_42 / q99|0.110943739|0.93|1.23|1.80|0.00|1.33|1.33|0.17|5.00|
|LOF / full_42 / zero|0|5.87|5.20|4.13|5.34|6.13|8.24|77.50|26.50|
|LOF / full_42 / q98|0.610019239|2.00|1.57|0.47|1.47|5.33|2.39|75.67|12.50|
|LOF / full_42 / q99|3.22136547|1.00|0.73|0.00|0.27|5.33|0.00|60.17|3.50|
|IF / docker_compact / zero|0|17.53|17.63|19.07|9.88|24.00|21.01|3.67|36.50|
|IF / docker_compact / q98|0.0875093582|2.00|2.30|2.27|0.40|4.80|3.72|0.17|6.50|
|IF / docker_compact / q99|0.107560701|1.00|1.03|1.00|0.00|2.93|1.33|0.00|3.50|
|LOF / docker_compact / zero|0|5.87|5.30|3.93|6.14|5.60|8.78|75.83|27.00|
|LOF / docker_compact / q98|0.594764765|2.00|1.77|0.60|1.74|5.33|2.93|71.67|21.00|
|LOF / docker_compact / q99|3.21821577|1.00|0.70|0.00|0.13|5.33|0.00|40.67|2.50|
|IF / intrinsic_no_history / zero|0|16.27|16.80|25.47|4.01|0.00|24.47|0.67|16.00|
|IF / intrinsic_no_history / q98|0.0837569803|2.00|1.97|3.20|0.27|0.00|2.39|0.00|2.00|
|IF / intrinsic_no_history / q99|0.10378992|1.00|0.80|1.33|0.27|0.00|0.53|0.00|0.50|
|LOF / intrinsic_no_history / zero|0|3.03|2.73|3.20|1.60|0.00|5.85|1.50|0.50|
|LOF / intrinsic_no_history / q98|0.126355172|2.00|1.73|1.67|1.34|0.00|4.52|1.00|0.50|
|LOF / intrinsic_no_history / q99|0.424930275|1.00|0.83|0.73|0.67|0.00|2.39|0.17|0.00|

## Held-out detection

Each scenario compares 100 attacker flows against the same 3,000 test negatives for ROC-AUC and PR-AUC (average precision, positive prevalence 3.23%). Ranking metrics do not depend on threshold. Recall columns are percentages. Cold start counts attacker rows in collector export order, preserving ties. First alert is the 1-based attacker row, not wall-clock latency. Mixed ground truth uses source `172.18.0.3`; background rows retain their history.

### nmap_fast_1_100

|Model / features / point|Recall|ROC-AUC|PR-AUC|First 10|First 20|First alert|
|---|---:|---:|---:|---:|---:|---:|
|UNSW-IF / full_42 / zero|82.0|0.51009|0.04268|0.0|10.0|19|
|UNSW-LR / full_42 / zero|0.0|0.62533|0.04242|0.0|0.0|none|
|IF / full_42 / zero|100.0|0.98924|0.57714|100.0|100.0|1|
|IF / full_42 / q98|98.0|0.98924|0.57714|100.0|100.0|1|
|IF / full_42 / q99|69.0|0.98924|0.57714|100.0|95.0|1|
|LOF / full_42 / zero|100.0|0.99333|0.64577|100.0|100.0|1|
|LOF / full_42 / q98|100.0|0.99333|0.64577|100.0|100.0|1|
|LOF / full_42 / q99|100.0|0.99333|0.64577|100.0|100.0|1|
|IF / docker_compact / zero|100.0|0.99527|0.77535|100.0|100.0|1|
|IF / docker_compact / q98|100.0|0.99527|0.77535|100.0|100.0|1|
|IF / docker_compact / q99|90.0|0.99527|0.77535|100.0|95.0|1|
|LOF / docker_compact / zero|100.0|0.99332|0.64557|100.0|100.0|1|
|LOF / docker_compact / q98|100.0|0.99332|0.64557|100.0|100.0|1|
|LOF / docker_compact / q99|99.0|0.99332|0.64557|90.0|95.0|2|
|IF / intrinsic_no_history / zero|94.0|0.96255|0.58880|80.0|85.0|1|
|IF / intrinsic_no_history / q98|85.0|0.96255|0.58880|20.0|55.0|8|
|IF / intrinsic_no_history / q99|0.0|0.96255|0.58880|0.0|0.0|none|
|LOF / intrinsic_no_history / zero|100.0|1.00000|1.00000|100.0|100.0|1|
|LOF / intrinsic_no_history / q98|100.0|1.00000|1.00000|100.0|100.0|1|
|LOF / intrinsic_no_history / q99|100.0|1.00000|1.00000|100.0|100.0|1|

### nmap_slow_1_100

|Model / features / point|Recall|ROC-AUC|PR-AUC|First 10|First 20|First alert|
|---|---:|---:|---:|---:|---:|---:|
|UNSW-IF / full_42 / zero|82.0|0.52434|0.04776|0.0|10.0|19|
|UNSW-LR / full_42 / zero|0.0|0.62533|0.04242|0.0|0.0|none|
|IF / full_42 / zero|100.0|0.97552|0.37391|100.0|100.0|1|
|IF / full_42 / q98|41.0|0.97552|0.37391|100.0|100.0|1|
|IF / full_42 / q99|12.0|0.97552|0.37391|100.0|60.0|1|
|LOF / full_42 / zero|100.0|0.99333|0.64577|100.0|100.0|1|
|LOF / full_42 / q98|100.0|0.99333|0.64577|100.0|100.0|1|
|LOF / full_42 / q99|100.0|0.99333|0.64577|100.0|100.0|1|
|IF / docker_compact / zero|100.0|0.97183|0.37434|100.0|100.0|1|
|IF / docker_compact / q98|51.0|0.97183|0.37434|100.0|100.0|1|
|IF / docker_compact / q99|13.0|0.97183|0.37434|100.0|65.0|1|
|LOF / docker_compact / zero|100.0|0.99333|0.64571|100.0|100.0|1|
|LOF / docker_compact / q98|100.0|0.99333|0.64571|100.0|100.0|1|
|LOF / docker_compact / q99|100.0|0.99333|0.64571|100.0|100.0|1|
|IF / intrinsic_no_history / zero|62.0|0.82220|0.08141|70.0|50.0|1|
|IF / intrinsic_no_history / q98|1.0|0.82220|0.08141|0.0|5.0|18|
|IF / intrinsic_no_history / q99|0.0|0.82220|0.08141|0.0|0.0|none|
|LOF / intrinsic_no_history / zero|100.0|1.00000|1.00000|100.0|100.0|1|
|LOF / intrinsic_no_history / q98|100.0|1.00000|1.00000|100.0|100.0|1|
|LOF / intrinsic_no_history / q99|100.0|1.00000|1.00000|100.0|100.0|1|

### nmap_with_benign_bg

|Model / features / point|Recall|ROC-AUC|PR-AUC|First 10|First 20|First alert|
|---|---:|---:|---:|---:|---:|---:|
|UNSW-IF / full_42 / zero|85.0|0.45930|0.03379|0.0|25.0|16|
|UNSW-LR / full_42 / zero|0.0|0.62533|0.04242|0.0|0.0|none|
|IF / full_42 / zero|100.0|0.99181|0.63797|100.0|100.0|1|
|IF / full_42 / q98|100.0|0.99181|0.63797|100.0|100.0|1|
|IF / full_42 / q99|91.0|0.99181|0.63797|90.0|95.0|2|
|LOF / full_42 / zero|100.0|0.99333|0.64577|100.0|100.0|1|
|LOF / full_42 / q98|100.0|0.99333|0.64577|100.0|100.0|1|
|LOF / full_42 / q99|100.0|0.99333|0.64577|100.0|100.0|1|
|IF / docker_compact / zero|100.0|0.99643|0.82659|100.0|100.0|1|
|IF / docker_compact / q98|100.0|0.99643|0.82659|100.0|100.0|1|
|IF / docker_compact / q99|96.0|0.99643|0.82659|90.0|95.0|2|
|LOF / docker_compact / zero|100.0|0.99333|0.64577|100.0|100.0|1|
|LOF / docker_compact / q98|100.0|0.99333|0.64577|100.0|100.0|1|
|LOF / docker_compact / q99|100.0|0.99333|0.64577|100.0|100.0|1|
|IF / intrinsic_no_history / zero|100.0|0.98723|0.75624|100.0|100.0|1|
|IF / intrinsic_no_history / q98|97.0|0.98723|0.75624|80.0|90.0|2|
|IF / intrinsic_no_history / q99|0.0|0.98723|0.75624|0.0|0.0|none|
|LOF / intrinsic_no_history / zero|100.0|1.00000|1.00000|100.0|100.0|1|
|LOF / intrinsic_no_history / q98|100.0|1.00000|1.00000|100.0|100.0|1|
|LOF / intrinsic_no_history / q99|100.0|1.00000|1.00000|100.0|100.0|1|

