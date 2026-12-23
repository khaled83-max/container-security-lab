# Phase 5B boundary evaluation

All inputs passed Phase 4 gates. Zero kernel and queue drops. Frozen models, strict score > threshold. Attack and benign assignments use manifest provenance.

|Capture|Role|Model|Flows|Alerts|Recall|FPR|Open|False|Delay p50 s|p95 s|
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
|benign_soak.csv|benign_soak|LOF q99|220|4|—|1.82%|0|0|2.4500|2.9731|
|benign_soak.csv|benign_soak|LOF q98|220|7|—|3.18%|0|0|2.4500|2.9731|
|benign_soak.csv|benign_soak|UNSW IF|220|200|—|90.91%|1|1|2.4500|2.9731|
|http_enum.csv|attack_http_enum|LOF q99|60|0|0.00%|—|0|0|2.2733|2.9718|
|http_enum.csv|attack_http_enum|LOF q98|60|1|1.67%|—|0|0|2.2733|2.9718|
|http_enum.csv|attack_http_enum|UNSW IF|60|43|71.67%|—|1|0|2.2733|2.9718|
|slow_connect.csv|attack_slow_connect|LOF q99|50|4|8.00%|—|1|0|2.5103|2.9563|
|slow_connect.csv|attack_slow_connect|LOF q98|50|4|8.00%|—|1|0|2.5103|2.9563|
|slow_connect.csv|attack_slow_connect|UNSW IF|50|27|54.00%|—|1|0|2.5103|2.9563|
|udp_scan.csv|attack_udp_scan|LOF q99|34|34|100.00%|—|1|0|15.7288|15.7317|
|udp_scan.csv|attack_udp_scan|LOF q98|34|34|100.00%|—|1|0|15.7288|15.7317|
|udp_scan.csv|attack_udp_scan|UNSW IF|34|18|52.94%|—|1|0|15.7288|15.7317|

## Incident promotion (LOF q99)

|Dataset|Flows|Alerts (attack / benign)|Opened|False|Source recall|Alert #|Flow #|Seconds|Rule|Reduction|
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|
|benign_soak.csv|220|4 (0 / 4)|0|0|—|—|—|—|—|100.00%|
|http_enum.csv|60|0 (0 / 0)|0|0|0.00%|—|—|—|—|—|
|slow_connect.csv|50|4 (4 / 0)|1|0|100.00%|4|33|4.821602|port_sweep|75.00%|
|udp_scan.csv|34|34 (34 / 0)|1|0|100.00%|4|4|0.005443|port_sweep|97.06%|

Time is measured from the first correlated alert's flow end. The CSV also contains separate q98 and UNSW replay results. Closed summaries do not count as openings.

## Boundary & Timing Analysis

TCP resets only. Duration is seconds; rate is the collector's within-flow rate. Compare distributions and reset recall before attributing any difference to timing. Inter-connection spacing is different from within-flow duration. Missing groups provide no evidence.

|Cohort|RSTs|dur p05|p50|p95|rate p05|p50|p95|
|---|---:|---:|---:|---:|---:|---:|---:|
|Phase 3 benign test|376|1.895428e-05|4.49419e-05|0.0001367331|7314.328|22251.11|52764.88|
|Phase 4 connect|100|4.768372e-06|6.198883e-06|3.334284e-05|30010.43|161319.4|209715.2|
|slow_connect.csv attack|50|2.251863e-05|4.780293e-05|0.0001249194|8093.698|20929.76|44408.9|

Frozen q99 alert rates by cohort, with median feature values. INT indicates one-way UDP and CON bidirectional UDP. UDP-only files need no TCP observations.

- P3 benign: LOF q99 flagged 9/376 TCP resets (2.39%).
- P4 connect: LOF q99 flagged 93/100 TCP resets (93.00%).
- slow_connect.csv: q99 attack RST recall 8.00%; vs P4 connect: Δ median duration +41.60 µs, Δ median rate -140389.62/s; vs P3 benign: Δ median duration +2.86 µs, Δ median rate -1321.34/s.

|File|Label|Group|Flows|Alert rate|spkts|dpkts|sbytes|dbytes|Depth|Body bytes|
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
|benign_soak.csv|benign|HTTP|200|2.00%|7|5|544|1188|1|612|
|benign_soak.csv|benign|TCP RST|20|0.00%|1|1|74|54|0|0|
|http_enum.csv|attack|HTTP|60|0.00%|6|4|498|596|1|169|
|slow_connect.csv|attack|TCP RST|50|8.00%|1|1|74|54|0|0|
|udp_scan.csv|attack|UDP INT|34|100.00%|1|0|136|0|0|0|

HTTP path and status codes are absent from the model. Even for known 404 workloads, alerts demonstrate flow anomalies only. Verify path enumeration and 404 counts with access logs or a WAF. A high flow score alone cannot establish intent.

### Benign soak stability

- benign_soak.csv: 1.82% FPR, 0 false incidents (zero observed), zero drops; export p50/p95 2.450/2.973 s.
