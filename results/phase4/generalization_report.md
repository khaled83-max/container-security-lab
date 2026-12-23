# Phase 4 unseen capture evaluation

LOF SHA-256: `7e941ce1ae201f0e6304e4deb04ddfec701f2470ef5587468979a4d5a9c9533f`. q99=0.4249302748916354, q98=0.12635517221356862. Higher scores are anomalous; strict >. No fitting.

All listed captures passed Schema 3.3, drop, decode, TCP completeness, packet reconciliation and 42-input completeness gates. Export delay is measured in seconds.

|CSV|Role|Flows|RSTs|Median|p95|RST median|RST p95|
|---|---|---:|---:|---:|---:|---:|---:|
|client.csv|benign_unseen|120|20|2.45015|2.94443|2.12262|2.20965|
|connect.csv|attack_pure|100|100|2.32179|2.32759|2.32179|2.32759|
|mixed.csv|mixed|200|120|2.86680|2.93774|2.86811|2.87365|

|CSV|Model|Attacks|Benign|Recall|FPR|First 10|First 20|First alert|
|---|---|---:|---:|---:|---:|---:|---:|---:|
|client.csv|LOF q99|0|120|—|0.83%|—|—|—|
|client.csv|LOF q98|0|120|—|3.33%|—|—|—|
|client.csv|UNSW IF|0|120|—|85.00%|—|—|—|
|connect.csv|LOF q99|100|0|93.00%|—|100.00%|90.00%|1|
|connect.csv|LOF q98|100|0|94.00%|—|100.00%|90.00%|1|
|connect.csv|UNSW IF|100|0|76.00%|—|0.00%|0.00%|25|
|mixed.csv|LOF q99|100|100|91.00%|1.00%|100.00%|95.00%|1|
|mixed.csv|LOF q98|100|100|97.00%|1.00%|100.00%|100.00%|1|
|mixed.csv|UNSW IF|100|100|79.00%|69.00%|0.00%|0.00%|22|

## Header-Fingerprint Diagnostic

Exact match uses all six byte, mean and window values from any Phase 3 raw-SYN row. Rates below use frozen LOF q99. Attack rate = recall; benign rate = FPR. Labels come from capture provenance. Δ compares RST-only rates with the corresponding Phase 3 class in percentage points. The distributions below include all TCP states so completed connections remain visible.

|Cohort|TCP rows|Raw match|Alert rate|Matched rate|Unmatched rate|RSTs|RST rate|Δ RST pp|
|---|---:|---:|---:|---:|---:|---:|---:|---:|
|Phase 3 benign TCP RST|376|0.00%|2.39%|—|2.39%|376|2.39%|+0.00|
|Phase 3 nmap_fast_1_100 raw SYN|100|100.00%|100.00%|100.00%|—|100|100.00%|+0.00|
|client.csv benign (non_python)|120|0.00%|0.83%|—|0.83%|20|0.00%|-2.39|
|connect.csv attack (connect)|100|0.00%|93.00%|—|93.00%|100|93.00%|-7.00|
|mixed.csv attack (connect)|100|0.00%|91.00%|—|91.00%|100|91.00%|-9.00|
|mixed.csv benign (non_python)|100|0.00%|1.00%|—|1.00%|20|0.00%|-2.39|

A fall in recall on unmatched connect traffic is evidence of limited transfer. Elevated non-Python FPR indicates benign client shift. These are observational comparisons: exact matches cannot establish causal feature reliance. Missing cohorts or empty strata (—) give no evidence.

|Cohort|Feature|p05|Median|p95|
|---|---|---:|---:|---:|
|Phase 3 benign TCP RST|sbytes|74|74|74|
|Phase 3 benign TCP RST|dbytes|54|54|54|
|Phase 3 benign TCP RST|smean|74|74|74|
|Phase 3 benign TCP RST|dmean|54|54|54|
|Phase 3 benign TCP RST|swin|64240|64240|64240|
|Phase 3 benign TCP RST|dwin|0|0|0|
|Phase 3 benign TCP RST|dur|1.895428e-05|4.49419e-05|0.0001367331|
|Phase 3 benign TCP RST|tcprtt|0|0|0|
|Phase 3 benign TCP RST|synack|0|0|0|
|Phase 3 benign TCP RST|ackdat|0|0|0|
|Phase 3 nmap_fast_1_100 raw SYN|sbytes|58|58|58|
|Phase 3 nmap_fast_1_100 raw SYN|dbytes|54|54|54|
|Phase 3 nmap_fast_1_100 raw SYN|smean|58|58|58|
|Phase 3 nmap_fast_1_100 raw SYN|dmean|54|54|54|
|Phase 3 nmap_fast_1_100 raw SYN|swin|1024|1024|1024|
|Phase 3 nmap_fast_1_100 raw SYN|dwin|0|0|0|
|Phase 3 nmap_fast_1_100 raw SYN|dur|5.245209e-06|6.079674e-06|2.919436e-05|
|Phase 3 nmap_fast_1_100 raw SYN|tcprtt|0|0|0|
|Phase 3 nmap_fast_1_100 raw SYN|synack|0|0|0|
|Phase 3 nmap_fast_1_100 raw SYN|ackdat|0|0|0|
|client.csv benign (non_python)|sbytes|74|544|544|
|client.csv benign (non_python)|dbytes|54|1188|1188|
|client.csv benign (non_python)|smean|74|78|78|
|client.csv benign (non_python)|dmean|54|238|238|
|client.csv benign (non_python)|swin|64240|64240|64240|
|client.csv benign (non_python)|dwin|0|65160|65160|
|client.csv benign (non_python)|dur|2.808571e-05|0.001939416|0.005418277|
|client.csv benign (non_python)|tcprtt|0|4.684925e-05|0.0001439095|
|client.csv benign (non_python)|synack|0|3.099442e-05|8.68082e-05|
|client.csv benign (non_python)|ackdat|0|1.573563e-05|3.665686e-05|
|connect.csv attack (connect)|sbytes|74|74|74|
|connect.csv attack (connect)|dbytes|54|54|54|
|connect.csv attack (connect)|smean|74|74|74|
|connect.csv attack (connect)|dmean|54|54|54|
|connect.csv attack (connect)|swin|64240|64240|64240|
|connect.csv attack (connect)|dwin|0|0|0|
|connect.csv attack (connect)|dur|4.768372e-06|6.198883e-06|3.334284e-05|
|connect.csv attack (connect)|tcprtt|0|0|0|
|connect.csv attack (connect)|synack|0|0|0|
|connect.csv attack (connect)|ackdat|0|0|0|
|mixed.csv attack (connect)|sbytes|74|74|74|
|mixed.csv attack (connect)|dbytes|54|54|54|
|mixed.csv attack (connect)|smean|74|74|74|
|mixed.csv attack (connect)|dmean|54|54|54|
|mixed.csv attack (connect)|swin|64240|64240|64240|
|mixed.csv attack (connect)|dwin|0|0|0|
|mixed.csv attack (connect)|dur|5.245209e-06|5.960464e-06|1.767874e-05|
|mixed.csv attack (connect)|tcprtt|0|0|0|
|mixed.csv attack (connect)|synack|0|0|0|
|mixed.csv attack (connect)|ackdat|0|0|0|
|mixed.csv benign (non_python)|sbytes|74|544|544|
|mixed.csv benign (non_python)|dbytes|54|1188|1188|
|mixed.csv benign (non_python)|smean|74|78|78|
|mixed.csv benign (non_python)|dmean|54|238|238|
|mixed.csv benign (non_python)|swin|64240|64240|64240|
|mixed.csv benign (non_python)|dwin|0|65160|65160|
|mixed.csv benign (non_python)|dur|3.02434e-05|0.001348972|0.006409073|
|mixed.csv benign (non_python)|tcprtt|0|4.708767e-05|0.0001190662|
|mixed.csv benign (non_python)|synack|0|3.111362e-05|8.296967e-05|
|mixed.csv benign (non_python)|ackdat|0|1.525879e-05|3.015995e-05|
