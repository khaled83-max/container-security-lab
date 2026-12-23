# Historical incident replay

Frozen LOF q99, strict score > 0.4249302748916354. Each CSV starts a new
correlator with Docker disabled. Openings were cross-checked through the JSONL
CLI with `--once --disable-docker-enrichment`. Validation alone checked the defaults.
Across six validation sessions the largest 60-second cluster had 7
alerts and the largest port set had 3 ports. Four alerts on at least
four ports, or ten alerts regardless of port, produced zero validation incidents.
Cooldown is 60 seconds per source. Held-out results did not adjust these settings.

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

Only openings count. Reduction = 1 − openings / raw alerts. Source recall counts
distinct labeled attack sources with an opening. Alert # and flow # are one-based
within the triggering source, prioritizing the first attack incident in mixed data.
Seconds measure first alert flow end to promotion in event time, excluding export,
polling and scoring. A dash means no applicable denominator or no promotion.
Phase 3 mixed labels use 172.18.0.3; Phase 4 uses captures.json. Session reuse of an
IP does not carry history across captures. The same lab and small source count
limit generalization. All raw alerts remain available for investigation.
