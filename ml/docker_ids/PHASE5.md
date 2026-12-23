# Phase 5 operations

From the repository root, preview the three commands and validate the local
model and sidecar without opening sockets or creating a run directory:

```sh
.venv/bin/python -B scripts/run_shadow_ids.py --dry-run --run-id review
```

For an authorized passive session use a new ID. `--use-sudo-collector`
requires a valid non-interactive sudo authorization for the collector only.
The runner, scorer and correlator can remain unprivileged.

```sh
.venv/bin/python -B scripts/run_shadow_ids.py --use-sudo-collector --run-id session01
```

Defaults: bridge network `vulnlab_labnet`, scope `172.18.0.0/16`, output
`results/phase5/runs/<run-id>/`. `--run-dir` specifies an exact fresh or empty
directory. Use `--help` for timing parameters. Ctrl+C or SIGTERM to the runner
stops the collector. Once it exits `collector.done` signals the scorer to
drain through EOF. Once the scorer exits `scorer.done` signals the correlator
to drain and finalize. Inspect `flows.csv.manifest.json` for capture integrity
and the printed stage summaries for errors. A timeout means incomplete
processing is possible. Do not reuse a run directory.

`alerts.jsonl` retains all model alerts. `incidents.jsonl` contains openings
and at most one final summary per incident with further activity. Count only
openings. Event time uses the largest observed `flow_end`, not wall time.
Alerts outside the last 60 seconds at arrival count as late. Cooldown expires
when the stream advances or on shutdown. The next incident starts collecting
fresh evidence after cooldown. An opening references a source IP, not proof
of a persistent identity. Docker inspection is read-only, cached for 30 s
and best effort. Use `--disable-docker-enrichment` for historical data.

```sh
.venv/bin/python -B ml/docker_ids/incident_correlator.py --once \
  --disable-docker-enrichment --alerts-in results/phase4/mixed_alerts.jsonl \
  --incidents-out results/phase5/replay.jsonl
.venv/bin/python -B ml/docker_ids/backtest_incidents.py
```

## Boundary evaluation

Supply completed, independently labeled files under `results/phase5_captures/`.
Each CSV needs its `NAME.csv.manifest.json`. Map every CSV basename in
`captures.json`, using only the roles that apply:

```json
{
  "soak.csv": "benign_soak",
  "slow.csv": "attack_slow_connect",
  "udp.csv": "attack_udp_scan",
  "http.csv": "attack_http_enum",
  "mixed.csv": {"role": "mixed", "attacker_ip": "172.18.0.3"}
}
```

Pure attack roles label every flow as attack. Mixed labels use source IP,
with all other sources considered benign. Confirm ground truth independently.
HTTP status and path labels require external evidence.

```sh
.venv/bin/python -B ml/docker_ids/eval_phase5.py
.venv/bin/python -B ml/docker_ids/generate_master_summary.py
```

The evaluation writes `results/phase5/boundary_metrics.csv` and
`boundary_report.md` only after all gates pass. Existing boundary reports
are protected against overwrite. The master builder reads the default
location and rewrites only `RESULTS_SUMMARY.md`. No training or enforcement
is performed.
