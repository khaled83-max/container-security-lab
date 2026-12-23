# Phase 4: passive capture, shadow alerts and independent evaluation

Run from the repository root. No model fit or threshold adjustment takes place.
The commands below read existing or growing files. Only the collector needs
capture privileges. Use a fresh file for each run.

## Capture timing

The live collector now defaults to `--cleanup-interval 1` and retains
`--tcp-close-grace 2`, `--flow-timeout 30`, `--udp-timeout 15` and
`--active-timeout 120`. A reset or FIN from both directions qualifies for
early expiry on the first sweep after the grace interval since the last
packet. Repeated FINs from one direction do not establish full closure.
The normal idle and active limits still apply. A typical quiet terminal
flow should reach the CSV in about 2–3 seconds plus scheduling, queue and
I/O delays. Explicitly setting a longer cleanup interval adds delay.

Previously grace was only checked for a new initiating SYN. Also, a pending
row could wait behind an unrelated open flow. The collector now releases
finalized rows through the closed flow's end time, sorted among ready rows.
An older open flow may finish later with an earlier end timestamp. Strict
global end-time sorting and immediate append-only release are incompatible
in that case. `history_order_bypasses` counts releases past open flows;
if nonzero, `history_policy` is `closed_priority_export_100`. The seven
history formulas still use the last 99 exports plus the current flow. The
frozen Docker model excludes these counters. The UNSW reference uses them,
so interpret comparisons with older captures accordingly.

`flows_reused` includes distinct initiating SYNs seen after closed-flow
export within the original TCP idle window. The cache holds at most
`--max-active-flows` recent closures. `flows_reused_after_export` is a
subset of `flows_reused`, not an additional export. To count rows by reason
use CSV `export_reason`; an already exported row retains its original reason.
For packet integrity compare `packets_accepted` to `packets_exported`.

## Shadow scoring

```bash
.venv/bin/python -B ml/docker_ids/live_scorer.py \
  --input results/phase4_captures/client.csv \
  --alerts-out results/phase4/alerts.jsonl --use-model-threshold
```

The default is verified metadata q99; `--threshold NUMBER` overrides it
without reading the sidecar. Load trusted local joblib files only. The
follower starts at byte zero, waits for creation and reads complete lines
only. It assumes one append-only collector file without rotation. Use
`--once` for an existing CSV. Ctrl+C stops after the current batch. Stop
the collector first and let the scorer catch up before interrupting it.
The output is create-only. Rows with invalid model inputs count as errors
and are skipped. A malformed header or record width terminates the run.

Scoring latency is the time to prepare and score a batch, attributed to
each row, sampled over at most 8,192 rows. Detection latency is wall time
from flow end through detection, including export and polling. In replay
it includes the age of the file. Counts use detection time in the preceding
60 seconds including the current alert. No alert takes enforcement action.
Scoring has its own process and no collector callback or shared packet
queue. Shared CPU and disk contention are still possible; check drop counters.

## Unseen evaluation

Place finished captures and each corresponding `NAME.csv.manifest.json`
in `results/phase4_captures/`. Add `captures.json`, for example:

```json
{
  "client.csv": {"role": "benign_unseen", "client": "non_python"},
  "connect.csv": {"role": "attack_pure", "scan": "connect"},
  "mixed.csv": {"role": "mixed", "attacker_ip": "172.18.0.3", "scan": "connect", "client": "non_python"}
}
```

Use only labels supported by independent provenance. Each file must be
mapped once. For mixed data, all other sources are treated as benign.
Do not include replays of Phase 3 captures as unseen evidence.

```bash
.venv/bin/python -B ml/docker_ids/eval_phase4.py \
  --captures-dir results/phase4_captures --output-dir results/phase4
```

All captures must pass the gates before the script writes
`generalization_report.md` and `generalization_metrics.csv`. Use a new
output directory for subsequent runs. The CSV uses fractions for rates,
seconds for delays, and empty cells for unavailable measures. Cold-start
counts use attacker rows in export order. Compare RST delay separately
from open TCP and UDP. Short runs can contain shutdown-flushed rows;
check `export_reason` before attributing latency changes to the grace period.
The diagnostic compares matched and unmatched header groups with Phase 3
references. Observational transfer across clients does not establish which
individual feature caused a decision.
