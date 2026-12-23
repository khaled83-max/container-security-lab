"""Regenerate the project summary from saved metrics. No traffic or model fitting."""
import json
import sys
from pathlib import Path

import pandas as pd

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ml.docker_ids.backtest_incidents import RESULTS, incident_table, pct


def field_test(results):
    run = results / "real_traffic/real_benign_20261223T220039Z"
    manifest = json.loads((run / "flows.csv.manifest.json").read_text())
    flows = pd.read_csv(run / "flows.csv")
    alerts = pd.read_json(run / "alerts.jsonl", lines=True, convert_dates=False).rename(
        columns={"sport": "src_port", "dsport": "dst_port"})
    opened, closed = map(json.loads, (run / "incidents.jsonl").read_text().splitlines())
    keys = ["src_ip", "dst_ip", "src_port", "dst_port", "proto", "flow_end"]
    x = flows.merge(alerts[keys + ["anomaly_score", "src_alerts_60s"]],
                    on=keys, how="outer", validate="one_to_one")
    http = x.dst_port.eq(80)
    groups = {
        "k6 keep-alive (:80, >1 s)": http & x.dur.gt(1),
        "k6 egress HTTPS (`34.49.170.206:443`, service `-`)":
            x.dst_ip.eq("34.49.170.206") & x.dst_port.eq(443) & x.service.eq("-"),
        "BusyBox wget (`172.18.0.7:80`)": http & x.src_ip.eq("172.18.0.7"),
        "k6 short (`172.18.0.8:80`, ≤1 s)": http & x.src_ip.eq("172.18.0.8") & x.dur.le(1),
    }
    if not (sum(groups.values()).eq(1).all() and len(x) == len(flows) == manifest["flows_exported"]
            and x.anomaly_score.count() == len(alerts)
            and manifest["packet_accounting_reconciled"]
            and manifest["packets_received"] == manifest["packets_accepted"]
            == manifest["packets_exported"] == (x.spkts + x.dpkts).sum()
            and all(manifest[k] == 0 for k in ("kernel_capture_drops", "queue_drops",
                                               "packet_decode_errors", "incomplete_tcp_flows"))
            and opened["incident_id"] == closed["incident_id"]
            and (opened["status"], closed["status"]) == ("opened", "closed")):
        raise ValueError("Frozen field test evidence failed reconciliation")
    latency = alerts.detection_latency_sec
    scores = alerts.anomaly_score
    packets = manifest["packets_exported"]
    delays = " / ".join(f"{manifest[f'export_delay_p{q}']:.2f}" for q in (50, 95, 99))
    lines = [
        "## Real-Traffic Out-of-Distribution Field Test (Frozen v1)", "",
        f"[{run.name}](results/real_traffic/{run.name}/) · All traffic was benign. "
        "The single-client LOF model and its q99 threshold stayed frozen.", "",
        f"**Pipeline: PASSED.** `{manifest['capture_engine']}` received, accepted and exported "
        f"{packets:,} packets ({packets:,}/{packets:,} reconciled). Zero kernel or queue drops, "
        f"decode errors or incomplete TCP flows. Shutdown flushed {manifest['flows_shutdown_flushed']} flows. "
        f"Export delay p50/p95/p99: {delays} s. Live alert latency min/median/p95/max: "
        f"{latency.min():.2f} / {latency.median():.2f} / {latency.quantile(.95):.2f} / "
        f"{latency.max():.2f} s. Docker lookup succeeded.", "",
        "**Model and correlator: three OOD gaps.**", "",
        f"**1. Client and workload shift.** False positives rose to {pct(len(alerts)/len(x))} "
        f"({len(alerts)}/{len(x)}). Alert scores, min/median/max: "
        f"{scores.min():.3f} / {scores.median():.3f} / {scores.max():.3f}.", "",
        "|Population|Alerts / flows|FPR|Alert score range|", "|---|---:|---:|---:|",
    ]
    for label, mask in groups.items():
        values = x.loc[mask, "anomaly_score"].dropna()
        lines.append(f"|{label}|{len(values)}/{mask.sum()}|{pct(len(values)/mask.sum())}|"
                     f"{values.min():.2f}–{values.max():.2f}|")
    wget_peak = int(x.loc[x.src_ip.eq("172.18.0.7"), "src_alerts_60s"].max())
    lines.extend([
        "", f"wget peaked at {wget_peak} alerts in 60 s. The common TCP teardown pattern shifted "
        "from curl/Python’s 7/5 source/destination packets (544/1,188 bytes) to 6/6 for wget "
        "and short k6 flows (487–488/1,249 bytes; means 81/208). The two HTTPS flows show "
        "unmodeled egress, with too few samples to estimate a stable rate.", "",
        f"**2. Single-port false incident.** Two synchronized waves of five k6 keep-alive closures "
        f"alone triggered `{opened['trigger_rule']}` (`min_burst_alerts=10`) after "
        f"{opened['time_to_incident_sec']:.2f} s. `port_sweep` required four distinct ports and "
        f"never fired. Both records refer to incident `{opened['incident_id']}`:", "",
        "|Record|Alerts|Ports|Mean / max score|", "|---|---:|---|---:|",
    ])
    for record in (opened, closed):
        ports = ", ".join(map(str, record["sample_dst_ports"]))
        lines.append(f"|{record['status']}|{record['alert_count']}|{ports}|"
                     f"{record['mean_anomaly_score']:.2f} / {record['max_anomaly_score']:.2f}|")
    lines.extend([
        "", "**3. Ephemeral IP reuse.** According to the run chronology, `real-k6-keepalive` "
        "exited with `--rm` and released `172.18.0.8` before lookup. Docker resolved its new "
        f"owner, `{opened['src_container']['container_name']}`, misattributing the opening flows.", "",
        "**Deferred v2 work:** diversify clients and keep-alive training examples, scope egress, "
        "gate bursts by port diversity or alert-to-flow ratio, and compare container `StartedAt` "
        "with `flow_end` before attribution. Frozen v1 remains in shadow mode; `alerts.jsonl` "
        "and `incidents.jsonl` are the handoff to Wazuh and Streamlit.", "",
    ])
    return lines


def build(results=RESULTS):
    p3 = pd.read_csv(results / "phase3/metrics.csv")
    p4 = pd.read_csv(results / "phase4/generalization_metrics.csv")
    p5 = pd.read_csv(results / "phase5/incident_backtest.csv")
    boundary = results / "phase5/boundary_metrics.csv"
    unsw = results / "unsw"
    held = p5[p5.dataset != "P3 validation"]
    n, opened = held.raw_alerts.sum(), held.incidents.sum()
    q99 = p4[p4.model == "LOF q99"].set_index("capture")
    lines = ["# Docker network IDS | Results summary", "",
             "## Executive decision", "",
             f"**Keep the detector in shadow mode.** Across the held-out historical sessions, "
             f"{n} flow alerts produced {opened} incident openings ({pct(1-opened/n)} reduction), "
             f"including {held.false_incidents.sum()} false openings. The detector identified "
             f"{held.detected_sources.sum()}/{held.attack_sources.sum()} labeled attack sources "
             "counted separately per capture. The sample is too small to justify automated enforcement.", "",
             f"On the unseen client, false positives were {pct(q99.loc['client.csv','fpr'])}. "
             f"Connect recall was {pct(q99.loc['connect.csv','recall'])}; in mixed traffic "
             f"recall was {pct(q99.loc['mixed.csv','recall'])} with "
             f"{pct(q99.loc['mixed.csv','fpr'])} background false positives.", "",
             "## Architecture", "", "```text",
             "Docker bridge → AF_PACKET reader → bounded queue → flow worker → Schema 3.3 CSV",
             "                                                               ↓",
             "                            frozen LOF q99 scorer ←────────────┘",
             "                                      ↓",
             "                                alerts.jsonl",
             "                                      ↓",
             "read-only Docker inspect → incident correlator → incidents.jsonl → analyst",
             "```", "", "Independent processes communicate through append-only files. The "
             "collector does no scoring or container lookup. No stage blocks traffic.", "",
             "## Phases 1–2 | Baseline and capture quality", ""]
    for prefix, label in [("baseline", "Benign FPR"), ("nmap", "Attack alert rate")]:
        data = pd.read_csv(next(unsw.glob(f"phase1_{prefix}_*_predictions.csv")))
        lines.append(f"- {label} on the initial capture: {data.prediction.sum()}/{len(data)} "
                     f"({pct(data.prediction.mean())}).")
    old = json.loads(next(unsw.glob("phase2a_nmap_real*.manifest.json")).read_text())
    burst = json.loads(next(unsw.glob("phase2b_burst*.manifest.json")).read_text())
    lines.extend([f"- Phase 2A recorded {old['kernel_capture_drops']} kernel drops. Phase 2B "
                  f"accepted {burst['packets_accepted']:,} packets with {burst['kernel_capture_drops']} "
                  f"kernel and {burst['queue_drops']} queue drops. These are different workloads.",
                  "- Phase 2 introduced handshake diagnostics, bounded flow state, bridge promiscuous "
                  "membership and packet accounting. The early pilot is separate from model evaluation.",
                  "", "## Phase 3 | Frozen UNSW references and Docker candidates", "",
                  "Train: 8,989 benign flows. Validation: 3,000. Test: 3,000. HTTP stress: 600 held out. "
                  "The seven documented training exceptions reconcile 11 UDP aggregations. "
                  "Quantiles used validation only. The history-free LOF recommendation followed "
                  "holdout comparison, making subsequent independent evaluation important.", "",
                  "|Detector|Features|Point|Test FPR|Stress FPR|Fast recall|Slow recall|Mixed recall|BG FPR|",
                  "|---|---|---|---:|---:|---:|---:|---:|---:|"])
    for (name, features, point), group in p3.groupby(["model", "features", "point"], sort=False):
        r = group.iloc[0]
        recalls = group.set_index("scenario").recall
        fields = [r.test_fpr, r.stress_fpr, recalls["nmap_fast_1_100"],
                  recalls["nmap_slow_1_100"], recalls["nmap_with_benign_bg"], r.background_fpr]
        lines.append(f"|{name}|{features}|{point}|" + "|".join(map(pct, fields)) + "|")
    lines.extend(["", "[Detailed ablation and ranking metrics](results/phase3/evaluation_report.md)",
                  "", "## Phase 4 | Unseen clients and detection latency", "",
                  "|Capture|Detector|Recall|FPR|First 10|First 20|RST p50 s|RST p95 s|",
                  "|---|---|---:|---:|---:|---:|---:|---:|"])
    for r in p4.itertuples():
        lines.append(f"|{r.capture}|{r.model}|{pct(r.recall)}|{pct(r.fpr)}|{pct(r.first10)}|"
                     f"{pct(r.first20)}|{r.rst_export_delay_median:.2f}|{r.rst_export_delay_p95:.2f}|")
    prior = []
    for path in (results / "attack_sessions/phase3_attacks").glob("*.csv"):
        data = pd.read_csv(path)
        prior.append(data.loc[data.src_ip.eq("172.18.0.3"), "export_delay"].median())
    latency = pd.read_json(results / "phase4/mixed_alerts.jsonl", lines=True).detection_latency_sec
    lines.extend(["", f"Phase 3 attacker median export delays ranged from {min(prior):.2f} to "
                  f"{max(prior):.2f} seconds. Phase 4 RST medians ranged from "
                  f"{q99.rst_export_delay_median.min():.2f} to {q99.rst_export_delay_median.max():.2f} "
                  f"seconds. Mixed live alert latency from flow end was {latency.median():.2f} s "
                  f"median and {latency.quantile(.95):.2f} s p95. Cohorts differ; this is descriptive.",
                  "", "[Unseen generalization and fingerprint analysis](results/phase4/generalization_report.md)",
                  "", "## Phase 5A | Incident correlation", "",
                  "Defaults: four anomalous ports with at least four alerts or ten alerts in 60 seconds, "
                  "60-second cooldown. Validation alone checked the defaults. Seconds below are flow-end "
                  "event time from first correlated alert to opening, excluding collection and inference. "
                  "Flow and alert indices count only the triggering source. Dashes mean not applicable.", "",
                  incident_table(p5), "", "## Phase 5B | Boundary evaluation", ""])
    if boundary.exists():
        lines.extend(["|Capture|Role|Detector|Recall|FPR|Alerts|Opened|False|Export p95 s|",
                      "|---|---|---|---:|---:|---:|---:|---:|---:|"])
        for r in pd.read_csv(boundary).itertuples():
            lines.append(f"|{r.dataset}|{r.role}|{r.model}|{pct(r.recall)}|{pct(r.fpr)}|"
                         f"{r.raw_alerts}|{r.incidents}|{r.false_incidents}|{r.export_delay_p95:.3f}|")
        lines.extend(["", "[Boundary and timing analysis](results/phase5/boundary_report.md)"])
    else:
        lines.append("**Pending live captures**")
    lines.extend(["", "## Phase 5C | Operations and limits", "",
                  "- Review openings alongside raw alerts. Isolated anomalies can remain unpromoted. "
                  "A shared source IP can combine unrelated clients; a container IP can be reassigned.",
                  "- Traffic from one lab cannot establish production performance. TCP client fingerprints "
                  "and workload mix can affect scores. Flow telemetry cannot confirm HTTP paths or status "
                  "codes; use access logs or WAF telemetry.",
                  "- The runner shuts down capture first, drains the scorer, then finalizes incidents. "
                  "Docker metadata is best effort and enrichment is disabled during historical replay.",
                  "", *field_test(results), "## Reproduction from the repository root", "", "```bash",
                  ".venv/bin/python -B -m unittest discover -s tests -p 'test_phase*.py'",
                  ".venv/bin/python -B ml/docker_ids/backtest_incidents.py",
                  ".venv/bin/python -B scripts/run_shadow_ids.py --dry-run",
                  "# Only after independent captures and their manifest are available:",
                  ".venv/bin/python -B ml/docker_ids/eval_phase5.py",
                  ".venv/bin/python -B ml/docker_ids/generate_master_summary.py", "```"])
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    path = RESULTS.parent / "RESULTS_SUMMARY.md"
    path.write_text(build())
    print(path)
