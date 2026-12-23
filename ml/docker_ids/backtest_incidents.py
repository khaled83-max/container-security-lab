"""Offline, session-isolated incident replay of the frozen Phase 3 detector."""
import argparse
import io
import json
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ml.docker_ids.eval_phase4 import MODEL_PATH, RESULTS, read_capture
from ml.docker_ids.live_scorer import MODEL, load_model, scores
from ml.docker_ids.incident_correlator import IncidentCorrelator, main as correlate

PHASE5 = RESULTS / "phase5"
FROZEN = "7e941ce1ae201f0e6304e4deb04ddfec701f2470ef5587468979a4d5a9c9533f"


def bundle():
    model, digest, meta = load_model(MODEL)
    if (digest != FROZEN or meta["recommended_threshold"] != 0.4249302748916354
            or meta["thresholds"]["q99"] != meta["recommended_threshold"]
            or meta["thresholds"]["q98"] != 0.12635517221356862):
        raise ValueError("Expected the frozen Phase 3 bundle and calibration")
    return model, meta


def ground_truth(x, role, attacker_ip):
    if role == "mixed":
        mask = x.src_ip.eq(attacker_ip)
        if not mask.any() or mask.all():
            raise ValueError("Mixed capture requires both source classes")
        return mask
    return pd.Series(role.startswith("attack_"), index=x.index)


def verify_once(alerts, openings):
    """Check the actual offline JSONL consumer against the instrumented replay."""
    with tempfile.TemporaryDirectory() as tmp:
        source, output = Path(tmp) / "alerts.jsonl", Path(tmp) / "incidents.jsonl"
        source.write_text("".join(json.dumps(alert) + "\n" for alert in alerts))
        with redirect_stdout(io.StringIO()):
            correlate(["--once", "--disable-docker-enrichment", "--alerts-in", str(source),
                       "--incidents-out", str(output)])
        records = [json.loads(line) for line in output.read_text().splitlines()]
        def stable(record):
            return {k: v for k, v in record.items() if k != "incident_id"}
        if ([stable(r) for r in records if r["status"] == "opened"]
                != [stable(r) for r, _, _ in openings]):
            raise ValueError("JSONL replay differs from in-memory correlation")


def replay(x, attack, values, threshold, digest, check_cli=False):
    """Correlate in CSV order, retaining source-specific flow and alert indices."""
    opened = []
    alerts = []
    source_alerts, source_flows = {}, {}

    def emit(record):
        if record["status"] == "opened":
            src = record["src_ip"]
            opened.append((record, source_alerts[src], source_flows[src]))

    engine = IncidentCorrelator(emit)
    flags = values > threshold
    for row, score, flagged in zip(x.itertuples(), values, flags):
        src = row.src_ip
        source_flows[src] = source_flows.get(src, 0) + 1
        if flagged:
            source_alerts[src] = source_alerts.get(src, 0) + 1
            item = dict(src_ip=src, dst_ip=row.dst_ip, dsport=row.dst_port,
                        state=row.state, service=row.service, flow_end=row.flow_end,
                        anomaly_score=float(score), model_sha256=digest)
            engine.process(item)
            if check_cli:
                alerts.append(item)
    engine.finish()
    if check_cli:
        verify_once(alerts, opened)
    attackers = set(x.src_ip[attack])
    hits = [entry for entry in opened if entry[0]["src_ip"] in attackers]
    first = ((hits if attackers else opened) or [(dict(), None, None)])[0]
    detected = {r["src_ip"] for r, _, _ in hits}
    return dict(flows=len(x), raw_alerts=engine.alerts, attack_alerts=int(flags[attack].sum()),
                benign_alerts=int(flags[~attack].sum()), incidents=engine.opened,
                false_incidents=engine.opened-len(hits), attack_sources=len(attackers),
                detected_sources=len(detected), alerts_to_incident=first[1],
                flow_to_incident=first[2], time_to_incident_sec=first[0].get("time_to_incident_sec"),
                trigger_rule=first[0].get("trigger_rule"), peak_window=engine.peak,
                peak_ports=engine.peak_ports, late_alerts=engine.late)


def aggregate(name, parts):
    row = dict(dataset=name, sessions=len(parts))
    for field in ("flows", "raw_alerts", "attack_alerts", "benign_alerts", "incidents",
                  "false_incidents", "attack_sources", "detected_sources", "late_alerts"):
        row[field] = sum(item[field] for item in parts)
    for key in ("peak_window", "peak_ports"):
        row[key] = max(item[key] for item in parts)
    first = next((p for p in parts if p["incidents"]), {})
    for key in ("alerts_to_incident", "flow_to_incident", "time_to_incident_sec", "trigger_rule"):
        row[key] = first.get(key)
    row["incident_recall"] = (row["detected_sources"]/row["attack_sources"]
                              if row["attack_sources"] else None)
    row["reduction"] = 1-row["incidents"]/row["raw_alerts"] if row["raw_alerts"] else None
    return row


def pct(value):
    return "—" if pd.isna(value) else f"{value:.2%}"


def incident_table(frame):
    lines = ["|Dataset|Flows|Alerts (attack / benign)|Opened|False|Source recall|Alert #|Flow #|Seconds|Rule|Reduction|",
             "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|"]
    for r in frame.itertuples():
        trigger = ("—|—|—|—" if pd.isna(r.flow_to_incident) else
                   f"{int(r.alerts_to_incident)}|{int(r.flow_to_incident)}|"
                   f"{r.time_to_incident_sec:.6f}|{r.trigger_rule}")
        lines.append(f"|{r.dataset}|{r.flows}|{r.raw_alerts} ({r.attack_alerts} / {r.benign_alerts})|"
                     f"{r.incidents}|{r.false_incidents}|{pct(r.incident_recall)}|"
                     f"{trigger}|{pct(r.reduction)}|")
    return "\n".join(lines)


@threadpool_limits.wrap(limits=1)
def backtest(output):
    model, meta = bundle()
    features = list(joblib.load(MODEL_PATH).feature_names_in_)
    splits = json.loads((RESULTS / "phase3/session_audit.json").read_text())["splits"]
    ids = sum(splits.values(), [])
    if len(ids) != len(set(ids)) or splits["validation"] != meta["validation_session_ids"]:
        raise ValueError("Unexpected or overlapping validation sessions")

    def run(path, role="benign", ip="172.18.0.3"):
        x = read_capture(path, features)
        return replay(x, ground_truth(x, role, ip), scores(model, x),
                      meta["recommended_threshold"], meta["sha256"], check_cli=True)

    rows = []
    for split, sessions, flows in (("validation", 6, 3000), ("test", 6, 3000), ("stress", 3, 600)):
        folder = "phase3_http_stress_20261223T192049Z" if split == "stress" else "phase3_20261223T190636Z"
        base = RESULTS / "benign_sessions" / folder
        row = aggregate("P3 " + split, [run(base / (sid + ".csv")) for sid in splits[split]])
        if (row["sessions"], row["flows"]) != (sessions, flows):
            raise ValueError(f"Unexpected {split} size")
        if split == "validation" and row["incidents"]:
            raise ValueError("Validation incident gate failed")
        rows.append(row)
    base = RESULTS / "attack_sessions/phase3_attacks"
    for name in ("nmap_fast_1_100", "nmap_slow_1_100", "nmap_with_benign_bg"):
        role = "mixed" if name.endswith("_bg") else "attack_pure"
        rows.append(aggregate("P3 " + name, [run(base / (name + ".csv"), role)]))
    base = RESULTS / "phase4_captures"
    mapping = json.loads((base / "captures.json").read_text())
    if set(mapping) != {"client.csv", "connect.csv", "mixed.csv"}:
        raise ValueError("Unexpected Phase 4 capture inventory")
    for name, spec in mapping.items():
        rows.append(aggregate("P4 " + name, [run(base / name, spec["role"], spec.get("attacker_ip"))]))
    frame = pd.DataFrame(rows)
    val = rows[0]
    table = incident_table(frame)
    report = f"""# Historical incident replay

Frozen LOF q99, strict score > {meta['recommended_threshold']}. Each CSV starts a new
correlator with Docker disabled. Openings were cross-checked through the JSONL
CLI with `--once --disable-docker-enrichment`. Validation alone checked the defaults.
Across six validation sessions the largest 60-second cluster had {val['peak_window']}
alerts and the largest port set had {val['peak_ports']} ports. Four alerts on at least
four ports, or ten alerts regardless of port, produced zero validation incidents.
Cooldown is 60 seconds per source. Held-out results did not adjust these settings.

{table}

Only openings count. Reduction = 1 − openings / raw alerts. Source recall counts
distinct labeled attack sources with an opening. Alert # and flow # are one-based
within the triggering source, prioritizing the first attack incident in mixed data.
Seconds measure first alert flow end to promotion in event time, excluding export,
polling and scoring. A dash means no applicable denominator or no promotion.
Phase 3 mixed labels use 172.18.0.3; Phase 4 uses captures.json. Session reuse of an
IP does not carry history across captures. The same lab and small source count
limit generalization. All raw alerts remain available for investigation.
"""
    output.mkdir(parents=True, exist_ok=True)
    frame.to_csv(output / "incident_backtest.csv", index=False)
    (output / "incident_backtest.md").write_text(report)
    print(table)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=PHASE5)
    backtest(parser.parse_args().output_dir)
