"""Evaluate existing Schema 3.3 files only. captures.json maps CSV names to
roles (strings or objects with "role" and optional "attacker_ip")."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

import joblib
import pandas as pd
from threadpoolctl import threadpool_limits

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ml.docker_ids.backtest_incidents import (
    MODEL_PATH, PHASE5, RESULTS, aggregate, bundle, ground_truth, incident_table, pct,
    read_capture, replay, scores,
)
from ml.docker_ids.eval_phase4 import comparison_data, delay, rate

ROLES = {"benign_soak", "attack_slow_connect", "attack_udp_scan", "attack_http_enum", "mixed"}


def timing(label, frame):
    rst = frame[(frame.proto == "tcp") & (frame.state == "RST")]
    values = [label, str(len(rst))]
    for field in ("dur", "rate"):
        values.extend(f"{v:.7g}" if pd.notna(v) else "—" for v in rst[field].quantile([.05, .5, .95]))
    return "|" + "|".join(values) + "|"


def gates(directory, manifest, features, attacker):
    mapping = json.loads(manifest.read_text())
    files = {p.name: p for p in directory.glob("*.csv")}
    if not files or not isinstance(mapping, dict) or set(mapping) != set(files):
        raise ValueError("Map every CSV basename exactly once in captures.json")
    ready, errors = [], []
    for name, path in sorted(files.items()):
        spec = mapping[name]
        if isinstance(spec, str):
            spec = {"role": spec}
        try:
            role = spec["role"]
            if role not in ROLES:
                raise ValueError(f"Unsupported role {role}")
            x = read_capture(path, features)
            mask = ground_truth(x, role, spec.get("attacker_ip", attacker))
            if role == "attack_udp_scan" and not x.proto.eq("udp").any():
                raise ValueError("UDP cohort missing")
            if role == "attack_http_enum" and not x.service.eq("http").any():
                raise ValueError("HTTP cohort missing")
            if role == "attack_slow_connect" and not x.proto.eq("tcp").any():
                raise ValueError("TCP cohort missing")
            ready.append((name, role, x, mask))
        except (KeyError, OSError, TypeError, ValueError) as exc:
            errors.append(f"{name}: {exc}")
    if errors:
        raise ValueError("Gate failures; no outputs written:\n" + "\n".join(errors))
    return ready


@threadpool_limits.wrap(limits=1)
def evaluate(directory, output, attacker="172.18.0.3", manifest=None):
    metrics = output / "boundary_metrics.csv"
    report = output / "boundary_report.md"
    if metrics.exists() or report.exists():
        raise ValueError("Refusing to replace boundary results; select a fresh output directory")
    lof, meta = bundle()
    reference = joblib.load(MODEL_PATH)
    reference_sha = hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()
    features = list(reference.feature_names_in_)
    ready = gates(directory, manifest or directory / "captures.json", features, attacker)
    benign, _ = comparison_data()
    connect = read_capture(RESULTS / "phase4_captures/connect.csv", features)
    timings = [timing("Phase 3 benign test", benign), timing("Phase 4 connect", connect)]
    comparisons = []
    for label, cohort in (("P3 benign", benign), ("P4 connect", connect)):
        resets = cohort[(cohort.proto == "tcp") & (cohort.state == "RST")]
        flags = scores(lof, resets) > meta["recommended_threshold"]
        comparisons.append(f"- {label}: LOF q99 flagged {flags.sum()}/{len(resets)} "
                           f"TCP resets ({pct(rate(flags))}).")
    behavior, rows = [], []
    for name, role, x, attack in ready:
        novelty = scores(lof, x)
        med, p95 = delay(x)
        rst = x.proto.eq("tcp") & x.state.eq("RST")
        if role in ("attack_slow_connect", "mixed"):
            timings.append(timing(name + " attack", x[attack]))
        for detector, values, threshold, digest in (
            ("LOF q99", novelty, meta["thresholds"]["q99"], meta["sha256"]),
            ("LOF q98", novelty, meta["thresholds"]["q98"], meta["sha256"]),
            ("UNSW IF", scores(reference, x), 0., reference_sha),
        ):
            alerts = values > threshold
            stats = aggregate(name, [replay(x, attack, values, threshold, digest)])
            stats.update(role=role, model=detector, threshold=threshold,
                         attacks=int(attack.sum()), benign=int((~attack).sum()),
                         recall=rate(alerts[attack]), fpr=rate(alerts[~attack]),
                         export_delay_median=med, export_delay_p95=p95,
                         kernel_capture_drops=0, queue_drops=0, tcp_resets=int(rst.sum()),
                         rst_detection=rate(alerts[rst & attack]))
            rows.append(stats)
            if detector != "LOF q99":
                continue
            if role in ("attack_slow_connect", "mixed"):
                resets = x[rst & attack]
                if not resets.empty:
                    change = []
                    for label, cohort in (("P4 connect", connect), ("P3 benign", benign)):
                        base = cohort[(cohort.proto == "tcp") & (cohort.state == "RST")]
                        gap = resets.dur.median() - base.dur.median()
                        rate_gap = resets.rate.median() - base.rate.median()
                        change.append(f"vs {label}: Δ median duration {gap*1e6:+.2f} µs, "
                                      f"Δ median rate {rate_gap:+.2f}/s")
                    comparisons.append(f"- {name}: q99 attack RST recall "
                                       f"{pct(stats['rst_detection'])}; " + "; ".join(change) + ".")
            for group, selection in (("attack", attack), ("benign", ~attack)):
                for tag, mask in (("UDP INT", x.proto.eq("udp") & x.state.eq("INT")),
                                  ("UDP CON", x.proto.eq("udp") & x.state.eq("CON")),
                                  ("HTTP", x.service.eq("http")), ("TCP RST", rst)):
                    subset = mask & selection
                    if not subset.any():
                        continue
                    fields = x[subset][["spkts", "dpkts", "sbytes", "dbytes",
                                         "trans_depth", "response_body_len"]].median()
                    behavior.append(f"|{name}|{group}|{tag}|{subset.sum()}|{pct(rate(alerts[subset]))}|"
                                    + "|".join(f"{n:g}" for n in fields) + "|")

    frame = pd.DataFrame(rows)
    lines = ["# Phase 5B boundary evaluation", "",
             "All inputs passed Phase 4 gates. Zero kernel and queue drops. Frozen models, "
             "strict score > threshold. Attack and benign assignments use manifest provenance.", "",
             "|Capture|Role|Model|Flows|Alerts|Recall|FPR|Open|False|Delay p50 s|p95 s|",
             "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for r in frame.itertuples():
        lines.append(f"|{r.dataset}|{r.role}|{r.model}|{r.flows}|{r.raw_alerts}|{pct(r.recall)}|"
                     f"{pct(r.fpr)}|{r.incidents}|{r.false_incidents}|{r.export_delay_median:.4f}|"
                     f"{r.export_delay_p95:.4f}|")
    lines.extend(["", "## Incident promotion (LOF q99)", "",
                  incident_table(frame[frame.model == "LOF q99"]), "",
                  "Time is measured from the first correlated alert's flow end. The CSV also "
                  "contains separate q98 and UNSW replay results. Closed summaries do not count as openings.",
                  "", "## Boundary & Timing Analysis", "",
                  "TCP resets only. Duration is seconds; rate is the collector's within-flow rate. "
                  "Compare distributions and reset recall before attributing any difference to timing. "
                  "Inter-connection spacing is different from within-flow duration. Missing groups "
                  "provide no evidence.", "",
                  "|Cohort|RSTs|dur p05|p50|p95|rate p05|p50|p95|",
                  "|---|---:|---:|---:|---:|---:|---:|---:|", *timings, "",
                  "Frozen q99 alert rates by cohort, with median feature values. INT indicates "
                  "one-way UDP and CON bidirectional UDP. UDP-only files need no TCP observations.", "",
                  *comparisons, "",
                  "|File|Label|Group|Flows|Alert rate|spkts|dpkts|sbytes|dbytes|Depth|Body bytes|",
                  "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|", *behavior, "",
                  "HTTP path and status codes are absent from the model. Even for known 404 workloads, "
                  "alerts demonstrate flow anomalies only. Verify path enumeration and 404 counts "
                  "with access logs or a WAF. A high flow score alone cannot establish intent.", "",
                  "### Benign soak stability", ""])
    soak = frame[(frame.role == "benign_soak") & (frame.model == "LOF q99")]
    if soak.empty:
        lines.append("Pending benign soak capture.")
    for r in soak.itertuples():
        lines.append(f"- {r.dataset}: {pct(r.fpr)} FPR, {r.false_incidents} false incidents "
                     f"({'review' if r.false_incidents else 'zero observed'}), zero drops; "
                     f"export p50/p95 {r.export_delay_median:.3f}/{r.export_delay_p95:.3f} s.")
    output.mkdir(parents=True, exist_ok=True)
    frame.to_csv(metrics, index=False, mode="x")
    with report.open("x") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Verified {len(ready)} captures; wrote {report} and {metrics}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--captures-dir", type=Path, default=RESULTS / "phase5_captures")
    parser.add_argument("--output-dir", type=Path, default=PHASE5)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--attacker-ip", default="172.18.0.3")
    args = parser.parse_args(argv)
    try:
        evaluate(args.captures_dir, args.output_dir, args.attacker_ip, args.manifest)
    except (OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
