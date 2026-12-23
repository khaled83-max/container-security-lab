"""Offline evaluation only. Map CSV basenames to roles in captures.json, e.g.
{"client.csv":{"role":"benign_unseen","client":"non_python"},
 "connect.csv":{"role":"attack_pure","scan":"connect"},
 "both.csv":{"role":"mixed","attacker_ip":"172.18.0.3","scan":"connect"}}
Simple string roles are also accepted. Client and scan annotations are optional.
"""
import argparse
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ml.docker_ids.live_scorer import LIVE_FIELDS, MODEL, load_model, scores
from ml.unsw_nb15.predict import MODEL_PATH, validate_features

RESULTS = MODEL.parents[3] / "results"
HEADERS = ["sbytes", "dbytes", "smean", "dmean", "swin", "dwin"]
FIELDS = HEADERS + ["dur", "tcprtt", "synack", "ackdat"]


def read_capture(path, features):
    m = json.loads(Path(str(path) + ".manifest.json").read_text())
    checks = dict(schema_version="3.3", kernel_capture_drops=0, queue_drops=0,
                  packet_decode_errors=0, incomplete_tcp_flows=0, packet_accounting_reconciled=True)
    for key, value in checks.items():
        if m.get(key) != value:
            raise ValueError(f"{key}: expected {value}, got {m.get(key)}")
    with path.open("rb") as f:
        f.seek(-1, 2)
        if f.read(1) != b"\n":
            raise ValueError("Unfinished CSV")
    x = pd.read_csv(path)
    if x.empty or list(x) != LIVE_FIELDS or m["flows_exported"] != len(x):
        raise ValueError("Empty capture, wrong Schema 3.3 header or flow count mismatch")
    if not (m["packets_accepted"] == m["packets_exported"] == (x.spkts + x.dpkts).sum()):
        raise ValueError("Packet totals disagree")
    if "packets_received" in m and m["packets_received"] != m["packets_accepted"] + m["packets_filtered"]:
        raise ValueError("Received packet count mismatch")
    x[features] = validate_features(x, features, verbose=False)
    if x[features].isna().any().any():
        raise ValueError("Missing or invalid model features")
    if not np.isfinite(x.export_delay).all() or (x.export_delay < 0).any():
        raise ValueError("Invalid export_delay")
    if (x.proto.eq("tcp") & x.capture_incomplete.eq(True)).any():
        raise ValueError("Incomplete TCP row")
    return x


def comparison_data():
    # Only the frozen Phase 3 test split is used for the benign comparison.
    base = RESULTS / "benign_sessions/phase3_20261223T190636Z"
    ids = json.loads((RESULTS / "phase3/session_audit.json").read_text())["splits"]["test"]
    test = pd.concat([pd.read_csv(base / (sid + ".csv")) for sid in ids], ignore_index=True)
    fast = pd.read_csv(RESULTS / "attack_sessions/phase3_attacks/nmap_fast_1_100.csv")
    return test[(test.proto == "tcp") & (test.state == "RST")], fast


def rate(flags):
    return float(flags.mean()) if len(flags) else None


def pct(value):
    return "—" if pd.isna(value) else f"{value:.2%}"


def delay(x):
    return tuple(x.export_delay.quantile([.5, .95])) if len(x) else (np.nan, np.nan)


def diagnostic(lines, cohorts, raw, model, threshold):
    lines.extend(["## Header-Fingerprint Diagnostic", "",
                  "Exact match uses all six byte, mean and window values from any Phase 3 "
                  "raw-SYN row. Rates below use frozen LOF q99. Attack rate = recall; benign "
                  "rate = FPR. Labels come from capture provenance. Δ compares RST-only rates "
                  "with the corresponding Phase 3 class in percentage points. The distributions "
                  "below include all TCP states so completed connections remain visible.", "",
                  "|Cohort|TCP rows|Raw match|Alert rate|Matched rate|Unmatched rate|RSTs|RST rate|Δ RST pp|",
                  "|---|---:|---:|---:|---:|---:|---:|---:|---:|"])
    signatures = pd.MultiIndex.from_frame(raw[HEADERS])
    distributions = []
    reference = {}
    for label, kind, frame in cohorts:
        tcp = frame[frame.proto == "tcp"]
        if tcp.empty:
            lines.append(f"|{label}|0|—|—|—|—|0|—|—|")
            continue
        flags = scores(model, tcp) > threshold
        match = pd.MultiIndex.from_frame(tcp[HEADERS]).isin(signatures)
        resets = flags[tcp.state.eq("RST")]
        rst_rate = rate(resets)
        base = reference.setdefault(kind, rst_rate)
        delta = "—" if not len(resets) else f"{100*(rst_rate-base):+.2f}"
        lines.append(f"|{label}|{len(tcp)}|{pct(rate(match))}|{pct(rate(flags))}|"
                     f"{pct(rate(flags[match]))}|{pct(rate(flags[~match]))}|"
                     f"{len(resets)}|{pct(rst_rate)}|{delta}|")
        for field in FIELDS:
            lo, mid, hi = tcp[field].quantile([.05, .5, .95])
            distributions.append(f"|{label}|{field}|{lo:.7g}|{mid:.7g}|{hi:.7g}|")
    lines.extend(["", "A fall in recall on unmatched connect traffic is evidence of limited "
                  "transfer. Elevated non-Python FPR indicates benign client shift. These are "
                  "observational comparisons: exact matches cannot establish causal feature "
                  "reliance. Missing cohorts or empty strata (—) give no evidence.", "",
                  "|Cohort|Feature|p05|Median|p95|", "|---|---|---:|---:|---:|", *distributions])


def evaluate(directory, mapping, attacker_ip, output):
    files = {p.name: p for p in directory.glob("*.csv")}
    if not files or set(files) != set(mapping):
        raise ValueError("Map every capture CSV exactly once; names differ: "
                         + str(sorted(set(files) ^ set(mapping))))
    lof, digest, meta = load_model(MODEL)
    baseline = joblib.load(MODEL_PATH)
    features = list(baseline.feature_names_in_)
    q99 = meta["recommended_threshold"]
    q98 = meta["thresholds"]["q98"]
    if len(features) != 42 or not np.isfinite([q98, q99]).all() or not (
            q98 <= q99 == meta["thresholds"]["q99"]):
        raise ValueError("Unexpected feature count or calibration")
    ready, failures = [], []
    for name, path in sorted(files.items()):
        spec = mapping[name]
        if isinstance(spec, str):
            spec = {"role": spec}
        try:
            role = spec["role"]
            x = read_capture(path, features)
            if role == "mixed":
                attack = x.src_ip.eq(spec.get("attacker_ip", attacker_ip))
                if not attack.any() or attack.all():
                    raise ValueError("Mixed capture requires both classes")
            elif role in ("benign_unseen", "attack_pure"):
                attack = pd.Series(role == "attack_pure", index=x.index)
            else:
                raise ValueError(f"Unknown role {role}")
            ready.append((name, spec, x, attack))
        except (ValueError, KeyError, TypeError, OSError) as exc:
            failures.append(f"{name}: {exc}")
    if failures:
        raise ValueError("Gate failures; no results written:\n" + "\n".join(failures))

    benign, raw = comparison_data()
    cohorts = [("Phase 3 benign TCP RST", "benign", benign),
               ("Phase 3 nmap_fast_1_100 raw SYN", "attack", raw)]
    rows = []
    lines = ["# Phase 4 unseen capture evaluation", "", f"LOF SHA-256: `{digest}`. "
             f"q99={q99}, q98={q98}. Higher scores are anomalous; strict >. No fitting.", "",
             "All listed captures passed Schema 3.3, drop, decode, TCP completeness, packet "
             "reconciliation and 42-input completeness gates. Export delay is measured in seconds.",
             "", "|CSV|Role|Flows|RSTs|Median|p95|RST median|RST p95|",
             "|---|---|---:|---:|---:|---:|---:|---:|"]
    for name, spec, x, attack in ready:
        rst = x[(x.proto == "tcp") & (x.state == "RST")]
        med, p95 = delay(x)
        rmed, rp95 = delay(rst)
        role = spec["role"]
        rst_delay = f"{rmed:.5f}|{rp95:.5f}" if len(rst) else "—|—"
        lines.append(f"|{name}|{role}|{len(x)}|{len(rst)}|{med:.5f}|{p95:.5f}|{rst_delay}|")
        for label, mask, key in [("attack", attack, "scan"), ("benign", ~attack, "client")]:
            if mask.any():
                cohorts.append((f"{name} {label} ({spec.get(key, 'unspecified')})", label, x[mask]))
        novelty = scores(lof, x)
        for detector, threshold, values in [("LOF q99", q99, novelty), ("LOF q98", q98, novelty),
                                            ("UNSW IF", 0., scores(baseline, x))]:
            flagged = values > threshold
            hits = flagged[attack]
            rows.append(dict(capture=name, role=role, model=detector, threshold=threshold,
                             flows=len(x), attacks=int(attack.sum()), benign=int((~attack).sum()),
                             alerts=int(flagged.sum()), recall=rate(hits), fpr=rate(flagged[~attack]),
                             first10=rate(hits[:10]), first20=rate(hits[:20]),
                             first_alert=int(hits.argmax()) + 1 if hits.any() else None,
                             export_delay_median=med, export_delay_p95=p95, rst_flows=len(rst),
                             rst_export_delay_median=rmed, rst_export_delay_p95=rp95))
    lines.extend(["", "|CSV|Model|Attacks|Benign|Recall|FPR|First 10|First 20|First alert|",
                  "|---|---|---:|---:|---:|---:|---:|---:|---:|"])
    for r in rows:
        lines.append(f"|{r['capture']}|{r['model']}|{r['attacks']}|{r['benign']}|"
                     f"{pct(r['recall'])}|{pct(r['fpr'])}|{pct(r['first10'])}|"
                     f"{pct(r['first20'])}|{r['first_alert'] or '—'}|")
    lines.append("")
    diagnostic(lines, cohorts, raw, lof, q99)
    output.mkdir(parents=True, exist_ok=True)
    report = output / "generalization_report.md"
    metrics = output / "generalization_metrics.csv"
    if report.exists() or metrics.exists():
        raise ValueError("Use a fresh output directory; refusing to overwrite results")
    pd.DataFrame(rows).to_csv(metrics, index=False, mode="x")
    with report.open("x") as f:
        f.write("\n".join(lines) + "\n")
    print(f"PASS: {len(ready)} captures. Wrote {report} and {metrics}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--captures-dir", type=Path, default=RESULTS / "phase4_captures")
    parser.add_argument("--output-dir", type=Path, default=RESULTS / "phase4")
    parser.add_argument("--manifest", type=Path, help="Default: <captures-dir>/captures.json")
    parser.add_argument("--attacker-ip", default="172.18.0.3")
    args = parser.parse_args(argv)
    try:
        mapping = json.loads((args.manifest or args.captures_dir / "captures.json").read_text())
        with threadpool_limits(limits=1):
            evaluate(args.captures_dir, mapping, args.attacker_ip, args.output_dir)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
