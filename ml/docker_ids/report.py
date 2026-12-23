"""Markdown output from the same unrounded metrics used for the CSV."""
import pandas as pd


def report(metrics, data, sets, dropped, exceptions, choice):
    lines = ["# Docker IDS evaluation — Schema 3.3", ""]
    add = lines.append
    family, feature_set, point = choice
    selected = metrics[(metrics.model == family) & (metrics.features == feature_set)
                       & (metrics.point == point)]
    r = selected.iloc[0]
    full = metrics.query("model == 'LOF' and features == 'full_42' and point == 'q99'").iloc[0]
    add("## Recommendation: shadow deployment only\n")
    add(f"Use **{family} / {feature_set} / {point}** with a strict threshold of "
        f"**{r.threshold!s}**. It flagged {round(r.test_fpr*3000)}/3,000 benign test flows, "
        f"{round(r.stress_fpr*600)}/600 HTTP stress flows and "
        f"{round(r.background_fpr*len(data['background']))}/{len(data['background'])} mixed background "
        f"flows. Attack recall: " + ", ".join(
            f"{row.scenario} {row.recall:.1%}" for row in selected.itertuples()) + ". "
        "Log alerts for review; do not automatically block traffic.\n")
    add(f"The preselected full-feature LOF q99 flagged {round(full.stress_fpr*600)}/600 "
        "stress flows. This workload shift made the original choice unsuitable. The alternative "
        "was selected after comparing holdout results. No holdout was fitted or used to set a "
        "quantile, but these results are exploratory for model selection. Confirm the frozen "
        "bundle on independently collected sessions before promotion.\n")
    add("### Interpretation and limits\n")
    add("At q99 the history-free Isolation Forest missed every attack flow. The compact forest "
        "retained much better fast than slow recall. LOF without history was more stable on "
        "these three scenarios. The full and compact LOF stress results suggest sensitivity "
        "to repeated-service history in HTTP-only sessions. The frozen UNSW forest raised "
        "alarms on most benign traffic; the logistic model flagged DNS and missed the attacks.\n")
    add(f"The model flagged {round(r['TCP RST']*376)} of 376 legitimate TCP refusals "
        f"({r['TCP RST']:.2%}). Both benign refusals and most attack probes have one packet each way "
        "and end in RST. In this lab the packet lengths and TCP windows sharply separate the "
        "two populations. Perfect ranking here may reflect client implementation fingerprints. "
        "A single refusal cannot establish intent. Confirm across client stacks and independent "
        "workloads. Correlate alerts with repeated behavior before escalating.\n")
    add("The three scenarios share a lab and source. Their flows are correlated; three captures "
        "give limited evidence about future attacks. First-row detection can still arrive late. "
        "Median attacker export delay in seconds: " + ", ".join(
            f"{s}: {data[s].export_delay.median():.2f}" for s in selected.scenario) + ".\n")
    add("Reproduce from the repository root with `.venv/bin/python -B -m ml.docker_ids.phase3`. "
        "Score with `.venv/bin/python -B ml/unsw_nb15/predict.py --model ml/docker_ids/models/docker_lof.joblib "
        "--use-model-threshold --input CAPTURE.csv`. Without the flag the default remains zero.\n")
    add("## Data and split audit\n")
    add("The mixed capture passed the gate. All captures have zero kernel/queue drops, "
        "decode errors, orphan responses, incomplete TCP flows and missing model inputs. "
        "Accepted packet counts reconcile with the exported rows.\n")
    for key in ("background", "nmap_with_benign_bg"):
        x = data[key]
        add(f"- {key} ({x.src_ip.iloc[0]}): {x.flow_start.min()} to {x.flow_end.max()}")
    attack = data["nmap_with_benign_bg"]
    add(f"\nStrict containment: 100%, {(attack.flow_end.max()-attack.flow_start.min()).total_seconds():.6f} s.\n")
    for key, frame in data.items():
        add(f"- {key}: {len(frame):,} flows")
    add("\nThe 30 main sessions contribute 18 train, 6 validation and 6 test sessions. "
        "Three HTTP stress sessions are held out regardless of their original split. "
        "Session IDs are unique and disjoint; see `session_audit.json`. Only the 8,989 "
        "training flows fit the encoders, scalers and novelty detectors. No imputation was needed.\n")
    add("### UDP aggregation exception\n")
    add("23 main sessions passed directly. Seven training sessions were admitted because their "
        "11 missing flow records match 11 UDP rows with two source packets, consistent with "
        "tuple reuse. This is an accounting exception, not packet-level proof of reuse. "
        "Original statuses remain unchanged. Shortfall by session:\n")
    for sid, gap in exceptions.items():
        add(f"- `{sid}`: {gap}")
    add("\n## Feature ablation and scoring\n")
    for key, cols in sets.items():
        add(f"- **{key}** ({len(cols)}): " + ", ".join(f"`{c}`" for c in cols))
    add("\nCompact exclusions, determined on train only:\n")
    for col, why in dropped.items():
        add(f"- `{col}`: {why}")
    add("\nIntrinsic removes exactly the seven cross-flow counters from full. "
        "State/TTL, method and FTP command counts describe the current flow. "
        "Train-only equality can break under a different workload.\n")
    add("The two frozen UNSW references use their native zero margins. LR uses the class-1 "
        "decision margin; IF and novelty LOF use negative decision_function. Prediction is "
        "1 iff score > threshold. Docker models use one-hot categories (unknowns ignored) "
        "and standardized numerics. IF: 300 trees, 1,024 samples, seed 42. LOF: 35 Euclidean "
        "neighbors, novelty mode. q98/q99 are linear validation quantiles targeting 2%/1% FPR; "
        "ties are normal. Thresholds in `metrics.csv` retain full precision.\n")
    add("## False positive rates (%)\n")
    add("Test denominators: " + "; ".join(f"{p} {s} {t}: {n}" for (p,s,t),n in
        data["test"].groupby(["proto","service","state"]).size().items()) + ". "
        "BG is the benign portion of the mixed capture.\n")
    add("|Model / features / point|Threshold|Val|Test|HTTP FIN|DNS CON|DNS INT|TCP RST|Stress|BG|")
    add("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for _, r in metrics.drop_duplicates(["model","features","point"]).iterrows():
        fields = ["validation_fpr","test_fpr","HTTP FIN","DNS CON","DNS INT","TCP RST",
                  "stress_fpr","background_fpr"]
        add(f"|{r.model} / {r.features} / {r.point}|{r.threshold:.9g}|" +
            "|".join(f"{r[k]*100:.2f}" for k in fields) + "|")
    add("\n## Held-out detection\n")
    add("Each scenario compares 100 attacker flows against the same 3,000 test negatives "
        "for ROC-AUC and PR-AUC (average precision, positive prevalence 3.23%). "
        "Ranking metrics do not depend on threshold. Recall columns are percentages. "
        "Cold start counts attacker rows in collector export order, preserving ties. "
        "First alert is the 1-based attacker row, not wall-clock latency. "
        "Mixed ground truth uses source `172.18.0.3`; background rows retain their history.\n")
    for name, group in metrics.groupby("scenario", sort=False):
        add(f"### {name}\n")
        add("|Model / features / point|Recall|ROC-AUC|PR-AUC|First 10|First 20|First alert|")
        add("|---|---:|---:|---:|---:|---:|---:|")
        for _, r in group.iterrows():
            first = "none" if pd.isna(r.first_alert) else int(r.first_alert)
            add(f"|{r.model} / {r.features} / {r.point}|{r.recall*100:.1f}|{r.roc_auc:.5f}|"
                f"{r.pr_auc:.5f}|{r.first10*100:.1f}|{r.first20*100:.1f}|{first}|")
        add("")
    return "\n".join(lines) + "\n"
