"""Run from the repository root: .venv/bin/python -B -m ml.docker_ids.phase3"""
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from threadpoolctl import threadpool_limits

from ml.unsw_nb15.predict import CATEGORIES, MODEL_PATH, validate_features

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "results"
OUT = RESULTS / "phase3"
BUNDLE = Path(__file__).parent / "models/docker_lof.joblib"
SCENARIOS = ("nmap_fast_1_100", "nmap_slow_1_100", "nmap_with_benign_bg")
ATTACKER = "172.18.0.3"
HISTORY = ("ct_srv_src", "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm",
           "ct_src_dport_ltm", "ct_dst_sport_ltm", "ct_dst_src_ltm")
CHOICE = ("LOF", "intrinsic_no_history", "q99")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load_capture(path, features):
    m = json.loads(Path(str(path) + ".manifest.json").read_text())
    expected = dict(schema_version="3.3", capture_engine="af_packet", promiscuous_enabled=True,
                    kernel_capture_drops=0, queue_drops=0, packet_decode_errors=0,
                    orphan_response_flows=0, incomplete_tcp_flows=0, packet_accounting_reconciled=True,
                    flows_evicted=0, payload_truncations=0)
    for key, value in expected.items():
        require(m[key] == value, f"{path}: {key}={m[key]}")
    x = pd.read_csv(path)
    require(m["flows_exported"] == len(x) and m["run_id"] == path.stem, str(path))
    require(m["packets_received"] == m["packets_accepted"] + m["packets_filtered"]
            and m["packets_accepted"] == m["packets_exported"] == (x.spkts + x.dpkts).sum(),
            f"Packet discrepancy: {path}")
    x[features] = validate_features(x, features)
    require(not x[features].isna().any().any(), f"Missing features: {path}")
    for col in ("flow_start", "flow_end"):
        x[col] = pd.to_datetime(x[col], utc=True, format="mixed")
    require(x.flow_end.is_monotonic_increasing, f"Invalid export order: {path}")
    return x


def udp_exception(x, expected):
    gap = expected - len(x)
    counts = x.loc[x.proto == "udp", "spkts"]
    require(gap > 0 and counts.isin([1, 2]).all() and (counts == 2).sum() == gap,
            "Unexplained UDP shortfall")
    return gap


def check_splits(ids):
    seen = set()
    for split, sessions in ids.items():
        require(len(sessions) == len(set(sessions)) and seen.isdisjoint(sessions),
                f"Session leakage or duplicate in {split}")
        seen.update(sessions)


def datasets(features):
    base = RESULTS / "attack_sessions/phase3_attacks"
    mixed = load_capture(base / (SCENARIOS[-1] + ".csv"), features)
    a = mixed[mixed.src_ip == ATTACKER]
    b = mixed[mixed.src_ip != ATTACKER]
    require(len(a) == 100 and 198 <= len(b) <= 200 and b.src_ip.nunique() == 1,
            "Mixed source counts")
    if len(b) < 200:
        udp_exception(b, 200)
    require(b.flow_start.min() < a.flow_start.min() < a.flow_end.max() < b.flow_end.max(),
            "Mixed timing gate")
    data = {"background": b, SCENARIOS[-1]: a}
    for name in SCENARIOS[:2]:
        x = load_capture(base / (name + ".csv"), features)
        require(len(x) == 100 and x.src_ip.eq(ATTACKER).all(), name)
        data[name] = x

    sizes = {"train": (18, 8989), "validation": (6, 3000), "test": (6, 3000), "stress": (3, 600)}
    ids = {k: [] for k in sizes}
    frames = {k: [] for k in sizes}
    exceptions = {}
    for folder, stress in [("phase3_20261223T190636Z", False),
                           ("phase3_http_stress_20261223T192049Z", True)]:
        directory = RESULTS / "benign_sessions" / folder
        for path in sorted(directory.glob("*.session.json")):
            s = json.loads(path.read_text())
            split = "stress" if stress else s["split"]
            sid = s["session_id"]
            require(s["label"] == "benign" and s["capture_csv"] == sid + ".csv"
                    and path.name == sid + ".session.json", str(path))
            x = load_capture(directory / s["capture_csv"], features)
            expected = 200 if stress else 500
            require(len(x) == s["exported_flows"] and s["expected_flows"] == expected
                    and x.src_ip.eq(s["client_ip"]).all(), sid)
            if s["status"] == "review":
                require(split == "train" and s["review_reasons"] == [
                    f"exported_flows: expected 500, got {len(x)}"], sid)
                exceptions[sid] = udp_exception(x, expected)
            else:
                require(s["status"] == "ok" and not s["review_reasons"] and len(x) == expected, sid)
            ids[split].append(sid)
            frames[split].append(x)
    check_splits(ids)
    for split, (sessions, rows) in sizes.items():
        data[split] = pd.concat(frames[split], ignore_index=True)
        require((len(ids[split]), len(data[split])) == (sessions, rows), split)
    require(len(exceptions) == 7 and sum(exceptions.values()) == 11, "UDP exceptions changed")
    return data, ids, exceptions


def feature_sets(train):
    dropped = {c: f"constant ({train[c].iloc[0]})" for c in train if train[c].nunique() == 1}
    for col in HISTORY:
        for other in HISTORY:
            if other == col:
                break
            if train[col].equals(train[other]):
                dropped[col] = f"identical to {other}"
                break
    return {"full_42": list(train), "docker_compact": [c for c in train if c not in dropped],
            "intrinsic_no_history": [c for c in train if c not in HISTORY]}, dropped


def fit_detector(family, train):
    cats = [c for c in train if c in CATEGORIES]
    prep = ColumnTransformer([
        ("categorical", OneHotEncoder(handle_unknown="ignore", sparse_output=False), cats),
        ("numeric", StandardScaler(), [c for c in train if c not in cats])])
    detector = {
        "IF": IsolationForest(n_estimators=300, max_samples=min(1024, len(train)), random_state=42),
        "LOF": LocalOutlierFactor(n_neighbors=35, novelty=True, algorithm="brute"),
    }[family]
    return make_pipeline(prep, detector).fit(train)


def calibrate(validation_scores):
    values = np.asarray(validation_scores)
    require(values.ndim == 1 and values.size and np.isfinite(values).all(), "Invalid validation scores")
    return {"zero": 0.0, **{f"q{q}": float(np.quantile(values, q / 100, method="linear"))
                           for q in (98, 99)}}


def save_bundle(path, model, thresholds, ids, exceptions):
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path, compress=3)
    meta = dict(schema_version="3.3", model="LOF", feature_set=CHOICE[1],
                deployment="shadow only; exploratory selection after holdout comparison",
                features=list(model.feature_names_in_), sklearn_version=sklearn.__version__,
                training_session_ids=ids["train"], validation_session_ids=ids["validation"],
                udp_aggregation_note="Training-only count gaps matched UDP rows with spkts=2; "
                                     "zero drops, reconciled packets and complete features.",
                udp_aggregation_exceptions=exceptions, thresholds=thresholds,
                recommended_threshold=thresholds[CHOICE[2]], scoring="-decision_function > threshold",
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    path.with_suffix(".metadata.json").write_text(json.dumps(meta, indent=2) + "\n")


def evaluate(name, feature_set, model, data, thresholds, validation):
    # Logistic class 1 means attack. Both novelty detectors use the opposite sign.
    sign = 1 if name == "UNSW-LR" else -1
    scores = {k: sign * model.decision_function(x[list(model.feature_names_in_)])
              for k, x in data.items() if k not in ("train", "validation")}
    test = data["test"]
    masks = {"HTTP FIN": (test.service == "http") & (test.state == "FIN"),
             "DNS CON": (test.service == "dns") & (test.state == "CON"),
             "DNS INT": (test.service == "dns") & (test.state == "INT"),
             "TCP RST": (test.proto == "tcp") & (test.state == "RST")}
    require((sum(m.astype(int) for m in masks.values()) == 1).all(), "Unknown benign subtype")
    rows = []
    for scenario in SCENARIOS:
        attack = scores[scenario]
        y = np.r_[np.zeros(len(test)), np.ones(len(attack))]
        combined = np.r_[scores["test"], attack]
        auc = roc_auc_score(y, combined)
        ap = average_precision_score(y, combined)
        for point, threshold in thresholds.items():
            hits = attack > threshold
            flagged = scores["test"] > threshold
            rows.append(dict(model=name, features=feature_set, point=point, threshold=threshold,
                             validation_fpr=(validation > threshold).mean(), test_fpr=flagged.mean(),
                             **{k: flagged[m].mean() for k, m in masks.items()},
                             stress_fpr=(scores["stress"] > threshold).mean(),
                             background_fpr=(scores["background"] > threshold).mean(),
                             scenario=scenario, recall=hits.mean(), roc_auc=auc, pr_auc=ap,
                             first10=hits[:10].mean(), first20=hits[:20].mean(),
                             first_alert=int(hits.argmax()) + 1 if hits.any() else None))
    return rows


@threadpool_limits.wrap(limits=1)
def main():
    from .report import report

    original = joblib.load(MODEL_PATH)
    features = list(original.feature_names_in_)
    require(len(set(features)) == 42, "Unexpected reference schema")
    data, ids, exceptions = datasets(features)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "session_audit.json").write_text(json.dumps(
        dict(splits=ids, udp_aggregation_exceptions=exceptions), indent=2) + "\n")
    train = data["train"][features]
    sets, dropped = feature_sets(train)
    rows = []
    lr = joblib.load(MODEL_PATH.with_name("logistic_regression.joblib"))
    require(list(lr.classes_) == [0, 1] and list(lr.feature_names_in_) == features, "LR schema")
    for name, model in [("UNSW-IF", original), ("UNSW-LR", lr)]:
        val = model.decision_function(data["validation"][features])
        rows.extend(evaluate(name, "full_42", model, data, {"zero": 0.0},
                             val if name == "UNSW-LR" else -val))
    for key, cols in sets.items():
        for family in ("IF", "LOF"):
            model = fit_detector(family, train[cols])
            validation = -model.decision_function(data["validation"][cols])
            thresholds = calibrate(validation)
            if (family, key) == CHOICE[:2]:
                save_bundle(BUNDLE, model, thresholds, ids, exceptions)
            rows.extend(evaluate(family, key, model, data, thresholds, validation))
    metrics = pd.DataFrame(rows)
    metrics.to_csv(OUT / "metrics.csv", index=False)
    (OUT / "evaluation_report.md").write_text(report(metrics, data, sets, dropped, exceptions, CHOICE))


if __name__ == "__main__":
    main()
