from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import IsolationForest

ROOT = Path(__file__).resolve().parents[2]

DATASET = ROOT / "ml/datasets/container_network_dataset.csv"
MODEL_DIR = ROOT / "ml/models"
RESULT_DIR = ROOT / "ml/results"

MODEL_DIR.mkdir(parents=True, exist_ok=True)
RESULT_DIR.mkdir(parents=True, exist_ok=True)

FEATURES = [
    "total_packets",
    "total_bytes",
    "tcp_packets",
    "udp_packets",
    "icmp_packets",
    "icmpv6_packets",
    "other_packets",
    "incoming_packets",
    "outgoing_packets",
    "internal_packets",
    "other_direction_packets",
    "unique_src_ips",
    "unique_dst_ips",
    "unique_observed_dst_ports",
    "syn_packets",
    "rst_packets",
    "fin_packets"
]

df = pd.read_csv(DATASET)

# Validate input.
required = FEATURES + [
    "session_id",
    "label",
    "window_start",
    "window_end",
    "source_file"
]

missing = set(required) - set(df.columns)

if missing:
    raise ValueError(f"Missing dataset columns: {sorted(missing)}")

df[FEATURES] = df[FEATURES].apply(
    pd.to_numeric, errors="coerce"
)

if df[FEATURES].isna().any().any():
    raise ValueError("Missing or invalid numerical features.")

if (df["total_packets"] < 0).any():
    raise ValueError("Negative packet counts detected.")

# Separate idle and active windows.
idle_mask = df["total_packets"] == 0
active_mask = df["total_packets"] > 0

active = df.loc[active_mask].copy()

# Train only on verified benign active observations.
train = active[active["label"] == "benign"].copy()

if len(train) < 2:
    raise ValueError("Not enough verified benign active observations.")

X_train = train[FEATURES]
X_active = active[FEATURES]

model = IsolationForest(
    n_estimators=200,
    contamination="auto",
    random_state=42
)

model.fit(X_train)

# Predict only active traffic.
active_predictions = model.predict(X_active)
active_scores = model.decision_function(X_active)

# Initialize the complete result dataset.
results = df.copy()

results["traffic_state"] = "active"
results.loc[idle_mask, "traffic_state"] = "idle"

results["anomaly_prediction"] = pd.NA
results["anomaly_score"] = pd.NA

results.loc[active_mask, "anomaly_prediction"] = (
    active_predictions
)

results.loc[active_mask, "anomaly_score"] = (
    active_scores
)

results["prediction"] = "not_scored"

results.loc[idle_mask, "prediction"] = "idle"

results.loc[
    active_mask & (results["anomaly_prediction"] == 1),
    "prediction"
] = "normal"

results.loc[
    active_mask & (results["anomaly_prediction"] == -1),
    "prediction"
] = "anomaly"

# Keep useful metadata, labels, features, and evidence.
metadata = [
    "session_id",
    "label",
    "window_start",
    "window_end",
    "interface",
    "source_file"
]

evidence = [
    c for c in [
        "falco_total_events",
        "falco_nmap_scan_events",
        "falco_nmap_exec_events",
        "falco_critical_events",
        "falco_detected",
        "falco_container_names",
        "falco_rules"
    ]
    if c in results.columns
]

output_columns = (
    metadata
    + ["traffic_state"]
    + FEATURES
    + evidence
    + [
        "anomaly_prediction",
        "anomaly_score",
        "prediction"
    ]
)

results = results[output_columns]

# Save model and predictions.
model_path = MODEL_DIR / "container_isolation_forest_active.joblib"

results_path = (
    RESULT_DIR / "isolation_forest_predictions_active.csv"
)

joblib.dump(
    {
        "model": model,
        "features": FEATURES,
        "training_samples": len(train),
        "training_data": "verified_benign_active_only",
        "idle_policy": "idle windows are not scored",
        "random_state": 42
    },
    model_path
)

results.to_csv(results_path, index=False)

# Report.
print("\n========== ACTIVE TRAFFIC ISOLATION FOREST ==========")

print("Total observations:", len(results))
print("Active observations:", int(active_mask.sum()))
print("Idle observations:", int(idle_mask.sum()))
print("Training samples:", len(train))
print("Features:", len(FEATURES))

print("\n========== PREDICTION DISTRIBUTION ==========")
print(results["prediction"].value_counts().to_string())

print("\n========== PREDICTIONS BY GROUND-TRUTH LABEL ==========")
print(
    pd.crosstab(
        results["label"],
        results["prediction"],
        margins=True
    ).to_string()
)

print("\n========== ACTIVE OBSERVATIONS ==========")

columns = [
    "session_id",
    "label",
    "window_start",
    "total_packets",
    "unique_observed_dst_ports",
    "syn_packets",
    "rst_packets",
    "anomaly_score",
    "prediction"
]

print(
    results[results["traffic_state"] == "active"][columns]
    .sort_values("anomaly_score")
    .to_string(index=False)
)

print("\nSaved model:", model_path)
print("Saved predictions:", results_path)

print("\nWARNING:")
print("Exploratory baseline only.")
print("Training uses only 11 verified benign observations.")
print("No reliable accuracy or generalization claim is justified.")
