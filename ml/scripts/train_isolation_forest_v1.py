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
    "total_packets", "total_bytes", "tcp_packets", "udp_packets",
    "icmp_packets", "icmpv6_packets", "other_packets",
    "incoming_packets", "outgoing_packets", "internal_packets",
    "other_direction_packets", "unique_src_ips", "unique_dst_ips",
    "unique_observed_dst_ports", "syn_packets", "rst_packets",
    "fin_packets"
]

df = pd.read_csv(DATASET)

# Only verified benign records are used for fitting.
train = df[df["label"] == "benign"].copy()
if len(train) < 2:
    raise ValueError("Not enough benign observations to fit the model.")

if df[FEATURES].isna().any().any():
    raise ValueError("Missing values found in model features.")

X_train = train[FEATURES]
X_all = df[FEATURES]

model = IsolationForest(
    n_estimators=200,
    contamination="auto",
    random_state=42
)

model.fit(X_train)

# Isolation Forest: -1 = anomaly, +1 = inlier.
predictions = model.predict(X_all)
scores = model.decision_function(X_all)

results = df[
    ["session_id", "label", "window_start", "window_end", "source_file"]
].copy()

results["anomaly_prediction"] = predictions
results["anomaly_score"] = scores
results["prediction"] = results["anomaly_prediction"].map({
    -1: "anomaly",
    1: "normal"
})

model_path = MODEL_DIR / "container_isolation_forest.joblib"
results_path = RESULT_DIR / "isolation_forest_predictions.csv"

joblib.dump({
    "model": model,
    "features": FEATURES,
    "training_samples": len(train),
    "training_data": "verified_benign_only"
}, model_path)

results.to_csv(results_path, index=False)

print("\n========== ISOLATION FOREST RESULTS ==========")
print("Training samples:", len(train))
print("Features:", len(FEATURES))
print("Total scored observations:", len(results))

print("\nPredictions:")
print(results["prediction"].value_counts().to_string())

print("\nPrediction breakdown by ground-truth label:")
print(pd.crosstab(
    results["label"],
    results["prediction"],
    margins=True
).to_string())

print("\nConfirmed attack observation:")
attack = results[results["label"] == "attack"]
print(attack.to_string(index=False))

print("\nSaved model:", model_path)
print("Saved predictions:", results_path)

print("\nWARNING:")
print("This is an exploratory baseline, not a validated detector.")
print("Only 11 benign training observations are available.")
print("Do not interpret these predictions as reliable accuracy metrics.")
