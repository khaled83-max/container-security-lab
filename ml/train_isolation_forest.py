
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest

# Paths
DATASET = Path("dataset/processed/unified_features_candidate.csv")
MODEL_DIR = Path("ml/models")
RESULTS_DIR = Path("ml/results")

MODEL_PATH = MODEL_DIR / "isolation_forest.joblib"
RESULT_PATH = RESULTS_DIR / "isolation_forest_scores.csv"

# Reproducibility
RANDOM_STATE = 42
CONTAMINATION = 0.10  # Experimental setting, not a measured attack rate

# Load dataset
df = pd.read_csv(DATASET)

# Keep only actual HTTP workload observations
normal = df[
    (df["container_name"] == "normal-nginx")
    & (df["http_requests"] > 0)
].copy()

if len(normal) < 10:
    raise ValueError(
        f"Not enough normal observations: {len(normal)} rows"
    )

# Select behavioral features, not identifiers or labels
candidate_features = [
    "http_requests",
    "get_count",
    "post_count",
    "http_2xx",
    "http_4xx",
    "http_5xx",
    "unique_client_ips",
    "avg_response_bytes",
]

X = normal[candidate_features].fillna(0)

# Remove features with no variation
feature_columns = X.columns[X.nunique() > 1].tolist()
X = X[feature_columns]

if not feature_columns:
    raise ValueError("No variable features available for training.")

# Train unsupervised model
model = IsolationForest(
    n_estimators=200,
    contamination=CONTAMINATION,
    random_state=RANDOM_STATE,
)

model.fit(X)

# Score the observations
normal["anomaly_score"] = model.decision_function(X)
normal["prediction"] = model.predict(X)
normal["ml_result"] = normal["prediction"].map({
    1: "Normal",
    -1: "Anomaly candidate",
})

# Save model and results
MODEL_DIR.mkdir(parents=True, exist_ok=True)
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

joblib.dump(
    {
        "model": model,
        "features": feature_columns,
    },
    MODEL_PATH,
)

normal.to_csv(RESULT_PATH, index=False)

# Report
print("\n===== ISOLATION FOREST RESULTS =====")
print(f"Observations used: {len(normal)}")
print(f"Features used: {feature_columns}")
print(f"Normal predictions: {(normal['prediction'] == 1).sum()}")
print(f"Anomaly candidates: {(normal['prediction'] == -1).sum()}")

print("\n===== OBSERVATIONS BY ANOMALY SCORE =====")
print(
    normal[
        ["session", "timestamp", "http_requests",
         "avg_response_bytes", "anomaly_score", "ml_result"]
    ]
    .sort_values("anomaly_score")
    .to_string(index=False)
)

print(f"\nModel saved: {MODEL_PATH}")
print(f"Scores saved: {RESULT_PATH}")
