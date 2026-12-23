
from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import IsolationForest


# Paths
DATASET = Path("dataset/processed/audit_features.csv")
MODEL_DIR = Path("ml/models")
RESULTS_DIR = Path("ml/results")

MODEL_PATH = MODEL_DIR / "audit_isolation_forest.joblib"
RESULT_PATH = RESULTS_DIR / "audit_isolation_forest_scores.csv"


# Behavioral features
FEATURES = [
    "process_executions",
    "unique_processes",
    "id_count",
    "date_count",
    "ls_count",
    "sleep_count",
    "shell_count",
    "startup_processes",
]

RANDOM_STATE = 42
CONTAMINATION = "auto"


def main():

    if not DATASET.exists():
        raise SystemExit(f"Dataset not found: {DATASET}")

    df = pd.read_csv(DATASET)

    missing = [col for col in FEATURES if col not in df.columns]

    if missing:
        raise SystemExit(f"Missing features: {missing}")

    X = df[FEATURES].copy()

    if X.isna().any().any():
        raise SystemExit("Missing values detected.")

    # Fit experimental Isolation Forest
    model = IsolationForest(
        n_estimators=200,
        contamination=CONTAMINATION,
        random_state=RANDOM_STATE,
    )

    model.fit(X)

    # Score the same observations used for fitting.
    # These are exploratory scores, not test-set results.
    df["anomaly_score"] = model.decision_function(X)
    df["prediction"] = model.predict(X)

    df["ml_result"] = df["prediction"].map({
        1: "Normal",
        -1: "Anomaly candidate",
    })

    # Save model and feature definitions
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    joblib.dump(
        {
            "model": model,
            "features": FEATURES,
            "contamination": CONTAMINATION,
            "experimental": True,
        },
        MODEL_PATH,
    )

    df.to_csv(RESULT_PATH, index=False)

    print("\n===== AUDIT ISOLATION FOREST =====")
    print("Observations:", len(df))
    print("Features:", len(FEATURES))

    print("\n===== PREDICTION SUMMARY =====")
    print(df["ml_result"].value_counts().to_string())

    print("\n===== ANOMALY SCORES =====")

    print(
        df[
            [
                "timestamp",
                "process_executions",
                "unique_processes",
                "anomaly_score",
                "prediction",
                "ml_result",
            ]
        ]
        .sort_values("anomaly_score")
        .to_string(index=False)
    )

    print("\nModel saved:", MODEL_PATH)
    print("Results saved:", RESULT_PATH)

    print("\nWARNING: Experimental results only.")
    print("Training and scoring used the same five observations.")
    print("Do not interpret these predictions as validated attack detection.")


if __name__ == "__main__":
    main()
