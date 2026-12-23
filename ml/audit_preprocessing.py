
from pathlib import Path

import pandas as pd
from sklearn.preprocessing import StandardScaler
import joblib


# Paths
INPUT = Path("dataset/processed/audit_features.csv")
OUTPUT_DIR = Path("dataset/processed")
MODEL_DIR = Path("ml/models")

OUTPUT = OUTPUT_DIR / "audit_ml_ready.csv"
SCALER_PATH = MODEL_DIR / "audit_scaler.joblib"


# Candidate behavioral features
CANDIDATE_FEATURES = [
    "process_executions",
    "unique_processes",
    "id_count",
    "date_count",
    "ls_count",
    "sleep_count",
    "shell_count",
    "startup_processes",
]


def main():

    if not INPUT.exists():
        raise SystemExit(f"Dataset not found: {INPUT}")

    df = pd.read_csv(INPUT)

    # Verify required columns
    missing = [
        col for col in CANDIDATE_FEATURES
        if col not in df.columns
    ]

    if missing:
        raise SystemExit(f"Missing features: {missing}")

    # Extract numerical features
    X = df[CANDIDATE_FEATURES].copy()

    # Check invalid values
    if X.isna().any().any():
        raise SystemExit("Missing values detected in candidate features.")

    if not X.apply(lambda col: pd.api.types.is_numeric_dtype(col)).all():
        raise SystemExit("Non-numeric features detected.")

    # Remove constant features
    selected_features = [
        col for col in X.columns
        if X[col].nunique() > 1
    ]

    X = X[selected_features]

    if X.empty:
        raise SystemExit("No variable features available.")

    # Scale numerical features
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    X_scaled = pd.DataFrame(
        X_scaled,
        columns=selected_features
    )

    # Preserve metadata for traceability
    result = pd.concat(
        [
            df[["container_id", "container_name", "timestamp"]].reset_index(drop=True),
            X_scaled.reset_index(drop=True)
        ],
        axis=1
    )

    # Save artifacts
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    result.to_csv(OUTPUT, index=False)

    joblib.dump(
        {
            "scaler": scaler,
            "features": selected_features
        },
        SCALER_PATH
    )

    print("\n===== AUDIT ML PREPROCESSING =====")
    print("Original observations:", len(df))
    print("Candidate features:", len(CANDIDATE_FEATURES))
    print("Selected features:", len(selected_features))

    print("\nSelected feature names:")
    for feature in selected_features:
        print("-", feature)

    print("\nScaled dataset:")
    print(result.to_string(index=False))

    print("\nSaved dataset:", OUTPUT)
    print("Saved scaler:", SCALER_PATH)


if __name__ == "__main__":
    main()
