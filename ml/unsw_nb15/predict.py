import argparse
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

MODEL_PATH = Path(__file__).resolve().parent / "models" / "isolation_forest.joblib"
CATEGORIES = ("proto", "service", "state")
STATES = {
    "ACC", "CLO", "CON", "ECO", "ECR", "FIN", "INT", "MAS",
    "PAR", "REQ", "RST", "TST", "TXD", "URH", "URN",
}


def validate_features(df, feature_names):
    features = list(feature_names)
    missing = [name for name in features if name not in df]
    if missing:
        raise ValueError(f"Missing model features: {missing}")

    X = df[features].copy()
    for name in features:
        original = X[name]
        if name in CATEGORIES:
            values = original.astype("string").str.strip()
            if name == "state":
                upper = values.str.upper()
                values = values.where(~upper.isin(STATES), upper)
                values = values.mask(upper.eq("NO").fillna(False), "no")
            else:
                values = values.str.lower()
            X[name] = values.astype(object).where(values.notna() & values.ne(""), np.nan)
        else:
            X[name] = pd.to_numeric(original, errors="coerce").replace([np.inf, -np.inf], np.nan)
        nulls = X[name].isna().sum()
        if nulls:
            print(f"{name}: coerced={nulls - original.isna().sum()}, missing={nulls} "
                  "(before model imputation)", file=sys.stderr)
    if not X.isna().any().any():
        print("Model inputs: coerced=0, missing=0", file=sys.stderr)
    return X


def score_flows(model, df, threshold=0.0):
    if not np.isfinite(threshold):
        raise ValueError("Threshold must be finite")
    X = validate_features(df, model.feature_names_in_)
    if X.empty:
        return df.assign(prediction=pd.Series(dtype=int), anomaly_score=pd.Series(dtype=float),
                         label_text=pd.Series(dtype=str))
    raw_predictions = model.predict(X)
    prediction = (raw_predictions == -1).astype(int)
    anomaly_score = -model.decision_function(X)
    if threshold != 0.0:
        prediction = (anomaly_score > threshold).astype(int)
    return df.assign(prediction=prediction, anomaly_score=anomaly_score,
                     label_text=np.where(prediction == 1, "Anomaly", "Normal"))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Score UNSW flows with an Isolation Forest")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, help="Fresh CSV path; omit for summary only")
    parser.add_argument("--model", type=Path, default=MODEL_PATH)
    parser.add_argument("--threshold", type=float, default=0.0)
    args = parser.parse_args(argv)
    if args.output and args.output.exists():
        parser.error(f"Refusing to overwrite {args.output}")
    model = joblib.load(args.model)
    if not hasattr(model, "score_samples"):
        parser.error("Expected a fitted Isolation Forest pipeline")
    try:
        df = pd.read_csv(args.input)
    except pd.errors.EmptyDataError:
        df = pd.DataFrame(columns=model.feature_names_in_)
    try:
        result = score_flows(model, df, args.threshold)
    except ValueError as exc:
        parser.error(str(exc))

    if result.empty:
        print("No flows to score.")
    else:
        anomalies = result.prediction.sum()
        print(f"Total flows: {len(result)}")
        print(f"Normal (0): {len(result) - anomalies}")
        print(f"Anomaly (1): {anomalies}")
        print(f"Threshold: {args.threshold} (anomaly_score > threshold)")
        print(f"Mean anomaly_score: {result.anomaly_score.mean():.6f}")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        result.to_csv(args.output, index=False, mode="x")
        print(f"Predictions saved to: {args.output}")


if __name__ == "__main__":
    main()
