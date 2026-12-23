
import argparse
from pathlib import Path
import json
import joblib
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
)

ROOT = Path(__file__).resolve().parents[3]

DATA_DIR = ROOT / "dataset" / "realtime" / "archive"
OUTPUT_DIR = ROOT / "ml" / "unsw_nb15"

# The filenames are reversed relative to their actual partition sizes.
TRAIN_FILE = "UNSW_NB15_testing-set.csv"
TEST_FILE = "UNSW_NB15_training-set.csv"

MODEL_DIR = OUTPUT_DIR / "models"
RESULT_DIR = OUTPUT_DIR / "results"

MODEL_DIR.mkdir(parents=True, exist_ok=True)
RESULT_DIR.mkdir(parents=True, exist_ok=True)

TARGET = "label"
DROP_COLUMNS = ["id", "attack_cat"]
CATEGORICAL_FEATURES = ["proto", "service", "state"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    data_dir = parser.parse_args().data_dir
    print("========== UNSW-NB15 ISOLATION FOREST ==========")

    print("\nLoading datasets...")
    train_df = pd.read_csv(data_dir / TRAIN_FILE)
    test_df = pd.read_csv(data_dir / TEST_FILE)
    for role, name, df, expected in (
        ("Train", TRAIN_FILE, train_df, (175341, 56000, 119341)),
        ("Evaluate", TEST_FILE, test_df, (82332, 37000, 45332)),
    ):
        counts = (len(df), (df[TARGET] == 0).sum(), (df[TARGET] == 1).sum())
        print(f"{role} {name}: rows={counts[0]}, normal={counts[1]}, attack={counts[2]}")
        if counts != expected:
            raise ValueError(f"Unexpected {role} partition: expected rows/normal/attack {expected}")

    X_train = train_df.drop(columns=DROP_COLUMNS + [TARGET])
    y_train = train_df[TARGET].astype(int)

    X_test = test_df.drop(columns=DROP_COLUMNS + [TARGET])
    y_test = test_df[TARGET].astype(int)

    numerical_features = [
        col for col in X_train.columns
        if col not in CATEGORICAL_FEATURES
    ]

    # Use only known normal observations for fitting.
    normal_mask = y_train == 0
    X_train_normal = X_train.loc[normal_mask]

    print("\n========== DATASET SUMMARY ==========")
    print("Training observations:", len(X_train))
    print("Normal training observations:", len(X_train_normal))
    print("Testing observations:", len(X_test))
    print("Numerical features:", len(numerical_features))
    print("Categorical features:", len(CATEGORICAL_FEATURES))

    print("\nTraining only on normal traffic.")

    preprocessor = ColumnTransformer([
        (
            "numerical",
            SimpleImputer(strategy="median"),
            numerical_features,
        ),
        (
            "categorical",
            Pipeline([
                ("imputer", SimpleImputer(strategy="most_frequent")),
                ("encoder", OneHotEncoder(handle_unknown="ignore")),
            ]),
            CATEGORICAL_FEATURES,
        ),
    ])

    model = Pipeline([
        ("preprocessor", preprocessor),
        (
            "detector",
            IsolationForest(
                n_estimators=300,
                max_samples=1024,
                contamination="auto",
                random_state=42,
                n_jobs=-1,
            ),
        ),
    ])

    print("\nFitting Isolation Forest...")
    model.fit(X_train_normal)

    print("Training completed.")

    print("\nPredicting test observations...")
    raw_predictions = model.predict(X_test)

    # Isolation Forest: 1 = inlier, -1 = outlier.
    # Our evaluation convention: 0 = normal, 1 = attack.
    predictions = (raw_predictions == -1).astype(int)

    # Higher scores indicate greater anomaly likelihood.
    anomaly_scores = -model.decision_function(X_test)

    tn, fp, fn, tp = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1],
    ).ravel()

    metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(precision_score(
            y_test, predictions, zero_division=0
        )),
        "recall": float(recall_score(
            y_test, predictions, zero_division=0
        )),
        "f1_score": float(f1_score(
            y_test, predictions, zero_division=0
        )),
        "roc_auc": float(roc_auc_score(y_test, anomaly_scores)),
        "average_precision": float(
            average_precision_score(y_test, anomaly_scores)
        ),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
        "false_positive_rate": float(fp / (fp + tn)),
        "training_normal_samples": int(len(X_train_normal)),
        "testing_samples": int(len(X_test)),
    }

    print("\n========== CLASSIFICATION REPORT ==========")
    print(classification_report(
        y_test,
        predictions,
        labels=[0, 1],
        target_names=["Normal", "Attack"],
        digits=4,
        zero_division=0,
    ))

    print("\n========== CONFUSION MATRIX ==========")
    print([[int(tn), int(fp)], [int(fn), int(tp)]])

    print("\n========== METRICS ==========")
    for name, value in metrics.items():
        if isinstance(value, float):
            print(f"{name}: {value:.6f}")
        else:
            print(f"{name}: {value}")

    results_file = RESULT_DIR / "isolation_forest_metrics.json"
    predictions_file = RESULT_DIR / "isolation_forest_predictions.csv"
    model_file = MODEL_DIR / "isolation_forest.joblib"

    with open(results_file, "w") as f:
        json.dump(metrics, f, indent=4)

    pd.DataFrame({
        "actual_label": y_test.to_numpy(),
        "predicted_label": predictions,
        "anomaly_score": anomaly_scores,
    }).to_csv(predictions_file, index=False)

    joblib.dump(model, model_file)

    print("\n========== SAVED FILES ==========")
    print(results_file)
    print(predictions_file)
    print(model_file)


if __name__ == "__main__":
    main()
