
import argparse
from pathlib import Path
import json
import joblib
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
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
    print("========== UNSW-NB15 BASELINE ==========")

    print("\nLoading training data...")
    train_df = pd.read_csv(data_dir / TRAIN_FILE)

    print("Loading testing data...")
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

    print("\nTraining rows:", len(X_train))
    print("Testing rows:", len(X_test))
    print("Numerical features:", len(numerical_features))
    print("Categorical features:", len(CATEGORICAL_FEATURES))

    print("\nTraining label distribution:")
    print(y_train.value_counts().sort_index())

    print("\nTesting label distribution:")
    print(y_test.value_counts().sort_index())

    numerical_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
    ])

    categorical_pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("encoder", OneHotEncoder(handle_unknown="ignore")),
    ])

    preprocessor = ColumnTransformer([
        ("numerical", numerical_pipeline, numerical_features),
        ("categorical", categorical_pipeline, CATEGORICAL_FEATURES),
    ])

    model = Pipeline([
        ("preprocessor", preprocessor),
        ("classifier", LogisticRegression(
            max_iter=1000,
            class_weight="balanced",
            solver="liblinear",
            random_state=42,
        )),
    ])

    print("\nTraining Logistic Regression...")
    model.fit(X_train, y_train)

    print("Training completed.")

    print("\nGenerating predictions...")
    predictions = model.predict(X_test)
    probabilities = model.predict_proba(X_test)[:, 1]

    metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(precision_score(y_test, predictions)),
        "recall": float(recall_score(y_test, predictions)),
        "f1_score": float(f1_score(y_test, predictions)),
        "roc_auc": float(roc_auc_score(y_test, probabilities)),
        "average_precision": float(
            average_precision_score(y_test, probabilities)
        ),
    }

    tn, fp, fn, tp = confusion_matrix(
        y_test, predictions, labels=[0, 1]
    ).ravel()

    metrics.update({
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
        "false_positive_rate": float(fp / (fp + tn)),
    })

    print("\n========== CLASSIFICATION REPORT ==========")
    print(classification_report(
        y_test,
        predictions,
        target_names=["Normal", "Attack"],
        digits=4,
    ))

    print("\n========== CONFUSION MATRIX ==========")
    print([[int(tn), int(fp)], [int(fn), int(tp)]])

    print("\n========== METRICS ==========")
    for name, value in metrics.items():
        print(f"{name}: {value:.6f}" if isinstance(value, float) else f"{name}: {value}")

    results_file = RESULT_DIR / "baseline_metrics.json"
    predictions_file = RESULT_DIR / "baseline_predictions.csv"
    model_file = MODEL_DIR / "logistic_regression.joblib"

    with open(results_file, "w") as f:
        json.dump(metrics, f, indent=4)

    pd.DataFrame({
        "actual_label": y_test,
        "predicted_label": predictions,
        "attack_probability": probabilities,
    }).to_csv(predictions_file, index=False)

    joblib.dump(model, model_file)

    print("\n========== SAVED FILES ==========")
    print(results_file)
    print(predictions_file)
    print(model_file)


if __name__ == "__main__":
    main()
