#!/usr/bin/env python3

import numpy as np
import pandas as pd

from pathlib import Path


# --------------------------------------------------
# Configuration
# --------------------------------------------------

INPUT_FILE = Path("results/unsw/live_flows_v2.csv")

OUTPUT_FILE = Path(
    "results/unsw/live_model_features_v2.csv"
)


# --------------------------------------------------
# Exact model input schema
# --------------------------------------------------

FEATURE_COLUMNS = [
    "dur",
    "proto",
    "service",
    "state",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sttl",
    "dttl",
    "sload",
    "dload",
    "sloss",
    "dloss",
    "sinpkt",
    "dinpkt",
    "sjit",
    "djit",
    "swin",
    "stcpb",
    "dtcpb",
    "dwin",
    "tcprtt",
    "synack",
    "ackdat",
    "smean",
    "dmean",
    "trans_depth",
    "response_body_len",
    "ct_srv_src",
    "ct_state_ttl",
    "ct_dst_ltm",
    "ct_src_dport_ltm",
    "ct_dst_sport_ltm",
    "ct_dst_src_ltm",
    "is_ftp_login",
    "ct_ftp_cmd",
    "ct_flw_http_mthd",
    "ct_src_ltm",
    "ct_srv_dst",
    "is_sm_ips_ports",
]

CATEGORICAL_FEATURES = [
    "proto",
    "service",
    "state",
]

NUMERICAL_FEATURES = [
    column
    for column in FEATURE_COLUMNS
    if column not in CATEGORICAL_FEATURES
]


# --------------------------------------------------
# Feature extraction
# --------------------------------------------------

def main():

    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Input file not found: {INPUT_FILE}"
        )

    df = pd.read_csv(INPUT_FILE)

    if df.empty:
        print("No flows available.")
        return

    print("\n========== UNSW-NB15 V2 FEATURE EXTRACTION ==========")

    print("Input flows:", len(df))
    print("Available collector columns:", len(df.columns))

    # Verify that the collector provides every model feature.
    missing_columns = [
        column
        for column in FEATURE_COLUMNS
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            "Collector is missing required columns:\n"
            + "\n".join(missing_columns)
        )

    # Select only the features expected by the trained model.
    extracted = df[FEATURE_COLUMNS].copy()

    # Convert numerical columns safely.
    for column in NUMERICAL_FEATURES:
        extracted[column] = pd.to_numeric(
            extracted[column],
            errors="coerce"
        )

    # Replace infinite values with NaN.
    extracted[NUMERICAL_FEATURES] = (
        extracted[NUMERICAL_FEATURES]
        .replace([np.inf, -np.inf], np.nan)
    )

    # Normalize categorical values.
    for column in CATEGORICAL_FEATURES:
        extracted[column] = (
            extracted[column]
            .astype("string")
            .str.strip()
        )

    extracted["proto"] = extracted["proto"].str.lower()
    extracted["service"] = extracted["service"].str.lower()
    extracted["state"] = extracted["state"].str.upper()

    # Save without inventing values for unavailable features.
    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    extracted.to_csv(
        OUTPUT_FILE,
        index=False
    )

    # --------------------------------------------------
    # Diagnostics
    # --------------------------------------------------

    print("\n========== OUTPUT SUMMARY ==========")

    print("Observations:", len(extracted))
    print("Features:", len(extracted.columns))
    print("Output:", OUTPUT_FILE)

    print("\nCategorical distributions:")

    for column in CATEGORICAL_FEATURES:
        print(f"\n{column}:")
        print(
            extracted[column]
            .value_counts(dropna=False)
            .to_string()
        )

    missing_counts = extracted.isna().sum()
    missing_counts = missing_counts[missing_counts > 0]

    print("\n========== MISSING FEATURE ANALYSIS ==========")

    if missing_counts.empty:
        print("No missing values.")
    else:
        print(missing_counts.to_string())

    print(
        "\nTotal missing values:",
        int(extracted.isna().sum().sum())
    )

    print("\nMissing percentage by feature:")

    missing_percentages = (
        extracted.isna().mean() * 100
    ).sort_values(ascending=False)

    print(
        missing_percentages[
            missing_percentages > 0
        ].round(2).to_string()
    )

    print("\n========== VALIDATION ==========")

    print(
        "Expected feature count:",
        len(FEATURE_COLUMNS)
    )

    print(
        "Actual feature count:",
        len(extracted.columns)
    )

    print(
        "Duplicate columns:",
        extracted.columns.duplicated().sum()
    )

    print(
        "Schema valid:",
        list(extracted.columns) == FEATURE_COLUMNS
    )


if __name__ == "__main__":
    main()
