#!/usr/bin/env python3

import pandas as pd
import numpy as np

from pathlib import Path


# --------------------------------------------------
# Configuration
# --------------------------------------------------

INPUT_FILE = Path("results/unsw/live_flows.csv")

OUTPUT_FILE = Path(
    "results/unsw/live_model_features.csv"
)


# --------------------------------------------------
# Model feature schema
# --------------------------------------------------

NUMERICAL_FEATURES = [
    "dur", "spkts", "dpkts", "sbytes", "dbytes",
    "rate", "sttl", "dttl", "sload", "dload",
    "sloss", "dloss", "sinpkt", "dinpkt", "sjit",
    "djit", "swin", "stcpb", "dtcpb", "dwin",
    "tcprtt", "synack", "ackdat", "smean", "dmean",
    "trans_depth", "response_body_len", "ct_srv_src",
    "ct_state_ttl", "ct_dst_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "is_ftp_login",
    "ct_ftp_cmd", "ct_flw_http_mthd", "ct_src_ltm",
    "ct_srv_dst", "is_sm_ips_ports"
]

CATEGORICAL_FEATURES = [
    "proto", "service", "state"
]

FEATURE_COLUMNS = (
    NUMERICAL_FEATURES + CATEGORICAL_FEATURES
)


# --------------------------------------------------
# Service identification
# --------------------------------------------------

SERVICE_PORTS = {
    21: "ftp",
    20: "ftp-data",
    25: "smtp",
    53: "dns",
    22: "ssh",
    80: "http",
    110: "pop3",
    161: "snmp",
}


def identify_service(src_port, dst_port):

    for port in (dst_port, src_port):
        if port in SERVICE_PORTS:
            return SERVICE_PORTS[port]

    return "-"


# --------------------------------------------------
# TCP state approximation
# --------------------------------------------------

def identify_state(row):

    if row["proto"] == "udp":
        return "INT"

    syn = row["syn_packets"]
    ack = row["ack_packets"]
    fin = row["fin_packets"]
    rst = row["rst_packets"]

    if rst > 0:
        return "RST"

    if fin > 0:
        return "FIN"

    if syn > 0 and ack > 0:
        return "CON"

    if syn > 0:
        return "REQ"

    return "INT"


# --------------------------------------------------
# Feature extraction
# --------------------------------------------------

def extract_features(row):

    features = {
        column: np.nan
        for column in NUMERICAL_FEATURES
    }

    # Directly available features
    for column in [
        "dur", "spkts", "dpkts",
        "sbytes", "dbytes", "rate",
        "smean", "dmean"
    ]:
        features[column] = row[column]

    # Load calculations
    duration = row["dur"]

    if duration > 0:
        features["sload"] = (
            row["sbytes"] * 8 / duration
        )

        features["dload"] = (
            row["dbytes"] * 8 / duration
        )
    else:
        features["sload"] = 0.0
        features["dload"] = 0.0

    # Same IP / port indicator
    features["is_sm_ips_ports"] = int(
        row["src_ip"] == row["dst_ip"]
        and row["src_port"] == row["dst_port"]
    )

    # Categorical features
    service = identify_service(
        int(row["src_port"]),
        int(row["dst_port"])
    )

    state = identify_state(row)

    return {
        **features,
        "proto": row["proto"],
        "service": service,
        "state": state,
    }


# --------------------------------------------------
# Main
# --------------------------------------------------

def main():

    if not INPUT_FILE.exists():
        raise FileNotFoundError(INPUT_FILE)

    df = pd.read_csv(INPUT_FILE)

    if df.empty:
        print("No flows available.")
        return

    extracted = pd.DataFrame(
        [extract_features(row) for _, row in df.iterrows()],
        columns=FEATURE_COLUMNS
    )

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    extracted.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print("\n========== FEATURE EXTRACTION ==========")
    print("Input flows:", len(df))
    print("Output observations:", len(extracted))
    print("Features:", len(FEATURE_COLUMNS))
    print("Output:", OUTPUT_FILE)

    print("\nCategorical distributions:")

    for column in CATEGORICAL_FEATURES:
        print(f"\n{column}:")
        print(extracted[column].value_counts().to_string())

    print("\nMissing values:")
    print(
        extracted.isna().sum()[
            extracted.isna().sum() > 0
        ].to_string()
    )


if __name__ == "__main__":
    main()
