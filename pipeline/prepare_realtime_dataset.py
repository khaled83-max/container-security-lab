#!/usr/bin/env python3

import csv
from pathlib import Path

import pandas as pd


MANIFEST = Path("dataset/realtime/session_manifest.csv")
OUTPUT = Path(
    "dataset/realtime/features/combined_labeled_dataset_20261220.csv"
)

FALCO_COLUMNS = [
    "falco_total_events",
    "falco_nmap_scan_events",
    "falco_nmap_exec_events",
    "falco_critical_events",
    "falco_detected",
    "falco_container_names",
    "falco_container_ids",
    "falco_rules",
]


def load_manifest():
    with MANIFEST.open("r", newline="") as f:
        return list(csv.DictReader(f))


def main():
    if OUTPUT.exists():
        raise SystemExit(f"[STOP] Output already exists: {OUTPUT}")

    sessions = load_manifest()

    if len(sessions) != 2:
        raise SystemExit(
            f"[STOP] Expected 2 manifest sessions, found {len(sessions)}"
        )

    frames = []

    for session in sessions:
        label = session["label"]
        session_id = session["session_id"]

        if label == "attack":
            source = Path(session["correlated_dataset"])
            falco_status = "collected"

        elif label == "benign":
            source = Path(session["network_source"])
            falco_status = "not_collected"

        else:
            raise SystemExit(f"[STOP] Unsupported label: {label}")

        if not source.is_file():
            raise SystemExit(f"[STOP] Source file not found: {source}")

        df = pd.read_csv(source)

        required = {
            "window_start",
            "window_end",
            "total_packets",
            "total_bytes",
        }

        missing = required - set(df.columns)
        if missing:
            raise SystemExit(
                f"[STOP] Missing columns in {source}: {sorted(missing)}"
            )

        df["window_start"] = pd.to_datetime(
            df["window_start"], utc=True
        )
        df["window_end"] = pd.to_datetime(
            df["window_end"], utc=True
        )

        start = pd.to_datetime(session["start_time_utc"], utc=True)
        end = pd.to_datetime(session["end_time_utc"], utc=True)

        # Every row starts as unknown.
        df["label"] = "unknown"
        df["session_id"] = ""
        df["scenario"] = ""
        df["ground_truth"] = ""
        df["falco_observation_status"] = falco_status

        # A window must be fully inside the registered session.
        inside_session = (
            (df["window_start"] >= start)
            & (df["window_end"] <= end)
        )

        active = df["total_packets"].fillna(0) > 0

        if label == "attack":
            # Preserve only the confirmed Nmap attack window.
            if "falco_nmap_scan_events" not in df.columns:
                raise SystemExit(
                    "[STOP] Nmap correlation data has no scan-event column."
                )

            confirmed = (
                inside_session
                & active
                & (df["falco_nmap_scan_events"].fillna(0) > 0)
            )

            if int(confirmed.sum()) != 1:
                raise SystemExit(
                    "[STOP] Expected exactly one confirmed Nmap attack window."
                )

        else:
            # Benign ground truth comes from the controlled active capture.
            confirmed = inside_session & active

            if int(confirmed.sum()) != 4:
                raise SystemExit(
                    "[STOP] Expected exactly four active benign windows."
                )

        df.loc[confirmed, "label"] = label
        df.loc[confirmed, "session_id"] = session_id
        df.loc[confirmed, "scenario"] = session["scenario"]
        df.loc[confirmed, "ground_truth"] = session["ground_truth"]

        # Preserve Falco values where available. Missing benign Falco
        # telemetry remains NaN, not zero.
        for column in FALCO_COLUMNS:
            if column not in df.columns:
                df[column] = pd.NA

        df["source_dataset"] = str(source)
        frames.append(df)

    combined = pd.concat(frames, ignore_index=True, sort=False)

    combined = combined.sort_values(
        "window_start"
    ).reset_index(drop=True)

    if combined["label"].value_counts().to_dict() != {
        "unknown": 55,
        "attack": 1,
        "benign": 4,
    }:
        raise SystemExit(
            "[STOP] Unexpected label distribution:\n"
            + str(combined["label"].value_counts().to_dict())
        )

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    combined.to_csv(OUTPUT, index=False)

    print("========== DATASET PREPARATION ==========")
    print("Output:", OUTPUT)
    print("Rows:", len(combined))
    print("\nLabels:")
    print(combined["label"].value_counts().to_string())

    print("\nFalco observation status:")
    print(
        combined["falco_observation_status"]
        .value_counts()
        .to_string()
    )

    print("\nConfirmed session rows:")
    print(
        combined.loc[
            combined["label"] != "unknown",
            ["session_id", "scenario", "label"]
        ].to_string(index=False)
    )

    print("\nMissing Falco values by observation status:")
    print(
        combined.groupby("falco_observation_status")[
            "falco_total_events"
        ].apply(lambda s: s.isna().sum()).to_string()
    )

    print("\n[OK] Original source datasets were not modified.")
    print("=========================================")


if __name__ == "__main__":
    main()
