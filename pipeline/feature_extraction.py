
import json
import pandas as pd
from pathlib import Path

FALCO_FILE = Path("dataset/raw/normal/events.json")
DOCKER_FILE = Path("dataset/raw/docker_events.jsonl")
OUTPUT_FILE = Path("dataset/processed/features.csv")

WINDOW = "60s"


def load_json_lines(path):
    events = []

    if not path.exists():
        print(f"Missing file: {path}")
        return events

    with path.open(encoding="utf-8") as file:
        for line in file:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                print("Skipping invalid JSON")

    return events


def build_features():
    falco_events = load_json_lines(FALCO_FILE)
    docker_events = load_json_lines(DOCKER_FILE)

    records = []

    # Falco security alerts
    for event in falco_events:
        fields = event.get("output_fields", {})
        container_id = fields.get("container.id", "host")

        records.append({
            "timestamp": event.get("time"),
            "container_id": container_id,
            "event_type": fields.get("evt.type", "unknown"),
            "process": fields.get("proc.name", ""),
            "user": fields.get("user.name", ""),
            "file": fields.get("fd.name", ""),
            "rule": event.get("rule", ""),
            "source": "falco"
        })

    # Docker container and network events
    for event in docker_events:
        event_type = event.get("Type")

        # Ignore image and unrelated Docker events.
        if event_type not in ("container", "network"):
            continue

        actor = event.get("Actor", {})
        attributes = actor.get("Attributes", {})

        container_id = actor.get("ID", "")

        if event_type == "network":
            container_id = attributes.get("container", "")

        if not container_id:
            continue

        timestamp = event.get("timeNano")

        records.append({
            "timestamp": (
                pd.to_datetime(timestamp, unit="ns", utc=True).isoformat()
                if timestamp else None
            ),
            "container_id": container_id,
            "event_type": event.get("Action", "unknown"),
            "process": "",
            "user": "",
            "file": "",
            "rule": "",
            "source": "docker"
        })

    if not records:
        print("No events available.")
        return

    df = pd.DataFrame(records)

    df["timestamp"] = pd.to_datetime(
        df["timestamp"], utc=True, errors="coerce"
    )

    df = df.dropna(subset=["timestamp"])

    # Numerical features
    df["is_exec"] = (
        (df["source"] == "falco") &
        df["event_type"].isin(["execve", "execveat"])
    ).astype(int)

    df["is_sensitive_access"] = df["file"].str.contains(
        r"/etc/shadow|/etc/passwd|\.env|secret",
        case=False, regex=True, na=False
    ).astype(int)

    df["is_falco_alert"] = (
        df["source"] == "falco"
    ).astype(int)

    df["is_root"] = (
        df["user"].isin(["root", "0"])
    ).astype(int)

    df["is_network_event"] = (
        (df["source"] == "docker") &
        df["event_type"].isin(["connect", "disconnect"])
    ).astype(int)

    df["is_container_start"] = (
        (df["source"] == "docker") &
        (df["event_type"] == "start")
    ).astype(int)

    df["is_container_stop"] = (
        (df["source"] == "docker") &
        df["event_type"].isin(["stop", "die"])
    ).astype(int)

    # Aggregate by container and time window
    df = df.set_index("timestamp")

    features = df.groupby([
        "container_id",
        pd.Grouper(freq=WINDOW)
    ]).agg(
        total_events=("event_type", "count"),
        exec_count=("is_exec", "sum"),
        sensitive_file_access=("is_sensitive_access", "sum"),
        falco_alerts=("is_falco_alert", "sum"),
        root_activity=("is_root", "sum"),
        network_events=("is_network_event", "sum"),
        container_starts=("is_container_start", "sum"),
        container_stops=("is_container_stop", "sum")
    ).reset_index()

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    features.to_csv(OUTPUT_FILE, index=False)

    print(f"Processed {len(records)} raw events.")
    print(f"Generated {len(features)} feature windows.")
    print(f"Saved: {OUTPUT_FILE}")
    print(features.to_string(index=False))


if __name__ == "__main__":
    build_features()
