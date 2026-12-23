import json
import pandas as pd
from pathlib import Path

# Project paths
DOCKER_FILE = Path("dataset/raw/docker_events.jsonl")
FALCO_FILE = Path("dataset/raw/normal/events.json")
NGINX_FILE = Path("dataset/processed/nginx_features.csv")
OUTPUT_FILE = Path("dataset/processed/unified_features.csv")

WINDOW = "60s"

records = []


def add_record(container_id, timestamp, event_type, **features):
    records.append({
        "container_id": container_id,
        "timestamp": pd.to_datetime(timestamp, utc=True),
        "event_type": event_type,
        **features
    })


# --------------------------------------------------
# 1. Docker events
# --------------------------------------------------

if DOCKER_FILE.exists():
    with DOCKER_FILE.open() as file:
        for line in file:
            event = json.loads(line)

            if event.get("Type") != "container":
                continue

            actor = event.get("Actor", {})
            container_id = actor.get("ID", "")
            action = event.get("Action", "")

            if not container_id:
                continue

            timestamp = event.get("timeNano")

            if timestamp:
                timestamp = pd.to_datetime(timestamp, unit="ns", utc=True)
            else:
                timestamp = pd.to_datetime(event["time"], unit="s", utc=True)

            add_record(
                container_id,
                timestamp,
                "docker",
                docker_starts=int(action == "start"),
                docker_stops=int(action in ("stop", "die", "kill")),
                docker_events=1
            )


# --------------------------------------------------
# 2. Falco alerts
# --------------------------------------------------

if FALCO_FILE.exists():
    with FALCO_FILE.open() as file:
        for line in file:
            if not line.strip():
                continue

            event = json.loads(line)
            fields = event.get("output_fields", {})

            container_id = fields.get("container.id", "host")
            if not container_id:
                container_id = "host"

            timestamp = event.get("time")

            if not timestamp:
                continue

            add_record(
                container_id,
                timestamp,
                "falco",
                falco_alerts=1,
                sensitive_file_access=int(
                    fields.get("fd.name", "").startswith(
                        ("/etc/shadow", "/etc/passwd")
                    )
                ),
                root_activity=int(fields.get("user.uid") == 0)
            )


# --------------------------------------------------
# 3. Nginx HTTP features
# --------------------------------------------------

if NGINX_FILE.exists():
    nginx = pd.read_csv(NGINX_FILE)

    for _, row in nginx.iterrows():
        timestamp = pd.to_datetime(row["timestamp"], utc=True)

        add_record(
            "59ea311c109b53f38735f9ff9fbcf981afc730d0b0aa68fd34415bd553654d4c",
            timestamp,
            "nginx",
            http_requests=int(row["http_requests"]),
            http_2xx=int(row["http_2xx"]),
            http_4xx=int(row["http_4xx"]),
            http_5xx=int(row["http_5xx"]),
            get_count=int(row["get_count"]),
            post_count=int(row["post_count"]),
            unique_client_ips=int(row["unique_client_ips"]),
            avg_response_bytes=float(row["avg_response_bytes"])
        )


# --------------------------------------------------
# 4. Aggregate into 60-second windows
# --------------------------------------------------

if not records:
    raise SystemExit("No events found. Check the input files.")

df = pd.DataFrame(records)

# Group by container and time window
df["timestamp"] = df["timestamp"].dt.floor(WINDOW)

# Create consistent feature columns
feature_columns = [
    "docker_starts",
    "docker_stops",
    "docker_events",
    "falco_alerts",
    "sensitive_file_access",
    "root_activity",
    "http_requests",
    "http_2xx",
    "http_4xx",
    "http_5xx",
    "get_count",
    "post_count",
    "unique_client_ips",
    "avg_response_bytes"
]

for column in feature_columns:
    if column not in df.columns:
        df[column] = 0

# Sum event counts, average response size
result = df.groupby(
    ["container_id", "timestamp"],
    as_index=False
).agg({
    **{col: "sum" for col in feature_columns if col != "avg_response_bytes"},
    "avg_response_bytes": "mean"
})

result = result.sort_values(["timestamp", "container_id"])

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
result.to_csv(OUTPUT_FILE, index=False)

print(f"Processed {len(records)} raw feature records.")
print(f"Generated {len(result)} unified time windows.")
print(f"Saved to: {OUTPUT_FILE}")

print("\nUnified dataset:")
print(result.to_string(index=False))
