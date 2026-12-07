import json
import pandas as pd
from pathlib import Path

DOCKER_FILE = Path("dataset/raw/docker_events.jsonl")
NGINX_FILE = Path("dataset/processed/nginx_features.csv")
OUTPUT_FILE = Path("dataset/processed/unified_features_candidate.csv")

WINDOW = "60s"

DOCKER_FEATURES = [
    "docker_events",
    "docker_creates",
    "docker_starts",
    "docker_kills",
    "docker_stop_requests",
    "docker_dies",
    "docker_destroys",
    "docker_restarts",
    "docker_network_connects",
    "docker_network_disconnects",
    "docker_other_events",
]

NGINX_FEATURES = [
    "http_requests",
    "http_2xx",
    "http_4xx",
    "http_5xx",
    "get_count",
    "post_count",
    "unique_client_ips",
    "avg_response_bytes",
]

records = []


def add_record(container_id, container_name, session, timestamp, **features):
    records.append({
        "container_id": container_id,
        "container_name": container_name,
        "session": session,
        "timestamp": pd.to_datetime(timestamp, utc=True).floor(WINDOW),
        **features
    })


# --------------------------------------------------
# 1. Read Docker events and build container mappings
# --------------------------------------------------

with DOCKER_FILE.open("r", encoding="utf-8") as file:
    docker_events = [json.loads(line) for line in file if line.strip()]

name_to_id = {}
id_to_name = {}

for event in docker_events:
    if event.get("Type") != "container":
        continue

    actor = event.get("Actor", {})
    container_id = actor.get("ID")
    container_name = actor.get("Attributes", {}).get("name")

    if container_id and container_name:
        name_to_id[container_name] = container_id
        id_to_name[container_id] = container_name


print("Docker container mappings:")
for name, container_id in name_to_id.items():
    print(f"  {name}: {container_id[:12]}")


# --------------------------------------------------
# 2. Extract Docker container and network events
# --------------------------------------------------

action_features = {
    "create": "docker_creates",
    "start": "docker_starts",
    "kill": "docker_kills",
    "stop": "docker_stop_requests",
    "die": "docker_dies",
    "destroy": "docker_destroys",
    "restart": "docker_restarts",
    "connect": "docker_network_connects",
    "disconnect": "docker_network_disconnects",
}

for event in docker_events:
    event_type = event.get("Type")
    action = event.get("Action", "unknown")
    actor = event.get("Actor", {})
    attributes = actor.get("Attributes", {})

    if event_type == "container":
        container_id = actor.get("ID")
        container_name = attributes.get("name", "unknown")

    elif event_type == "network":
        container_id = attributes.get("container")
        container_name = id_to_name.get(container_id, "unknown")

    else:
        # Ignore image pulls and unrelated event types.
        continue

    if not container_id:
        continue

    timestamp = event.get("time")

    if timestamp is None:
        continue

    features = {name: 0 for name in DOCKER_FEATURES}
    features["docker_events"] = 1

    feature_name = action_features.get(action)

    if feature_name:
        features[feature_name] = 1
    else:
        features["docker_other_events"] = 1

    add_record(
        container_id=container_id,
        container_name=container_name,
        session="docker-lifecycle",
        timestamp=pd.to_datetime(timestamp, unit="s", utc=True),
        **features
    )


# --------------------------------------------------
# 3. Extract Nginx HTTP behavior
# --------------------------------------------------

nginx = pd.read_csv(NGINX_FILE)

required_columns = {
    "session",
    "timestamp",
    "container",
    *NGINX_FEATURES
}

missing = required_columns - set(nginx.columns)

if missing:
    raise ValueError(f"Missing Nginx columns: {sorted(missing)}")

for _, row in nginx.iterrows():
    container_name = row["container"]
    container_id = name_to_id.get(container_name)

    if not container_id:
        raise ValueError(
            f"No Docker container ID found for Nginx container "
            f"'{container_name}'. Check docker_events.jsonl."
        )

    features = {}

    for feature in NGINX_FEATURES:
        value = row[feature]

        if pd.isna(value):
            value = 0

        features[feature] = value

    add_record(
        container_id=container_id,
        container_name=container_name,
        session=row["session"],
        timestamp=row["timestamp"],
        **features
    )


# --------------------------------------------------
# 4. Aggregate by container, session and time window
# --------------------------------------------------

if not records:
    raise SystemExit("No Docker or Nginx records were extracted.")

df = pd.DataFrame(records)

numeric_features = DOCKER_FEATURES + NGINX_FEATURES

for feature in numeric_features:
    if feature not in df.columns:
        df[feature] = 0

df[numeric_features] = df[numeric_features].fillna(0)

result = (
    df.groupby(
        ["container_id", "container_name", "session", "timestamp"],
        as_index=False
    )[numeric_features]
    .sum()
)

result["avg_response_bytes"] = result["avg_response_bytes"].fillna(0)

result = result.sort_values(
    ["timestamp", "container_name", "session"]
).reset_index(drop=True)

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
result.to_csv(OUTPUT_FILE, index=False)

print("\n===== EXTRACTION SUMMARY =====")
print(f"Docker events read: {len(docker_events)}")
print(f"Raw feature records: {len(records)}")
print(f"Generated time windows: {len(result)}")
print(f"Unique containers: {result['container_name'].nunique()}")
print(f"Sessions: {result['session'].nunique()}")

print("\nWindows by session:")
print(
    result.groupby("session")
    .size()
    .to_string()
)

print("\nFeatures:")
print(result.columns.tolist())

print(f"\nSaved candidate dataset: {OUTPUT_FILE}")
