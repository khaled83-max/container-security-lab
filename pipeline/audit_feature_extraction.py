
import pandas as pd
from pathlib import Path

INPUT = Path("dataset/processed/audit_events.csv")
OUTPUT = Path("dataset/processed/audit_features.csv")

WINDOW_SIZE = "60s"

# Load collected Linux Audit events
if not INPUT.exists():
    raise SystemExit(f"Input file not found: {INPUT}")

df = pd.read_csv(INPUT)

required_columns = [
    "timestamp",
    "pid",
    "comm",
    "container_id",
    "container_name",
    "attribution_method",
    "process_role",
]

missing = [col for col in required_columns if col not in df.columns]

if missing:
    raise SystemExit(f"Missing required columns: {missing}")

# Keep only attributed container workload events
df = df[
    df["container_id"].notna()
    & (df["process_role"] == "container_workload_candidate")
].copy()

if df.empty:
    raise SystemExit("No attributed workload events found.")

# Parse timestamps and create 60-second windows
df["timestamp"] = pd.to_datetime(
    df["timestamp"],
    format="mixed",
    utc=True,
    errors="coerce"
)

df = df.dropna(subset=["timestamp"])
df["window"] = df["timestamp"].dt.floor(WINDOW_SIZE)

# Normalize process names
df["comm"] = df["comm"].fillna("unknown").astype(str)

shells = ["sh", "bash", "ash", "zsh"]
startup_processes = [
    "docker-entrypoi",
    "find",
    "sort",
    "seq",
]

# Aggregate process activity per container and time window
features = df.groupby(
    ["container_id", "container_name", "window"]
).agg(
    process_executions=("pid", "count"),

    unique_processes=("comm", "nunique"),

    id_count=("comm", lambda x: (x == "id").sum()),
    date_count=("comm", lambda x: (x == "date").sum()),
    ls_count=("comm", lambda x: (x == "ls").sum()),
    sleep_count=("comm", lambda x: (x == "sleep").sum()),

    shell_count=("comm", lambda x: x.isin(shells).sum()),

    startup_processes=(
        "comm",
        lambda x: x.isin(startup_processes).sum()
    ),

    direct_attributions=(
        "attribution_method",
        lambda x: (x == "direct_containerd_shim_parent").sum()
    ),

    ancestry_attributions=(
        "attribution_method",
        lambda x: (x == "process_ancestry_via_runtime").sum()
    ),

).reset_index()

# Rename the time-window column
features = features.rename(columns={"window": "timestamp"})

# Sort chronologically
features = features.sort_values(
    ["container_name", "timestamp"]
).reset_index(drop=True)

# Save results
OUTPUT.parent.mkdir(parents=True, exist_ok=True)
features.to_csv(OUTPUT, index=False)

print("\n===== AUDIT FEATURE EXTRACTION =====")
print(f"Input workload events: {len(df)}")
print(f"Generated feature windows: {len(features)}")
print(f"Containers: {features['container_name'].nunique()}")

print("\n===== PROCESS FEATURE COLUMNS =====")
print(features.columns.tolist())

print("\n===== WINDOWS BY CONTAINER =====")
print(features.groupby("container_name").size())

print("\n===== FEATURE SAMPLE =====")
print(features.head(10).to_string(index=False))

print(f"\nSaved: {OUTPUT}")
