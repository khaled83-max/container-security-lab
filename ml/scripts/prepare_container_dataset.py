from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]

FEATURES = [
    "total_packets", "total_bytes", "tcp_packets", "udp_packets",
    "icmp_packets", "icmpv6_packets", "other_packets",
    "incoming_packets", "outgoing_packets", "internal_packets",
    "other_direction_packets", "unique_src_ips", "unique_dst_ips",
    "unique_observed_dst_ports", "syn_packets", "rst_packets",
    "fin_packets"
]

def load_data(filename):
    df = pd.read_csv(ROOT / filename)

    if not df["interface"].eq("br-ef628e5578b1").all():
        raise ValueError(f"Unexpected interface in {filename}")

    missing = set(FEATURES + ["window_start", "window_end"]) - set(df.columns)
    if missing:
        raise ValueError(f"Missing columns: {missing}")

    return df.sort_values("window_start").copy()

# Session 1: four active windows verified benign.
p1 = "dataset/realtime/features/vulnlab_network_features_benign.csv"
df1 = load_data(p1)
df1["label"] = "unknown"
df1.loc[df1["total_packets"] > 0, "label"] = "benign"
df1["session_id"] = "benign_http_db_20261220"
df1["source_file"] = p1

# Session 2: only the first seven active windows are verified benign.
p2 = "dataset/realtime/features/vulnlab_network_features_benign_2.csv"
df2 = load_data(p2)
df2["label"] = "unknown"

active = df2.index[df2["total_packets"] > 0].tolist()
if len(active) < 7:
    raise ValueError("Expected at least seven active windows in session 2")

df2.loc[active[:7], "label"] = "benign"
df2["session_id"] = "benign_http_db_20261220_2"
df2["source_file"] = p2

# Nmap session: one Falco-confirmed attack, remaining rows unknown.
p3 = "dataset/realtime/features/nmap_correlated_dataset.csv"
df3 = load_data(p3)

if "label" not in df3 or (df3["label"] == "attack").sum() != 1:
    raise ValueError("Expected exactly one confirmed attack observation")

df3["session_id"] = "nmap_scan_20261220"
df3["source_file"] = p3

# Combine without modifying original files.
df = pd.concat([df1, df2, df3], ignore_index=True, sort=False)
df["label"] = df["label"].fillna("unknown")
df[FEATURES] = df[FEATURES].apply(pd.to_numeric, errors="coerce")

if df[FEATURES].isna().any().any():
    raise ValueError("Missing or invalid numerical features detected")

metadata = [
    "session_id", "label", "window_start", "window_end",
    "interface", "source_file"
]

evidence = [
    c for c in [
        "falco_total_events", "falco_nmap_scan_events",
        "falco_nmap_exec_events", "falco_critical_events",
        "falco_detected", "falco_container_names", "falco_rules"
    ] if c in df.columns
]

output = ROOT / "ml/datasets/container_network_dataset.csv"
df[metadata + FEATURES + evidence].to_csv(output, index=False)

print("\n========== CONTAINER ML DATASET ==========")
print("Output:", output)
print("Total rows:", len(df))
print("\nLabels:")
print(df["label"].value_counts().to_string())

print("\nSession breakdown:")
print(df.groupby(["session_id", "label"]).size().to_string())

print("\nNetwork features:", len(FEATURES))
print("Interface counts:")
print(df["interface"].value_counts().to_string())

print("\nDuplicate session/window pairs:",
      df.duplicated(["session_id", "window_start", "window_end"]).sum())

print("\nOriginal datasets were not modified.")
