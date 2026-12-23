import json
from pathlib import Path

import pandas as pd

NETWORK_FILE = Path(
    "dataset/realtime/features/vulnlab_network_features_scan.csv"
)
FALCO_FILE = Path(
    "dataset/realtime/falco/nmap_scan_20261220.log"
)
OUTPUT_FILE = Path(
    "dataset/realtime/features/nmap_correlated_dataset.csv"
)

# --------------------------------------------------
# 1. Load network observations
# --------------------------------------------------

network = pd.read_csv(NETWORK_FILE)

network["window_start"] = pd.to_datetime(
    network["window_start"], utc=True
)
network["window_end"] = pd.to_datetime(
    network["window_end"], utc=True
)

# --------------------------------------------------
# 2. Parse Falco JSONL records
# --------------------------------------------------

events = []

with FALCO_FILE.open() as file:
    for line_number, line in enumerate(file, start=1):
        line = line.strip()

        if not line:
            continue

        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            print(f"[WARNING] Invalid JSON at line {line_number}")
            continue

        fields = record.get("output_fields", {})

        event_time = record.get("time")

        if not event_time:
            continue

        events.append({
            "time": pd.to_datetime(event_time, utc=True),
            "rule": record.get("rule", "unknown"),
            "priority": record.get("priority", "unknown"),
            "process": fields.get("proc.name", ""),
            "event_type": fields.get("evt.type", ""),
            "container": fields.get("container.name", ""),
            "container_id": fields.get("container.id", ""),
            "server_ip": fields.get("fd.sip", ""),
            "server_port": fields.get("fd.sport", None),
        })

falco = pd.DataFrame(events)

if falco.empty:
    raise RuntimeError("No valid Falco events found.")

# --------------------------------------------------
# 3. Correlate events with network windows
# --------------------------------------------------

results = []

for _, row in network.iterrows():

    start = row["window_start"]
    end = row["window_end"]

    matched = falco[
        (falco["time"] >= start) &
        (falco["time"] <= end)
    ]

    nmap_scan = matched[
        matched["rule"] == "Nmap Network Scan from Container"
    ]

    nmap_exec = matched[
        (matched["process"].str.lower() == "nmap") &
        (matched["event_type"] == "execve")
    ]

    critical = matched[
        matched["priority"].str.lower() == "critical"
    ]

    # Only positive Nmap evidence establishes this attack label.
    is_attack = len(nmap_scan) > 0 or len(nmap_exec) > 0

    result = row.to_dict()

    result.update({
        "falco_total_events": len(matched),
        "falco_nmap_scan_events": len(nmap_scan),
        "falco_nmap_exec_events": len(nmap_exec),
        "falco_critical_events": len(critical),
        "falco_detected": len(matched) > 0,
        "falco_container_names": ",".join(
            sorted(set(matched["container"].dropna()) - {""})
        ),
        "falco_container_ids": ",".join(
            sorted(set(matched["container_id"].dropna()) - {""})
        ),
        "falco_rules": " | ".join(
            sorted(set(matched["rule"].dropna()))
        ),
        "label": "attack" if is_attack else "unknown",
    })

    results.append(result)

# --------------------------------------------------
# 4. Save correlated dataset
# --------------------------------------------------

correlated = pd.DataFrame(results)

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
correlated.to_csv(OUTPUT_FILE, index=False)

# --------------------------------------------------
# 5. Report
# --------------------------------------------------

print("\n========== FALCO + NETWORK CORRELATION ==========")
print("Network rows:", len(network))
print("Falco events:", len(falco))
print("Attack windows:", (correlated["label"] == "attack").sum())
print("Unknown windows:", (correlated["label"] == "unknown").sum())

print("\n========== CORRELATED WINDOWS ==========")

columns = [
    "window_start",
    "window_end",
    "total_packets",
    "tcp_packets",
    "syn_packets",
    "rst_packets",
    "falco_nmap_scan_events",
    "falco_nmap_exec_events",
    "falco_critical_events",
    "falco_container_names",
    "label",
]

print(correlated[columns].to_string(index=False))

print("\nSaved:", OUTPUT_FILE)
print("=================================================")
