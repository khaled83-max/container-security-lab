import json
import pandas as pd
from pathlib import Path

EVIDENCE_DIR = Path("dataset/raw/evidence")
OUTPUT_FILE = Path("dataset/processed/detection_results.csv")

SCENARIOS = {
    "s1_shell_execution.json": "S1",
    "s2_sensitive_file_access.json": "S2",
    "s3_docker_socket_access.json": "S3",
    "s4_nmap_network_scan.json": "S4",
    "s5_binary_execution.json": "S5",
    "s6_binary_modification.json": "S6",
}

LAB_CONTAINERS = {"web-root", "sockbox", "attacker", "privbox"}

records = []

for filename, scenario in SCENARIOS.items():

    path = EVIDENCE_DIR / filename

    if not path.exists():
        print(f"Missing: {path}")
        continue

    with path.open(encoding="utf-8") as file:

        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            fields = event.get("output_fields", {})
            container = fields.get("container.name")

            # Exclude host events and unrelated desktop activity.
            if container not in LAB_CONTAINERS:
                continue

            records.append({
                "scenario": scenario,
                "timestamp": event.get("time"),
                "rule": event.get("rule"),
                "priority": event.get("priority"),
                "container": container,
                "container_id": fields.get("container.id"),
                "image": (
                    f"{fields.get('container.image.repository', '')}:"
                    f"{fields.get('container.image.tag', '')}"
                ),
                "process": fields.get("proc.name", ""),
                "parent_process": fields.get("proc.pname", ""),
                "command": fields.get("proc.cmdline", ""),
                "executable": fields.get("proc.exe", ""),
                "file": fields.get("fd.name", ""),
                "network_ip": fields.get("fd.sip", ""),
                "network_port": fields.get("fd.sport", ""),
                "user": fields.get("user.name", ""),
                "mitre_tags": ",".join(event.get("tags", [])),
            })

df = pd.DataFrame(records)

OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
df.to_csv(OUTPUT_FILE, index=False)

print(f"\nTotal detection records: {len(df)}")
print(f"Saved to: {OUTPUT_FILE}")

if not df.empty:
    print("\nRecords per scenario:")
    print(df["scenario"].value_counts().sort_index())

    print("\nRecords per container:")
    print(df["container"].value_counts())