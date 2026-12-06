
import json
import csv
import sys
from pathlib import Path
from datetime import datetime, timezone

INPUT_FILE = Path("dataset/raw/normal/events.json")
OUTPUT_FILE = Path("dataset/processed/falco_events.csv")


def parse_falco_event(event):
    fields = event.get("output_fields", {})

    return {
        "timestamp": event.get("time"),
        "hostname": event.get("hostname"),
        "rule": event.get("rule"),
        "priority": event.get("priority"),
        "source": event.get("source"),
        "event_type": fields.get("evt.type"),
        "process": fields.get("proc.name"),
        "parent_process": fields.get("proc.pname"),
        "command": fields.get("proc.cmdline"),
        "user": fields.get("user.name"),
        "uid": fields.get("user.uid"),
        "file": fields.get("fd.name"),
        "container_id": fields.get("container.id"),
        "container_name": fields.get("container.name"),
        "mitre_tags": ",".join(event.get("tags", [])),
        "output": event.get("output"),
    }


def main():
    if not INPUT_FILE.exists():
        print(f"Input file not found: {INPUT_FILE}")
        sys.exit(1)

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    records = []

    with INPUT_FILE.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            try:
                event = json.loads(line)
                records.append(parse_falco_event(event))
            except json.JSONDecodeError:
                print(f"Skipping invalid JSON at line {line_number}")

    if not records:
        print("No valid Falco events found.")
        return

    fieldnames = list(records[0].keys())

    with OUTPUT_FILE.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)

    print(f"Collected {len(records)} Falco events.")
    print(f"Dataset saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
