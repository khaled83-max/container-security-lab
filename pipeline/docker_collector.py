
import csv
import json
import subprocess
from pathlib import Path
from datetime import datetime, timezone

OUTPUT_FILE = Path("dataset/raw/docker_events.jsonl")
CSV_FILE = Path("dataset/processed/docker_events.csv")


def collect_events():
    command = [
        "docker", "events",
        "--format", "{{json .}}"
    ]

    print("Collecting Docker events...")
    print("Press Ctrl+C to stop.")

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1
    ) as process:

        try:
            with OUTPUT_FILE.open("a", encoding="utf-8") as output:
                for line in process.stdout:
                    line = line.strip()

                    if not line:
                        continue

                    try:
                        event = json.loads(line)
                        event["collected_at"] = datetime.now(
                            timezone.utc
                        ).isoformat()

                        output.write(json.dumps(event) + "\n")
                        output.flush()

                        print(
                            event.get("Type"),
                            event.get("Action"),
                            event.get("Actor", {}).get("ID", "")[:12]
                        )

                    except json.JSONDecodeError:
                        print("Skipping invalid Docker event")

        except KeyboardInterrupt:
            print("\nStopping collector...")

        finally:
            process.terminate()


if __name__ == "__main__":
    collect_events()
