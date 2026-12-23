import re
import csv
import subprocess
from pathlib import Path
from datetime import datetime, timezone

OUTPUT = Path("dataset/processed/audit_events.csv")

def get_audit_events():
    result = subprocess.run(
        [
            "sudo", "ausearch",
            "-k", "lab_exec",
            "--start", "today",
            "--format", "raw"
        ],
        capture_output=True,
        text=True,
        check=True
    )
    return result.stdout.splitlines()

def parse_events(lines):
    events = {}

    for line in lines:
        match = re.search(
            r'msg=audit\((\d+\.\d+):(\d+)\):',
            line
        )

        if not match:
            continue

        timestamp, serial = match.groups()
        event = events.setdefault(serial, {
            "timestamp": datetime.fromtimestamp(
                float(timestamp), timezone.utc
            ).isoformat(),
            "serial": serial,
            "pid": None,
            "ppid": None,
            "uid": None,
            "comm": None,
            "exe": None,
            "command": None,
            "container_id": None,
            "container_name": None,
            "subject": None,
        })

        if line.startswith("type=SYSCALL"):
            for field in ("pid", "ppid", "uid", "comm", "exe", "subj"):
                found = re.search(
                    rf'\b{field}=("[^"]*"|\S+)',
                    line
                )
                if found:
                    event[
                        "subject" if field == "subj" else field
                    ] = found.group(1).strip('"')

        elif line.startswith("type=EXECVE"):
            args = re.findall(r'a\d+="([^"]*)"', line)
            event["command"] = " ".join(args)

    return list(events.values())

def identify_container(event):
    pid = event["pid"]

    if not pid:
        return

    cgroup = Path(f"/proc/{pid}/cgroup")

    try:
        content = cgroup.read_text()
    except (FileNotFoundError, PermissionError):
        return

    match = re.search(r'docker-([0-9a-f]{64})\.scope', content)

    if not match:
        return

    container_id = match.group(1)
    event["container_id"] = container_id

    result = subprocess.run(
        [
            "sudo", "docker", "inspect",
            "-f", "{{.Name}}", container_id
        ],
        capture_output=True,
        text=True
    )

    if result.returncode == 0:
        event["container_name"] = result.stdout.strip().lstrip("/")

def main():
    lines = get_audit_events()
    events = parse_events(lines)

    for event in events:
        identify_container(event)

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "timestamp", "serial", "pid", "ppid", "uid",
        "comm", "exe", "command", "subject",
        "container_id", "container_name"
    ]

    with OUTPUT.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(events)

    attributed = sum(bool(e["container_id"]) for e in events)

    print("===== AUDIT COLLECTION SUMMARY =====")
    print(f"Audit events parsed: {len(events)}")
    print(f"Container-attributed events: {attributed}")
    print(f"Unattributed events: {len(events) - attributed}")
    print(f"Saved: {OUTPUT}")

if __name__ == "__main__":
    main()
