
import re
import csv
import subprocess
from pathlib import Path
from datetime import datetime, timezone

OUTPUT = Path("dataset/processed/audit_events.csv")

MAX_ANCESTRY_DEPTH = 5
MAX_PARENT_AGE_SECONDS = 120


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


def decode_audit_arg(value):
    """Decode hexadecimal Audit arguments when applicable."""

    if value.startswith('"') and value.endswith('"'):
        return value[1:-1]

    if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", value):
        try:
            return bytes.fromhex(value).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            pass

    return value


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
            "subject": None,
            "container_id": None,
            "container_name": None,
            "attribution_method": None,
            "process_role": None,
        })

        if line.startswith("type=SYSCALL"):
            for field in (
                "pid", "ppid", "uid", "comm", "exe", "subj"
            ):
                found = re.search(
                    rf'\b{field}=("[^"]*"|\S+)',
                    line
                )

                if found:
                    key = "subject" if field == "subj" else field
                    event[key] = found.group(1).strip('"')

        elif line.startswith("type=EXECVE"):
            args = re.findall(
                r'\ba\d+=("[^"]*"|[0-9a-fA-F]+)',
                line
            )

            event["command"] = " ".join(
                decode_audit_arg(arg) for arg in args
            )

    return list(events.values())


def get_container_shims():
    """Map live containerd-shim PIDs to verified Docker containers."""

    result = subprocess.run(
        ["sudo", "ps", "-eo", "pid=,args="],
        capture_output=True,
        text=True,
        check=True
    )

    shims = {}

    for line in result.stdout.splitlines():
        match = re.match(
            r"\s*(\d+)\s+.*containerd-shim.*-id\s+([0-9a-f]{64})",
            line
        )

        if match:
            shim_pid, container_id = match.groups()
            shims[int(shim_pid)] = container_id

    containers = {}

    for shim_pid, container_id in shims.items():
        inspect = subprocess.run(
            [
                "sudo", "docker", "inspect",
                "-f", "{{.Name}}",
                container_id
            ],
            capture_output=True,
            text=True
        )

        if inspect.returncode == 0:
            containers[shim_pid] = {
                "id": container_id,
                "name": inspect.stdout.strip().lstrip("/")
            }

    return containers


def classify_process(event):
    """Classify runtime helpers separately from workload processes."""

    if event["exe"] in ("/usr/bin/runc", "/runc"):
        return "container_runtime_helper"

    return "container_workload_candidate"


def attribute_events(events):
    shims = get_container_shims()

    # PASS 1: Direct attribution through containerd-shim.
    for event in events:
        try:
            parent_pid = int(event["ppid"])
        except (TypeError, ValueError):
            continue

        container = shims.get(parent_pid)

        if container:
            event["container_id"] = container["id"]
            event["container_name"] = container["name"]
            event["attribution_method"] = (
                "direct_containerd_shim_parent"
            )
            event["process_role"] = classify_process(event)

    # Index events by PID for parent-chain traversal.
    by_pid = {}

    for event in events:
        try:
            pid = int(event["pid"])
        except (TypeError, ValueError):
            continue

        by_pid.setdefault(pid, []).append(event)

    for pid in by_pid:
        by_pid[pid].sort(key=lambda e: e["timestamp"])

    # PASS 2: Follow recorded parent chains.
    for event in sorted(events, key=lambda e: e["timestamp"]):

        if event["container_id"]:
            continue

        try:
            current_pid = int(event["ppid"])
            event_time = datetime.fromisoformat(
                event["timestamp"]
            )
        except (TypeError, ValueError):
            continue

        visited = set()

        for _ in range(MAX_ANCESTRY_DEPTH):

            if current_pid in visited:
                break

            visited.add(current_pid)

            parents = by_pid.get(current_pid, [])
            valid_parents = []

            for parent in parents:
                try:
                    parent_time = datetime.fromisoformat(
                        parent["timestamp"]
                    )
                except (TypeError, ValueError):
                    continue

                age = (
                    event_time - parent_time
                ).total_seconds()

                if 0 <= age <= MAX_PARENT_AGE_SECONDS:
                    valid_parents.append(parent)

            if not valid_parents:
                break

            parent = valid_parents[-1]

            if parent["container_id"]:
                event["container_id"] = parent["container_id"]
                event["container_name"] = parent["container_name"]
                event["attribution_method"] = (
                    "process_ancestry_via_runtime"
                )
                event["process_role"] = classify_process(event)
                break

            try:
                current_pid = int(parent["ppid"])
            except (TypeError, ValueError):
                break

    return events


def save_events(events):
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    fields = [
        "timestamp",
        "serial",
        "pid",
        "ppid",
        "uid",
        "comm",
        "exe",
        "command",
        "subject",
        "container_id",
        "container_name",
        "attribution_method",
        "process_role",
    ]

    with OUTPUT.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(events)


def main():
    lines = get_audit_events()
    events = parse_events(lines)
    events = attribute_events(events)

    save_events(events)

    attributed = [
        event for event in events
        if event["container_id"]
    ]

    direct = sum(
        e["attribution_method"] == "direct_containerd_shim_parent"
        for e in attributed
    )

    ancestry = sum(
        e["attribution_method"] == "process_ancestry_via_runtime"
        for e in attributed
    )

    workload = sum(
        e["process_role"] == "container_workload_candidate"
        for e in attributed
    )

    helpers = sum(
        e["process_role"] == "container_runtime_helper"
        for e in attributed
    )

    print("===== AUDIT COLLECTION SUMMARY =====")
    print(f"Audit events parsed: {len(events)}")
    print(f"Container-attributed events: {len(attributed)}")
    print(f"Unattributed events: {len(events) - len(attributed)}")

    print("\n===== ATTRIBUTION METHODS =====")
    print(f"Direct attribution: {direct}")
    print(f"Ancestry attribution: {ancestry}")

    print("\n===== PROCESS ROLES =====")
    print(f"Workload candidates: {workload}")
    print(f"Runtime helpers: {helpers}")

    print(
        f"\nLive container shims discovered: "
        f"{len(get_container_shims())}"
    )

    print(f"Saved: {OUTPUT}")


if __name__ == "__main__":
    main()
