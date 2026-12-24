"""Read-only snapshots of v1 run files. No detector or Docker dependencies."""

import csv
import json
import math
from collections import Counter, deque
from datetime import datetime, timezone
from heapq import nlargest
from pathlib import Path


def _reverse_lines(stream):
    pos = stream.seek(0, 2)
    suffix = b""
    while pos:
        size = min(pos, 65536)
        pos -= size
        stream.seek(pos)
        parts = (stream.read(size) + suffix).split(b"\n")
        suffix = parts[0]
        yield from reversed(parts[1:])
    if suffix:
        yield suffix


def records(path, warnings, reverse=False):
    skipped = 0
    try:
        with path.open("rb") as stream:
            for line in _reverse_lines(stream) if reverse else stream:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except (ValueError, UnicodeError):
                    row = None
                if isinstance(row, dict) and row:
                    yield row
                else:
                    skipped += 1
    except OSError as exc:
        warnings.append(f"{path.name}: {exc.strerror}")
    if skipped:
        warnings.append(f"{path.name}: skipped {skipped} invalid or incomplete records")


def flow_count(path, warnings):
    # The collector writes one physical line per flow. Ignore a pending write.
    try:
        with path.open(encoding="utf-8", newline="") as stream:
            rows = csv.reader(line for line in stream if line.endswith("\n"))
            header = next(rows, [])
            if "flow_end" not in header:
                warnings.append("flows.csv: waiting for a valid header")
                return None
            return sum(len(row) == len(header) for row in rows)
    except (OSError, UnicodeError, csv.Error) as exc:
        warnings.append(f"flows.csv: {exc}")
        return None


def priority(event):
    if event.get("trigger_rule") == "port_sweep":
        return "High"
    if event.get("trigger_rule") == "burst" and event.get("unique_dst_ports") == 1:
        return "Low"
    return "Review"


def snapshot(run: Path, limit=1000):
    warnings = []
    flows = flow_count(run / "flows.csv", warnings)
    try:
        manifest = json.loads((run / "flows.csv.manifest.json").read_bytes())
        if not isinstance(manifest, dict):
            raise ValueError
    except (OSError, ValueError):
        manifest = {}
        warnings.append("Capture manifest unavailable or incomplete")

    latest = {}
    for row in records(run / "incidents.jsonl", warnings):
        key = row.get("incident_id")
        if isinstance(key, str) and key and row.get("status") in ("opened", "updated", "closed"):
            latest[key] = row

    recent = deque(maxlen=limit)
    count = 0
    for row in records(run / "alerts.jsonl", warnings):
        if not row.get("flow_end") or not row.get("src_ip"):
            continue
        count += 1
        alert = {k: row.get(k) for k in (
            "flow_end", "detected_at_utc", "src_ip", "dst_ip", "dsport", "proto", "service", "state"
        )}
        for key in ("anomaly_score", "detection_latency_sec"):
            value = row.get(key)
            alert[key] = value if isinstance(value, (float, int)) and math.isfinite(value) else None
        recent.append(alert)
    return flows, manifest, list(latest.values()), count, list(recent), warnings


def wazuh_source(rule):
    code = str(rule.get("id"))
    groups = rule.get("groups") or []
    if code.isdecimal() and len(code) == 6:
        if code.startswith("1001"):
            return "Container ML IDS"
        if code.startswith("1002"):
            return "Falco Runtime"
    if "container_ids" in groups:
        return "Container ML IDS"
    if "falco" in groups:
        return "Falco Runtime"
    return "Wazuh Other"


def nested(data, key):
    """Accept Wazuh objects and Falco's literal dotted keys."""
    if not isinstance(data, dict):
        return None
    if key in data:
        return data[key]
    first, _, rest = key.partition(".")
    return nested(data.get(first), rest) if rest else None


AUDIT = ("Audit Container Process Exec", "Audit Container Network Connect")


def epoch(value):
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
    except (AttributeError, ValueError, TypeError, OverflowError):
        return 0


def falco_tail(path, warnings, include_audit=False, since=None, limit=100):
    rows = []
    for event in records(path, warnings, reverse=True):
        if not event.get("rule") or not event.get("priority"):
            continue
        if not include_audit and event["rule"] in AUDIT:
            continue
        if since is not None and epoch(event.get("time")) < since:
            continue
        row = {key: event.get(key) for key in ("time", "rule", "priority", "tags", "output")}
        for key, field in (("container", "container.name"), ("proc", "proc.name"),
                           ("cmdline", "proc.cmdline"), ("dest_ip", "fd.sip")):
            row[key] = nested(event.get("output_fields"), field)
        rows.append(row)
        if len(rows) >= limit:
            break
    return rows


def combined(events, alerts, falco, wazuh, since=None, limit=150):
    def items():
        for e in events:
            yield (e.get("last_flow_end") or e.get("opened_at_utc"), "ML incident",
                   nested(e, "src_container.container_name"), priority(e),
                   f"{e.get('trigger_rule')} · {e.get('status')} · {e.get('src_ip')}")
        for a in alerts:
            yield (a.get("detected_at_utc") or a.get("flow_end"), "ML flow", None,
                   f"Score {a.get('anomaly_score')}", f"{a.get('src_ip')} → {a.get('dst_ip')}:{a.get('dsport')}")
        for f in falco:
            yield f["time"], "Falco", f["container"], f["priority"], f["rule"]
        for w in wazuh:
            yield (w["timestamp"], "Wazuh", w["container"], f"Level {w['level']}",
                   f"{w['rule']} · {w['description']}")

    timed = ((epoch(t), src, container, severity, message) for t, src, container, severity, message in items())
    rows = nlargest(limit, (r for r in timed if r[0] and (since is None or r[0] >= since)), key=lambda r: r[0])
    return [{"UTC": datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds"),
             "Source": src, "Container": container, "Severity / score": level, "Detection": message}
            for t, src, container, level, message in rows]


def wazuh_tail(path, warnings, source=None, minimum=0):
    recent = []
    for row in records(path, warnings, reverse=True):
        rule = row.get("rule")
        if isinstance(rule, dict):
            kind = wazuh_source(rule)
            try:
                level = int(rule.get("level", 0))
            except (TypeError, ValueError):
                level = 0
            if (source and source != kind) or level < minimum:
                continue
            data = row.get("data")
            container = (nested(data, "src_container.container_name")
                         or nested(data, "output_fields.container.name"))
            recent.append(dict(timestamp=row.get("timestamp"), source=kind, level=level,
                               rule=str(rule.get("id")), container=container,
                               description=rule.get("description"), location=row.get("location")))
            if len(recent) == 100:
                break
    return recent


def trivy_reports(folder, warnings):
    rows = []
    try:
        paths = sorted(folder.iterdir())
    except OSError as exc:
        warnings.append(f"Trivy reports: {exc.strerror}")
        return rows
    for path in paths:
        if path.suffix.lower() not in (".json", ".txt", ".md") or not path.is_file():
            continue
        try:
            if path.suffix.lower() != ".json":
                with path.open(encoding="utf-8") as stream:
                    rows.append({"Report": path.name, "Excerpt": stream.read(500)})
                continue
            report = json.loads(path.read_bytes())
            if not isinstance(report, dict) or not isinstance(report.get("Results"), list):
                raise ValueError("expected Trivy Results array")
            counts = Counter()
            for result in report["Results"]:
                for item in result.get("Vulnerabilities") or []:
                    counts[str(item.get("Severity")).upper()] += 1
            rows.append({"Report": path.name, "Image": report.get("ArtifactName"),
                         "Findings": sum(counts.values()), "Critical": counts["CRITICAL"],
                         "High": counts["HIGH"], "Medium": counts["MEDIUM"], "Low": counts["LOW"],
                         "Scanned": report.get("CreatedAt")})
        except (OSError, ValueError, AttributeError, TypeError) as exc:
            warnings.append(f"{path.name}: {exc}")
    return rows
