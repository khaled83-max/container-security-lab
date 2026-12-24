"""Read-only snapshots of v1 run files. No detector or Docker dependencies."""

import csv
import json
import math
import re
from collections import Counter, deque
from datetime import datetime, timezone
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


def capture_dir(path):
    """Accept both a dashboard run folder and its collector output folder."""
    path = Path(path).resolve()
    if (path / "capture").is_dir() and not (path / "flows.csv").exists():
        return path / "capture"
    return path


def snapshot(run: Path, limit=1000, include_raw=False):
    run = capture_dir(run)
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
        if include_raw:
            alert["_raw"] = row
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
        if isinstance(value, (float, int)) or (isinstance(value, str) and re.fullmatch(r"\d+(\.\d+)?", value)):
            ts = float(value)
            if ts >= 1e12:
                ts /= 1000
            return ts if 0 < ts < 253402300800 else 0
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
    except (AttributeError, ValueError, TypeError, OverflowError):
        return 0


def falco_tail(path, warnings, include_audit=False, since=None, limit=100, *, until=None, stats=None):
    rows = deque(maxlen=limit)
    for event in records(path, warnings, reverse=stats is None):
        if not event.get("rule") or not event.get("priority"):
            continue
        if not include_audit and event["rule"] in AUDIT:
            continue
        if not in_window(event.get("time"), since, until, stats):
            continue
        row = {key: event.get(key) for key in ("time", "rule", "priority", "tags", "output")}
        for key, field in (("container", "container.name"), ("proc", "proc.name"),
                           ("cmdline", "proc.cmdline"), ("dest_ip", "fd.sip")):
            row[key] = nested(event.get("output_fields"), field)
        if stats is not None:
            stats["total"] += 1
            classify(stats, row["rule"], row["output"])
            row["_raw"] = event
        rows.append(row)
        if stats is None and len(rows) >= limit:
            break
    return list(reversed(rows)) if stats is not None else list(rows)


def in_window(value, since, until, stats):
    ts = epoch(value)
    if stats is not None:
        stats["last"] = max(stats["last"], ts)
    return (since is None or ts >= since) and (until is None or 0 < ts <= until)


def classify(stats, rule, output):
    """Display-only, independent topic counts. The same alert can match both."""
    text = f"{rule} {output}".lower()
    if re.search(r"/etc/(shadow|passwd)|sensitive file|docker[. ]sock|unauthori[sz]ed|credential", text):
        stats["access"] += 1
    if re.search(r"\bshell\b|binary dir|new binary|package manager|package install|"
                 r"\b(apt-get|dpkg|yum|apk add)\b|binary tamper", text):
        stats["execution"] += 1


def attribution(events):
    names = {}
    for event in events:
        name = nested(event, "src_container.container_name")
        if name and event.get("src_ip"):
            names.setdefault(event["src_ip"], set()).add(name)
    return {ip: next(iter(values)) for ip, values in names.items() if len(values) == 1}


def level_name(level):
    return ("Critical" if level >= 12 else "High" if level >= 10 else
            "Review" if level >= 5 else "Low" if level >= 3 else "Info")


def combined(events, alerts, falco, wazuh, since=None, limit=150, source="All", severity="All",
             incidents_only=False):
    names = attribution(events)
    priorities = {"emergency": "Critical", "alert": "Critical", "critical": "Critical",
                  "error": "High", "warning": "Review", "notice": "Low"}

    def items():
        for e in events:
            yield (epoch(e.get("last_flow_end")) or epoch(e.get("opened_at_utc"))
                   or epoch(e.get("first_flow_end")), "ML IDS", priority(e),
                   nested(e, "src_container.container_name"), e.get("trigger_rule"),
                   f"{e.get('status')} · {e.get('src_ip')} · {e.get('unique_dst_ports', '—')} ports", e)
        if incidents_only:
            return
        for a in alerts:
            score = a.get("anomaly_score")
            yield (epoch(a.get("detected_at_utc")) or epoch(a.get("flow_end")), "ML IDS",
                   "Review" if (score or 0) >= 100 else "Low", names.get(a.get("src_ip")),
                   "Flow anomaly", f"{a.get('src_ip')} → {a.get('dst_ip')}:{a.get('dsport')} · "
                   + (f"score {score:.4g}" if score is not None else "score unavailable"), a)
        for f in falco:
            yield (f["time"], "Falco", priorities.get(str(f["priority"]).lower(), "Info"),
                   f["container"], f["rule"], f["cmdline"] or f["output"] or f["priority"], f)
        for w in wazuh:
            yield (w["timestamp"], "Wazuh", level_name(w["level"]), w["container"],
                   f"{w['rule']} · L{w['level']}", w["description"], w)

    def filtered():
        for t, src, sev, container, rule, summary, row in items():
            if source not in ("All", src) or severity not in ("All", sev):
                continue
            ts = t if src == "ML IDS" else epoch(t)
            # ML input already belongs to this capture. Never discard its incident
            # because a collector timestamp is missing or differs from host time.
            if src == "ML IDS" or (ts and (since is None or ts >= since)):
                yield dict(Time=datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f") if ts else "",
                           Source=src, Severity=sev, Container=container, Rule=rule, Summary=summary,
                           raw=row.get("_raw", row))
    rows = sorted(filtered(), key=lambda r: r["Time"], reverse=True)
    if len(rows) <= limit:
        return rows
    # Keep one of each available kind, then incidents, then newest remaining
    # matches. The final ordering is still chronological, including ties.
    first = {}
    incidents = []
    for index, row in enumerate(rows):
        kind = row["Source"]
        if kind == "ML IDS" and row["Rule"] != "Flow anomaly":
            kind = "incident"
            incidents.append(index)
        first.setdefault(kind, index)
    priority_indices = [*incidents[:1], *first.values(), *incidents, *range(limit)]
    chosen = list(dict.fromkeys(priority_indices))[:limit]
    return [rows[i] for i in sorted(chosen)]


def wazuh_tail(path, warnings, source=None, minimum=0, *, since=None, until=None, stats=None,
               limit=100, search=""):
    recent = deque(maxlen=limit)
    for row in records(path, warnings, reverse=stats is None):
        rule = row.get("rule")
        if isinstance(rule, dict):
            kind = wazuh_source(rule)
            try:
                level = int(rule.get("level", 0))
            except (TypeError, ValueError):
                level = 0
            if not in_window(row.get("timestamp"), since, until, stats):
                continue
            if (source and source != kind) or level < minimum:
                continue
            data = row.get("data")
            container = (nested(data, "src_container.container_name")
                         or nested(data, "output_fields.container.name"))
            event = dict(timestamp=row.get("timestamp"), source=kind, level=level,
                         rule=str(rule.get("id")), container=container,
                         description=rule.get("description"), location=row.get("location"))
            if nested(data, "verification_replay"):
                event["description"] = f"[REPLAY] {event['description']}"
            if search and search.casefold() not in " ".join(map(str, event.values())).casefold():
                continue
            if stats is not None:
                stats["total"] += 1
                stats[kind] += 1
                stats[(event["rule"], level)] += 1
                if kind == "Falco Runtime":
                    classify(stats, nested(data, "rule"), event["description"])
                event["_raw"] = row
            recent.append(event)
            if stats is None and len(recent) == limit:
                break
    return list(reversed(recent)) if stats is not None else list(recent)


def trivy_reports(folder, warnings, findings=None):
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
            details = []
            for result in report["Results"]:
                for item in result.get("Vulnerabilities") or []:
                    severity = str(item.get("Severity") or "UNKNOWN").upper()
                    counts[severity] += 1
                    if findings is not None:
                        details.append({"Image": report.get("ArtifactName") or path.stem, "Severity": severity,
                                        "CVE": item.get("VulnerabilityID"), "Package": item.get("PkgName"),
                                        "Installed": item.get("InstalledVersion"), "Fixed Version": item.get("FixedVersion"),
                                        "Title": item.get("Title")})
            if findings is not None:
                findings.extend(details)
            rows.append({"Report": path.name, "Image": report.get("ArtifactName"),
                         "Findings": sum(counts.values()), "Critical": counts["CRITICAL"],
                         "High": counts["HIGH"], "Medium": counts["MEDIUM"], "Low": counts["LOW"],
                         "Scanned": report.get("CreatedAt")})
        except (OSError, ValueError, AttributeError, TypeError) as exc:
            warnings.append(f"{path.name}: {exc}")
    return rows
