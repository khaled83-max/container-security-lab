"""Start three isolated, observe-only processes. Ctrl+C drains in producer order."""
import argparse
import hashlib
import json
import math
import os
import shlex
import signal
import subprocess
import sys
import threading
from datetime import datetime, timezone
from ipaddress import ip_network
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ml.docker_ids.incident_correlator import add_timing


def commands(args):
    model = args.model.resolve()
    meta = json.loads(model.with_suffix(".metadata.json").read_text())
    if (meta["sha256"] != hashlib.sha256(model.read_bytes()).hexdigest()
            or meta["schema_version"] != "3.3" or not math.isfinite(meta["recommended_threshold"])):
        raise ValueError("Invalid model checksum, schema or threshold")
    directory = args.run_dir
    python = [sys.executable, "-B"]
    privilege = ["sudo", "-n"] if args.use_sudo_collector and os.geteuid() else []
    collector = [*privilege, *python, ROOT / "realtime/unsw/flow_collector_v3.py",
                 "--docker-network", args.docker_network, "--output", directory / "flows.csv",
                 "--run-id", args.run_id, "--include-cidr", args.include_cidr,
                 "--ip-family", "ipv4", "--exclude-multicast", "--quiet"]
    for key in ("flow_timeout", "udp_timeout", "active_timeout", "tcp_close_grace", "cleanup_interval"):
        collector.extend(["--" + key.replace("_", "-"), getattr(args, key)])
    scorer = [*python, ROOT / "ml/docker_ids/live_scorer.py", "--model", model,
              "--use-model-threshold", "--input", directory / "flows.csv",
              "--alerts-out", directory / "alerts.jsonl", "--poll-interval", args.poll_interval,
              "--drain-when", directory / "collector.done"]
    correlator = [*python, ROOT / "ml/docker_ids/incident_correlator.py",
                  "--alerts-in", directory / "alerts.jsonl", "--incidents-out", directory / "incidents.jsonl",
                  "--docker-network", args.docker_network, "--drain-when", directory / "scorer.done"]
    for key in ("window_sec", "min_unique_ports", "min_burst_alerts", "cooldown_sec", "poll_interval"):
        correlator.extend(["--" + key.replace("_", "-"), getattr(args, key)])
    if args.disable_docker_enrichment:
        correlator.append("--disable-docker-enrichment")
    return [list(map(str, cmd)) for cmd in (collector, scorer, correlator)]


def shutdown(children, directory, timeout):
    """Wait for each writer to close before authorizing downstream EOF."""
    failures = []
    for stage, proc in zip(("collector", "scorer", "correlator"), children):
        if stage == "collector" and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGINT)
            except ProcessLookupError:
                pass
        try:
            proc.wait(timeout=max(60, timeout) if stage == "collector" else timeout)
        except subprocess.TimeoutExpired:
            failures.append(f"{stage} drain timeout")
            proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=5)
        if proc.returncode:
            failures.append(f"{stage} exited {proc.returncode}")
        if stage != "correlator":
            (directory / f"{stage}.done").touch(exist_ok=False)
    return failures


def summarize(directory, failures):
    manifest = directory / "flows.csv.manifest.json"
    alerts = directory / "alerts.jsonl"
    incidents = directory / "incidents.jsonl"
    meta = json.loads(manifest.read_text()) if manifest.exists() else {}
    if not meta.get("capture_end") or not meta.get("packet_accounting_reconciled"):
        failures.append("Missing or unreconciled final manifest")
    if not alerts.exists() or not incidents.exists():
        failures.append("Missing downstream output")
    def count(path, status=None):
        if not path.exists():
            return None
        with path.open() as lines:
            return sum(1 for line in lines if not status or json.loads(line)["status"] == status)
    summary = dict(flows_captured=meta.get("flows_exported"), kernel_drops=meta.get("kernel_capture_drops"),
                   queue_drops=meta.get("queue_drops"), alerts_emitted=count(alerts),
                   incidents_opened=count(incidents, "opened"), errors=failures,
                   paths=list(map(str, (directory / "flows.csv", manifest, alerts, incidents))))
    print(json.dumps(summary, indent=2), flush=True)
    return summary


def run(cmds, directory, timeout):
    directory.mkdir(parents=True, exist_ok=True)
    if any(directory.iterdir()):
        raise ValueError("Select a fresh or empty run directory")
    stop = threading.Event()
    old = {sig: signal.signal(sig, lambda *_: stop.set()) for sig in (signal.SIGINT, signal.SIGTERM)}
    children, failures = [], []
    try:
        for cmd in cmds:
            children.append(subprocess.Popen(cmd, start_new_session=True))
        while not stop.wait(.2):
            if any(p.poll() is not None for p in children):
                failures.append("A stage exited before shutdown")
                break
    finally:
        try:
            failures.extend(shutdown(children, directory, timeout))
            summarize(directory, failures)
        finally:
            for sig, handler in old.items():
                signal.signal(sig, handler)
    if failures:
        raise RuntimeError("; ".join(failures))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--docker-network", default="vulnlab_labnet")
    parser.add_argument("--run-dir", type=Path)
    parser.add_argument("--run-id", default=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ_")
                        + uuid4().hex[:8])
    parser.add_argument("--include-cidr", default="172.18.0.0/16")
    parser.add_argument("--model", type=Path, default=ROOT / "ml/docker_ids/models/docker_lof.joblib")
    parser.add_argument("--use-sudo-collector", action="store_true")
    parser.add_argument("--disable-docker-enrichment", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--drain-timeout", type=float, default=15)
    parser.add_argument("--tcp-close-grace", type=float, default=2)
    parser.add_argument("--cleanup-interval", type=float, default=1)
    parser.add_argument("--flow-timeout", type=float, default=30)
    parser.add_argument("--udp-timeout", type=float, default=15)
    parser.add_argument("--active-timeout", type=float, default=120)
    add_timing(parser)
    args = parser.parse_args(argv)
    if not args.run_id or Path(args.run_id).name != args.run_id or args.run_id == "..":
        parser.error("Use a single run ID without path components")
    args.run_dir = (args.run_dir or ROOT / "results/phase5/runs" / args.run_id).resolve()
    try:
        if ip_network(args.include_cidr).version != 4:
            parser.error("Expected IPv4 CIDR")
        for key, value in vars(args).items():
            if type(value) in (float, int) and (not math.isfinite(value) or value < 0
                                               or (not value and key != "tcp_close_grace")):
                parser.error(f"Invalid {key}")
        cmds = commands(args)
        for cmd in cmds:
            print(shlex.join(cmd), flush=True)
        if not args.dry_run:
            run(cmds, args.run_dir, args.drain_timeout)
    except (ValueError, OSError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
