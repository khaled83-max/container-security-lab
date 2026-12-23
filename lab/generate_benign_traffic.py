#!/usr/bin/env python3
"""Generate benign sessions on the Compose bridge. No external targets or DNS.

One planned flow is one TCP connection attempt or UDP socket. A keep-alive
connection carries several HTTP requests. Flow counts are expectations, not labels
for individual packets. Use --capture for a fresh history and CSV per session.
"""
import argparse
import http.client
import json
import os
import random
import select
import signal
import socket
import struct
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

# The helper roles run via python -c inside disposable containers.
ROOT = Path(__file__).resolve().parents[1] if "__file__" in globals() else None
NETWORK = "vulnlab_labnet"
PROFILES = {
    "http_varied": ("ok", "ok", "missing"),
    "http_keepalive": ("keepalive",),
    "udp_dns": ("dns", "dns", "one_way"),
    "legit_failures": ("missing", "missing", "missing", "refused"),
    "mixed": ("ok", "ok", "keepalive", "missing", "dns", "dns", "one_way", "refused"),
}


def now():
    return datetime.now(timezone.utc).isoformat()


def plan(profile, count, seed):
    rng = random.Random(seed)
    jobs = []
    while len(jobs) < count:
        block = list(PROFILES[profile])
        rng.shuffle(block)
        for kind in block[:count - len(jobs)]:
            jobs.append((kind, rng.randint(2, 5) if kind == "keepalive" else 1,
                         rng.uniform(.08, .65), rng.randrange(65536)))
    return jobs


def split_plan(count, seed):
    # Nearest session boundaries. Multiples of five give exactly 60/20/20.
    train, val_end = round(.6 * count), round(.8 * count)
    groups = ["train"] * train + ["validation"] * (val_end - train) + ["test"] * (count - val_end)
    random.Random(seed).shuffle(groups)
    return groups


def dns_server(web_ip):
    """Only answer the lab's fixed A record. No forwarding or recursion."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", 53))
        print("ready", flush=True)
        while True:
            data, addr = sock.recvfrom(512)
            if data[12:] != b"\x03web\x04test\0\0\1\0\1":
                continue  # The deliberately unanswered name is silent.test.
            answer = data[:2] + struct.pack("!5H", 0x8400, 1, 1, 0, 0) + data[12:]
            answer += struct.pack("!HHHIH", 0xC00C, 1, 1, 30, 4) + socket.inet_aton(web_ip)
            sock.sendto(answer, addr)


def transaction(job, web_ip, dns_ip):
    kind, requests, delay, ident = job
    time.sleep(delay)
    result = Counter()
    try:
        if kind in ("dns", "one_way"):
            name = b"\x03web" if kind == "dns" else b"\x06silent"
            query = struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + name + b"\x04test\0\0\1\0\1"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(2)
                sock.connect((dns_ip, 53))
                sock.send(query)
                if kind == "dns":
                    reply = sock.recv(512)
                    if reply[:2] != query[:2] or not reply.endswith(socket.inet_aton(web_ip)):
                        raise ValueError("Unexpected DNS reply")
                result[kind] += 1
        elif kind == "refused":
            # Fixed unused service on the lab web container; no port discovery.
            try:
                with socket.create_connection((web_ip, 8081), timeout=2):
                    result["unexpected_connection"] += 1
            except ConnectionRefusedError:
                result["refused"] += 1
        else:
            conn = http.client.HTTPConnection(web_ip, 80, timeout=3)
            try:
                for i in range(requests):
                    if i:
                        time.sleep(.025 + (ident % 60) / 1000)
                    path = f"/absent-{ident}.html" if kind == "missing" else f"/?page={ident + i}"
                    if conn.sock is None:
                        result["http_connections"] += 1
                    conn.request("GET", path)
                    response = conn.getresponse()
                    response.read()
                    result[f"http_{response.status}"] += 1
            finally:
                conn.close()
    except (OSError, ValueError, http.client.HTTPException) as exc:
        result["error_" + type(exc).__name__] += 1
    return result


def client(web_ip, dns_ip, workers):
    jobs = json.load(sys.stdin)
    counts = Counter()
    with ThreadPoolExecutor(max_workers=int(workers)) as pool:
        for result in pool.map(lambda job: transaction(job, web_ip, dns_ip), jobs):
            counts.update(result)
    print(json.dumps(counts))


def docker(*args, stdin=None):
    return subprocess.run(["docker", *args], input=stdin, text=True, check=True,
                          stdout=subprocess.PIPE).stdout.strip()


def address(container):
    networks = json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", container))
    return networks[NETWORK]["IPAddress"]


@contextmanager
def helper(image, *command, dns=False):
    # No host paths, Docker socket or published ports in the temporary helpers.
    ident = docker("run", "-d", "--rm", "--network", NETWORK, "--read-only",
                   "--cap-drop=ALL", *(["--cap-add=NET_BIND_SERVICE"] if dns else []),
                   "--security-opt=no-new-privileges",
                   image, "python", "-B", "-u", *command)
    try:
        yield ident
    finally:
        docker("rm", "-f", ident)


@contextmanager
def capture(path, session_id, ip):
    cmd = [sys.executable, "-B", str(ROOT / "realtime/unsw/flow_collector_v3.py"),
           "--docker-network", NETWORK, "--output", str(path), "--run-id", session_id,
           "--ip-family", "ipv4", "--include-cidr", ip + "/32", "--exclude-multicast", "--quiet"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
        try:
            if not select.select([proc.stdout], [], [], 30)[0]:
                raise RuntimeError("Collector readiness timed out")
            if not proc.stdout.readline().startswith("Capturing on ") or proc.poll() is not None:
                raise RuntimeError("Collector failed to start")
            yield
            time.sleep(.5)
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
            try:
                proc.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise
            if proc.returncode and sys.exc_info()[0] is None:
                raise RuntimeError(f"Collector exited with status {proc.returncode}")


def run_session(args, index, split, web_ip, dns_ip, source):
    session_id = f"benign_{uuid4().hex}"
    seed = args.seed + index
    jobs = plan(args.profile, args.flows_per_session, seed)
    expected = Counter()
    for kind, n, _, _ in jobs:
        outcome = {"ok": "http_200", "keepalive": "http_200", "missing": "http_404"}.get(kind, kind)
        expected[outcome] += n
    detail = {
        "session_id": session_id, "label": "benign", "profile": args.profile,
        "split": split, "seed": seed, "workers": args.workers, "network": NETWORK,
        "expected_flows": len(jobs), "expected_transactions": sum(expected.values()),
        "expected_by_type": dict(expected), "client_ip": address(source),
        "web_ip": web_ip, "dns_ip": dns_ip, "status": "failed",
        "exported_flows": None, "review_reasons": [],
    }
    reasons = detail["review_reasons"]

    def check(name, actual, wanted):
        if actual != wanted:
            reasons.append(f"{name}: expected {wanted}, got {actual}")

    path = args.output_dir / f"{session_id}.csv"
    context = nullcontext()
    if args.capture:
        detail["capture_csv"] = path.name
        context = capture(path, session_id, detail["client_ip"])
    with path.with_suffix(".session.json").open("x") as metadata:
        try:
            with context:
                detail["start"] = now()
                observed = json.loads(docker("exec", "-i", source, "python", "-B", "-c",
                                             Path(__file__).read_text(), "client", web_ip,
                                             dns_ip, str(args.workers), stdin=json.dumps(jobs)))
                detail["end"] = now()
                detail["observed"] = observed
            expected["http_connections"] = sum(
                kind in ("ok", "missing", "keepalive") for kind, *_ in jobs)
            for name in sorted(expected.keys() | observed.keys()):
                check(name, observed.get(name, 0), expected[name])
            if args.capture:
                manifest = json.loads(Path(f"{path}.manifest.json").read_text())
                detail["exported_flows"] = manifest["flows_exported"]
                check("exported_flows", detail["exported_flows"], len(jobs))
                for name in ("promiscuous_enabled", "packet_accounting_reconciled"):
                    check(name, manifest.get(name), True)
                if manifest.get("promiscuous_error"):
                    reasons.append(f"promiscuous_error: {manifest['promiscuous_error']}")
                for name in ("queue_drops", "kernel_capture_drops", "packet_decode_errors",
                             "flows_evicted", "payload_truncations", "orphan_response_flows"):
                    check(name, manifest.get(name), 0)
            detail["status"] = "review" if reasons else "ok"
        except Exception as exc:
            reasons.append(f"{type(exc).__name__}: {exc}")
            raise
        finally:
            json.dump(detail, metadata, indent=2)
    print(session_id, split, detail["status"], observed, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sessions", type=int, default=5)
    parser.add_argument("--flows-per-session", type=int, default=100)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--workers", type=int, choices=range(1, 17), default=4)
    parser.add_argument("--profile", choices=PROFILES, default="mixed")
    parser.add_argument("--image", default="python:3.12-alpine")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "results/benign_sessions")
    parser.add_argument("--capture", action="store_true", help="Start an independent collector per session")
    parser.add_argument("--dry-run", action="store_true", help="Print the plan without Docker or files")
    args = parser.parse_args()
    if min(args.sessions, args.flows_per_session) < 1:
        parser.error("Session and flow counts must be positive")
    splits = split_plan(args.sessions, args.seed)
    if args.dry_run:
        for i, split in enumerate(splits):
            jobs = plan(args.profile, args.flows_per_session, args.seed + i)
            print(i + 1, split, dict(Counter(job[0] for job in jobs)))
        return
    if args.capture and os.geteuid() != 0:
        parser.error("--capture requires sudo for AF_PACKET")
    web = docker("compose", "-f", str(ROOT / "lab/docker-compose.yml"), "ps", "-q", "web-root")
    if not web:
        parser.error("Start the Compose web-root service first")
    web_ip = address(web)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    with helper(args.image, "-c", Path(__file__).read_text(), "dns", web_ip, dns=True) as dns:
        for _ in range(50):
            if "ready" in docker("logs", dns):
                break
            time.sleep(.1)
        else:
            raise RuntimeError("Lab DNS helper did not start")
        dns_ip = address(dns)
        with helper(args.image, "-c", "import signal; signal.pause()") as source:
            for i, split in enumerate(splits):
                run_session(args, i, split, web_ip, dns_ip, source)


if __name__ == "__main__":
    if sys.argv[1:2] == ["dns"]:
        dns_server(sys.argv[2])
    elif sys.argv[1:2] == ["client"]:
        client(*sys.argv[2:])
    else:
        main()
