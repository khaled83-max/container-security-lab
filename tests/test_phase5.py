"""Offline Phase 5 tests. No Docker daemon, raw socket or network access."""
import io
import json
import signal
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pandas as pd

from ml.docker_ids import eval_phase5 as boundary, incident_correlator as ic
from ml.docker_ids.docker_enrichment import DockerEnrichment
from scripts import run_shadow_ids as runner
from test_phase4 import fixture, encode


def alert(n, port=None, src="172.18.0.3"):
    end = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=n)
    return dict(flow_end=end.isoformat(), src_ip=src, dst_ip="172.18.0.2",
                dsport=n+1 if port is None else port, service="-", state="RST",
                anomaly_score=n+1, model_sha256="fixture")


class Rules(unittest.TestCase):
    def setUp(self):
        self.records = []
        self.engine = ic.IncidentCorrelator(self.records.append)

    def test_separate_sources(self):
        for i in range(3):
            self.engine.process(alert(i, 80, "172.18.0.8"))
            self.engine.process(alert(i))
        self.assertFalse(self.records)
        self.engine.process(alert(3))
        self.engine.finish()
        record, = self.records
        self.assertEqual(record["trigger_rule"], "port_sweep")
        self.assertEqual(record["unique_dst_ports"], 4)
        self.assertEqual(record["time_to_incident_sec"], 3)
        self.assertEqual(record["src_container"]["attribution_status"], "offline")

    def test_burst_and_cooldown(self):
        for i in range(20):
            self.engine.process(alert(i, 80))
        opening, = self.records
        self.assertEqual((opening["trigger_rule"], opening["alert_count"]), ("burst", 10))
        for i in range(70, 75):
            self.engine.process(alert(i))
        summary = self.engine.finish()
        self.assertEqual(summary["incidents_opened"], 2)
        self.assertEqual([r["status"] for r in self.records], ["opened","closed","opened","closed"])
        self.assertEqual(self.records[1]["incident_id"], opening["incident_id"])
        self.assertEqual(self.records[1]["alert_count"], 20)
        self.assertEqual(self.records[1]["mean_anomaly_score"], 10.5)
        self.assertEqual(self.records[-1]["alert_count"], 5)

    def test_twenty_distinct_ports(self):
        for i in range(20):
            self.engine.process(alert(i))
        self.engine.finish()
        first, last = self.records
        self.assertEqual(first["alert_count"], 4)
        self.assertEqual(last["unique_dst_ports"], 20)
        self.assertEqual(last["status"], "closed")
        self.assertLess(len(last["sample_dst_ports"]), 20)

    def test_sliding_window(self):
        for i in [0, 10, 20, 60]:
            self.engine.process(alert(i))
        self.assertFalse(self.records)
        self.engine.process(alert(61))
        self.assertEqual(self.records[0]["time_to_incident_sec"], 51)

    def test_tail_and_once(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            path = Path(tmp) / "alerts.jsonl"
            out = Path(tmp) / "live.jsonl"
            args = ["--disable-docker-enrichment", "--alerts-in", str(path), "--incidents-out"]
            payload = "".join(json.dumps(alert(i))+"\n" for i in range(20))
            split = payload.index("\n")+10
            def advance(_):
                if not path.exists():
                    path.write_text(payload[:split])
                elif path.stat().st_size == split:
                    with path.open("a") as f:
                        f.write(payload[split:])
                else:
                    signal.raise_signal(signal.SIGINT)
            with patch.object(ic.time, "sleep", side_effect=advance):
                ic.main(args + [str(out)])
            replay = Path(tmp) / "once.jsonl"
            ic.main(args + [str(replay), "--once"])
            def read(p):
                entries = [json.loads(line) for line in p.read_text().splitlines()]
                self.assertEqual(len(entries), 2)
                for entry in entries:
                    del entry["incident_id"]
                return entries
            self.assertEqual(read(replay), read(out))
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                ic.main(args + [str(out), "--once"])


class Attribution(unittest.TestCase):
    def test_cache_ttl_and_missing(self):
        lookup = DockerEnrichment()
        network = [{"Containers": {"abc0123456789": {"Name": "client", "IPv4Address": "10.1.2.3/24"}}}]
        info = [{"Config": {"Image": "example", "Labels": {"com.docker.compose.service": "api"}}}]
        with (patch.object(lookup, "inspect", side_effect=[network, info, network, network, info]) as inspect,
              patch("time.monotonic", side_effect=[0, 1, 2, 35])):
            obj = lookup.resolve("10.1.2.3")
            self.assertEqual(obj["compose_service"], "api")
            self.assertEqual(obj["container_id"], "abc012345678")
            self.assertEqual(obj, lookup.resolve("10.1.2.3"))
            self.assertEqual(inspect.call_count, 2)
            self.assertEqual(lookup.resolve("10.1.2.4")["attribution_status"], "unresolved")
            self.assertEqual(lookup.resolve("10.1.2.3"), obj)
            self.assertEqual(inspect.call_count, 5)

    def test_unavailable_or_exited(self):
        with patch("subprocess.run", side_effect=FileNotFoundError):
            self.assertEqual(DockerEnrichment().resolve("x")["attribution_status"], "offline")
        net = [{"Containers": {"id": {"Name": "gone", "IPv4Address": "10.0.0.2/24"}}}]
        with patch.object(DockerEnrichment, "inspect", side_effect=[net, OSError()]):
            self.assertEqual(DockerEnrichment().resolve("10.0.0.2")["attribution_status"], "unresolved")


class Boundary(unittest.TestCase):
    def test_all_roles_and_bad_gate(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            base = Path(tmp)
            specs = {f"{r}.csv":r for r in sorted(boundary.ROLES)}
            (base / "captures.json").write_text(json.dumps(specs))
            for name, role in specs.items():
                row = fixture("172.18.0.3")
                if role == "attack_udp_scan":
                    row.update(proto="udp", state="INT", service="dns", dpkts=0,
                               handshake_status="non_tcp", rst_packets=0)
                if role == "attack_http_enum":
                    row.update(service="http", trans_depth=4, response_body_len=240)
                rows = [row, fixture()] if role == "mixed" else [row]
                (base / name).write_bytes(encode(rows))
                count = sum(r["spkts"] + r["dpkts"] for r in rows)
                meta = dict(schema_version="3.3", kernel_capture_drops=0, queue_drops=0,
                            packet_decode_errors=0, incomplete_tcp_flows=0, flows_exported=len(rows),
                            packets_accepted=count, packets_exported=count, packet_accounting_reconciled=True)
                sidecar = base / (name+".manifest.json")
                sidecar.write_text(json.dumps(meta))
            out = base / "out"
            boundary.main(["--captures-dir", tmp, "--output-dir", str(out)])
            metrics = pd.read_csv(out / "boundary_metrics.csv")
            self.assertEqual(len(metrics), 15)
            self.assertTrue(metrics.query("role=='attack_udp_scan'").tcp_resets.eq(0).all())
            report = (out / "boundary_report.md").read_text()
            for text in ("UDP INT", "Phase 4 connect", "Benign soak", "404", "Phase 3 benign"):
                self.assertIn(text, report)
            sidecar.write_text(json.dumps(dict(meta, kernel_capture_drops=1)))
            with self.assertRaisesRegex(ValueError, "kernel_capture_drops"):
                boundary.evaluate(base, base / "bad")
            self.assertFalse((base / "bad").exists())


class Runner(unittest.TestCase):
    def test_final_batch_reaches_real_consumers(self):
        # No collector. Simulate its last flush at SIGINT and launch the real
        # consumers, including a batch larger than the scorer's 256-row cap.
        producer = """
import sys, signal, threading
from pathlib import Path
stop = threading.Event()
signal.signal(signal.SIGINT, lambda *_: stop.set())
print('ready', flush=True)
if not stop.wait(10):
    sys.exit(2)
Path(sys.argv[2]).write_bytes(Path(sys.argv[1]).read_bytes())
"""
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as log:
            root = Path(tmp)
            path = root / "fixture.csv"
            path.write_bytes(encode([dict(fixture(), dur=100000.)] * 260))
            runner.main(["--run-dir", tmp, "--disable-docker-enrichment", "--dry-run"])
            import shlex
            _, scorer, correlator = map(shlex.split, log.getvalue().splitlines())
            stages = [[sys.executable, "-B", "-c", producer, str(path), str(root/"flows.csv")],
                      scorer, correlator]
            children = [subprocess.Popen(cmd, start_new_session=True, stdout=subprocess.PIPE,
                                         text=True) for cmd in stages]
            try:
                self.assertEqual(children[0].stdout.readline().strip(), "ready")
                self.assertEqual(runner.shutdown(children, root, 30), [])
                self.assertEqual(len((root / "alerts.jsonl").read_text().splitlines()), 260)
                records = [json.loads(l) for l in (root / "incidents.jsonl").read_text().splitlines()]
                self.assertEqual([r["alert_count"] for r in records], [10, 260])
            finally:
                for proc in children:
                    if proc.poll() is None:
                        proc.terminate()
                    proc.communicate()

    def test_dry_run(self):
        with (tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as log,
              patch("subprocess.Popen") as start):
            runner.main(["--run-dir", tmp, "--dry-run", "--disable-docker-enrichment"])
            start.assert_not_called()
            self.assertEqual(len(log.getvalue().splitlines()), 3)
            self.assertIn("--use-model-threshold", log.getvalue())
            self.assertIn("--disable-docker-enrichment", log.getvalue())
            self.assertFalse(list(Path(tmp).iterdir()))

    def test_ordered_shutdown(self):
        stub = """
import sys, signal, time, threading
from pathlib import Path
folder, stage = Path(sys.argv[1]), sys.argv[2]
if stage == 'collector':
    stopped = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    print('ready', flush=True)
    if not stopped.wait(5):
        sys.exit(2)
else:
    prev = 'collector' if stage == 'scorer' else 'scorer'
    while not (folder/(prev+'.done')).exists():
        time.sleep(.005)
with (folder/'order').open('a') as f:
    print(stage, file=f)
"""
        with tempfile.TemporaryDirectory() as tmp:
            stages = ["collector","scorer","correlator"]
            children = [subprocess.Popen([sys.executable, "-B", "-c", stub, tmp, stage],
                                         start_new_session=True, stdout=subprocess.PIPE, text=True)
                        for stage in stages]
            try:
                self.assertEqual(children[0].stdout.readline().strip(), "ready")
                self.assertEqual(runner.shutdown(children, Path(tmp), 5), [])
                self.assertEqual((Path(tmp)/"order").read_text().splitlines(), stages)
            finally:
                for proc in children:
                    if proc.poll() is None:
                        proc.terminate()
                    proc.communicate()
