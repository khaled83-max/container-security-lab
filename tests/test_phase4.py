"""Synthetic packets and temporary files only; no capture socket or active traffic."""
import csv
import io
import json
import shutil
import signal
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import pandas as pd
from threadpoolctl import threadpool_limits

from ml.docker_ids import live_scorer as live, eval_phase4 as audit
from realtime.unsw import flow_collector_v3 as c
from test_phase2b import frame, make_engine


def connect(engine, port):
    engine.receive(1, frame(sport=port))
    engine.receive(1.1, frame("SA", sport=port, reverse=True))
    engine.receive(1.2, frame("A", sport=port, seq=2))


class ClosureTests(unittest.TestCase):
    def test_reset_before_older_open_and_reuse(self):
        engine = make_engine(cleanup_interval=1.)
        connect(engine, 53000)
        engine.receive(2, frame())
        engine.receive(3, frame("RA", reverse=True))
        engine.cleanup(4.999)
        self.assertFalse(engine.writer.rows)
        with patch.object(c.time, "time", return_value=5):
            engine.cleanup(5)
        reset, = engine.writer.rows
        self.assertEqual((reset["state"], reset["export_delay"]), ("RST", 2))
        self.assertEqual(engine.counters["history_order_bypasses"], 1)
        engine.receive(6, frame(seq=1234))
        engine.receive(6.1, frame(seq=1234))
        self.assertEqual(engine.counters["flows_reused"], 1)
        self.assertEqual(engine.counters["flows_reused_after_export"], 1)
        engine.cleanup(31.19)
        self.assertEqual(len(engine.active), 2)
        engine.cleanup(31.21)
        self.assertEqual(engine.writer.rows[1]["state"], "CON")
        self.assertEqual(len(engine.active), 1)
        engine.finish()
        self.assertEqual(engine.writer.rows[-1]["stcpb"], 1234)
        summary = c.capture_summary(engine.counters)
        self.assertEqual(summary["packets_accepted"], 7)
        self.assertEqual(summary["packets_exported"], 7)
        self.assertTrue(summary["packet_accounting_reconciled"])

    def test_half_close_and_final_ack(self):
        engine = make_engine(tcp_close_grace=1.5)
        connect(engine, 51000)
        engine.receive(2, frame("FA"))
        engine.receive(2.1, frame("FA"))
        engine.cleanup(4)
        self.assertFalse(engine.writer.rows)
        engine.receive(5, frame("FA", reverse=True))
        engine.receive(5.1, frame("A"))
        engine.cleanup(6.5)
        self.assertFalse(engine.writer.rows)
        engine.cleanup(6.61)
        self.assertEqual(engine.writer.rows[0]["state"], "FIN")
        self.assertEqual(engine.counters["packets_exported"], 7)

    def test_same_sequence_after_export(self):
        engine = make_engine()
        engine.receive(1, frame())
        engine.receive(2, frame("RA", reverse=True))
        engine.cleanup(4)
        engine.receive(5, frame())
        engine.finish()
        self.assertEqual(engine.counters["flows_reused"], 0)
        self.assertEqual(engine.counters["packets_exported"], 3)


def fixture(src="172.18.0.8"):
    engine = make_engine()
    engine.receive(10, frame(port=8081))
    engine.receive(10.001, frame("RA", port=8081, reverse=True))
    with patch.object(c.time, "time", return_value=12.501):
        engine.cleanup(12.501)
    return dict(engine.writer.rows[0], src_ip=src)


def encode(rows):
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=c.LIVE_FIELDS)
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode()


class ShadowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "test.csv"
        self.out = self.root / "alerts.jsonl"
        self.args = ["--input", str(self.path), "--alerts-out", str(self.out)]

    def test_once_verified_threshold(self):
        row = dict(fixture(), dur=100000.)
        self.path.write_bytes(encode([row, row]))
        with redirect_stdout(io.StringIO()) as log:
            live.main(self.args + ["--once", "--use-model-threshold"])
        summary = json.loads(log.getvalue())
        self.assertEqual((summary["flows_scored"], summary["alerts_emitted"], summary["errors"]), (2, 2, 0))
        alerts = [json.loads(line) for line in self.out.read_text().splitlines()]
        self.assertEqual([a["src_alerts_60s"] for a in alerts], [1, 2])
        meta = json.loads(live.MODEL.with_suffix(".metadata.json").read_text())
        alert = alerts[0]
        self.assertEqual(alert["threshold"], meta["recommended_threshold"])
        self.assertEqual(alert["model_sha256"], meta["sha256"])
        self.assertEqual(alert["export_delay_sec"], 2.5)
        self.assertGreater(alert["anomaly_score"], alert["threshold"])
        self.assertEqual(set(alert), set("detected_at_utc flow_start flow_end export_delay_sec "
            "detection_latency_sec src_ip dst_ip sport dsport proto service state handshake_status "
            "anomaly_score threshold model_name model_sha256 src_alerts_60s".split()))

    def test_two_batches_and_sigint(self):
        content = encode([fixture(), fixture(), fixture("172.18.0.9")])
        cut = content.index(b"\n", content.index(b"\n") + 1) + 14
        def advance(_):
            if not self.path.exists():
                self.path.write_bytes(content[:cut])
            elif self.path.stat().st_size == cut:
                self.assertEqual(len(self.out.read_text().splitlines()), 1)
                with self.path.open("ab") as f:
                    f.write(content[cut:])
            else:
                signal.raise_signal(signal.SIGINT)
        with patch.object(live.time, "sleep", side_effect=advance), redirect_stdout(io.StringIO()) as log:
            live.main(self.args + ["--threshold", "-100"])
        self.assertEqual(json.loads(log.getvalue())["flows_scored"], 3)
        self.assertEqual([json.loads(line)["src_alerts_60s"] for line in self.out.read_text().splitlines()],
                         [1, 2, 1])

    def test_rolling_window(self):
        shadow = live.Shadow(live.MODEL, None, io.StringIO())
        self.assertEqual([shadow.rolling_count("a", t) for t in [0, 59, 60, 121]], [1, 2, 2, 1])

    def test_bad_sidecar(self):
        path = self.root / "copy.joblib"
        shutil.copyfile(live.MODEL, path)
        path.with_suffix(".metadata.json").write_text('{"sha256":"bad"}')
        with patch.object(live.joblib, "load") as load, self.assertRaisesRegex(ValueError, "SHA-256"):
            live.load_model(path)
        load.assert_not_called()

    def test_audit_and_failed_gate(self):
        directory = self.root / "captures"
        directory.mkdir()
        benign, attack = fixture(), fixture("172.18.0.3")
        mapping = {"client.csv": {"role": "benign_unseen", "client": "non_python"},
                   "connect.csv": {"role": "attack_pure", "scan": "connect"},
                   "mixed.csv": "mixed"}
        (directory / "captures.json").write_text(json.dumps(mapping))
        for name, rows in zip(mapping, [[benign], [attack], [attack, benign]]):
            (directory / name).write_bytes(encode(rows))
            meta = dict(schema_version="3.3", flows_exported=len(rows), kernel_capture_drops=0,
                        queue_drops=0, packet_decode_errors=0, incomplete_tcp_flows=0,
                        packet_accounting_reconciled=True, packets_accepted=2*len(rows),
                        packets_exported=2*len(rows))
            sidecar = directory / (name + ".manifest.json")
            sidecar.write_text(json.dumps(meta))
        out = self.root / "output"
        with redirect_stdout(io.StringIO()):
            audit.main(["--captures-dir", str(directory), "--output-dir", str(out)])
        metrics = pd.read_csv(out / "generalization_metrics.csv")
        self.assertEqual(len(metrics), 9)
        self.assertTrue(metrics.rst_export_delay_p95.eq(2.5).all())
        self.assertEqual(set(metrics.model), {"LOF q99", "LOF q98", "UNSW IF"})
        report = (out / "generalization_report.md").read_text()
        for token in ["Header-Fingerprint Diagnostic", "non_python", "connect", "Phase 3", *audit.FIELDS]:
            self.assertIn(token, report)
        sidecar.write_text(json.dumps(dict(meta, queue_drops=1)))
        with threadpool_limits(limits=1), self.assertRaisesRegex(ValueError, "queue_drops"):
            audit.evaluate(directory, mapping, "172.18.0.3", self.root / "bad")
        self.assertFalse((self.root / "bad").exists())
