"""Offline Ethernet replay, lifecycle, resource limits and benign session plans."""
import io
import json
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

import joblib
import pandas as pd
from scapy.all import Dot1Q, Ether, IP, IPv6, TCP, UDP

from lab import generate_benign_traffic as benign
from ml.unsw_nb15 import predict
from realtime.unsw import flow_collector_v3 as c
from realtime.unsw import raw_capture as raw


def frame(flags="S", sport=51000, port=80, reverse=False, seq=1, ttl=55,
          data=b"", ipv6=False, vlan=False):
    a, b = ("fd00::3", "fd00::2") if ipv6 else ("172.18.0.3", "172.18.0.2")
    if reverse:
        a, b, sport, port = b, a, port, sport
    packet = Ether(src="02:00:00:00:00:03", dst="02:00:00:00:00:02")
    if vlan:
        packet /= Dot1Q(vlan=20)
    packet /= IPv6(src=a, dst=b, hlim=ttl) if ipv6 else IP(src=a, dst=b, ttl=ttl)
    if flags is None:
        packet /= UDP(sport=sport, dport=port)
    else:
        packet /= TCP(sport=sport, dport=port, seq=seq, ack=2, flags=flags, window=64240,
                      options=[("MSS", 1460)])
    return bytes(packet / data)


class Sink:
    def __init__(self):
        self.rows = []

    def writerow(self, row):
        self.rows.append(row)

    def flush(self):
        pass


def make_engine(**overrides):
    args = c.parse_args(["--interface", "offline", "--output", "unused.csv", "--quiet"])
    vars(args).update(overrides)
    return c.FlowEngine(args, Sink(), Counter())


class RawCaptureTests(unittest.TestCase):
    def test_promiscuous_membership_manifest(self):
        for mode in ("default", "disabled", "denied"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "capture.csv"
                args = c.parse_args(["--interface", "br-test", "--output", str(path)]
                                    + (["--no-promisc"] if mode == "disabled" else []))
                counters, sock = Counter(), MagicMock()
                sock.getsockopt.return_value = 8388608
                def option(level, name, value):
                    if level == 263 and mode == "denied":
                        raise PermissionError("membership denied")
                sock.setsockopt.side_effect = option
                with (patch.object(socket, "if_nametoindex", return_value=37) as resolve,
                      patch("scapy.arch.linux.attach_filter"),
                      c.capture_files(args, counters, live=True)):
                    raw.configure_socket(sock, args, counters, MagicMock())
                meta = json.loads(Path(f"{path}.manifest.json").read_text())
                self.assertIs(meta["promiscuous_enabled"], mode == "default")
                self.assertEqual(meta["promiscuous_error"],
                                 "membership denied" if mode == "denied" else None)
                if mode == "disabled":
                    resolve.assert_not_called()
                    self.assertFalse(any(call.args[0] == 263 for call in sock.setsockopt.call_args_list))
                else:
                    resolve.assert_called_once_with("br-test")
                    sock.setsockopt.assert_any_call(263, 1, struct.pack("=iHH8s", 37, 1, 0, b""))

    def test_decoder_parity(self):
        for data in (frame(), frame("PA", data=b"body"), frame(None, data=b"test"),
                     frame(None, ipv6=True, data=b"test"), frame("SA", ipv6=True),
                     frame("R") + bytes(12), frame("PA", vlan=True, data=b"body")):
            packet = Ether(data)
            packet.time = 5.125
            self.assertEqual(raw.decode_frame(data, 5.125), c.extract_packet_info(packet))
        self.assertTrue(raw.decode_frame(frame("PA", data=b"test")[:-2], 3)["truncated"])

    def test_socket_setup_and_baseline(self):
        engine = make_engine()
        sock = MagicMock()
        sock.getsockopt.return_value = 8388608
        calls = []
        sock.bind.side_effect = lambda value: calls.append(value)
        def stats(s):
            calls.append("reset")
            return 812
        with patch("scapy.arch.linux.attach_filter") as attach:
            raw.configure_socket(sock, engine.args, engine.counters, stats)
            attach.assert_called_once()
        self.assertEqual(calls, [("offline", raw.ETH_P_ALL), "reset"])
        self.assertNotIn("kernel_capture_drops", engine.counters)
        self.assertEqual(engine.counters["socket_rcvbuf_requested"], 16777216)
        self.assertEqual(engine.counters["socket_rcvbuf_actual"], 8388608)

    def test_threaded_capture_shutdown(self):
        engine = make_engine()
        sock = MagicMock()
        data = frame()
        timestamps = [(data, [(socket.SOL_SOCKET, raw.SO_TIMESTAMPNS,
                               struct.pack("@ll", 100, 250000000))], 0, None)]
        sock.recvmsg.side_effect = timestamps + [OSError("end of fixture")]
        stats = MagicMock(side_effect=[812, 0])
        with (patch.object(raw.socket, "socket", return_value=sock),
              patch("scapy.arch.linux.attach_filter"), redirect_stdout(io.StringIO()),
              self.assertRaisesRegex(OSError, "end of fixture")):
            raw.run(engine, stats)
        self.assertEqual(engine.counters["kernel_capture_drops"], 0)
        self.assertEqual(stats.call_count, 2)
        self.assertEqual(len(engine.writer.rows), 1)
        self.assertIn("00:01:40.250000", engine.writer.rows[0]["flow_start"])
        sock.close.assert_called_once()

    def replay(self, count, capacity):
        engine = make_engine()
        frames = raw.FrameQueue(capacity)
        stop = threading.Event()
        # Synthetic Ethernet fixture only: 5,000 distinct short TCP connections.
        request, response = frame("S"), frame("RA", reverse=True)
        fixtures = []
        for i in range((count + 1) // 2):
            port = struct.pack("!H", 20000 + i)
            fixtures.extend((request[:34] + port + request[36:],
                             response[:36] + port + response[38:]))
        packets = iter(fixtures)
        class Source:
            remaining = count
            def recvfrom(self, size):
                self.remaining -= 1
                if not self.remaining:
                    stop.set()
                return next(packets), None
        start = time.perf_counter()
        raw.read_frames(Source(), frames, stop, engine.counters)
        raw.consume_frames(frames, stop, engine)
        elapsed = time.perf_counter() - start
        self.assertTrue(frames.empty())
        self.assertEqual(frames.unfinished_tasks, 0)
        self.assertEqual(len(engine.writer.rows), (min(count, capacity) + 1) // 2)
        self.assertEqual(frames.peak, min(count, capacity))
        self.assertEqual(engine.counters["packets_exported"], min(count, capacity))
        self.assertEqual(engine.counters["queue_drops"], max(0, count - capacity))
        self.assertTrue(c.capture_summary(engine.counters)["packet_accounting_reconciled"])
        return elapsed

    def test_queue_overflow(self):
        self.replay(10, 3)

    def test_offline_burst(self):
        elapsed = self.replay(10000, 50000)
        print(f"Offline: 10000 frames, 5000 flows in {elapsed:.3f}s, 0 queue drops (synthetic, no kernel socket)")
        self.assertLess(elapsed, 10)

    def test_filter_and_decode_failures(self):
        engine = make_engine(ip_family="ipv4")
        engine.receive(1, frame(ipv6=True))
        engine.receive(2, b"broken")
        engine.receive(3, b"\0" * 14)
        self.assertEqual(engine.counters["excluded"], 2)
        self.assertEqual(engine.counters["packet_decode_errors"], 1)
        self.assertFalse(engine.active)


class FlowEngineTests(unittest.TestCase):
    def test_scapy_engine_compatibility(self):
        engine = make_engine()
        pkt = Ether(frame("SA", reverse=True))
        c.process_packet(pkt, engine)
        engine.finish()
        self.assertEqual(engine.writer.rows[0]["src_ip"], "172.18.0.3")

    def test_direction_and_orphans(self):
        for flags in ["SA", "RA", "R", "A"]:
            engine = make_engine()
            engine.receive(1, frame(flags, reverse=True))
            engine.finish()
            row, = engine.writer.rows
            self.assertEqual((row["src_ip"], row["dst_port"]), ("172.18.0.3", 80))
            self.assertEqual((row["spkts"], row["dpkts"]), (0, 1))
            self.assertEqual((row["swin"], row["dwin"]), (0, 64240))
            self.assertTrue(row["capture_incomplete"])
            self.assertEqual(row["orphan_response"], flags != "A")
            self.assertEqual(row["direction_source"], "tcp_synack" if flags == "SA" else "server_port")
            self.assertEqual(row["direction_confidence"], "medium")
        engine = make_engine()
        engine.receive(1, frame("A", port=50001, reverse=True))
        engine.finish()
        row, = engine.writer.rows
        self.assertEqual((row["src_port"], row["direction_confidence"]), (50001, "low"))

    def test_connection_generations(self):
        for close, newseq, wait, expected in [
            ("FA", 99, 2.1, 2), ("FA", 99, 1, 1), ("RA", 99, .01, 2),
            ("RA", 1, .01, 1), ("FA", 1, 3, 1)]:
            with self.subTest(close=close, newseq=newseq, wait=wait):
                engine = make_engine()
                engine.receive(1, frame())
                engine.receive(2, frame(close, reverse=True))
                engine.receive(2 + wait, frame(seq=newseq))
                engine.finish()
                self.assertEqual(len(engine.writer.rows), expected)
                self.assertEqual(engine.counters["packets_exported"], 3)
                if expected == 2:
                    self.assertEqual(engine.writer.rows[1]["stcpb"], newseq)
                    self.assertEqual(engine.writer.rows[0]["export_reason"], "flows_reused")

    def test_timeouts_and_pending_order(self):
        engine = make_engine(udp_timeout=5, flow_timeout=20, active_timeout=25)
        engine.receive(1, frame())
        engine.receive(2, frame(None, port=53))
        engine.cleanup(7)
        self.assertEqual(len(engine.active), 1)
        self.assertEqual(len(engine.pending), 1)
        engine.cleanup(21)
        self.assertEqual([r["proto"] for r in engine.writer.rows], ["tcp", "udp"])
        self.assertEqual(engine.counters["flows_expired"], 2)
        engine.receive(23, frame())
        engine.receive(40, frame("A"))
        engine.cleanup(48)
        self.assertEqual(engine.counters["flows_active_expired"], 1)
        self.assertFalse(engine.active)
        engine.finish()
        self.assertGreaterEqual(engine.counters["export_delay_p99"], engine.counters["export_delay_p50"])

    def test_end_time_history(self):
        engine = make_engine()
        engine.receive(1, frame(sport=50001))
        engine.receive(2, frame(sport=50002))
        engine.receive(3, frame("A", sport=50001))
        self.assertFalse(engine.history)
        engine.finish()
        self.assertEqual([h["src_port"] for h in engine.history], [50002, 50001])
        self.assertEqual([r["ct_dst_ltm"] for r in engine.writer.rows], [1, 2])

    def test_online_direction_stats(self):
        engine = make_engine(active_timeout=5000)
        times = [1e9 + i * .015 + (i % 3) * .0001 for i in range(5000)]
        src, dst = frame("A", ttl=55), frame("A", reverse=True, ttl=63)
        engine.receive(times[0], frame(ttl=64))
        for i, stamp in enumerate(times[1:], 1):
            engine.receive(stamp, dst if i % 2 else src)
        flow, = engine.active.values()
        self.assertFalse(any(k in flow for k in ("src_timestamps", "dst_timestamps", "src_ttls", "dst_ttls")))
        engine.finish()
        row, = engine.writer.rows
        for name, series in (("s", times[::2]), ("d", times[1::2])):
            interval, jitter = c.timing_features(series)
            self.assertAlmostEqual(row[name + "inpkt"], interval, delta=1e-9)
            self.assertAlmostEqual(row[name + "jit"], jitter, delta=1e-9)
        self.assertEqual([row[k] for k in ("sttl", "sttl_min", "sttl_max", "dttl", "dttl_min", "dttl_max")],
                         [64, 55, 64, 63, 63, 63])

    def test_caps_and_eviction(self):
        engine = make_engine(max_active_flows=2, max_payload_bytes=10)
        engine.receive(1, frame("PA", port=443, data=b"hello"))
        flow, = engine.active.values()
        self.assertNotIn("app_buffers", flow)
        self.assertNotIn("app_pending_segments", flow)
        engine.receive(2, frame("PA", sport=50001, data=b"GET /abc"))
        engine.receive(3, frame("PA", sport=50002, data=b"GET /def"))
        self.assertEqual(engine.buffered, 8)
        self.assertEqual(engine.counters["flows_evicted"], 1)
        self.assertEqual(engine.counters["payload_truncations"], 1)
        self.assertEqual(len(engine.active), 2)
        engine.finish()
        self.assertEqual(engine.buffered, 0)
        self.assertEqual(engine.counters["packets_exported"], 3)

    def test_schema_and_predictor(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.csv"
            args = c.parse_args(["--interface", "offline", "--output", str(path), "--quiet"])
            counts = Counter(packets=2)
            with c.capture_files(args, counts, live=True) as writer:
                engine = c.FlowEngine(args, writer, counts)
                engine.receive(1, frame())
                engine.receive(2, frame("RA", reverse=True))
                engine.finish()
            meta = json.loads(Path(f"{path}.manifest.json").read_text())
            self.assertEqual(meta["schema_version"], "3.3")
            self.assertEqual(meta["history_policy"], "export_end_time_100")
            self.assertTrue(meta["packet_accounting_reconciled"])
            out = Path(tmp) / "pred.csv"
            model = joblib.load(predict.MODEL_PATH)
            with (patch.object(predict.joblib, "load", return_value=model),
                  patch.object(model, "predict", wraps=model.predict) as score,
                  redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
                predict.main(["--input", str(path), "--output", str(out)])
            X = score.call_args.args[0]
            self.assertEqual(list(X), list(model.feature_names_in_))
            self.assertEqual(X.shape, (1, 42))
            pd.testing.assert_frame_equal(pd.read_csv(path), pd.read_csv(out)[c.LIVE_FIELDS])


class BenignTests(unittest.TestCase):
    def test_capture_review_reasons(self):
        for exported in (1, 0):
            with self.subTest(exported=exported), tempfile.TemporaryDirectory() as tmp:
                args = MagicMock(seed=42, profile="http_keepalive", flows_per_session=1,
                                 workers=1, output_dir=Path(tmp), capture=True)
                n = benign.plan(args.profile, 1, 42)[0][1]
                manifest = {**c.capture_summary(Counter(flows=exported, kernel_capture_drops=0)),
                            **c.live_summary(Counter(promiscuous_enabled=bool(exported)))}
                if not exported:
                    manifest.update(queue_drops=3, promiscuous_error="denied")
                def capture(path, *unused):
                    Path(f"{path}.manifest.json").write_text(json.dumps(manifest))
                    return benign.nullcontext()
                with (patch.object(benign, "capture", side_effect=capture),
                      patch.object(benign, "address", return_value="172.18.0.10"),
                      patch.object(benign, "docker", return_value=json.dumps(
                          {"http_connections": 1, "http_200": n})), redirect_stdout(io.StringIO())):
                    benign.run_session(args, 0, "train", "172.18.0.2", "172.18.0.9", "mock")
                metadata, = Path(tmp).glob("*.session.json")
                session = json.loads(metadata.read_text())
                self.assertEqual(session["exported_flows"], exported)
                self.assertEqual(session["status"], "ok" if exported else "review")
                self.assertEqual(session["review_reasons"], [] if exported else [
                    "exported_flows: expected 1, got 0",
                    "promiscuous_enabled: expected True, got False",
                    "promiscuous_error: denied",
                    "queue_drops: expected 0, got 3",
                ])

    def test_session_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = MagicMock(seed=42, profile="mixed", flows_per_session=8, workers=2,
                             output_dir=Path(tmp), capture=False)
            def run(*cmd, stdin=None):
                jobs = json.loads(stdin)
                return json.dumps({"http_connections": 4, "http_404": 1, "refused": 1,
                                   "http_200": sum(n for k, n, *_ in jobs if k in ("ok", "keepalive")),
                                   "dns": 2, "one_way": 1})
            with (patch.object(benign, "address", return_value="172.18.0.10"),
                  patch.object(benign, "docker", side_effect=run), redirect_stdout(io.StringIO())):
                benign.run_session(args, 1, "validation", "172.18.0.2", "172.18.0.9", "mock")
            metadata, = Path(tmp).glob("*.session.json")
            session = json.loads(metadata.read_text())
            self.assertEqual(session["status"], "ok")
            self.assertIsNone(session["exported_flows"])
            self.assertEqual(session["review_reasons"], [])
            self.assertEqual(session["split"], "validation")
            self.assertEqual(session["label"], "benign")
            self.assertGreater(session["expected_transactions"], session["expected_flows"])

    def test_reproducible_sessions(self):
        self.assertEqual(Counter(benign.split_plan(10, 7)), {"train": 6, "validation": 2, "test": 2})
        for profile in benign.PROFILES:
            a = benign.plan(profile, 50, 123)
            self.assertEqual(a, benign.plan(profile, 50, 123))
            self.assertEqual(len(a), 50)
            self.assertEqual({item[0] for item in a}, set(benign.PROFILES[profile]))

    def test_disposable_client_entrypoint(self):
        result = subprocess.run([sys.executable, "-B", "-c", Path(benign.__file__).read_text(),
                                 "client", "127.0.0.1", "127.0.0.1", "2"],
                                input="[]", text=True, capture_output=True, check=True)
        self.assertEqual(json.loads(result.stdout), {})
