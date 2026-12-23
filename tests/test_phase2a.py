"""Schema 3.2: synthetic packets and temporary files only, no live sockets."""
import csv
import io
import json
import socket
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

import joblib
import pandas as pd
from scapy.all import IP, TCP, UDP

from ml.unsw_nb15 import predict
from realtime.unsw import flow_collector_v3 as c


def packet(t, flags, reverse=False, seq=10, ack=0, payload=b"", ttl=64, port=80):
    src, dst = ("172.18.0.3", 51000), ("172.18.0.2", port)
    if reverse:
        src, dst = dst, src
    transport = (TCP(flags=flags, seq=seq, ack=ack, window=64240)
                 if flags is not None else UDP())
    transport.sport, transport.dport = src[1], dst[1]
    pkt = IP(bytes(IP(src=src[0], dst=dst[0], ttl=ttl) / transport / payload))
    pkt.time = t
    return pkt


class Phase2ATests(unittest.TestCase):
    def setUp(self):
        c.flows.clear()
        c.connection_history.clear()
        self.addCleanup(c.flows.clear)
        self.addCleanup(c.connection_history.clear)

    def row(self, *packets):
        c.flows.clear()
        for pkt in packets:
            c.process_packet(pkt)
        (key, flow), = c.flows.items()
        return c.flow_row(key, flow)

    def handshake(self):
        return [packet(0, "S"), packet(.125, "SA", True, 20, 11),
                packet(.375, "A", False, 11, 21)]

    def test_reset_before_synack(self):
        row = self.row(packet(0, "S"), packet(.1, "RA", True, 0, 11))
        self.assertEqual((row["spkts"], row["dpkts"]), (1, 1))
        self.assertEqual(row["handshake_status"], "reset_before_synack")
        self.assertFalse(row["orphan_response"] or row["handshake_complete"])
        self.assertEqual((row["synack"], row["ackdat"], row["tcprtt"]), (0, 0, 0))
        self.assertFalse(pd.Series(row).isna().any())

    def test_reset_after_synack(self):
        # Even a reset carrying exactly the expected seq/ack is not a final ACK.
        row = self.row(*self.handshake()[:2], packet(.25, "RA", False, 11, 21))
        self.assertEqual((row["spkts"], row["dpkts"]), (2, 1))
        self.assertEqual(row["handshake_status"], "reset_after_synack")
        self.assertEqual((row["synack"], row["ackdat"], row["tcprtt"]), (.125, 0, 0))
        self.assertFalse(row["handshake_complete"] or row["capture_incomplete"])
        self.assertEqual(row["http_parse_status"], "no_http_transaction")
        self.assertEqual(row["response_body_len"], 0)
        self.assertFalse(row["http_request_seen"] or row["http_response_seen"])
        self.assertEqual(row["tcp_payload_bytes_src"] + row["tcp_payload_bytes_dst"], 0)

    def test_complete_then_close(self):
        for flags in ("R", "FA"):
            row = self.row(*self.handshake(), packet(.5, flags, True))
            self.assertTrue(row["handshake_complete"])
            self.assertEqual(row["handshake_status"], "complete")
            self.assertEqual((row["synack"], row["ackdat"], row["tcprtt"]), (.125, .25, .375))
            self.assertEqual((row["direction_source"], row["direction_confidence"]), ("tcp_syn", "high"))

    def test_orphans_and_midstream(self):
        for flags, source, confidence, orphan in (
            ("R", "first_packet_fallback", "low", True),
            ("RA", "first_packet_fallback", "low", True),
            ("SA", "tcp_synack", "medium", True),
            ("A", "first_packet_fallback", "low", False),
        ):
            with self.subTest(flags=flags):
                row = self.row(packet(0, flags, True))
                self.assertEqual(row["src_ip"], "172.18.0.2")
                self.assertEqual(row["orphan_response"], orphan)
                self.assertEqual((row["direction_source"], row["direction_confidence"]),
                                 (source, confidence))
                self.assertEqual(row["handshake_status"], "midstream")
                self.assertTrue(row["capture_incomplete"])
                for name in ("synack", "ackdat", "tcprtt"):
                    self.assertIsNone(row[name])

    def test_unanswered_partial_and_udp(self):
        self.assertEqual(self.row(packet(0, "S"))["handshake_status"], "unanswered")
        row = self.row(*self.handshake()[:2])
        self.assertEqual(row["handshake_status"], "unknown")
        self.assertTrue(row["capture_incomplete"])
        self.assertEqual(row["synack"], .125)
        self.assertIsNone(row["ackdat"])
        udp = self.row(packet(0, None))
        self.assertEqual(udp["handshake_status"], "non_tcp")
        self.assertEqual(udp["http_parse_status"], "not_applicable")

    def test_http_evidence(self):
        request = b"GET / HTTP/1.1\r\nHost: local\r\n\r\n"
        header = b"HTTP/1.1 200 OK\r\nContent-Length: "
        complete = header + b"3\r\n\r\nabc"
        partial = header + b"4\r\n\r\nab"
        for response, expected, length in (
            (header + b"0\r\n\r\n", "parsed_zero_body", 0),
            (complete, "parsed_complete", 3),
            (complete + complete, "parsed_complete", 6),
            (partial, "incomplete_body", None),
            (complete + partial, "incomplete_body", None),
            (b"HTTP/1.1 100 Continue\r\n\r\n", "incomplete_body", None),
            (header + b"bad\r\n\r\n", "parse_error", None),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", "parse_error", None),
        ):
            with self.subTest(response=response):
                row = self.row(*self.handshake(), packet(.5, "PA", False, 11, 21, request),
                               packet(.75, "PA", True, 21, 11 + len(request), response))
                self.assertTrue(row["http_request_seen"] and row["http_response_seen"])
                self.assertEqual(row["tcp_payload_bytes_src"], len(request))
                self.assertEqual(row["tcp_payload_bytes_dst"], len(response))
                self.assertEqual(row["http_parse_status"], expected)
                self.assertEqual(row["response_body_len"], length)
                if expected == "incomplete_body":
                    self.assertTrue(row["capture_incomplete"])

    def test_truncated_packet(self):
        pkt = packet(.5, "PA", True, 21, 11, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        pkt.wirelen = len(pkt) + 10
        row = self.row(*self.handshake(), pkt)
        self.assertTrue(row["capture_incomplete"])
        self.assertIsNone(row["response_body_len"])

    def test_first_ttl_and_range(self):
        row = self.row(packet(0, "S", ttl=55), packet(.1, "SA", True, 20, 11, ttl=62),
                       packet(.2, "R", ttl=64))
        self.assertIsInstance(row["sttl"], int)
        self.assertEqual((row["sttl"], row["sttl_min"], row["sttl_max"]), (55, 55, 64))
        self.assertEqual((row["dttl"], row["dttl_min"], row["dttl_max"]), (62, 62, 62))
        self.assertTrue(row["ttl_variation_seen"])
        row = self.row(packet(0, "S"))
        self.assertEqual((row["dttl"], row["dttl_min"], row["dttl_max"]), (0, 0, 0))
        self.assertFalse(row["ttl_variation_seen"])

    def test_manifest_reconciliation_and_decode_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flows.csv"
            args = c.parse_args(["--interface", "offline", "--output", str(path)])
            malformed = packet(1, "S")
            malformed.time = "invalid"
            with (patch.object(c, "parse_args", return_value=args),
                  patch.object(c.os, "geteuid", return_value=0),
                  patch.object(c, "AsyncSniffer") as mock, redirect_stdout(io.StringIO())):
                def cycle(*, timeout):
                    receive = mock.call_args.kwargs["prn"]
                    if mock.return_value.join.call_count == 1:
                        receive(packet(0, "RA", True))
                        receive(malformed)
                        return
                    receive(packet(2, "S"))
                    receive(packet(3, "RA", True))
                    raise KeyboardInterrupt
                mock.return_value.join.side_effect = cycle
                c.main()
            meta = json.loads(Path(f"{path}.manifest.json").read_text())
            rows = pd.read_csv(path)
            self.assertEqual(meta["schema_version"], "3.2")
            for name, count in dict(packets_received=4, packets_accepted=3, packets_filtered=0,
                                    packet_decode_errors=1, orphan_response_flows=1,
                                    incomplete_tcp_flows=1, flows_expired=1,
                                    flows_shutdown_flushed=1, flows_exported=2).items():
                self.assertEqual(meta[name], count, name)
            self.assertEqual(meta["packets_accepted"], (rows.spkts + rows.dpkts).sum())
            self.assertTrue(meta["packet_accounting_reconciled"])
            self.assertFalse(meta["capture_statistics_available"])
            self.assertIsNone(meta["kernel_capture_drops"])
            self.assertFalse(c.capture_summary({"accepted": 1})["packet_accounting_reconciled"])

    def test_packet_statistics(self):
        raw = MagicMock(family=socket.AF_PACKET)
        for drops in (0, 17):
            raw.getsockopt.return_value = struct.pack("=II", 120, drops)
            self.assertEqual(c.packet_statistics(raw), drops)
            self.assertTrue(c.capture_summary({"kernel_capture_drops": drops})["capture_statistics_available"])
        raw.getsockopt.side_effect = OSError
        self.assertIsNone(c.packet_statistics(raw))

    def test_socket_stats_survive_sniffer_shutdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "stats.csv"
            args = c.parse_args(["--interface", "offline", "--output", str(path)])
            with (patch.object(c, "parse_args", return_value=args),
                  patch.object(c.os, "geteuid", return_value=0),
                  patch.object(c, "resolve_iface") as resolve,
                  patch.object(c, "AsyncSniffer") as sniffer, redirect_stdout(io.StringIO())):
                listener = resolve.return_value.l2listen.return_value.return_value
                listener.ins.family = socket.AF_PACKET
                duplicate = listener.ins.dup.return_value
                raw = duplicate.__enter__.return_value
                raw.family = socket.AF_PACKET
                raw.getsockopt.return_value = struct.pack("=II", 250, 13)
                sniffer.return_value.start.side_effect = lambda: sniffer.call_args.kwargs[
                    "L2socket"](iface="offline", filter=c.CAPTURE_FILTER)
                sniffer.return_value.join.side_effect = KeyboardInterrupt
                sniffer.return_value.stop.side_effect = listener.close
                c.main()
                raw.getsockopt.assert_called_once_with(263, 6, 12)
                duplicate.__exit__.assert_called_once()
            meta = json.loads(Path(f"{path}.manifest.json").read_text())
            self.assertTrue(meta["capture_statistics_available"])
            self.assertEqual(meta["kernel_capture_drops"], 13)

    def test_prediction_round_trip(self):
        rows = [
            self.row(packet(0, "S", port=22), packet(.1, "RA", True, port=22)),
            self.row(*self.handshake()[:2], packet(.25, "R")),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            src, out = Path(tmp) / "input.csv", Path(tmp) / "predictions.csv"
            with src.open("x", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=c.FIELDS)
                writer.writeheader()
                writer.writerows(rows)
            model = joblib.load(predict.MODEL_PATH)
            with (patch.object(predict.joblib, "load", return_value=model),
                  patch.object(model, "predict", wraps=model.predict) as score,
                  redirect_stderr(io.StringIO()) as log, redirect_stdout(io.StringIO())):
                predict.main(["--input", str(src), "--output", str(out)])
            X = score.call_args.args[0]
            self.assertEqual(list(X), list(model.feature_names_in_))
            self.assertEqual(X.shape, (2, 42))
            self.assertFalse(X.isna().any().any())
            self.assertIn("coerced=0, missing=0", log.getvalue())
            pd.testing.assert_frame_equal(pd.read_csv(src), pd.read_csv(out)[c.FIELDS])
