"""Offline only. Run from the repository root with unittest discover -s tests."""
import csv
import io
import json
import math
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import joblib
import numpy as np
import pandas as pd
from scapy.all import IP, IPv6, TCP, UDP

from ml.unsw_nb15 import predict
from realtime.unsw import flow_collector_v3 as collector

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "results/unsw/baseline_test.csv"
PARTITION = ROOT / "dataset/realtime/archive/UNSW_NB15_testing-set.csv"


class CollectorTests(unittest.TestCase):
    def setUp(self):
        collector.flows.clear()
        collector.connection_history.clear()
        self.addCleanup(collector.flows.clear)
        self.addCleanup(collector.connection_history.clear)

    def packet(self, t, flags=None, reverse=False, seq=0, ack=0):
        src, dst = ("172.18.0.3", 55000), ("172.18.0.2", 80)
        if reverse:
            src, dst = dst, src
        layer = UDP() if flags is None else TCP(flags=flags, seq=seq, ack=ack, window=64240)
        layer.sport, layer.dport = src[1], dst[1]
        packet = IP(bytes(IP(src=src[0], dst=dst[0]) / layer))
        packet.time = t
        return packet

    def send(self, *args, **kwargs):
        collector.process_packet(self.packet(*args, **kwargs))
        (key, flow), = collector.flows.items()
        return collector.flow_row(key, flow)

    def test_unsw_formulas(self):
        inputs = ["dur", "spkts", "dpkts", "sbytes", "dbytes"]
        outputs = ["rate", "sload", "dload", "smean", "dmean"]
        df = pd.read_csv(PARTITION, usecols=inputs + outputs).query("dur > 0")
        self.assertEqual(len(df), 172684)
        actual = pd.DataFrame.from_records(
            collector.traffic_features(*row)
            for row in df[inputs].itertuples(index=False, name=None)
        )
        for column in outputs:
            expected = df[column].to_numpy()
            exact = int((actual[column] == expected).sum())
            # CSV rates and loads are rounded. Use the same tolerance as the audit.
            matches = int(np.isclose(actual[column], expected, rtol=1e-5, atol=1e-8).sum())
            print(f"{column}: exact {exact}/{len(df)} ({100*exact/len(df):.6f}%), "
                  f"close {matches}/{len(df)} ({100*matches/len(df):.6f}%)")
            if column in ("smean", "dmean"):
                self.assertEqual(exact, len(df))
            else:
                self.assertGreaterEqual(matches, len(df) - (72 if column == "rate" else 1))

    def test_guards_and_exact_rounding(self):
        self.assertEqual(collector.traffic_features(1, 1, 0, 60, 0)["rate"], 0)
        for t in (0, -1):
            result = collector.traffic_features(t, 2, 2, 2**55 + 1, 101)
            self.assertEqual(result, dict(rate=0, sload=0, dload=0,
                                          smean=2**54 + 1, dmean=51))

    def test_one_way_and_zero_duration(self):
        for flags, state in [("S", "REQ"), (None, "INT")]:
            collector.flows.clear()
            row = self.send(0, flags)
            self.assertEqual(row["state"], state)
            for key in ("dbytes", "dttl", "dload", "dloss", "dinpkt", "djit",
                        "dwin", "dtcpb", "dmean", "tcprtt", "synack", "ackdat",
                        "dur", "rate", "sload"):
                self.assertEqual(row[key], 0, key)
            for key, value in row.items():
                if not isinstance(value, str):
                    self.assertTrue(math.isfinite(value), key)

    def test_udp(self):
        self.assertEqual(self.send(0)["state"], "INT")
        self.assertEqual(self.send(1, reverse=True)["state"], "CON")

    def test_tcp_and_timing_units(self):
        self.send(0, "S", seq=10)
        partial = self.send(.125, "SA", True, 20, 11)
        self.assertEqual(partial["state"], "REQ")
        self.assertIsNone(partial["ackdat"])
        self.assertIsNone(partial["tcprtt"])
        row = self.send(.375, "A", False, 11, 21)
        self.assertEqual(row["state"], "CON")
        self.assertEqual((row["synack"], row["ackdat"], row["tcprtt"]), (.125, .25, .375))
        self.send(.5, "A", True)
        self.send(.625, "A")
        row = self.send(1, "A", True)
        self.assertEqual(row["dur"], 1)
        self.assertEqual((row["sinpkt"], row["dinpkt"]), (312.5, 437.5))
        self.assertEqual((row["sjit"], row["djit"]), (125, 125))
        self.assertEqual((row["swin"], row["dwin"]), (64240, 64240))
        self.assertEqual(self.send(2, "FA")["state"], "FIN")
        self.assertEqual(self.send(3, "R")["state"], "RST")

    def test_midstream_ack(self):
        self.send(0, "A")
        row = self.send(1, "A", True)
        self.assertEqual(row["state"], "INT")
        self.assertIsNone(row["tcprtt"])

    def test_capture_cli_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "run.csv"
            args = collector.parse_args(["--interface", "mock", "--output", str(path),
                                         "--include-cidr", "172.18.0.0/16", "--ip-family",
                                         "ipv4", "--exclude-multicast"])
            packets = [self.packet(0, "S"), IPv6(dst="ff02::fb") / UDP(),
                       IP(dst="224.0.0.1") / UDP(), IP(dst="172.18.255.255") / UDP(),
                       IP(src="10.0.0.1", dst="10.0.0.2") / UDP()]
            with (patch.object(collector, "parse_args", return_value=args),
                  patch.object(collector.os, "geteuid", return_value=0),
                  patch.object(collector, "AsyncSniffer") as mock, redirect_stdout(io.StringIO())):
                def receive():
                    for packet in packets:
                        mock.call_args.kwargs["prn"](packet)
                mock.return_value.start.side_effect = receive
                mock.return_value.join.side_effect = KeyboardInterrupt
                collector.main()
            meta = json.loads(Path(f"{path}.manifest.json").read_text())
            self.assertEqual(meta["schema_version"], collector.SCHEMA_VERSION)
            self.assertIsNotNone(meta["capture_end"])
            self.assertEqual(meta["counters"], dict(packets=5, accepted=1, flows=1, excluded=4,
                             excluded_ip_family=1, excluded_multicast=1, excluded_broadcast=1,
                             excluded_cidr=1))
            self.assertEqual(len(collector.connection_history), 1)
            with path.open() as csv_file:
                header, row = csv.reader(csv_file)
            self.assertEqual(header, collector.FIELDS)
            self.assertEqual(len(row), len(header))

    def test_bridge_resolution(self):
        with patch.object(collector.subprocess, "run") as run:
            info = {"Id": "123456789abcdef", "Driver": "bridge", "Options": {}}
            run.return_value.stdout = json.dumps([info])
            self.assertEqual(collector.docker_bridge("lab"), "br-123456789abc")
            info["Options"]["com.docker.network.bridge.name"] = "custom"
            run.return_value.stdout = json.dumps([info])
            self.assertEqual(collector.docker_bridge("lab"), "custom")

    def test_reject_existing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "run.csv"
            args = collector.parse_args(["--interface", "mock", "--output", str(path)])
            path.write_text("wrong,header\n")
            with self.assertRaisesRegex(ValueError, "header mismatch"), collector.capture_files(args, {}):
                self.fail()
            self.assertEqual(path.read_text(), "wrong,header\n")
            path.write_text(",".join(collector.FIELDS) + "\n")
            sidecar = Path(f"{path}.manifest.json")
            sidecar.write_text('{"schema_version":"old"}')
            with self.assertRaisesRegex(ValueError, "schema version"), collector.capture_files(args, {}):
                self.fail()
            sidecar.unlink()
            with self.assertRaises(FileExistsError), collector.capture_files(args, {}):
                self.fail()


class PredictionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = joblib.load(predict.MODEL_PATH)
        cls.features = list(cls.model.feature_names_in_)
        cls.df = pd.read_csv(BASELINE)

    def test_validation(self):
        df = self.df.iloc[:4].copy()
        df["state"] = [" NO ", "no", " fin ", "other"]
        df["proto"], df["service"] = " TCP ", " HTTP "
        df["dur"] = [np.inf, -np.inf, "bad", "0.125"]
        with redirect_stderr(io.StringIO()) as log:
            X = predict.validate_features(df, self.features)
        self.assertEqual(list(X), self.features)
        self.assertEqual(len(X.columns), 42)
        self.assertEqual(list(X.state), ["no", "no", "FIN", "other"])
        self.assertTrue((X.proto == "tcp").all() and (X.service == "http").all())
        self.assertEqual(X.dur.isna().sum(), 3)
        self.assertIn("dur: coerced=3, missing=3", log.getvalue())
        with self.assertRaisesRegex(ValueError, "Missing model features.*dur"):
            predict.validate_features(df.drop(columns="dur"), self.features)

    def test_labels_scores_and_threshold(self):
        df = self.df.query("service == 'http'").assign(diagnostic="ignore")
        X = df[self.features]
        result = predict.score_flows(self.model, df)
        np.testing.assert_array_equal(result.prediction, (self.model.predict(X) == -1).astype(int))
        np.testing.assert_array_equal(result.anomaly_score, -self.model.decision_function(X))
        self.assertEqual((len(result), result.prediction.sum()), (20, 5))
        threshold = result.anomaly_score.iloc[0]
        other = predict.score_flows(self.model, df, threshold)
        np.testing.assert_array_equal(other.prediction, result.anomaly_score > threshold)

    def test_empty_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.csv"
            for i, columns in enumerate([[], list(self.df)]):
                path.write_text(",".join(columns))
                output = Path(tmp) / f"empty{i}.csv"
                with redirect_stdout(io.StringIO()) as log:
                    predict.main(["--input", str(path), "--output", str(output)])
                self.assertIn("No flows", log.getvalue())
                empty = pd.read_csv(output)
                self.assertTrue(empty.empty)
                self.assertEqual(list(empty), (columns or self.features) +
                                 ["prediction", "anomaly_score", "label_text"])

    def test_baseline_copy_summary_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(shutil.copyfile(BASELINE, Path(tmp) / "copy.csv"))
            with redirect_stdout(io.StringIO()) as log, redirect_stderr(io.StringIO()):
                predict.main(["--input", str(path)])
            self.assertIn("Normal (0): 16", log.getvalue())
            self.assertIn("Anomaly (1): 5", log.getvalue())
            self.assertIn("Mean anomaly_score: -0.037818", log.getvalue())
            # Reproduce the old predictor on the same input; saved output may be another run.
            original = pd.read_csv(path)
            X = original[self.features]
            with redirect_stderr(io.StringIO()):
                result = predict.score_flows(self.model, original)
            np.testing.assert_array_equal(result.prediction, self.model.predict(X) == -1)
            np.testing.assert_array_equal(result.anomaly_score, -self.model.decision_function(X))
            self.assertEqual(result.query("service == 'http'").prediction.sum(), 5)
            self.assertEqual(list(Path(tmp).iterdir()), [path])
            self.assertEqual(path.read_bytes(), BASELINE.read_bytes())
