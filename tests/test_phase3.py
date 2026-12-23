"""Offline phase 3 checks. All generated files live in temporary directories."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from ml.docker_ids import phase3 as p
from ml.unsw_nb15 import predict
from realtime.unsw.flow_collector_v3 import LIVE_FIELDS


class Phase3Tests(unittest.TestCase):
    def test_session_leakage(self):
        ids = {"train": ["a"], "validation": ["b"], "test": ["c"], "stress": ["d"]}
        p.check_splits(ids)
        for split in ("validation", "test", "stress"):
            with self.subTest(split=split), self.assertRaisesRegex(ValueError, "leakage"):
                p.check_splits({**ids, split: ["a"]})

    def test_quantiles(self):
        validation = np.arange(101, dtype=float)
        self.assertEqual(p.calibrate(validation), {"zero": 0., "q98": 98., "q99": 99.})
        self.assertEqual(p.calibrate([0, 100])["q99"], 99)
        self.assertEqual(p.calibrate([1, 1, 1])["q98"], 1)
        with self.assertRaises(ValueError):
            p.calibrate([np.nan])

    def test_aggregation(self):
        x = pd.DataFrame({"proto": ["udp", "tcp"], "spkts": [2, 2]})
        self.assertEqual(p.udp_exception(x, 3), 1)
        with self.assertRaises(ValueError):
            p.udp_exception(x, 4)

    def test_history_ablation(self):
        names = list(joblib.load(p.MODEL_PATH).feature_names_in_)
        train = pd.DataFrame(np.arange(84).reshape(2, 42), columns=names)
        train["ct_srv_dst"] = train.ct_srv_src
        train["sttl"] = 64
        sets, dropped = p.feature_sets(train)
        self.assertEqual(set(dropped), {"ct_srv_dst", "sttl"})
        self.assertEqual(set(names) - set(sets["intrinsic_no_history"]), set(p.HISTORY))

    def test_schema33_roundtrip(self):
        names = list(joblib.load(p.MODEL_PATH).feature_names_in_)
        rng = np.random.default_rng(17)
        flows = pd.DataFrame(0, index=range(150), columns=LIVE_FIELDS)
        flows = flows.assign(proto="tcp", service="http", state="FIN", dur=rng.uniform(0, 1, 150),
                             export_reason="flows_expired", handshake_status="complete")
        flows.loc[100:124, "dur"] = np.linspace(3, 5, 25)
        flows.loc[125:, "dur"] = np.linspace(1, 7, 25)
        cols = p.feature_sets(flows.loc[:99, names])[0]["intrinsic_no_history"]
        with (tempfile.TemporaryDirectory() as tmp, threadpool_limits(limits=1),
              redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO())):
            path = Path(tmp) / "model.joblib"
            model = p.fit_detector("LOF", flows.loc[:99, cols])
            thresholds = p.calibrate(-model.decision_function(flows.loc[100:124, cols]))
            p.save_bundle(path, model, thresholds, {"train": ["a"], "validation": ["b"]}, {})
            meta = json.loads(path.with_suffix(".metadata.json").read_text())
            self.assertEqual(meta["schema_version"], "3.3")
            self.assertEqual(meta["features"], cols)
            source = Path(tmp) / "input.csv"
            flows.loc[125:].to_csv(source, index=False)
            test = pd.read_csv(source)
            scores = -model.decision_function(test[cols])
            counts = []
            args = ["--model", str(path), "--input", str(source)]
            for flag, threshold in [([], 0.), (["--use-model-threshold"], thresholds["q99"])]:
                output = Path(tmp) / f"pred{len(flag)}.csv"
                predict.main(args + flag + ["--output", str(output)])
                result = pd.read_csv(output)
                pd.testing.assert_frame_equal(test, result[LIVE_FIELDS])
                np.testing.assert_allclose(result.anomaly_score, scores)
                np.testing.assert_array_equal(result.prediction, scores > threshold)
                counts.append(result.prediction.sum())
            self.assertGreater(counts[0], counts[1])
            path.with_suffix(".metadata.json").write_text(json.dumps({**meta, "sha256": "invalid"}))
            with self.assertRaises(SystemExit):
                predict.main(args + ["--use-model-threshold"])
