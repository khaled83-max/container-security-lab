"""Shadow-only Schema 3.3 CSV follower. This process never opens a capture socket."""
import argparse
import csv
import hashlib
import io
import json
import math
import os
import random
import signal
import sys
import time
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ml.unsw_nb15.predict import validate_features
from realtime.unsw.flow_collector_v3 import LIVE_FIELDS

MODEL = Path(__file__).resolve().parent / "models/docker_lof.joblib"


def load_model(path, use_metadata=True):
    # Verify the exact bytes that will be deserialized. Use trusted local
    # joblib bundles only: a checksum does not authenticate the sidecar.
    blob = path.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    meta = {}
    if use_metadata:
        meta = json.loads(path.with_suffix(".metadata.json").read_text())
        if digest != meta.get("sha256"):
            raise ValueError("Missing or mismatched model SHA-256")
        if meta.get("schema_version") != "3.3":
            raise ValueError("Expected Schema 3.3 model")
    model = joblib.load(io.BytesIO(blob))
    if use_metadata and list(model.feature_names_in_) != meta.get("features"):
        raise ValueError("Model feature order differs from metadata")
    return model, digest, meta


def scores(model, x):
    # Callers validate and normalize once per batch/capture.
    x = x[list(model.feature_names_in_)]
    result = -model.decision_function(x)
    if not np.isfinite(result).all():
        raise ValueError("Non-finite model score")
    return result


class Tail:
    """One append-only collector CSV; offset advances past complete lines only."""

    def __init__(self, path):
        self.path = path
        self.offset = 0
        self.identity = None

    def read(self, limit=256):
        try:
            f = self.path.open("rb")
        except FileNotFoundError:
            if self.identity is None:
                return []
            raise
        rows = []
        with f:
            stat = os.fstat(f.fileno())
            identity = (stat.st_dev, stat.st_ino)
            if self.identity not in (None, identity) or stat.st_size < self.offset:
                raise ValueError("Capture replaced or truncated; start a new scorer")
            self.identity = identity
            f.seek(self.offset)
            while len(rows) < limit:
                line = f.readline()
                if not line.endswith(b"\n"):
                    break
                values = next(csv.reader([line.decode("utf-8")], strict=True))
                if self.offset == 0:
                    if values != LIVE_FIELDS:
                        raise ValueError("Expected exact Schema 3.3 CSV header")
                elif len(values) != len(LIVE_FIELDS):
                    raise ValueError(f"Invalid row at byte {self.offset}")
                else:
                    rows.append(dict(zip(LIVE_FIELDS, values)))
                self.offset = f.tell()
        return rows


class Shadow:
    def __init__(self, path, threshold, output):
        self.model, self.digest, meta = load_model(path, threshold is None)
        self.threshold = float(meta["recommended_threshold"] if threshold is None else threshold)
        if not math.isfinite(self.threshold):
            raise ValueError("Threshold must be finite")
        self.name = path.stem
        self.output = output
        self.recent = deque()
        self.counts = Counter()
        self.scored = self.emitted = self.errors = 0
        self.latencies = []
        self.random = random.Random(42)

    def rolling_count(self, src, now):
        while self.recent and self.recent[0][0] <= now - 60:
            _, old = self.recent.popleft()
            self.counts[old] -= 1
            if not self.counts[old]:
                del self.counts[old]
        self.recent.append((now, src))
        self.counts[src] += 1
        return self.counts[src]

    def process(self, rows):
        if not rows:
            return
        started = time.perf_counter()
        x = validate_features(pd.DataFrame(rows), self.model.feature_names_in_, verbose=False)
        invalid = x.isna().any(axis=1)
        if invalid.any():
            # A truncated application exchange can leave features missing.
            # Never impute these silently or lose the other rows in its batch.
            self.errors += int(invalid.sum())
            print(f"Skipped {invalid.sum()} rows with invalid model inputs", file=sys.stderr)
            rows = [row for row, bad in zip(rows, invalid) if not bad]
            if not rows:
                return
            x = x.loc[~invalid]
        values = scores(self.model, x)
        elapsed_ms = (time.perf_counter() - started) * 1000
        for row, score in zip(rows, values):
            self.scored += 1
            # Per-flow wait for batch inference, bounded reservoir for long runs.
            if len(self.latencies) < 8192:
                self.latencies.append(elapsed_ms)
            else:
                i = self.random.randrange(self.scored)
                if i < len(self.latencies):
                    self.latencies[i] = elapsed_ms
            if score <= self.threshold:
                continue
            now = datetime.now(timezone.utc)
            end = datetime.fromisoformat(row["flow_end"])
            alert = {k: row[k] for k in ("flow_start", "flow_end", "src_ip", "dst_ip",
                                         "proto", "service", "state", "handshake_status")}
            alert.update(detected_at_utc=now.isoformat(), export_delay_sec=float(row["export_delay"]),
                         detection_latency_sec=(now - end).total_seconds(),
                         sport=int(row["src_port"]), dsport=int(row["dst_port"]),
                         anomaly_score=float(score), threshold=self.threshold, model_name=self.name,
                         model_sha256=self.digest,
                         src_alerts_60s=self.rolling_count(row["src_ip"], time.monotonic()))
            self.output.write(json.dumps(alert, allow_nan=False) + "\n")
            self.emitted += 1
        self.output.flush()

    def summary(self):
        median, p95 = np.percentile(self.latencies, [50, 95]) if self.latencies else (None, None)
        return dict(flows_scored=self.scored, alerts_emitted=self.emitted, errors=self.errors,
                    scoring_latency_median_ms=median, scoring_latency_p95_ms=p95)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--model", type=Path, default=MODEL)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument("--use-model-threshold", action="store_true", help="Verified q99 (default)")
    choice.add_argument("--threshold", type=float)
    parser.add_argument("--alerts-out", type=Path, required=True, help="Fresh JSONL path")
    parser.add_argument("--poll-interval", type=float, default=.5)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--drain-when", type=Path, help="Runner marker: producer has exited; drain to EOF")
    args = parser.parse_args(argv)
    if not math.isfinite(args.poll_interval) or args.poll_interval <= 0:
        parser.error("Poll interval must be finite and positive")
    if args.input.resolve() == args.alerts_out.resolve() or (args.once and not args.input.is_file()):
        parser.error("Expected distinct paths and an existing input in --once mode")
    tail = Tail(args.input)
    stop = False

    def interrupt(*_):
        nonlocal stop
        stop = True

    try:
        shadow = Shadow(args.model, args.threshold, None)
        args.alerts_out.parent.mkdir(parents=True, exist_ok=True)
        with args.alerts_out.open("x", encoding="utf-8") as output, threadpool_limits(limits=1):
            shadow.output = output
            previous = signal.signal(signal.SIGINT, interrupt)
            try:
                while not stop:
                    # Check before reading to avoid racing the producer's final flush.
                    draining = args.once or (args.drain_when and args.drain_when.exists())
                    rows = tail.read()
                    if rows:
                        shadow.process(rows)
                    elif draining:
                        break
                    else:
                        time.sleep(args.poll_interval)
            except Exception:
                shadow.errors += 1
                raise
            finally:
                signal.signal(signal.SIGINT, previous)
                print(json.dumps(shadow.summary()))
    except (ValueError, OSError, KeyError, csv.Error) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
