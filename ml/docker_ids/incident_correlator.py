"""Correlate append-only scorer JSONL in flow-end time. No enforcement actions."""
import argparse
import json
import math
import signal
import sys
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ml.docker_ids.docker_enrichment import DockerEnrichment


def utc(text):
    stamp = datetime.fromisoformat(text)
    if stamp.tzinfo is None:
        raise ValueError("flow_end requires timezone")
    return stamp.astimezone(timezone.utc)


class IncidentCorrelator:
    def __init__(self, emit, enrichment=None, window_sec=60, min_unique_ports=4,
                 min_burst_alerts=10, cooldown_sec=60):
        self.emit = emit
        self.enrichment = enrichment or DockerEnrichment(disabled=True)
        self.window = window_sec
        self.ports = min_unique_ports
        self.burst = min_burst_alerts
        self.cooldown = cooldown_sec
        if not all(math.isfinite(n) and n > 0 for n in
                   (self.window, self.ports, self.burst, self.cooldown)):
            raise ValueError("Correlation parameters must be positive and finite")
        self.windows = {}
        self.active = {}
        self.watermark = float("-inf")
        self.next_sweep = self.watermark
        self.opened = self.updated = self.alerts = self.late = 0
        self.peak = self.peak_ports = 0

    def _close(self, src):
        state = self.active.pop(src)
        if state["count"] > state["initial"]:
            self._publish(state, "closed")
            self.updated += 1

    @staticmethod
    def _add(state, t, alert):
        state["first"] = min(state["first"], t)
        state["last"] = max(state["last"], t)
        state["count"] += 1
        state["ports"].add(int(alert["dsport"]))
        for field, key in (("dst_ips", "dst_ip"), ("states", "state"), ("services", "service")):
            state[field].add(alert[key])
        value = float(alert["anomaly_score"])
        state["maximum"] = max(state["maximum"], value)
        state["total"] += value

    def _publish(self, s, status):
        def iso(t):
            return datetime.fromtimestamp(t, timezone.utc).isoformat()
        self.emit(dict(incident_id=s["id"], status=status, opened_at_utc=iso(s["opened"]),
                       first_flow_end=iso(s["first"]), last_flow_end=iso(s["last"]),
                       time_to_incident_sec=s["delay"], trigger_rule=s["rule"],
                       src_ip=s["src"], src_container=s["container"],
                       dst_ips=sorted(s["dst_ips"]), alert_count=s["count"],
                       unique_dst_ports=len(s["ports"]), sample_dst_ports=sorted(s["ports"])[:12],
                       services=sorted(s["services"]), states=sorted(s["states"]),
                       max_anomaly_score=s["maximum"], mean_anomaly_score=s["total"]/s["count"],
                       model_sha256=s["sha"]))

    def process(self, alert):
        src = alert["src_ip"]
        t = utc(alert["flow_end"]).timestamp()
        self.alerts += 1
        # The collector can export a quiet, older flow after a terminal flow.
        # Use the same bounded lateness policy for tailing and replay.
        self.watermark = now = max(self.watermark, t)
        if now >= self.next_sweep:
            for key in list(self.active):
                if now >= self.active[key]["opened"] + self.cooldown:
                    self._close(key)
            for key in list(self.windows):
                if not any(ts > now-self.window for ts, _ in self.windows[key]):
                    del self.windows[key]
            self.next_sweep = now + min(self.window, self.cooldown, 1)
        if t <= now - self.window:
            self.late += 1
            return
        if src in self.active:
            state = self.active[src]
            if now < state["opened"] + self.cooldown:
                self._add(state, t, alert)
                return
            self._close(src)
        # Before promotion this deque is bounded by the burst threshold.
        recent = deque((ts, a) for ts, a in self.windows.get(src, ()) if ts > now-self.window)
        recent.append((t, alert))
        self.windows[src] = recent
        ports = len({int(a["dsport"]) for _, a in recent})
        self.peak = max(self.peak, len(recent))
        self.peak_ports = max(self.peak_ports, ports)
        if len(recent) >= 4 and ports >= self.ports:
            rule = "port_sweep"
        elif len(recent) >= self.burst:
            rule = "burst"
        else:
            return
        state = dict(id=uuid4().hex, opened=now, first=t, last=t, initial=len(recent),
                     count=0, total=0., maximum=-math.inf, ports=set(), dst_ips=set(),
                     services=set(), states=set(), rule=rule, src=src, sha=alert["model_sha256"],
                     container=self.enrichment.resolve(src))
        for stamp, item in self.windows.pop(src):
            self._add(state, stamp, item)
        state["delay"] = round(now-state["first"], 6)
        self.active[src] = state
        self.opened += 1
        self._publish(state, "opened")

    def finish(self):
        for src in list(self.active):
            self._close(src)
        return dict(alerts_read=self.alerts, incidents_opened=self.opened,
                    incidents_updated=self.updated, late_outside_window=self.late)


class AlertTail:
    def __init__(self, path):
        self.path = path
        self.offset = 0

    def read(self):
        try:
            handle = self.path.open("rb")
        except FileNotFoundError:
            if not self.offset:
                return
            raise
        with handle:
            handle.seek(self.offset)
            for _ in range(512):
                line = handle.readline()
                if not line.endswith(b"\n"):
                    return
                item = json.loads(line)
                self.offset = handle.tell()
                yield item


def add_timing(parser):
    parser.add_argument("--window-sec", type=float, default=60)
    parser.add_argument("--min-unique-ports", type=int, default=4)
    parser.add_argument("--min-burst-alerts", type=int, default=10)
    parser.add_argument("--cooldown-sec", type=float, default=60)
    parser.add_argument("--poll-interval", type=float, default=.5)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alerts-in", required=True, type=Path)
    parser.add_argument("--incidents-out", required=True, type=Path)
    parser.add_argument("--docker-network", default="vulnlab_labnet")
    parser.add_argument("--disable-docker-enrichment", action="store_true")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--drain-when", type=Path, help="Runner marker: producer has exited; drain to EOF")
    parser.add_argument("--overwrite", action="store_true")
    add_timing(parser)
    args = parser.parse_args(argv)
    if (args.alerts_in.resolve() == args.incidents_out.resolve()
            or (args.once and not args.alerts_in.is_file())
            or not math.isfinite(args.poll_interval) or args.poll_interval <= 0):
        parser.error("Check input, output and poll interval")
    tail = AlertTail(args.alerts_in)
    stopped = False

    def stop(*_):
        nonlocal stopped
        stopped = True

    def emit(record):
        out.write(json.dumps(record, allow_nan=False) + "\n")
        out.flush()
        print(f"[{record['status']}] {record['src_ip']} {record['trigger_rule']} "
              f"alerts={record['alert_count']} ports={record['unique_dst_ports']}", flush=True)

    lookup = DockerEnrichment(args.docker_network, disabled=args.disable_docker_enrichment)
    engine = IncidentCorrelator(emit, lookup, args.window_sec, args.min_unique_ports,
                                args.min_burst_alerts, args.cooldown_sec)
    args.incidents_out.parent.mkdir(parents=True, exist_ok=True)
    previous = signal.signal(signal.SIGINT, stop)
    try:
        with args.incidents_out.open("w" if args.overwrite else "x") as out:
            while True:
                draining = args.once or (args.drain_when and args.drain_when.exists())
                offset = tail.offset
                for alert in tail.read():
                    engine.process(alert)
                if offset == tail.offset:
                    if stopped or draining:
                        break
                    time.sleep(args.poll_interval)
            print(json.dumps(engine.finish()), flush=True)
    except (OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))
    finally:
        signal.signal(signal.SIGINT, previous)


if __name__ == "__main__":
    main()
