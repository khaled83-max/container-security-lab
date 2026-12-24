import json
import tempfile
import unittest
import os
import signal
import subprocess
import tomllib
import xml.etree.ElementTree as ET
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

import live_controller as live
from reader import combined, epoch, falco_tail, priority, snapshot, trivy_reports, wazuh_tail


RUN_ID = "live_20261224T123000000000Z"
READY = dict.fromkeys(["network", "privilege", "ready", "files", "falco", "wazuh"], True)
EVENT = dict(time="2026-12-24T12:30:01.123456789Z", rule="Shell", priority="Warning",
             tags=["container"], output="Shell in web", output_fields={
                 "container.name": "web", "proc.name": "sh", "proc.cmdline": "sh -c true",
                 "fd.sip": "192.0.2.2"})


class DashboardTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.run_dir = Path(folder.name)
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(live, "RUNTIME", self.run_dir / ".runtime"))
        stack.enter_context(patch.object(live, "FEED", self.run_dir / "feed"))
        stack.enter_context(patch.object(live, "FALCO", self.run_dir / "falco.jsonl"))
        stack.enter_context(patch.object(live, "WAZUH", self.run_dir / "manager.json"))
        stack.enter_context(patch.object(live, "_external", return_value=None))
        stack.enter_context(patch.object(live, "_child", None))
        self.probe = stack.enter_context(patch.object(live, "_probe", return_value=True))
        self.direct = stack.enter_context(patch.object(live, "_direct", return_value=True))
        self.real_ready = live.manager_ready
        self.manager = stack.enter_context(patch.object(live, "manager_ready", return_value=True))

    def write(self, name, text):
        (self.run_dir / name).write_text(text, encoding="utf-8")

    def lines(self, name, *rows):
        self.write(name, "".join(json.dumps(row) + "\n" for row in rows))

    def test_missing_and_empty(self):
        self.assertEqual(len(snapshot(self.run_dir)[-1]), 4)
        self.write("flows.csv.manifest.json", "{")
        self.write("flows.csv", "flow_end,src_ip\n")
        self.write("alerts.jsonl", "\n")
        self.write("incidents.jsonl", "")
        self.assertEqual(snapshot(self.run_dir)[:5], (0, {}, [], 0, []))

    def test_falco(self):
        issues = []
        self.assertEqual(falco_tail(live.FALCO, issues), [])
        self.assertTrue(issues)
        self.lines("falco.jsonl", dict(EVENT, time="2026-12-24T12:29:59Z"), EVENT,
                   dict(EVENT, rule="Audit Container Process Exec"),
                   dict(EVENT, rule="Audit Container Network Connect"))
        with live.FALCO.open("a") as stream:
            stream.write('{"rule":')
        rows = falco_tail(live.FALCO, issues, since=epoch("2026-12-24T12:30:00Z"))
        self.assertEqual(len(rows), 1)
        self.assertEqual([rows[0][k] for k in ("container", "proc", "cmdline", "dest_ip")],
                         ["web", "sh", "sh -c true", "192.0.2.2"])
        self.assertEqual(len(falco_tail(live.FALCO, [], True)), 4)
        self.assertEqual(len(falco_tail(live.FALCO, [])), 2)
        ordered = combined([], [{"flow_end": "2026-12-24T13:30:02+0100"}], rows, [])
        self.assertEqual([r["Source"] for r in ordered], ["ML IDS", "Falco"])
        self.assertEqual(ordered[0]["Rule"], "Flow anomaly")

    def test_soc_theme(self):
        config = Path(__file__).resolve().parents[1] / ".streamlit/config.toml"
        theme = tomllib.loads(config.read_text())["theme"]
        self.assertEqual(theme["base"], "dark")
        self.assertEqual([theme[k] for k in ("backgroundColor", "secondaryBackgroundColor",
                                            "textColor", "primaryColor", "borderColor")],
                         ["#0B1120", "#111827", "#F3F4F6", "#38BDF8", "#1F2937"])

    def test_log_scope_and_counts(self):
        self.lines("falco.jsonl", dict(EVENT, rule="Read sensitive file untrusted"),
                   dict(EVENT, time="2026-12-24T12:30:02Z", rule="Terminal shell"),
                   dict(EVENT, time="2026-12-24T12:30:05Z", rule="Docker Socket Accessed"))
        self.lines("manager.json", {"timestamp": EVENT["time"], "rule": {"id": 100212, "level": 8,
                   "description": "Read /etc/shadow"}}, {"timestamp": EVENT["time"],
                   "rule": {"id": "100110", "level": 10, "description": "Sweep"}})
        stats = Counter()
        rows = falco_tail(live.FALCO, [], limit=1, stats=stats, until=epoch("2026-12-24T12:30:03Z"))
        self.assertEqual((len(rows), stats["total"], stats["access"]), (1, 2, 1))
        self.assertEqual(stats["last"], epoch("2026-12-24T12:30:05Z"))
        counts = Counter()
        manager = wazuh_tail(live.WAZUH, [], stats=counts)
        self.assertEqual([counts[k] for k in ("Container ML IDS", "Falco Runtime", "access")], [1, 1, 1])
        filtered = combined([], [], rows, manager, source="Wazuh", severity="High")
        self.assertEqual([r["Rule"] for r in filtered], ["100110 · L10"])
        self.assertEqual(len(wazuh_tail(live.WAZUH, [], search="shadow")), 1)

    def test_preflight(self):
        self.direct.return_value = False
        with patch.object(live, "INSTALLED", self.run_dir / "missing"):
            checks = live.preflight(falco=live.FALCO, wazuh=live.WAZUH)
            self.assertFalse(checks["privilege"] or checks["falco"] or checks["wazuh"])
            with self.assertRaisesRegex(RuntimeError, "privilege"):
                live.start()
        self.lines("falco.jsonl", EVENT)
        live.WAZUH.touch()
        with patch.object(live, "INSTALLED", live.HELPER):
            self.assertEqual(live.preflight(falco=live.FALCO, wazuh=live.WAZUH), READY)
            self.probe.return_value = False
            self.assertFalse(live.preflight()["ready"])
        self.assertIn("/etc/sudoers.d/container-ids-live", live.sudo_setup())

    def test_paths_and_singleton(self):
        for value in ("../bad", RUN_ID + "/../x", "/tmp/test"):
            with self.assertRaises(ValueError):
                live.paths(value)
        for network, cidr in (("-x", live.CIDR), ("a;id", live.CIDR), ("lab", "::/0")):
            with self.assertRaises(ValueError):
                live.validate(network, cidr)
        with self.assertRaises(ValueError):
            live._launch("/tmp", live.NETWORK, live.CIDR, RUN_ID)
        with live._lock("scanner.lock"), patch.object(live.subprocess, "Popen") as spawn:
            with self.assertRaisesRegex(RuntimeError, "already"):
                live.start()
            spawn.assert_not_called()
        with patch.object(live, "_external", return_value=456):
            with self.assertRaisesRegex(RuntimeError, "already"):
                live.start()
        (live.RUNTIME / "runs").symlink_to(self.run_dir)
        with self.assertRaises(ValueError):
            live.paths(RUN_ID)

    def test_mock_lifecycle(self):
        def launch(cmd, **kwargs):
            run_id = cmd[-1]
            run, pidfile, _ = live.paths(run_id)
            self.assertEqual(cmd, [str(live.HELPER), "start", str(run), live.NETWORK, live.CIDR, run_id])
            state = dict(run_id=run_id, pid=123, ticks="42", started=100)
            live._save(pidfile, state)
            live._save(live.RUNTIME / "state.json", state)
            return unittest.mock.Mock(**{"poll.return_value": None})

        with patch.object(live.subprocess, "Popen", side_effect=launch), \
                patch.object(live, "_matches", return_value=True) as matches:
            state = live.start()
            self.assertTrue(state["running"])
            with self.assertRaises(RuntimeError):
                live.start()
            _, pidfile, _ = live.paths(state["run_id"])
            with patch.object(live.subprocess, "run") as send:
                def finish(*args, **kwargs):
                    matches.return_value = False
                    return unittest.mock.Mock(returncode=0)
                send.side_effect = finish
                self.assertFalse(live.stop()["running"])
                self.assertEqual(send.call_args.args[0], [str(live.HELPER), "stop", str(pidfile)])
                self.assertFalse(pidfile.exists())

    def test_stop_checks_pid_identity(self):
        run, pidfile, _ = live.paths(RUN_ID)
        run.mkdir(parents=True)
        state = dict(run_id=RUN_ID, pid=123, ticks="42", started=100)
        live._save(pidfile, state)
        live._save(live.RUNTIME / "state.json", state)
        argv = ["python", "-B", str(live.RUNNER), "--run-dir", str(run), "--run-id", RUN_ID]
        with patch.object(live, "_argv", return_value=argv), patch.object(live, "_ticks") as ticks, \
                patch.object(os, "pidfd_open", return_value=999), patch.object(os, "close"), \
                patch.object(signal, "pidfd_send_signal") as send:
            ticks.return_value = "43"
            with self.assertRaises(ValueError):
                live._interrupt(str(pidfile))
            with self.assertRaises(ValueError):
                live._interrupt("/tmp/runner.pid")
            send.assert_not_called()
            ticks.return_value = "42"
            live._interrupt(str(pidfile))
            send.assert_called_once_with(999, signal.SIGINT)

    def test_forward_incremental(self):
        run, _, _ = live.paths(RUN_ID)
        run.mkdir(parents=True)
        state = dict(run_id=RUN_ID, started=epoch("2026-12-24T12:30:00Z"))
        self.lines("falco.jsonl", dict(EVENT, time="2020-01-01T00:00:00Z"), EVENT,
                   dict(EVENT, rule="Audit Container Process Exec"))
        (run / "incidents.jsonl").write_text('{"incident_id":"a"}\n')
        alerts = run / "alerts.jsonl"
        alerts.write_text('{"score":1}\n{"score":')
        self.assertEqual(live.forward(state, live.FALCO), 3)
        self.assertEqual(live.forward(state, live.FALCO), 0)
        with alerts.open("a") as stream:
            stream.write("2}\n")
        self.assertEqual(live.forward(state, live.FALCO), 1)
        self.assertEqual(live.forward(state, live.FALCO), 0)
        self.assertEqual((live.FEED / "alerts.jsonl").read_bytes(), alerts.read_bytes())
        self.assertEqual(json.loads((live.FEED / "falco_events.jsonl").read_text()), EVENT)
        self.assertTrue((live.RUNTIME / "forwarder_offsets.json").exists())
        alerts.write_text('{"score":3}\n')
        self.assertEqual(live.forward(state, live.FALCO), 1)
        self.assertEqual(len((live.FEED / "alerts.jsonl").read_text().splitlines()), 3)

    def test_offline_manager_does_not_consume_offsets(self):
        run, _, _ = live.paths(RUN_ID)
        run.mkdir(parents=True)
        state = dict(run_id=RUN_ID, started=epoch("2026-12-24T12:30:00Z"))
        (run / "alerts.jsonl").write_text('{"anomaly_score":3}\n')
        live.WAZUH.touch()  # A stale readable output is not a running service.
        self.lines("falco.jsonl", EVENT)
        self.manager.return_value = False
        self.assertEqual(live.sync_tick(state, live.FALCO, True), (False, None))
        self.assertFalse((live.RUNTIME / "forwarder_offsets.json").exists())
        self.manager.return_value = True
        self.assertEqual(live.sync_tick(state, live.FALCO, False), (True, None))
        self.assertEqual(live.sync_tick(state, live.FALCO, True), (True, 2))
        self.assertEqual(live.sync_tick(state, live.FALCO, True), (True, 0))
        with patch.object(live.subprocess, "run") as probe:
            probe.return_value.returncode = 0
            probe.return_value.stdout = "/var/ossec/bin/wazuh-analysisd\n"
            self.assertFalse(self.real_ready())
            probe.return_value.stdout += "/var/ossec/bin/wazuh-logcollector\n"
            self.assertTrue(self.real_ready())
            probe.side_effect = subprocess.TimeoutExpired("docker", 3)
            self.assertFalse(self.real_ready())

    def test_empty_replay_and_stopped_manager_are_explicit(self):
        run, _, _ = live.paths(RUN_ID)
        run.mkdir(parents=True)
        (run / "flows.csv").write_text("flow_end,src_ip\n")
        (run / "flows.csv.manifest.json").write_text(json.dumps({"capture_end": EVENT["time"]}))
        (run / "alerts.jsonl").touch()
        (run / "incidents.jsonl").touch()
        self.lines("manager.json", {"timestamp": EVENT["time"], "rule": {"id": "100110", "level": 10,
                   "description": "Sweep"}, "data": {"verification_replay": RUN_ID}})
        self.manager.return_value = False
        with patch("sys.argv", ["app.py", "--run-dir", str(run.parent), "--wazuh", str(live.WAZUH)]):
            app = AppTest.from_file(str(Path(__file__).with_name("app.py")), default_timeout=20).run()
            self.assertFalse(app.exception)
            self.assertTrue(any("No flows in" in w.value for w in app.info))
            self.assertTrue(any("manager unavailable" in w.value for w in app.warning))
            self.assertTrue(any("[REPLAY] Sweep" in w.proto.body for w in app.get("html")))

    def test_manager_seed_preserves_alerts_on_boot_and_restart(self):
        # Exercise just the entrypoint's copy block against an unprivileged fixture.
        base = (live.REPO / "integrations/wazuh/docker-compose.yml").read_text()
        template = "/var/ossec/data_tmp/permanent/var/ossec/logs"
        seed = base[base.index("if [ -d " + template):base.index("chown wazuh:wazuh")]
        seed = "\n".join(s for s in seed.splitlines() if not s.strip().startswith(("chown ", "chmod ")))
        src, dst = self.run_dir / "seed", self.run_dir / "logs"
        (dst / "alerts").mkdir(parents=True, mode=0o700)
        seed = seed.replace(template, str(src)).replace("/var/ossec/logs", str(dst)).replace("$$", "$")
        for first in (True, False):
            if first:
                (src / "alerts").mkdir(parents=True)
                (src / "alerts" / "fixture").touch()
                (src / "archives").mkdir()
            else:
                src.rename(self.run_dir / "removed")
            subprocess.run(["/bin/sh", "-ec", seed], check=True)
            self.assertTrue((dst / "archives").is_dir())
            self.assertEqual(list((dst / "alerts").iterdir()), [])

    def test_capture_readiness_and_parent_path(self):
        run, _, log = live.paths(RUN_ID)
        run.mkdir(parents=True)
        state = dict(running=True, run_id=RUN_ID, log="Starting")
        self.assertFalse(live.capturing(state, {}))
        log.write_text("Capturing on br-example. Press CTRL+C to stop.\n" + "status\n" * 40)
        self.assertTrue(live.capturing(state, {}))
        self.assertFalse(live.capturing(state, {"capture_end": EVENT["time"]}))
        (run / "alerts.jsonl").write_text('{"src_ip":"a","flow_end":"2026-12-24T12:30:01Z"}\n')
        self.assertEqual(snapshot(run.parent)[3], 1)
        self.assertEqual(snapshot(run.parent), snapshot(run))

    def test_feed_retains_incidents_under_heavy_runtime_volume(self):
        start = epoch(EVENT["time"])
        incident = dict(incident_id="i", trigger_rule="port_sweep", status="closed",
                        last_flow_end="invalid", opened_at_utc="2026-12-24T13:30:00+0100")
        alert = dict(flow_end=int(start * 1000), detected_at_utc="bad")
        falco = [{"time": start + i, "container": "a", "priority": "Warning", "rule": "Shell",
                  "cmdline": "sh"} for i in range(1, 201)]
        manager = [dict(timestamp=start + 1, level=10, rule="100110", description="test", container="a")]
        rows = combined([incident], [alert], falco, manager, since=start)
        self.assertEqual(len(rows), 150)
        self.assertEqual([r["Time"] for r in rows], sorted((r["Time"] for r in rows), reverse=True))
        self.assertEqual(set(r["Rule"] for r in rows), {"Shell", "100110 · L10", "Flow anomaly", "port_sweep"})
        self.assertEqual(rows[-1]["Time"], "2026-12-24 12:30:00.000000")
        self.assertEqual(len(combined([incident], [alert], falco, manager, incidents_only=True)), 1)
        self.assertEqual(len(combined([{}], [], [], [], since=start)), 1)

    def test_live_view(self):
        run, _, _ = live.paths(RUN_ID)
        run.mkdir(parents=True)
        self.lines("falco.jsonl", EVENT)
        self.lines("manager.json", {"timestamp": EVENT["time"], "rule": {"id": "100212", "level": 8}})
        (run / "alerts.jsonl").write_text(json.dumps(dict(flow_end=EVENT["time"], src_ip="a",
                                                          anomaly_score=42, detection_latency_sec=1)))
        (run / "incidents.jsonl").write_text(json.dumps(dict(incident_id="i", status="opened",
            trigger_rule="burst", opened_at_utc=EVENT["time"])))
        (self.run_dir / "reports").mkdir()
        self.lines("reports/demo.json", {"ArtifactName": "demo", "Results": []})
        state = dict(running=True, started=epoch("2026-12-24T12:30:00Z"), pid=55,
                     elapsed=10, run_id=RUN_ID, run_dir=run, log="Capturing on br-demo.")
        with patch.object(live, "status", return_value=state), \
                patch("sys.argv", ["app.py", "--reports-dir", str(self.run_dir / "reports")]):
            app = AppTest.from_file(str(Path(__file__).with_name("app.py")), default_timeout=20).run()
            self.assertFalse(app.exception)
            buttons = {b.label: b.disabled for b in app.button}
            self.assertTrue(buttons["Start Live Scan"])
            self.assertFalse(buttons["Stop Live Scan"])
            self.assertTrue(next(t.value for t in app.toggle if t.label.startswith("Sync live")))
            self.assertEqual(json.loads((live.FEED / "falco_events.jsonl").read_text()), EVENT)
            self.assertEqual([tab.label for tab in app.tabs], [
                "SOC Overview & Live Feed", "Network ML IDS & Incidents", "Falco & Wazuh SIEM",
                "Trivy Vulnerability Baseline", "Pipeline Diagnostics & Logs"])
            html = "\n".join(el.proto.body for el in app.get("html"))
            self.assertIn("LIVE CAPTURE", html)
            self.assertIn("<h1>Container Security SOC</h1>", html)
            self.assertIn("Threat Coverage", html)
            self.assertNotIn("&lt;svg", html)
            start = html.index("<svg ")
            badge = ET.fromstring(html[start:html.index("</svg>", start) + 6])
            self.assertEqual(badge.get("viewBox"), "0 0 40 40")
            self.assertEqual(badge.get("stroke"), "#38BDF8")
            self.assertGreaterEqual(len(badge.findall("{*}path")), 3)
            self.assertIsNotNone(badge.find("{*}circle"))
            feed = next(el.proto.body for el in app.get("html") if "soc-scroll" in el.proto.body)
            for token in ("ML IDS", "burst", "Flow anomaly", "FALCO", "Shell", "WAZUH", "100212"):
                self.assertIn(token, feed)
            self.assertEqual(app.dataframe[-1].value.iloc[0]["Image"], "demo")
            next(s for s in app.selectbox if s.label == "Feed source").select("Falco").run()
            self.assertFalse(app.exception)
            feed = next(el.proto.body for el in app.get("html") if "soc-scroll" in el.proto.body)
            self.assertNotIn("Flow anomaly", feed)
            self.assertIn("Shell", feed)

    def test_scan_buttons(self):
        run, _, _ = live.paths(RUN_ID)
        run.mkdir(parents=True)
        idle = dict(running=False)
        running = dict(running=True, started=100, pid=55, elapsed=3, run_id=RUN_ID, run_dir=run, log="ok")
        with patch.object(live, "status", return_value=idle) as status, \
                patch.object(live, "start") as start, patch.object(live, "stop") as stop, \
                patch("sys.argv", ["app.py", "--run-dir", str(self.run_dir)]):
            def begin(*args):
                status.return_value = running
                return running

            def end(**kwargs):
                status.return_value = dict(running, running=False)
                return status.return_value

            start.side_effect = begin
            stop.side_effect = end
            app = AppTest.from_file(str(Path(__file__).with_name("app.py")), default_timeout=20).run()
            next(w for w in app.selectbox if w.label == "Feed source").select("Falco").run()
            next(b for b in app.button if b.label == "Start Live Scan").click().run()
            self.assertFalse(app.exception)
            self.assertTrue(any("Waiting for capture" in w.value for w in app.warning))
            self.assertEqual(next(w.value for w in app.selectbox if w.label == "Feed source"), "All")
            start.assert_called_once_with(live.NETWORK, live.CIDR)
            next(b for b in app.button if b.label == "Stop Live Scan").click().run()
            self.assertFalse(app.exception)
            stop.assert_called_once_with(expected_id=RUN_ID)
            self.assertEqual(next(w for w in app.selectbox if w.label == "Capture").value, run)

    def test_partial_writes_recover(self):
        self.write("flows.csv", "flow_end,src_ip\n1,a\n2,b")
        self.write("alerts.jsonl", 'bad\n[]\n{"flow_end":"1","src_ip":"a"}\n{"flow_end":"2"')
        result = snapshot(self.run_dir)
        self.assertEqual((result[0], result[3]), (1, 1))
        self.assertTrue(any("skipped 3" in msg for msg in result[-1]))
        with (self.run_dir / "alerts.jsonl").open("a") as stream:
            stream.write(',"src_ip":"b"}\n')
        result = snapshot(self.run_dir, limit=1)
        self.assertEqual(result[3], 2)
        self.assertEqual([a["src_ip"] for a in result[4]], ["b"])

    def test_latest_state_and_priority(self):
        burst = dict(incident_id="b", status="opened", trigger_rule="burst", unique_dst_ports=1)
        sweep = dict(incident_id="s", status="opened", trigger_rule="port_sweep")
        self.lines("incidents.jsonl", burst, sweep, dict(burst, status="updated", unique_dst_ports=2),
                   dict(sweep, status="closed", alert_count=112))
        events = snapshot(self.run_dir)[2]
        self.assertEqual([priority(burst), *map(priority, events)], ["Low", "Review", "High"])
        self.assertEqual([e["status"] for e in events], ["updated", "closed"])
        self.assertEqual(events[1]["alert_count"], 112)

    def test_wazuh_window(self):
        self.lines("alerts.json", *({"rule": {"id": str(i)}} for i in range(105)))
        rows = wazuh_tail(self.run_dir / "alerts.json", [])
        self.assertEqual((len(rows), rows[0]["rule"], rows[-1]["rule"]), (100, "104", "5"))

    def test_siem_filters_before_window(self):
        falco = {"rule": {"id": "7", "groups": ["falco"], "level": "8"},
                 "data": {"output_fields": {"container.name": "web-root"}}}
        other = {"rule": {"id": "2000", "level": 3}}
        self.lines("alerts.json", falco, *([other] * 105))
        path = self.run_dir / "alerts.json"
        self.assertEqual(wazuh_tail(path, [])[0]["source"], "Wazuh Other")
        rows = wazuh_tail(path, [], "Falco Runtime", 8)
        self.assertEqual([r["container"] for r in rows], ["web-root"])
        self.assertEqual(wazuh_tail(path, [], minimum=9), [])

    def test_baseline_formats(self):
        issues = []
        self.assertEqual(trivy_reports(self.run_dir, issues), [])
        self.assertEqual(trivy_reports(self.run_dir / "missing", issues), [])
        self.lines("a.json", {"ArtifactName": "test", "Results": [
            {"Vulnerabilities": [{"Severity": "HIGH"}, {"Severity": "HIGH"}]},
            {"Vulnerabilities": [{"Severity": "CRITICAL"}]}, {}]})
        self.write("b.md", "markdown")
        self.write("c.txt", "summary")
        self.write("d.json", "{")
        rows = trivy_reports(self.run_dir, issues)
        self.assertEqual((rows[0]["Findings"], rows[0]["High"], rows[0]["Critical"]), (3, 2, 1))
        self.assertEqual([r["Excerpt"] for r in rows[1:]], ["markdown", "summary"])
        self.assertEqual(len(issues), 2)

    def test_baseline_inventory_and_filters(self):
        (self.run_dir / "reports").mkdir()
        self.lines("reports/x.json", {"ArtifactName": "db", "Results": [{"Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "Severity": "CRITICAL", "PkgName": "libx",
             "InstalledVersion": "1", "FixedVersion": "2", "Title": "Example"},
            {"VulnerabilityID": "CVE-2", "Severity": "HIGH", "PkgName": "liby"}]}]})
        with patch("sys.argv", ["app.py", "--run-dir", str(self.run_dir),
                                "--reports-dir", str(self.run_dir / "reports")]):
            app = AppTest.from_file(str(Path(__file__).with_name("app.py")), default_timeout=20).run()
            self.assertFalse(app.exception)
            next(s for s in app.selectbox if s.label == "CVE severity").select("CRITICAL").run()
            self.assertFalse(app.exception)
            frame = next(d.value for d in app.dataframe if "CVE" in d.value.columns)
            self.assertEqual(frame.CVE.tolist(), ["CVE-1"])
            self.assertEqual(frame.iloc[0]["Fixed Version"], "2")

    def test_unified_panel(self):
        self.lines("alerts.json", {"rule": {"id": "100212", "level": 8}},
                   {"rule": {"id": "100110", "level": 10}})
        folder = self.run_dir / "reports"
        folder.mkdir()
        self.lines("reports/image.json", {"ArtifactName": "demo", "Results": []})
        with patch("sys.argv", ["app.py", "--run-dir", str(self.run_dir), "--wazuh",
                                str(self.run_dir / "alerts.json"), "--reports-dir", str(folder)]):
            app = AppTest.from_file(str(Path(__file__).with_name("app.py")), default_timeout=20).run()
            self.assertFalse(app.exception)
            self.assertEqual(app.dataframe[-1].value.iloc[0]["Image"], "demo")
            next(w for w in app.selectbox if w.label == "Source").select("Falco Runtime").run()
            self.assertFalse(app.exception)
            self.assertEqual(list(app.dataframe[0].value["rule"]), ["100212"])
            app.slider[0].set_value(9).run()
            self.assertTrue(any("No matching" in info.value for info in app.info))

    def test_streamlit_refresh(self):
        self.write("flows.csv", "flow_end,src_ip\n1,a\n2,b\n")
        self.lines("flows.csv.manifest.json", {"kernel_capture_drops": 0})
        self.lines("alerts.jsonl", dict(flow_end="2026-01-01T00:00:00Z", src_ip="a",
                                        anomaly_score=2.75e11, detection_latency_sec=3.2))
        event = dict(incident_id="i", status="opened", trigger_rule="port_sweep",
                     src_container={"container_name": "demo"})
        self.lines("incidents.jsonl", event)
        with patch("sys.argv", ["app.py", "--run-dir", str(self.run_dir)]):
            app = AppTest.from_file(str(Path(__file__).with_name("app.py")), default_timeout=20).run()
            self.assertFalse(app.exception)
            kpis = next(el.proto.body for el in app.get("html") if "soc-kpis" in el.proto.body)
            self.assertIn('soc-number">2<', kpis)
            self.assertIn("50.00% alert rate", kpis)
            self.assertIn("1 open", kpis)
            self.assertEqual(next(m.value for m in app.metric if m.label == "Kernel drops"), "0")
            self.assertEqual(app.dataframe[0].value.iloc[0]["Container"], "demo")
            self.lines("incidents.jsonl", event, dict(event, status="closed"))
            next(b for b in app.button if b.label == "Refresh now").click().run()
            self.assertFalse(app.exception)
            self.assertTrue(any("0 open" in el.proto.body for el in app.get("html")))
