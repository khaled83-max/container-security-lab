import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from reader import priority, snapshot, trivy_reports, wazuh_tail


class DashboardTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.run_dir = Path(folder.name)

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
            self.assertEqual([m.value for m in app.metric], ["2", "1", "50.00%", "1", "1", "0"])
            self.assertEqual(app.dataframe[0].value.iloc[0]["Container"], "demo")
            self.lines("incidents.jsonl", event, dict(event, status="closed"))
            app.button[0].click().run()
            self.assertFalse(app.exception)
            self.assertEqual(app.metric[4].value, "0")
