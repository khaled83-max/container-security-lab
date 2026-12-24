"""Offline contract checks. Actual decoder/rule execution requires wazuh-logtest."""

import json
import re
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from dashboard.reader import nested, wazuh_tail
from replay_to_feed import replay


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RUN = ROOT / "results/real_traffic/real_mixed_20261224T134727Z"
FALCO = HERE / "samples/falco.jsonl"
LEVELS = {100100: 0, 100110: 10, 100111: 6, 100120: 7, 100121: 4, 100122: 3,
          100130: 3, 100131: 5, 100200: 0, 100201: 0, 100210: 12, 100211: 10,
          100212: 8, 100213: 6, 100214: 3}


def load(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def matches(rule, event):
    """Check the small subset of PCRE2 predicates used in this file."""
    for test in rule:
        if test.tag == "regex":
            value = json.dumps(event)
        elif test.tag in ("field", "status"):
            value = nested(event, test.get("name", test.tag))
        else:
            continue
        if value is None or bool(re.search(test.text, str(value))) == (test.get("negate") == "yes"):
            return False
    return True


class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.xml = ET.parse(HERE / "config/local_rules.xml").getroot()
        cls.rules = {int(r.get("id")): r for r in cls.xml.findall("rule")}
        cls.falco = load(FALCO)

    def test_configuration(self):
        conf = ET.parse(HERE / "config/ossec.conf")
        self.assertEqual(conf.findtext("global/jsonout_output"), "yes")
        self.assertEqual(conf.findtext("global/alerts_log"), "yes")
        self.assertEqual(conf.findtext("remote/local_ip"), "127.0.0.1")
        for item in ("syscheck", "rootcheck", "active-response"):
            self.assertEqual(conf.findtext(item + "/disabled"), "yes")
        for item in ("indexer", "vulnerability-detection", "sca"):
            self.assertEqual(conf.findtext(item + "/enabled"), "no")
        self.assertEqual({f.findtext("location") for f in conf.findall("localfile")
                          if f.findtext("log_format") == "json"},
                         {"/ids-feeds/live/" + name for name in
                          ("incidents.jsonl", "alerts.jsonl", "falco_events.jsonl")})
        self.assertEqual(len(self.xml.findall("rule")), len(self.rules))
        self.assertEqual({k: int(v.get("level")) for k, v in self.rules.items()}, LEVELS)
        self.assertEqual(self.rules[100110].findtext("mitre/id"), "T1046")
        for code, rule in self.rules.items():
            self.assertEqual(rule.findtext("group"), "container_ids," if code < 100200
                             else "falco,container_security,")
            if rule.find("if_sid") is None:
                self.assertEqual(rule.findtext("decoded_as"), "json")
            else:
                self.assertIn(int(rule.findtext("if_sid")), self.rules)
            self.assertIsNone(rule.find("field[@name='status']"))

    def test_field_contracts(self):
        incidents = load(RUN / "incidents.jsonl")
        alerts = load(RUN / "alerts.jsonl")
        custom = (ROOT / "rules/custom_rules.yaml").read_text()
        self.assertIn(self.falco[0]["rule"], custom)
        self.assertIn("json_include_output_property: true",
                      (ROOT / "config/falco-dataset.yaml").read_text())
        for code, rule in self.rules.items():
            fields = {f.get("name") for f in rule.findall("field")}
            fields.update(re.findall(r"\$\(([^)]+)\)", rule.findtext("description")))
            if rule.find("status") is not None:
                fields.add("status")
            examples = incidents if code < 100130 else alerts if code < 100200 else self.falco[:1]
            for name in fields:
                self.assertTrue(all(nested(e, name) is not None for e in examples), (code, name))
                if name.startswith("output_fields."):
                    self.assertIn("%" + name.split(".", 1)[1], custom)

    def check_route(self, event, expected):
        parent = None
        while True:
            choices = [code for code, rule in self.rules.items()
                       if rule.findtext("if_sid") == parent and matches(rule, event)]
            if not choices:
                break
            self.assertEqual(len(choices), 1, choices)
            parent = str(choices[0])
        self.assertEqual(parent, str(expected))

    def test_network_routes(self):
        incidents = load(RUN / "incidents.jsonl")
        self.assertEqual(len(incidents), 4)
        for event in incidents:
            route = {("port_sweep", "opened"): 100110, ("port_sweep", "closed"): 100111,
                     ("burst", "opened"): 100121, ("burst", "closed"): 100122}
            self.check_route(event, route[event["trigger_rule"], event["status"]])
        for ports in (2, 9, 10, 104):
            self.check_route(dict(incidents[0], trigger_rule="burst", unique_dst_ports=ports), 100120)
        self.check_route(dict(incidents[0], status="updated", anomaly_score=150), 100100)
        for score, code in ((0.5, 100130), (99.99, 100130), (100, 100131), (274916031039.94, 100131)):
            self.check_route({"src_ip": "192.0.2.1", "anomaly_score": score}, code)

    def test_falco_routes(self):
        self.assertEqual({r["rule"] for r in self.falco[1:]},
                         {"Audit Container Process Exec", "Audit Container Network Connect"})
        for event in self.falco[1:]:
            self.check_route(event, 100201)
        for code, names in [(100210, "Emergency Alert CRITICAL"), (100211, "Error"),
                            (100212, "Warning"), (100213, "Notice"), (100214, "Informational INFO Debug")]:
            for priority in names.split():
                self.check_route(dict(self.falco[0], priority=priority), code)

    def test_dashboard_contract(self):
        codes = [100110, 100121, 100130, 100210, 100212, 100213]
        data = load(RUN / "incidents.jsonl")[:2] + load(RUN / "alerts.jsonl")[:1]
        data.extend([self.falco[0], {"output_fields": {"container": {"name": "web-root"}}},
                     self.falco[0]])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "alerts.json"
            path.write_text("".join(json.dumps({"rule": {"id": str(code), "level": LEVELS[code]},
                                                "data": row}) + "\n" for code, row in zip(codes, data)))
            rows = wazuh_tail(path, [])[::-1]
        self.assertEqual([r["source"] for r in rows], ["Container ML IDS"] * 3 + ["Falco Runtime"] * 3)
        self.assertEqual([r["container"] for r in rows],
                         ["attacker", "real-k6-short", None] + ["web-root"] * 3)

    def test_safe_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            feed = root / "feed"
            replay(feed)
            self.assertEqual(len(list(feed.glob("*.jsonl"))), 3)
            files = [root / name for name in ("incidents.jsonl", "alerts.jsonl", "falco.jsonl")]
            for path in files[:2]:
                path.write_bytes((RUN / path.name).read_bytes())
            files[2].write_bytes(FALCO.read_bytes() + b'{"partial":')
            before = [f.read_bytes() for f in files]
            replay(feed, root, files[2], True)
            for path in files[:2]:
                self.assertEqual(load(feed / path.name), load(path))
            self.assertEqual(load(feed / "falco_events.jsonl"), self.falco[:1])
            replay(feed, falco_log=files[2])
            self.assertEqual(load(feed / "falco_events.jsonl"), self.falco[:1] + self.falco)
            with self.assertRaises(ValueError):
                replay(root, root)
            self.assertEqual([f.read_bytes() for f in files], before)
