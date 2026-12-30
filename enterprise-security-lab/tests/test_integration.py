import copy
from datetime import datetime, timezone, timedelta
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lab = load("test_enterprise", ROOT / "lab.py")
network = load("test_network", ROOT / "network_telemetry.py")
bridge = load("test_bridge", ROOT / "to_soc_alerts.py")
windows = load("test_windows", REPO / "windows-threat-hunting-lab/src/hunt.py")


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((ROOT / "fixtures/scenario.json").read_text())
        self.conn = network.load_rows((ROOT/"fixtures/zeek-conn.jsonl").read_bytes())
        self.dns = network.load_rows((ROOT/"fixtures/zeek-dns.jsonl").read_bytes())

    def test_shared_success_matches_windows_hunter(self):
        rows = self.data["windows_events"]
        leads = lab.auth_detection(rows)
        old_format = [dict(row, user=row["account"], source_ip=row["source"]) for row in rows]
        findings = windows.hunt(old_format)
        self.assertEqual(len([x for x in leads if x["rule"] == "success-after-failed-auth-burst"]), 1)
        self.assertEqual([x["rule"] for x in findings], ["success_after_failures"])

    def test_exact_window_and_expiry(self):
        rows = copy.deepcopy(self.data["windows_events"][:6])
        for i,row in enumerate(rows):
            row["timestamp"] = (datetime(2026,1,1,tzinfo=timezone.utc) + timedelta(seconds=i*60)).isoformat()
        self.assertEqual(len(lab.auth_detection(rows)), 2)
        rows[5]["timestamp"] = "2026-01-01T00:05:00.001Z"
        self.assertEqual([x["rule"] for x in lab.auth_detection(rows)], ["failed-auth-burst"])

    def test_tie_uses_fixture_order_not_id(self):
        rows = copy.deepcopy(self.data["windows_events"][:6])
        for row in rows:
            row["timestamp"] = "2026-01-01T00:00:00Z"
        rows[5]["id"] = "aaa-before-other-ids"
        self.assertEqual(len(lab.auth_detection(rows)), 2)
        self.assertEqual([x["rule"] for x in lab.auth_detection([rows[-1], *rows[:-1]])], ["failed-auth-burst"])

    def test_whitespace_identity_normalized_and_unknown_refused(self):
        rows = copy.deepcopy(self.data["windows_events"])
        rows[1]["account"] = " TRAINING-USER "
        self.assertEqual(len(lab.auth_detection(rows)), 2)
        rows[1]["host"] = " unknown "
        with self.assertRaises(ValueError):
            lab.auth_detection(rows)

    def test_dns_multiple_queries_and_missing_connection(self):
        report = network.summarize(self.conn, self.dns)
        self.assertEqual(report["matched_dns"], 2)
        self.assertEqual(report["unmatched_dns"], 1)
        self.assertEqual(report["matched_dns_response_codes"], {"NOERROR":1,"NXDOMAIN":1})

    def test_dns_endpoint_mismatch_not_joined(self):
        self.dns[0]["id.orig_h"] = "192.0.2.99"
        report = network.summarize(self.conn, self.dns)
        self.assertEqual(report["endpoint_mismatch_dns"], 1)
        self.assertEqual(report["matched_dns_response_codes"], {"NXDOMAIN":1})

    def test_duplicate_connection_uid_rejected(self):
        with self.assertRaises(ValueError):
            network.summarize(self.conn + self.conn[:1], self.dns)

    def test_projection_is_deterministic_and_non_authoritative(self):
        alerts = bridge.bridge(self.data)
        self.assertEqual(alerts, bridge.bridge(self.data))
        self.assertEqual(len({a["event_id"] for a in alerts}), 11)
        posture = [a for a in alerts if a["source"]["system"] == "other"]
        self.assertEqual(len(posture), 9)
        self.assertTrue(all(a["severity"] == "informational" and "actor" not in a for a in posture))
        self.assertEqual(len([a for a in alerts if a["source"]["system"] == "windows"]), 2)
        self.data["synthetic"] = False
        with self.assertRaises(ValueError):
            bridge.bridge(self.data)

    def test_modified_fixture_reference_changes_but_id_stays(self):
        before = bridge.bridge(self.data)
        self.data["assessment"]["observations"][0]["impact"] = "Changed illustrative explanation."
        after = bridge.bridge(self.data)
        self.assertEqual([a["event_id"] for a in before], [a["event_id"] for a in after])
        self.assertNotEqual(before[0]["evidence"], after[0]["evidence"])

    def test_sealed_dashboard_cli_integration(self):
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory)
            def run(*args):
                subprocess.run([sys.executable, *map(str,args)], cwd=REPO, check=True, capture_output=True)
            run(ROOT/"to_soc_alerts.py","--out",dest/"alerts.jsonl")
            run(REPO/"soc-event-ingestion/src/batch_health.py",dest/"alerts.jsonl","--out-dir",dest/"batch")
            run(REPO/"soc-command-center/src/adapter.py","--batch-dir",dest/"batch","--out",dest/"dashboard.json")
            dashboard = json.loads((dest/"dashboard.json").read_text())
            self.assertEqual((len(dashboard["alerts"]),len(dashboard["candidates"]),len(dashboard["cases"])),(11,10,0))
            self.assertTrue(all(c["classification"] == "unverified" for c in dashboard["candidates"]))
            self.assertEqual(len([c for c in dashboard["candidates"] if c["event_count"] == 2]),1)
            blocked = subprocess.run([sys.executable,str(ROOT/"to_soc_alerts.py"),"--out",str(dest/"alerts.jsonl")],capture_output=True)
            self.assertNotEqual(blocked.returncode,0)


if __name__ == "__main__":
    unittest.main()
