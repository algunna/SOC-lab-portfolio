import copy
import importlib.util
import json
from pathlib import Path
import unittest

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("enterprise_lab", root / "lab.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)

class LabTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((root / "fixtures" / "scenario.json").read_text())

    def test_full_scenario(self):
        out = lab.run(self.data)
        self.assertEqual(out["evidence_type"], "synthetic-training")
        self.assertEqual([r["status"] for r in out["linux"]], ["review","review","review","pass"])
        self.assertEqual([r["status"] for r in out["network"]], ["review","pass","review"])
        self.assertEqual([r["rule"] for r in out["detection"]], ["failed-auth-burst","success-after-failed-auth-burst"])
        self.assertEqual(out["assessment"]["severity_counts"]["medium"], 1)
        self.assertEqual([r["status"] for r in out["aws"]], ["review","pass","review","pass"])

    def test_hardened_linux(self):
        d = self.data["linux"]
        d["effective_sshd"] = {"PermitRootLogin":"no","PasswordAuthentication":"no"}
        d["firewall_active"] = True
        self.assertTrue(all(r["status"] == "pass" for r in lab.linux_posture(d)))

    def test_invalid_linux_boolean(self):
        self.data["linux"]["firewall_active"] = "false"
        with self.assertRaises(ValueError):
            lab.run(self.data)

    def test_missing_host_is_unknown(self):
        self.data["network"]["observed_hosts"] = []
        self.assertTrue(all(r["status"] == "unknown" for r in lab.network_inventory(self.data["network"])))

    def test_network_invalid_port(self):
        self.data["network"]["observed_hosts"][0]["open_tcp"] = [65536]
        with self.assertRaises(ValueError):
            lab.run(self.data)

    def test_duplicate_host(self):
        self.data["network"]["observed_hosts"].append(self.data["network"]["observed_hosts"][0])
        with self.assertRaises(ValueError):
            lab.run(self.data)

    def test_detection_no_cross_account(self):
        for i,event in enumerate(self.data["windows_events"]):
            event["account"] = "account-" + str(i)
        self.assertEqual(lab.auth_detection(self.data["windows_events"]), [])

    def test_detection_no_cross_host(self):
        for i,event in enumerate(self.data["windows_events"]):
            event["host"] = "host-" + str(i)
        self.assertEqual(lab.auth_detection(self.data["windows_events"]), [])

    def test_detection_no_cross_source(self):
        for i,event in enumerate(self.data["windows_events"]):
            event["source"] = "192.0.2." + str(i+1)
        self.assertEqual(lab.auth_detection(self.data["windows_events"]), [])

    def test_detection_old_failures(self):
        for i,event in enumerate(self.data["windows_events"]):
            event["timestamp"] = f"2026-01-01T{10+i:02d}:00:00Z"
        self.assertEqual(lab.auth_detection(self.data["windows_events"]), [])

    def test_detection_duplicate_event(self):
        self.data["windows_events"].append(self.data["windows_events"][0])
        with self.assertRaises(ValueError):
            lab.run(self.data)

    def test_detection_naive_timestamp(self):
        self.data["windows_events"][0]["timestamp"] = "2026-01-01T12:00:00"
        with self.assertRaises(ValueError):
            lab.run(self.data)

    def test_detection_success_resets(self):
        self.data["windows_events"][2]["event_id"] = 4624
        self.assertEqual(lab.auth_detection(self.data["windows_events"]), [])

    def test_aws_hardened(self):
        d = self.data["aws"]
        d["root_mfa"] = True
        d["s3_account_public_access_block"] = dict.fromkeys(lab.BLOCK_FLAGS, True)
        self.assertTrue(all(r["status"] == "pass" for r in lab.aws_posture(d)))

    def test_missing_aws_flag_fails(self):
        del self.data["aws"]["s3_account_public_access_block"]["RestrictPublicBuckets"]
        with self.assertRaises(KeyError):
            lab.run(self.data)

    def test_assessment_bad_severity(self):
        self.data["assessment"]["observations"][0]["severity"] = "urgent"
        with self.assertRaises(ValueError):
            lab.run(self.data)

    def test_assessment_duplicate_id(self):
        self.data["assessment"]["observations"].append(copy.deepcopy(self.data["assessment"]["observations"][0]))
        with self.assertRaises(ValueError):
            lab.run(self.data)

    def test_assessment_markdown(self):
        report = lab.assessment_markdown(lab.run(self.data)["assessment"])
        self.assertIn("## Scope and methods", report)
        self.assertIn("OBS-01", report)
        self.assertIn("Retest plan", report)
        self.assertIn("no live assessment conducted", report)

    def test_live_data_rejected(self):
        self.data["synthetic"] = False
        with self.assertRaises(ValueError):
            lab.run(self.data)

if __name__ == "__main__":
    unittest.main()
