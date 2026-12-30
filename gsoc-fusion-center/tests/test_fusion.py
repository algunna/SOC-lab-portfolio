import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from dashboard import render
from evaluate import evaluate
from fusion import InputError, analyze, digest, load_events, normalized, MAX_BYTES, MAX_ROWS
from run import record_review, replay

FIXTURE = LAB / "fixtures/events.jsonl"

class FusionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.events = [json.loads(line) for line in FIXTURE.read_text().splitlines()]
        self.path = self.root / "events.jsonl"

    def save(self, events):
        self.path.write_text("".join(json.dumps(e) + "\n" for e in events))
        return self.path

    def subset(self, day):
        return [copy.deepcopy(e) for e in self.events if e["id"].startswith(f"lab-{day:02}-")]

    def rules(self, rows):
        return [f["rule"] for f in analyze(self.save(rows))["findings"]]

    def changed(self, row, **changes):
        return {**row, **changes}

    def test_fixture_summary(self):
        r = analyze(FIXTURE)
        self.assertEqual((r["record_count"], len(r["findings"]), len(r["suppressions"])), (40, 5, 1))
        self.assertTrue(all(f["classification"] == "unverified" for f in r["findings"]))
        self.assertEqual({f["rule"] for f in r["findings"]}, {"FUS-01", "FUS-02", "FUS-03"})

    def test_baseline_and_tuning(self):
        r = evaluate()
        self.assertEqual(r["evaluated"], 18)
        self.assertEqual([r["baseline"][k] for k in ("tp","fp","tn","fn")], [3,3,10,2])
        self.assertEqual([r["tuned"][k] for k in ("tp","fp","tn","fn")], [3,2,11,2])
        self.assertEqual(r["tuned"]["suppressed"], 1)

    def test_same_subject_and_zone(self):
        self.assertEqual(self.rules(self.subset(1)), ["FUS-01"])
        self.assertEqual(self.rules(self.subset(3)), [])
        rows = self.subset(1)
        rows[0]["subject"] = "person-b"
        self.assertEqual(self.rules(rows), [])

    def test_remote_auth_excluded(self):
        self.assertEqual(self.rules(self.subset(4)), [])

    def test_tuned_grant_and_later_denial(self):
        rows = self.subset(2)
        self.assertEqual(self.rules(rows), [])
        rows.append(self.changed(rows[0], id="lab-later-denial", ts="2026-10-02T12:03:30Z"))
        self.assertEqual(self.rules(rows), ["FUS-01"])

    def test_identity_window_boundary(self):
        rows = self.subset(1)
        rows[0]["ts"] = "2026-10-01T11:59:00Z"
        self.assertEqual(self.rules(rows), ["FUS-01"])
        rows[0]["ts"] = "2026-10-01T11:58:59Z"
        self.assertEqual(self.rules(rows), [])

    def test_same_timestamp_denial_excluded(self):
        rows = self.subset(1)
        rows[0]["ts"] = rows[-1]["ts"]
        self.assertEqual(self.rules(rows), [])

    def test_motion_boundary(self):
        rows = self.subset(7)
        rows[0]["ts"] = "2026-10-07T12:06:00Z"
        self.assertEqual(self.rules(rows), ["FUS-02"])
        rows[0]["ts"] = "2026-10-07T12:06:01Z"
        self.assertEqual(self.rules(rows), [])

    def test_camera_restore_and_conflict(self):
        self.assertEqual(self.rules(self.subset(8)), ["FUS-03"])
        self.assertEqual(self.rules(self.subset(9)), [])
        self.assertEqual(self.rules(self.subset(10)), ["FUS-02"])
        self.assertEqual(self.rules(self.subset(12)), [])

    def test_health_boundary_and_equal_time_ambiguity(self):
        rows = self.subset(8)
        rows[0]["ts"] = "2026-10-08T11:59:00Z"
        self.assertEqual(self.rules(rows), ["FUS-03"])
        rows[0]["ts"] = "2026-10-08T11:58:59Z"
        self.assertEqual(self.rules(rows), [])
        rows[0]["ts"] = rows[-1]["ts"]
        self.assertEqual(self.rules(rows), [])

    def test_motion_never_attributes_identity(self):
        report = analyze(self.save(self.subset(7)))
        self.assertIsNone(report["findings"][0]["subject"])
        self.assertNotIn("actor", normalized(report)[0])

    def test_duplicate_not_counted_as_denial(self):
        rows = self.subset(5)
        report = analyze(self.save(rows + [rows[0]]))
        self.assertEqual(report["duplicate_count"], 1)
        self.assertEqual(report["findings"], [])

    def test_conflicting_record_id_rejected(self):
        rows = self.subset(1)
        with self.assertRaises(InputError):
            analyze(self.save(rows + [self.changed(rows[0], subject="person-b")]))

    def test_order_independent(self):
        self.assertEqual(analyze(FIXTURE), analyze(self.save(list(reversed(self.events)))))

    def test_digest_binds_evidence(self):
        report = analyze(self.save(self.subset(1)))
        for entry in report["findings"][0]["evidence"]:
            self.assertEqual(digest(entry["record"]), entry["sha256"])
        rows = self.subset(1)
        rows[0]["ts"] = "2026-10-01T12:00:01Z"
        self.assertNotEqual(report["findings"][0]["id"], analyze(self.save(rows))["findings"][0]["id"])

    def test_invalid_shape_and_unknown_fields(self):
        row = self.events[0]
        for changed in ([1,2], self.changed(row, metadata="secret"), self.changed(row, asset="unknown"),
                        self.changed(row, subject="real-name"), self.changed(row, source="video"),
                        self.changed(row, kind="not_supported"), self.changed(row, ts="2026-10-01T12:00:00"),
                        self.changed(row, ts="2026-02-30T12:00:00Z"), self.changed(row, id="lab-abc\n")):
            with self.subTest(changed=changed), self.assertRaises(InputError):
                analyze(self.save([changed]))

    def test_no_identity_on_motion(self):
        with self.assertRaises(InputError):
            analyze(self.save([self.changed(self.subset(7)[0], subject="person-a")]))

    def test_duplicate_json_key(self):
        self.path.write_text(json.dumps(self.events[0])[:-1] + ', "subject":"person-a"}\n')
        with self.assertRaises(InputError):
            load_events(self.path)

    def test_malformed_utf8_json_and_empty(self):
        for raw in (b"\xff\n", b"{\n", b"", b"\n", b'{"x":NaN}\n'):
            self.path.write_bytes(raw)
            with self.assertRaises(InputError):
                analyze(self.path)

    def test_bounded_input(self):
        for raw in (b"x"*(MAX_BYTES+1), b"x"*1025, (b"{}\n")*(MAX_ROWS+1)):
            self.path.write_bytes(raw)
            with self.assertRaises(InputError):
                load_events(self.path)

    def test_symlink_input(self):
        p = self.root / "link.jsonl"
        try:
            p.symlink_to(FIXTURE)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(InputError):
            analyze(p)

    def test_normalized_schema_and_no_subject_on_physical_alert(self):
        alerts = normalized(analyze(FIXTURE))
        self.assertEqual(len({a["event_id"] for a in alerts}), 5)
        for alert in alerts:
            self.assertEqual(alert["source"]["system"], "other")
            self.assertEqual("actor" in alert, alert["rule_id"] == "FUS-01")
            self.assertTrue(all(e["reference"].startswith("gsoc:lab-") for e in alert["evidence"]))

    def test_real_pipeline_and_dashboard(self):
        out = self.root / "run"
        summary = replay(FIXTURE, out)
        self.assertEqual([summary[k] for k in ("findings","soc_candidates","official_cases")], [5,5,0])
        health = json.loads((out/"sealed-soc/health.json").read_text())
        self.assertEqual(health["counts"]["accepted"], 5)
        self.assertEqual(health["counts"]["rejected"], 0)
        self.assertEqual(health["counts"]["duplicates"], 0)
        text = (out/"dashboard.html").read_text()
        self.assertIn("Investigation queue", text)
        self.assertNotIn("<script", text)
        self.assertIn("default-src 'none'", text)
        with self.assertRaises(FileExistsError):
            replay(FIXTURE, out)

    def test_zero_findings_pipeline(self):
        out = self.root / "no-findings"
        summary = replay(self.save(self.subset(4)), out)
        self.assertEqual(summary["findings"], 0)
        self.assertEqual(summary["official_cases"], 0)

    def test_output_symlink_refused(self):
        out = self.root / "link-dir"
        target = self.root / "target-dir"
        try:
            out.symlink_to(target, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(ValueError):
            replay(FIXTURE, out)
        self.assertFalse(target.exists())

    def test_invalid_input_does_not_publish(self):
        self.path.write_text("{}\n")
        output = self.root / "invalid-run"
        with self.assertRaises(InputError):
            replay(self.path, output)
        self.assertFalse(output.exists())

    def test_render_escapes_fields(self):
        r = analyze(FIXTURE)
        r["findings"][0]["title"] = "<script>alert(1)</script>"
        text = render(r, {"cases": [], "candidates": []})
        self.assertNotIn("<script>", text)
        self.assertIn("&lt;script&gt;", text)

    def test_human_review_exact_confirmation_and_no_case(self):
        report = analyze(FIXTURE)
        finding = report["findings"][0]["id"]
        output = self.root / "review.json"
        reason = "Synthetic badge status needs verification."
        commitment = digest({"report": digest(report), "finding": finding, "decision": "needs_more_evidence", "reason": reason})
        responses = iter(["needs_more_evidence", reason, "REVIEW " + commitment])
        r = record_review(FIXTURE, finding, output, read=lambda _: next(responses), display=lambda _: None)
        self.assertEqual(r["review_commitment"], commitment)
        self.assertEqual(r["report_sha256"], digest(report))
        self.assertFalse(r["official_case_created"])
        self.assertEqual(json.loads(output.read_text()), r)
        with self.assertRaises(ValueError):
            record_review(FIXTURE, finding, output, read=lambda _: self.fail("must not prompt"))

    def test_bad_review_does_not_write(self):
        finding = analyze(FIXTURE)["findings"][0]["id"]
        output = self.root / "review.json"
        for vals in (["wrong"], ["close_benign", "short"], ["close_benign", "Synthetic review reason", "REVIEW wrong"]):
            responses = iter(vals)
            with self.assertRaises(ValueError):
                record_review(FIXTURE, finding, output, read=lambda _: next(responses), display=lambda _: None)
            self.assertFalse(output.exists())
        with self.assertRaises(ValueError):
            record_review(FIXTURE, "unknown", output, read=lambda _: self.fail("must not prompt"))
        self.assertFalse(output.exists())

if __name__ == "__main__":
    unittest.main()
