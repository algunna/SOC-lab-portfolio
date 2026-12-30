import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from dashboard import render
from evaluate import evaluate
from fusion import InputError, analyze, digest, load_events, normalized, MAX_BYTES, MAX_ROWS
from run import record_review, replay, verified_replay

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
        run_dir = self.root / "run"
        replay(FIXTURE, run_dir)
        snapshot = json.loads((run_dir / "command-center.json").read_text())
        candidate = next(c for c in snapshot["candidates"] if finding in c["alert_ids"])
        review_args = {"replay_dir": run_dir, "expected_report_sha256": digest(report)}
        reason = "Synthetic badge status needs verification."
        commitment = digest({"report": digest(report), "finding": finding, "candidate": candidate["candidate_id"], "candidate_sha256": digest(candidate), "decision": "needs_more_evidence", "reason": reason})
        responses = iter(["needs_more_evidence", reason, "REVIEW " + commitment])
        r = record_review(FIXTURE, finding, output, **review_args, read=lambda _: next(responses), display=lambda _: None)
        self.assertEqual(r["review_commitment"], commitment)
        self.assertEqual(r["report_sha256"], digest(report))
        self.assertEqual(r["candidate_sha256"], digest(candidate))
        self.assertEqual(r["snapshot_sha256"], digest(snapshot))
        self.assertFalse(r["official_case_created"])
        self.assertEqual(json.loads(output.read_text()), r)
        with self.assertRaises(ValueError):
            record_review(FIXTURE, finding, output, **review_args, read=lambda _: self.fail("must not prompt"))

    def test_bad_review_does_not_write(self):
        report = analyze(FIXTURE)
        finding = report["findings"][0]["id"]
        output = self.root / "review.json"
        run_dir = self.root / "run"
        replay(FIXTURE, run_dir)
        review_args = {"replay_dir": run_dir, "expected_report_sha256": digest(report)}
        for vals in (["wrong"], ["close_benign", "short"], ["close_benign", "Synthetic review reason", "REVIEW wrong"]):
            responses = iter(vals)
            with self.assertRaises(ValueError):
                record_review(FIXTURE, finding, output, **review_args, read=lambda _: next(responses), display=lambda _: None)
            self.assertFalse(output.exists())
        with self.assertRaises(ValueError):
            record_review(FIXTURE, "unknown", output, **review_args, read=lambda _: self.fail("must not prompt"))
        self.assertFalse(output.exists())


    def test_alias_denials_do_not_create_a_high_lead(self):
        rows = self.subset(1)
        first = rows[0]
        report = analyze(self.save([first, self.changed(first, id="lab-alias-1"),
                                    self.changed(first, id="lab-alias-2"), rows[-1]]))
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["record_count"], 4)
        self.assertTrue(any("multiplicity unknown" in n["reason"] for n in report["coverage_notes"]))

    def test_aliases_do_not_hide_real_distinguishable_denials(self):
        rows = self.subset(1)
        report = analyze(self.save(rows + [self.changed(rows[0], id="lab-copy")]))
        self.assertEqual(len(report["findings"]), 1)
        self.assertTrue(any("multiplicity unknown" in n["reason"] for n in report["coverage_notes"]))

    def test_uncertainty_references_are_resolvable_and_not_alerts(self):
        report = analyze(FIXTURE)
        record_map = {e["record"]["id"]: e for e in report["records"]}
        self.assertEqual(len(record_map), 40)
        for e in record_map.values():
            self.assertEqual(e["sha256"], digest(e["record"]))
        for note in report["coverage_notes"] + report["suppressions"]:
            self.assertIn(note["anchor"], note["evidence_ids"])
            self.assertTrue(set(note["evidence_ids"]) <= record_map.keys())
        self.assertTrue(any("Conflicting" in n["reason"] and n["anchor"] == "lab-10-alarm" for n in report["coverage_notes"]))
        self.assertTrue(any("visibility unknown" in n["reason"] and n["anchor"] == "lab-11-alarm" for n in report["coverage_notes"]))
        self.assertEqual(len(normalized(report)), 5)

    def test_tied_health_visible_without_invented_outage(self):
        rows = self.subset(8)
        rows[0]["ts"] = rows[1]["ts"]
        report = analyze(self.save(rows))
        self.assertEqual(report["findings"], [])
        self.assertTrue(any("ordering unknown" in n["reason"] for n in report["coverage_notes"]))

    def test_report_digest_and_candidate_shown_in_dashboard(self):
        run_dir = self.root / "run"
        result = replay(FIXTURE, run_dir)
        report, snapshot = verified_replay(FIXTURE, run_dir, result["report_sha256"])
        page = (run_dir / "dashboard.html").read_text()
        self.assertIn(digest(report), page)
        self.assertIn("Coverage and uncertainty", page)
        self.assertIn("All accepted synthetic records", page)
        for candidate in snapshot["candidates"]:
            self.assertIn(candidate["candidate_id"], page)
        self.assertIn("reader-alpha", page)

    def test_stale_selected_report_rejected_before_prompt(self):
        source = self.save(self.events)
        run_dir = self.root / "run"
        result = replay(source, run_dir)
        finding = analyze(source)["findings"][0]["id"]
        self.save(self.events[:-1])  # same finding, different complete source
        with self.assertRaises(ValueError):
            record_review(source, finding, self.root / "review.json", replay_dir=run_dir,
                          expected_report_sha256=result["report_sha256"], read=lambda _: self.fail("prompted"))
        self.assertFalse((self.root / "review.json").exists())

    def test_source_change_during_review_rejected(self):
        source = self.save(self.events)
        run_dir = self.root / "run"
        result = replay(source, run_dir)
        finding = analyze(source)["findings"][0]["id"]
        def respond(prompt):
            if prompt.startswith("Disposition"):
                return "needs_more_evidence"
            if prompt.startswith("Reason"):
                return "Check authorized synthetic records."
            self.save(self.events[:-1])
            return "REVIEW " + prompt.split()[2]
        with self.assertRaises(ValueError):
            record_review(source, finding, self.root / "review.json", replay_dir=run_dir,
                          expected_report_sha256=result["report_sha256"], read=respond, display=lambda _: None)
        self.assertFalse((self.root / "review.json").exists())

    def test_tampered_or_incomplete_replay_blocks_review(self):
        run_dir = self.root / "run"
        result = replay(FIXTURE, run_dir)
        finding = analyze(FIXTURE)["findings"][0]["id"]
        for path in ("fusion-report.json", "alerts.jsonl", "command-center.json", "dashboard.html",
                     "summary.json", "sealed-soc/correlation.json"):
            artifact = run_dir / path
            original = artifact.read_bytes()
            artifact.write_bytes(b"{}")
            with self.subTest(path=path), self.assertRaises(ValueError):
                record_review(FIXTURE, finding, self.root / "review.json", replay_dir=run_dir,
                              expected_report_sha256=result["report_sha256"], read=lambda _: self.fail("prompted"))
            artifact.write_bytes(original)
        (run_dir / "summary.json").unlink()
        with self.assertRaises(OSError):
            verified_replay(FIXTURE, run_dir, result["report_sha256"])
        self.assertFalse((self.root / "review.json").exists())

    def test_changed_dashboard_during_review_rejected(self):
        run_dir = self.root / "run"
        result = replay(FIXTURE, run_dir)
        finding = analyze(FIXTURE)["findings"][0]["id"]
        def respond(prompt):
            if prompt.startswith("Disposition"):
                return "needs_more_evidence"
            if prompt.startswith("Reason"):
                return "Check authorized synthetic records."
            with (run_dir / "dashboard.html").open("a") as stream:
                stream.write("<!-- changed -->")
            return "REVIEW " + prompt.split()[2]
        with self.assertRaises(ValueError):
            record_review(FIXTURE, finding, self.root / "review.json", replay_dir=run_dir,
                          expected_report_sha256=result["report_sha256"], read=respond, display=lambda _: None)
        self.assertFalse((self.root / "review.json").exists())

    def test_actual_cli_review_then_separate_case_promotion(self):
        run_dir = self.root / "run"
        result = replay(FIXTURE, run_dir)
        report, snapshot = verified_replay(FIXTURE, run_dir, result["report_sha256"])
        finding = report["findings"][0]["id"]
        candidate = next(c for c in snapshot["candidates"] if finding in c["alert_ids"])
        review = self.root / "review.json"
        decision = "escalate_for_review"
        reason = "Synthetic evidence needs coordinated review."
        commitment = digest({"report": digest(report), "finding": finding,
                             "candidate": candidate["candidate_id"], "candidate_sha256": digest(candidate),
                             "decision": decision, "reason": reason})
        cli = [sys.executable, str(LAB / "run.py"), "review", "--replay-dir", str(run_dir),
               "--report-sha256", result["report_sha256"], "--finding", finding, "--out", str(review)]
        output = subprocess.run(cli, input=f"{decision}\n{reason}\nREVIEW wrong\n", text=True, capture_output=True)
        self.assertEqual(output.returncode, 2)
        self.assertFalse(review.exists())
        output = subprocess.run(cli, input=f"{decision}\n{reason}\nREVIEW {commitment}\n", text=True, capture_output=True)
        self.assertEqual(output.returncode, 0, output.stderr)
        self.assertFalse(json.loads(review.read_text())["official_case_created"])
        self.assertEqual(snapshot["cases"], [])
        db = self.root / "training.sqlite"
        promote = [sys.executable, str(LAB.parent / "soc-case-promotion/src/promote.py"),
                   "--batch-dir", str(run_dir / "sealed-soc"), "--db", str(db),
                   "--candidate-id", candidate["candidate_id"], "--analyst", "synthetic-training-reviewer"]
        before = {p.name: p.read_bytes() for p in (run_dir / "sealed-soc").iterdir()}
        self.assertNotEqual(subprocess.run(promote, capture_output=True).returncode, 0)
        self.assertFalse(db.exists())
        self.assertEqual(subprocess.run(promote + ["--approve"], capture_output=True).returncode, 0)
        self.assertNotEqual(subprocess.run(promote + ["--approve"], capture_output=True).returncode, 0)
        db_before = db.read_bytes()
        case_out = self.root / "case-snapshot.json"
        subprocess.run([sys.executable, str(LAB.parent / "soc-command-center/src/adapter.py"),
                        "--batch-dir", str(run_dir / "sealed-soc"), "--cases-db", str(db),
                        "--out", str(case_out)], check=True, capture_output=True)
        cases = json.loads(case_out.read_text())["cases"]
        self.assertEqual([(c["severity"], c["status"]) for c in cases], [("high", "open")])
        self.assertEqual(db.read_bytes(), db_before)
        self.assertEqual({p.name: p.read_bytes() for p in (run_dir / "sealed-soc").iterdir()}, before)

    def test_sealed_batch_cannot_be_review_output(self):
        run_dir = self.root / "run"
        result = replay(FIXTURE, run_dir)
        finding = analyze(FIXTURE)["findings"][0]["id"]
        with self.assertRaises(ValueError):
            record_review(FIXTURE, finding, run_dir / "sealed-soc/review.json", replay_dir=run_dir,
                          expected_report_sha256=result["report_sha256"], read=lambda _: self.fail("prompted"))
        self.assertFalse((run_dir / "sealed-soc/review.json").exists())

if __name__ == "__main__":
    unittest.main()
