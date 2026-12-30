import copy
import json
import re
import sqlite3
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB))
from evidence import (capture,verified_capture,fixture_bytes,parse_sources,decode,canonical,digest,sha,
                      EvidenceError,inventory,utc,MAX_FILE,MAX_ROWS,json_bytes)
from investigate import build,normalized,evaluate
from run import prepare,verify_run,review,approve
from report_view import render
from approval_integrity import MARKER,FILES

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.blobs=fixture_bytes()

    def modify(self,source,id,**changes):
        blobs=dict(self.blobs)
        records=[json.loads(l) for l in blobs[source].splitlines()]
        for r in records:
            if r["id"]==id:r.update(changes);break
        else:self.fail("unknown fixture record")
        blobs[source]=b"".join(canonical(r)+b"\n" for r in records)
        return blobs

    def setup_run(self):
        out=self.root/"run"
        s,snapshot=prepare(out)
        cand=next(c for c in snapshot["candidates"] if c["asset"]=="lab-host-a")
        return out,s,snapshot,cand

    def scripted_review(self,out,candidate,decision="escalate_for_review",confirm=True):
        parts=iter([decision,"Synthetic identity evidence requires analyst review.",
                    "Legitimate maintenance and session attribution must be checked.",
                    "Verify process ancestry, authorization and network metadata."])
        def reply(prompt):
            if prompt.startswith("Type REVIEW "):
                match=re.search(r"REVIEW ([0-9a-f]{64})",prompt)
                return "REVIEW "+match[1] if confirm else "REVIEW wrong"
            return next(parts)
        return review(out,candidate["candidate_id"],read=reply,display=lambda _:None)

    def test_fixture_metrics(self):
        r=build(self.blobs)
        self.assertEqual((r["record_count"],len(r["findings"]),len(r["suppressions"]),len(r["coverage"])),(18,3,1,3))
        self.assertTrue(all(a["matches"] for a in r["artifact_checks"]))
        self.assertEqual(len(r["artifact_checks"]),2)

    def test_utc_reconstruction(self):
        rows=parse_sources(self.blobs)
        self.assertEqual([x["utc"] for x in rows],sorted(x["utc"] for x in rows))
        p=next(r for r in rows if r["record"]["id"]=="dfir-a-process")
        self.assertEqual(p["record"]["timestamp"],"2026-10-20T09:02:00-05:00")
        self.assertEqual(p["utc"],"2026-10-20T14:02:00Z")

    def test_timestamp_validation(self):
        for t in ("2026-10-20T09:02:00","2026-02-30T09:00:00Z","2026-10-20T09:02:00-00:00",
                  "2026-10-20T09:02:00+01:60","2026-10-20T09:02:00+99:00"):
            with self.assertRaises(EvidenceError):utc(t)

    def test_byte_preservation_and_line_hashes(self):
        dest=self.root/"evidence"
        manifest=capture(dest)
        m,blobs,rows=verified_capture(dest)
        self.assertEqual(m,manifest)
        self.assertEqual(blobs,self.blobs)
        for row in rows:
            raw=blobs[row["source"]].splitlines(keepends=True)[row["line"]-1]
            self.assertEqual(row["raw_line"].encode("utf-8"),raw)
            self.assertEqual(row["line_sha256"],sha(raw))
            self.assertEqual(row["source_sha256"],sha(blobs[row["source"]]))

    def test_capture_no_overwrite(self):
        target=self.root/"evidence"
        capture(target)
        with self.assertRaises(FileExistsError):capture(target)

    def test_tamper_raw_and_rehashed_manifest_refused(self):
        target=self.root/"evidence";m=capture(target)
        name="artifact-a.txt";(target/name).write_bytes(b"modified")
        with self.assertRaises(EvidenceError):verified_capture(target)
        modified={**self.blobs,name:b"modified"}
        m["files"]=inventory(modified)
        (target/"manifest.json").write_bytes(canonical(m))
        with self.assertRaises(EvidenceError):verified_capture(target)

    def test_incomplete_or_extra_capture(self):
        target=self.root/"evidence";capture(target)
        (target/"extra.txt").write_text("extra")
        with self.assertRaises(EvidenceError):verified_capture(target)
        (target/"extra.txt").unlink();(target/"manifest.json").unlink()
        with self.assertRaises(EvidenceError):verified_capture(target)

    def test_source_symlink_refused(self):
        target=self.root/"evidence";capture(target)
        name="artifact-a.txt";(target/name).unlink()
        try:(target/name).symlink_to(LAB/"fixtures"/name)
        except OSError:self.skipTest("symlinks unavailable")
        with self.assertRaises(EvidenceError):verified_capture(target)

    def test_unknown_fields_and_outside_synthetic_scope(self):
        for updates in ({"extra":"x"},{"subject":"real-person"},{"asset":"real-device"},{"session":"outside"},{"tool_profile":"unknown"}):
            with self.subTest(updates=updates),self.assertRaises(EvidenceError):
                parse_sources(self.modify("endpoint.jsonl","dfir-a-process",**updates))

    def test_duplicate_json_keys_and_ids(self):
        name="auth.jsonl"
        line=self.blobs[name].splitlines()[0]
        dup_key=line[:-1]+b',"context":"routine"}\n'
        with self.assertRaises(EvidenceError):parse_sources({**self.blobs,name:dup_key})
        with self.assertRaises(EvidenceError):parse_sources({**self.blobs,name:self.blobs[name]+line+b"\n"})

    def test_bounds_and_malformed(self):
        for val in (b"x"*(MAX_FILE+1),b"x"*2049,b"\xff",b"{",b'{"x":NaN}',b"{}\n"*(MAX_ROWS+1)):
            with self.subTest(length=len(val)),self.assertRaises(EvidenceError):
                parse_sources({**self.blobs,"auth.jsonl":val})

    def test_ambiguous_process_identity(self):
        source="endpoint.jsonl"
        p=next(json.loads(l) for l in self.blobs[source].splitlines() if json.loads(l)["id"]=="dfir-a-process")
        p["id"]="dfir-alias-process"
        with self.assertRaises(EvidenceError):parse_sources({**self.blobs,source:self.blobs[source]+canonical(p)+b"\n"})

    def test_no_cross_session_attribution(self):
        r=build(self.blobs)
        self.assertFalse(any(f["asset"]=="lab-host-c" for f in r["findings"]))
        self.assertEqual(len([n for n in r["coverage"] if n["anchor"]=="dfir-c-process"]),2)
        modified=self.modify("network.jsonl","dfir-a-network",session="lab-session-f")
        self.assertFalse(any(f["rule"]=="DFIR-02" for f in build(modified)["findings"]))

    def test_temporal_order_and_window(self):
        exact=self.modify("auth.jsonl","dfir-a-auth",timestamp="2026-10-20T13:57:00Z")
        outside=self.modify("auth.jsonl","dfir-a-auth",timestamp="2026-10-20T13:56:59Z")
        simultaneous=self.modify("auth.jsonl","dfir-a-auth",timestamp="2026-10-20T14:02:00Z")
        def matched(b):return any(f["rule"]=="DFIR-01" and f["asset"]=="lab-host-a" for f in build(b)["findings"])
        self.assertTrue(matched(exact));self.assertFalse(matched(outside));self.assertFalse(matched(simultaneous))

    def test_file_hash_mismatch_and_file_after_network(self):
        mismatch=build({**self.blobs,"artifact-a.txt":b"different harmless content"})
        self.assertFalse(any(f["rule"]=="DFIR-02" for f in mismatch["findings"]))
        self.assertTrue(any(not x["matches"] for x in mismatch["artifact_checks"]))
        late=build(self.modify("endpoint.jsonl","dfir-a-file",timestamp="2026-10-20T14:05:00Z"))
        self.assertFalse(any(f["rule"]=="DFIR-02" for f in late["findings"]))

    def test_change_exact_scope_and_tuning(self):
        r=build(self.blobs)
        self.assertEqual(r["suppressions"][0]["anchor"],"dfir-b-process")
        unrelated=build(self.modify("change.jsonl","dfir-b-change",session="lab-session-h"))
        self.assertTrue(any(f["anchor"]=="dfir-b-process" for f in unrelated["findings"]))
        self.assertTrue(any(f["anchor"]=="dfir-d-process" for f in r["findings"]))
        untuned=build(self.blobs,tuned=False)
        self.assertEqual(len(untuned["findings"]),4)

    def test_later_routine_auth_and_ambiguous_timestamp(self):
        source="auth.jsonl"
        orig=next(json.loads(l) for l in self.blobs[source].splitlines() if json.loads(l)["id"]=="dfir-a-auth")
        for ts in ("2026-10-20T14:01:00Z",orig["timestamp"]):
            event={**orig,"id":"dfir-routine-second","context":"routine","timestamp":ts}
            r=build({**self.blobs,source:self.blobs[source]+canonical(event)+b"\n"})
            self.assertFalse(any(f["rule"]=="DFIR-01" and f["anchor"]=="dfir-a-process" for f in r["findings"]))

    def test_evaluation_positive_and_negative_controls(self):
        r=evaluate()
        self.assertEqual(r["evaluated"],8)
        self.assertEqual([r["baseline"][k] for k in ("tp","fp","tn","fn")],[2,2,3,1])
        self.assertEqual([r["tuned"][k] for k in ("tp","fp","tn","fn")],[2,1,4,1])

    def test_real_soc_integration(self):
        out,s,snapshot,c=self.setup_run()
        self.assertEqual((s["leads"],s["candidates"],s["local_cases"]),(3,2,0))
        self.assertEqual(c["event_count"],2)
        health=json.loads((out/"sealed-soc/health.json").read_text())
        self.assertEqual(health["counts"]["accepted"],3)
        self.assertEqual(health["counts"]["rejected"],0)
        self.assertEqual(health["counts"]["duplicates"],0)
        report,_,_,verified,s2=verify_run(out)
        self.assertEqual(s,s2);self.assertEqual(snapshot,verified)
        self.assertEqual(snapshot["alerts"],normalized(report))
        self.assertFalse((out/"approved-case").exists())

    def test_run_tamper_report_alerts_dashboard_html_seal_summary(self):
        out,_,_,_=self.setup_run()
        for relative in ("investigation.json","alerts.jsonl","command-center.json","investigation.html","sealed-soc/correlation.json","summary.json"):
            path=out/relative;old=path.read_bytes()
            path.write_bytes(b"{}")
            with self.subTest(relative=relative),self.assertRaises((OSError,ValueError)):verify_run(out)
            path.write_bytes(old)
        verify_run(out)

    def test_recomputed_manifest_still_rejects_modified_report(self):
        out,_,_,_=self.setup_run()
        manifest=json.loads((out/"evidence/manifest.json").read_text())
        manifest["capture_id"]="a"*32
        (out/"evidence/manifest.json").write_bytes(canonical(manifest))
        with self.assertRaises(EvidenceError):verify_run(out)

    def test_review_confirmation_and_exact_digest(self):
        out,_,_,candidate=self.setup_run()
        with self.assertRaises(EvidenceError):self.scripted_review(out,candidate,confirm=False)
        self.assertFalse((out/"review.json").exists())
        record=self.scripted_review(out,candidate)
        self.assertEqual(record["review_sha256"],digest({k:v for k,v in record.items() if k!="review_sha256"}))
        self.assertFalse((out/"approved-case").exists())
        with self.assertRaises(EvidenceError):approve(out,record["review_sha256"],False)
        with self.assertRaises(EvidenceError):approve(out,"0"*64,True)
        self.assertFalse((out/"approved-case").exists())

    def test_review_invalidated_across_runs_even_same_candidate(self):
        out,_,_,candidate=self.setup_run()
        record=self.scripted_review(out,candidate)
        new=self.root/"run2";prepare(new)
        (new/"review.json").write_bytes(canonical(record))
        with self.assertRaises(EvidenceError):approve(new,record["review_sha256"],True)
        self.assertFalse((new/"approved-case").exists())

    def test_benign_or_needs_evidence_not_authority(self):
        out,_,_,candidate=self.setup_run()
        record=self.scripted_review(out,candidate,"close_benign")
        with self.assertRaises(EvidenceError):approve(out,record["review_sha256"],True)
        self.assertFalse((out/"approved-case").exists())

    def test_tampered_review_refused(self):
        out,_,_,candidate=self.setup_run()
        record=self.scripted_review(out,candidate)
        record["rationale"]="Changed synthetic rationale."
        (out/"review.json").write_bytes(canonical(record))
        with self.assertRaises(EvidenceError):approve(out,record["review_sha256"],True)

    def test_explicit_promotion_real_sqlite_and_read_only_snapshot(self):
        out,_,_,candidate=self.setup_run()
        record=self.scripted_review(out,candidate)
        result=approve(out,record["review_sha256"],True)
        self.assertEqual((result["case_count"],result["case_status"],result["incident_confirmed"]),(1,"open",False))
        dest=out/"approved-case"
        snapshot=json.loads((dest/"command-center.json").read_text())
        self.assertEqual(len(snapshot["cases"]),1)
        with sqlite3.connect(dest/"cases.db") as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM cases").fetchone()[0],1)
            refs=db.execute("SELECT detail FROM history WHERE kind='evidence'").fetchall()
            self.assertEqual({r[0] for r in refs},set(candidate["evidence_references"]))
            self.assertTrue(any(record["review_sha256"] in row[0] for row in db.execute("SELECT detail FROM history WHERE kind='note'")))
        verify_run(out)
        with self.assertRaises(FileExistsError):approve(out,record["review_sha256"],True)

    def completed_run(self):
        out,_,_,candidate=self.setup_run()
        record=self.scripted_review(out,candidate)
        receipt=approve(out,record["review_sha256"],True)
        return out,record,receipt

    def rehash_approval(self,out):
        # Deliberately simulated attacker: rewrite BOTH receipt and marker with
        # fresh byte digests, not merely an obsolete checksum.
        target=out/"approved-case"
        r=json.loads((target/"receipt.json").read_text())
        for name in FILES:
            b=(target/name).read_bytes()
            r["artifacts"][name]={"length":len(b),"sha256":sha(b)}
        r["receipt_sha256"]=digest({k:v for k,v in r.items() if k!="receipt_sha256"})
        for p in (target/"receipt.json",out/MARKER):
            p.write_bytes(json_bytes(r))

    def test_completed_run_verifies_receipt_and_does_not_modify_bytes(self):
        out,record,receipt=self.completed_run()
        target=out/"approved-case"
        saved={p:p.read_bytes() for p in [*target.iterdir(),out/MARKER]}
        for name in FILES:
            b=saved[target/name]
            self.assertEqual(receipt["artifacts"][name],{"length":len(b),"sha256":sha(b)})
        self.assertEqual(receipt["review_sha256"],record["review_sha256"])
        self.assertEqual(verify_run(out)[4]["approved_case"],receipt)
        self.assertEqual({p:p.read_bytes() for p in saved},saved)

    def test_approved_dashboard_tampering_even_with_rehashed_receipt(self):
        out,_,_=self.completed_run()
        p=out/"approved-case/command-center.json"
        modified=json.loads(p.read_text())
        modified["cases"][0]["severity"]="low"
        p.write_bytes(json_bytes(modified))
        with self.assertRaises(EvidenceError):verify_run(out)
        self.rehash_approval(out)
        with self.assertRaises(EvidenceError):verify_run(out)

    def test_approved_exports_and_review_copy_rehashed_tampering(self):
        out,_,_=self.completed_run()
        for name,key,value in (("case.json","history",[]),("review.json","rationale","Different training explanation.")):
            with self.subTest(name=name):
                p=out/"approved-case"/name;old=p.read_bytes()
                d=json.loads(old);d[key]=value;p.write_bytes(json_bytes(d))
                self.rehash_approval(out)
                with self.assertRaises(EvidenceError):verify_run(out)
                p.write_bytes(old);self.rehash_approval(out)
                verify_run(out)

    def test_coherent_forged_case_severity_rejected_after_rehash(self):
        out,_,_=self.completed_run()
        target=out/"approved-case"
        with sqlite3.connect(target/"cases.db") as db:
            db.execute("UPDATE cases SET severity='low'")
            db.execute("UPDATE history SET detail='Severity: low' WHERE kind='created'")
        p=target/"case.json";export=json.loads(p.read_text())
        export["case"]["severity"]="low";export["history"][0]["detail"]="Severity: low"
        p.write_bytes(json_bytes(export))
        p=target/"command-center.json";dash=json.loads(p.read_text())
        dash["cases"][0]["severity"]="low";p.write_bytes(json_bytes(dash))
        self.rehash_approval(out)
        with self.assertRaises(EvidenceError):verify_run(out)

    def test_database_mappings_history_and_schema_tampering_rehashed(self):
        out,_,_=self.completed_run()
        target=out/"approved-case";path=target/"cases.db";original=path.read_bytes()
        for stmt in ("DELETE FROM promoted_alerts",
                     "UPDATE promoted_candidates SET approved_by='other'",
                     "UPDATE history SET detail='Wrong evidence' WHERE kind='evidence'",
                     "CREATE TABLE unexpected (x TEXT)",
                     "CREATE TRIGGER unexpected AFTER UPDATE ON cases BEGIN SELECT 1; END",
                     "INSERT INTO cases(title,severity,created_at) VALUES ('extra','low','2026-10-20T17:00:00Z')"):
            with self.subTest(statement=stmt):
                with sqlite3.connect(path) as db:db.execute(stmt)
                self.rehash_approval(out)
                with self.assertRaises(EvidenceError):verify_run(out)
                path.write_bytes(original);self.rehash_approval(out)
                verify_run(out)

    def test_root_review_rehashed_after_approval_rejected(self):
        out,record,_=self.completed_run()
        record["rationale"]="Changed rationale after approval."
        record["review_sha256"]=digest({k:v for k,v in record.items() if k!="review_sha256"})
        (out/"review.json").write_bytes(json_bytes(record))
        (out/"approved-case/review.json").write_bytes(json_bytes(record))
        self.rehash_approval(out)
        with self.assertRaises(EvidenceError):verify_run(out)

    def test_approval_receipts_missing_or_altered_and_extra_artifacts(self):
        out,_,_=self.completed_run()
        target=out/"approved-case"
        for path in (out/"review.json",out/MARKER,*(target/name for name in (*FILES,"receipt.json"))):
            with self.subTest(path=path.name):
                old=path.read_bytes();path.unlink()
                with self.assertRaises((OSError,EvidenceError)):verify_run(out)
                path.write_bytes(old)
        for path in (target/"receipt.json",out/MARKER):
            old=path.read_bytes();path.write_bytes(b"{}")
            with self.assertRaises(EvidenceError):verify_run(out)
            path.write_bytes(old)
        extra=target/"cases.db-wal";extra.write_bytes(b"unexpected sidecar")
        with self.assertRaises(EvidenceError):verify_run(out)
        extra.unlink()
        verify_run(out)

    def test_approval_directory_missing_but_marker_survives(self):
        out,_,_=self.completed_run()
        shutil.rmtree(out/"approved-case")
        with self.assertRaises(EvidenceError):verify_run(out)

    def test_partial_approval_directory_without_marker_fails(self):
        out,_,_,candidate=self.setup_run()
        self.scripted_review(out,candidate)
        (out/"approved-case").mkdir()
        with self.assertRaises(EvidenceError):verify_run(out)

    def test_approval_symlink_refused(self):
        out,_,_=self.completed_run()
        p=out/"approved-case/case.json";backup=self.root/"case-copy.json"
        p.rename(backup)
        try:p.symlink_to(backup)
        except OSError:self.skipTest("symlinks unavailable")
        with self.assertRaises(EvidenceError):verify_run(out)

    def test_approval_from_other_run_rejected(self):
        out,_,_=self.completed_run()
        other=self.root/"second-run";_,snapshot=prepare(other)
        candidate=next(c for c in snapshot["candidates"] if c["asset"]=="lab-host-a")
        self.scripted_review(other,candidate)
        shutil.copytree(out/"approved-case",other/"approved-case")
        shutil.copyfile(out/MARKER,other/MARKER)
        with self.assertRaises(EvidenceError):verify_run(other)

    def test_orphan_network_is_coverage_only_and_has_evidence(self):
        r=build(self.blobs)
        gap=next(n for n in r["coverage"] if n["anchor"]=="dfir-orphan-network")
        self.assertEqual((gap["asset"],gap["session"],gap["process"]),("lab-host-d","lab-session-h","lab-process-h"))
        line=next(x for x in r["timeline"] if x["record"]["id"]=="dfir-orphan-network")
        self.assertEqual(gap["reference"],f"dfir:network.jsonl:{line['line']}:{line['line_sha256']}")
        self.assertFalse(any(e["record_id"]=="dfir-orphan-network" for f in r["findings"] for e in f["evidence"]))
        self.assertEqual(len(normalized(r)),3)

    def test_unreviewed_connection_join_boundaries_and_exact_scope(self):
        for change in ({"session":"lab-session-h"},{"asset":"lab-host-b"},{"subject":"lab-user-b"},{"process":"lab-process-h"},
                       {"timestamp":"2026-10-20T14:02:00Z"},{"timestamp":"2026-10-20T14:01:59Z"},{"timestamp":"2026-10-20T14:07:01Z"}):
            with self.subTest(change=change):
                r=build(self.modify("network.jsonl","dfir-a-network",**change))
                self.assertTrue(any(n["anchor"]=="dfir-a-network" for n in r["coverage"]))
                self.assertFalse(any(f["rule"]=="DFIR-02" for f in r["findings"]))
        for time in ("2026-10-20T14:02:01Z","2026-10-20T14:07:00Z"):
            r=build(self.modify("network.jsonl","dfir-a-network",timestamp=time))
            self.assertFalse(any(n["anchor"]=="dfir-a-network" for n in r["coverage"]))
        # Routine process is still matched; matching identity alone is not a lead.
        r=build(self.modify("endpoint.jsonl","dfir-a-process",tool_profile="routine"))
        self.assertFalse(any(n["anchor"]=="dfir-a-network" for n in r["coverage"]))
        self.assertFalse(any(f["anchor"]=="dfir-a-process" for f in r["findings"]))

    def test_expanded_timeline_provenance_and_escaping(self):
        r=build(self.blobs)
        row=next(x for x in r["timeline"] if x["record"]["id"]=="dfir-a-process")
        row["raw_line"]="<unsafe> & markup"
        html=render(r,{"alerts":[],"candidates":[],"cases":[]},{"capture_id":"test","captured_at":"test","files":inventory(self.blobs)})
        for value in ("2026-10-20T09:02:00-05:00","2026-10-20T14:02:00Z","lab-process-a",
                      row["line_sha256"],row["source_sha256"],"dfir-orphan-network","&lt;unsafe&gt; &amp; markup"):
            self.assertIn(value,html)
        self.assertIn('class="raw-evidence"',html)
        self.assertNotIn("<unsafe>",html)

    def test_html_escapes_and_no_external_scripts(self):
        r=build(self.blobs)
        f=r["findings"][0];f["title"]="<script>alert(1)</script>"
        c={"alert_ids":[f["id"]],"candidate_id":"candidate-test","asset":f["asset"],"actor":f["subject"],"event_count":1,"first_seen":"first","last_seen":"last"}
        html=render(r,{"alerts":normalized(r),"candidates":[c],"cases":[]},{"capture_id":"test","captured_at":"test","files":inventory(self.blobs)})
        self.assertIn("&lt;script&gt;",html)
        self.assertNotIn("<script>",html)
        self.assertIn("default-src 'none'",html)

if __name__=="__main__":unittest.main()
