import copy
import json
import re
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB))
from evidence import (capture,verified_capture,fixture_bytes,parse_sources,decode,canonical,digest,sha,
                      EvidenceError,inventory,utc,MAX_FILE,MAX_ROWS)
from investigate import build,normalized,evaluate
from run import prepare,verify_run,review,approve
from report_view import render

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
        self.assertEqual((r["record_count"],len(r["findings"]),len(r["suppressions"]),len(r["coverage"])),(17,3,1,2))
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

    def test_html_escapes_and_no_external_scripts(self):
        r=build(self.blobs)
        f=r["findings"][0];f["title"]="<script>alert(1)</script>"
        c={"alert_ids":[f["id"]],"candidate_id":"candidate-test","asset":f["asset"],"actor":f["subject"],"event_count":1,"first_seen":"first","last_seen":"last"}
        html=render(r,{"alerts":normalized(r),"candidates":[c],"cases":[]},{"capture_id":"test","captured_at":"test","files":inventory(self.blobs)})
        self.assertIn("&lt;script&gt;",html)
        self.assertNotIn("<script>",html)
        self.assertIn("default-src 'none'",html)

if __name__=="__main__":unittest.main()
