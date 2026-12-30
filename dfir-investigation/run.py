"""Prepare, verify, review and explicitly promote a synthetic DFIR case."""
import argparse
import importlib.util
import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path

from evidence import (capture,verified_capture,write_new,write_json,read_file,folder,decode,
                      digest,canonical,sha,utc,EvidenceError)
from investigate import build,normalized,evaluate
from approval_integrity import expected_receipt,verify_approval,MARKER
from report_view import render

ROOT=Path(__file__).resolve().parents[1]
DECISIONS=("escalate_for_review","close_benign","needs_more_evidence")
MAX_REPORT=2*1024*1024
ANALYST="synthetic-dfir-reviewer"

def module(name,path):
    spec=importlib.util.spec_from_file_location(name, ROOT/path)
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

def alert_bytes(alerts):
    return b"".join(canonical(a)+b"\n" for a in alerts)

def equal(a,b):
    return canonical(a)==canonical(b)

def project(report, alerts):
    if not report["findings"] or len(alerts)!=len(report["findings"]):
        raise EvidenceError("fixture must contain expected investigation leads")
    ingestion={"schema_version":"1.0","accepted":alerts,"rejected":[],"duplicates":[],
               "counts":{"accepted":len(alerts),"rejected":0,"duplicates":0}}
    correlate=module("dfir_correlation","soc-incident-correlation/src/correlate.py")
    return ingestion,correlate.group_alerts(ingestion)

def summary(report,manifest,snapshot,html):
    return {"version":"1.0","mode":"fixed_synthetic_dfir_training","status":"complete",
            "capture_id":manifest["capture_id"],"manifest_sha256":digest(manifest),
            "report_sha256":digest(report),"html_sha256":sha(html),"records":report["record_count"],
            "artifacts":len(report["artifact_checks"]),"leads":len(snapshot["alerts"]),
            "candidates":len(snapshot["candidates"]),"local_cases":len(snapshot["cases"]),
            "suppressed":len(report["suppressions"]),"coverage_notes":len(report["coverage"])}

def new_directory(path):
    path=Path(path)
    if path.is_symlink():
        raise EvidenceError("output symlink refused")
    path.mkdir(mode=0o700,exist_ok=False)
    return path

def prepare(out):
    out=new_directory(out)
    capture(out/"evidence")
    manifest,blobs,timeline=verified_capture(out/"evidence")
    report=build(blobs,timeline,manifest=manifest)
    alerts=normalized(report)
    expected_ingestion,expected_correlation=project(report,alerts)
    write_json(out/"investigation.json",report)
    write_new(out/"alerts.jsonl",alert_bytes(alerts))
    pipeline=module("dfir_batch_health","soc-event-ingestion/src/batch_health.py")
    health=pipeline.process([out/"alerts.jsonl"],out/"sealed-soc")
    if health["status"]!="passed":
        raise EvidenceError("existing SOC batch blocked")
    ing,cor=pipeline.integrity.verified_reports(out/"sealed-soc")
    if not equal(ing,expected_ingestion) or not equal(cor,expected_correlation):
        raise EvidenceError("sealed SOC integration differs from evidence report")
    adapter=module("dfir_dashboard_adapter","soc-command-center/src/adapter.py")
    snapshot=adapter.build(ing,cor)
    write_json(out/"command-center.json",snapshot)
    html=render(report,snapshot,manifest).encode("utf-8")
    write_new(out/"investigation.html",html)
    result=summary(report,manifest,snapshot,html)
    write_json(out/"summary.json",result)  # Completion marker last.
    return result,snapshot

def verify_run(out):
    out=folder(out)
    manifest,blobs,timeline=verified_capture(out/"evidence")
    report=build(blobs,timeline,manifest=manifest)
    alerts=normalized(report)
    if not equal(decode(read_file(out/"investigation.json",MAX_REPORT)),report):
        raise EvidenceError("investigation report differs from recomputed evidence")
    if read_file(out/"alerts.jsonl",MAX_REPORT)!=alert_bytes(alerts):
        raise EvidenceError("normalized alert bytes changed")
    expected_ingestion,expected_correlation=project(report,alerts)
    integrity=module("dfir_sealed_verifier","soc-event-ingestion/src/artifact_integrity.py")
    ing,cor=integrity.verified_reports(out/"sealed-soc")
    if not equal(ing,expected_ingestion) or not equal(cor,expected_correlation):
        raise EvidenceError("sealed SOC batch does not match evidence-derived alerts")
    adapter=module("dfir_verify_adapter","soc-command-center/src/adapter.py")
    snapshot=adapter.build(ing,cor)
    if not equal(decode(read_file(out/"command-center.json",MAX_REPORT)),snapshot):
        raise EvidenceError("initial dashboard snapshot altered")
    html=render(report,snapshot,manifest).encode("utf-8")
    if read_file(out/"investigation.html",MAX_REPORT)!=html:
        raise EvidenceError("HTML report altered")
    s=summary(report,manifest,snapshot,html)
    if not equal(decode(read_file(out/"summary.json",8192)),s):
        raise EvidenceError("incomplete or altered run summary")
    # A review is optional, but once present it must verify. Either approval
    # surface requires the entire completed approval to be valid.
    reviewed=out/"review.json"
    approved=out/"approved-case"
    marker=out/MARKER
    approval_present=any(p.exists() or p.is_symlink() for p in (approved,marker))
    if reviewed.exists() or reviewed.is_symlink() or approval_present:
        record,candidate=verify_review(out,snapshot,s)
        if approval_present:
            receipt=verify_approval(out,record,candidate,snapshot,s)
            s={**s,"approved_case":receipt}
    return report,ing,cor,snapshot,s

def find_candidate(snapshot,candidate_id):
    matches=[c for c in snapshot["candidates"] if c["candidate_id"]==candidate_id and c["classification"]=="unverified"]
    if len(matches)!=1:
        raise EvidenceError("candidate not found")
    return matches[0]

def rationale(value):
    return isinstance(value,str) and 12<=len(value)<=500 and value==value.strip() and all(32<=ord(c)<=126 for c in value)

def review(out,candidate_id,*,read=input,display=print):
    out=folder(out)
    report,_,_,snapshot,s=verify_run(out)
    candidate=find_candidate(snapshot,candidate_id)
    if (out/"review.json").exists() or (out/"review.json").is_symlink():
        raise EvidenceError("review already exists; preserve it")
    case_leads=[f for f in report["findings"] if f["id"] in candidate["alert_ids"]]
    display(json.dumps({"candidate":candidate,"findings":case_leads,"coverage":report["coverage"]},indent=2))
    display("Synthetic training only. No real evidence, patient data or credentials.")
    decision=read("Disposition ("+", ".join(DECISIONS)+"): ").strip()
    reason=read("Rationale (12–500 printable ASCII characters): ").strip()
    alternatives=read("Alternative explanations considered (12–500 printable ASCII characters): ").strip()
    action=read("Recommended next evidence/response step (12–500 printable ASCII characters): ").strip()
    if decision not in DECISIONS or not all(rationale(v) for v in (reason,alternatives,action)):
        raise EvidenceError("invalid review input")
    payload={"version":"1.0","mode":"synthetic_training_review","analyst":ANALYST,
             "authentication":"none_trusted_local_operator","candidate_id":candidate_id,
             "candidate_sha256":digest(candidate),"report_sha256":s["report_sha256"],
             "capture_id":s["capture_id"],"decision":decision,"rationale":reason,
             "alternatives":alternatives,"recommended_action":action,
             "recorded_at":datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00","Z")}
    commitment=digest(payload)
    display(f"Review commitment: {commitment}")
    if read(f"Type REVIEW {commitment} to store this local disposition: ")!="REVIEW "+commitment:
        raise EvidenceError("review not confirmed")
    # Recheck all immutable surfaces immediately before publishing.
    _,_,_,latest,latest_s=verify_run(out)
    if latest_s!=s or digest(find_candidate(latest,candidate_id))!=payload["candidate_sha256"]:
        raise EvidenceError("candidate changed during review")
    record={**payload,"review_sha256":commitment}
    write_json(out/"review.json",record)
    return record

def verify_review(out, snapshot,s):
    record=decode(read_file(out/"review.json",16384))
    fields={"version","mode","analyst","authentication","candidate_id","candidate_sha256","report_sha256","capture_id",
            "decision","rationale","alternatives","recommended_action","recorded_at","review_sha256"}
    if not isinstance(record,dict) or set(record)!=fields or record["version"]!="1.0" or record["mode"]!="synthetic_training_review" or record["analyst"]!=ANALYST or record["authentication"]!="none_trusted_local_operator":
        raise EvidenceError("invalid review record")
    candidate=find_candidate(snapshot,record["candidate_id"])
    if (record["candidate_sha256"]!=digest(candidate) or record["report_sha256"]!=s["report_sha256"]
            or record["capture_id"]!=s["capture_id"] or record["decision"] not in DECISIONS
            or not all(rationale(record[k]) for k in ("rationale","alternatives","recommended_action"))
            or record["review_sha256"]!=digest({k:v for k,v in record.items() if k!="review_sha256"})):
        raise EvidenceError("review not bound to verified evidence and disposition")
    utc(record["recorded_at"])
    return record,candidate

def approve(out, review_digest, approved=False):
    if approved is not True or not isinstance(review_digest,str) or not re.fullmatch(r"[0-9a-f]{64}",review_digest):
        raise EvidenceError("explicit training approval and review digest required")
    out=folder(out)
    _,ing,cor,snapshot,s=verify_run(out)
    record,candidate=verify_review(out,snapshot,s)
    if record["review_sha256"]!=review_digest or record["decision"]!="escalate_for_review":
        raise EvidenceError("review commitment or disposition does not authorize training escalation")
    # Single, new case directory for this run; never overwrite. Use verified in-memory reports.
    target=new_directory(out/"approved-case")
    dbpath=target/"cases.db"
    promoter=module("dfir_existing_case_promotion","soc-case-promotion/src/promote.py")
    with closing(promoter.cases.connect(dbpath)) as db:
        case_id=promoter.promote(db,cor,candidate["candidate_id"],ANALYST,approve=True)
        with db:
            promoter.cases.record(db,case_id,"note","DFIR training review SHA-256: "+record["review_sha256"])
            for k in ("rationale","alternatives","recommended_action"):
                promoter.cases.record(db,case_id,"note",k+": "+record[k])
        exported=promoter.cases.export_case(db,case_id)
    adapter=module("dfir_approved_dashboard_adapter","soc-command-center/src/adapter.py")
    case_rows=adapter.case_snapshot.read_cases(dbpath)
    if len(case_rows)!=1 or case_rows[0]["id"]!=case_id or case_rows[0]["status"]!="open":
        raise EvidenceError("unexpected training case state")
    approved_snapshot=adapter.build(ing,cor,cases=case_rows)
    write_json(target/"case.json",exported)
    write_json(target/"review.json",record)
    write_json(target/"command-center.json",approved_snapshot)
    receipt=expected_receipt(target,record,candidate,snapshot,s,completed=False)
    write_json(target/"receipt.json",receipt)
    # Durable approval marker outside the artifact directory, written last.
    write_json(out/MARKER,receipt)
    _,_,_,_,verified=verify_run(out)
    if verified.get("approved_case")!=receipt:
        raise EvidenceError("completed approval verification failed")
    return receipt

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest="command",required=True)
    pre=commands.add_parser("prepare")
    pre.add_argument("--out-dir",type=Path,required=True)
    ver=commands.add_parser("verify")
    ver.add_argument("--run-dir",type=Path,required=True)
    rev=commands.add_parser("review")
    rev.add_argument("--run-dir",type=Path,required=True)
    rev.add_argument("--candidate-id",required=True)
    app=commands.add_parser("approve")
    app.add_argument("--run-dir",type=Path,required=True)
    app.add_argument("--review-digest",required=True)
    app.add_argument("--approve-training-case",action="store_true")
    commands.add_parser("evaluate")
    args=parser.parse_args()
    try:
        if args.command=="prepare":
            s,snapshot=prepare(args.out_dir)
            print(json.dumps(s,indent=2))
            for c in snapshot["candidates"]:
                print(f"{c['candidate_id']} — {c['asset']} ({c['classification']})")
        elif args.command=="verify":
            _,_,_,_,s=verify_run(args.run_dir)
            print(json.dumps(s,indent=2))
        elif args.command=="review":
            r=review(args.run_dir,args.candidate_id)
            print("Disposition recorded; review digest "+r["review_sha256"]+". No case created.")
        elif args.command=="approve":
            print(json.dumps(approve(args.run_dir,args.review_digest,args.approve_training_case),indent=2))
        else:
            print(json.dumps(evaluate(),indent=2))
    except (OSError, ValueError, EOFError, sqlite3.DatabaseError, RecursionError) as exc:
        parser.exit(2,f"Stopped ({type(exc).__name__}); do not reuse incomplete output.\n")

if __name__=="__main__":
    main()
