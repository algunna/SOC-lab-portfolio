"""Verify completed local case bytes and their meaning against the reviewed candidate."""
import sqlite3
from contextlib import closing

from evidence import (canonical, decode, digest, folder, json_bytes, read_file, sha,
                      utc, EvidenceError)

LIMIT = 2 * 1024 * 1024
FILES = ("cases.db", "case.json", "review.json", "command-center.json")
MARKER = "approval-completion.json"
# Exact schema emitted by the existing case manager and promoter. No custom
# views, triggers, tables, constraints or indexes are accepted.
SCHEMA = """
CREATE TABLE cases (
 id INTEGER PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'open', created_at TEXT NOT NULL);
CREATE TABLE history (
 id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES cases(id),
 kind TEXT NOT NULL, detail TEXT NOT NULL, recorded_at TEXT NOT NULL);
CREATE TABLE promoted_candidates (candidate_id TEXT PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES cases(id), approved_by TEXT NOT NULL);
CREATE TABLE promoted_alerts (source_system TEXT NOT NULL, event_id TEXT NOT NULL, case_id INTEGER NOT NULL REFERENCES cases(id), PRIMARY KEY (source_system, event_id));
"""

def schema(db):
    return db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY name").fetchall()

def require(condition, message):
    if not condition:
        raise EvidenceError(message)

def database_projection(data, candidate, record):
    """Read exactly the hashed database bytes in an isolated read-only connection."""
    with closing(sqlite3.connect(":memory:")) as reference:
        reference.executescript(SCHEMA)
        expected_schema = schema(reference)
    with closing(sqlite3.connect(":memory:")) as db:
        db.deserialize(data)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        require(schema(db) == expected_schema, "unexpected approved database schema")
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
                "approved database integrity check failed")
        require(not db.execute("PRAGMA foreign_key_check").fetchall(),
                "invalid approved database references")
        cid = candidate["candidate_id"]
        analyst = record["analyst"]
        who = " / ".join(str(candidate[k]) for k in ("actor", "asset") if candidate.get(k))
        title = f"Unverified SOC candidate: {who} ({cid})" if who else f"Unverified SOC candidate: {cid}"
        severity = {"informational": "low", "low": "low", "medium": "medium",
                    "high": "high", "critical": "critical"}[candidate["highest_severity"]]
        cases = db.execute("SELECT id,title,severity,status,created_at FROM cases").fetchall()
        require(len(cases) == 1 and cases[0][:4] == (1, title, severity, "open"),
                "approved case differs from reviewed candidate")
        utc(cases[0][4])
        require(db.execute("SELECT candidate_id,case_id,approved_by FROM promoted_candidates").fetchall()
                == [(cid, 1, analyst)], "approved candidate mapping altered")
        expected_alerts = sorted((str(candidate.get("source_system") or ""), a, 1)
                                 for a in candidate["alert_ids"])
        require(db.execute("SELECT source_system,event_id,case_id FROM promoted_alerts ORDER BY source_system,event_id").fetchall()
                == expected_alerts, "approved alert mapping altered")
        notes = [("created", f"Severity: {severity}")]
        notes += [("evidence", r) for r in candidate["evidence_references"]]
        notes += [("note", f"Manual approval by {analyst}; original classification unverified; alerts: {', '.join(candidate['alert_ids'])}"),
                  ("note", "DFIR training review SHA-256: " + record["review_sha256"])]
        notes += [("note", k + ": " + record[k]) for k in ("rationale", "alternatives", "recommended_action")]
        history = db.execute("SELECT id,case_id,kind,detail,recorded_at FROM history ORDER BY id").fetchall()
        require([row[:4] for row in history] == [(i, 1, *note) for i, note in enumerate(notes, 1)],
                "approved history differs from evidence or analyst review")
        for row in history:
            utc(row[4])
        case = dict(zip(("id", "title", "severity", "status", "created_at"), cases[0]))
        export = {"case": case,
                  "history": [dict(zip(("kind", "detail", "recorded_at"), row[2:])) for row in history]}
        return export, [{k: case[k] for k in ("id", "title", "severity", "status")}]

def expected_receipt(target, record, candidate, snapshot, summary, *, completed):
    """Derive the only acceptable receipt after independently checking semantics."""
    target = folder(target)
    require({p.name for p in target.iterdir()} == set(FILES) | ({"receipt.json"} if completed else set()),
            "incomplete or unexpected approved-case artifacts")
    blobs = {name: read_file(target / name, LIMIT) for name in FILES}
    require(record["decision"] == "escalate_for_review", "review does not authorize a case")
    exported, rows = database_projection(blobs["cases.db"], candidate, record)
    require(canonical(decode(blobs["case.json"])) == canonical(exported), "approved case export altered")
    require(canonical(decode(blobs["review.json"])) == canonical(record), "approved review copy altered")
    require(canonical(decode(blobs["command-center.json"])) == canonical({**snapshot, "cases": rows}),
            "approved dashboard differs from verified evidence and case")
    payload = {
        "version": "2.0", "status": "complete", "mode": "synthetic_training_case",
        "capture_id": summary["capture_id"], "manifest_sha256": summary["manifest_sha256"],
        "report_sha256": summary["report_sha256"], "candidate_id": candidate["candidate_id"],
        "candidate_sha256": digest(candidate), "review_sha256": record["review_sha256"],
        "case_id": 1, "case_status": "open", "case_count": 1, "incident_confirmed": False,
        "artifacts": {name: {"length": len(data), "sha256": sha(data)} for name, data in blobs.items()},
    }
    return {**payload, "receipt_sha256": digest(payload)}

def verify_approval(out, record, candidate, snapshot, summary):
    target = out / "approved-case"
    expected = expected_receipt(target, record, candidate, snapshot, summary, completed=True)
    receipt = read_file(target / "receipt.json", 16384)
    require(receipt == json_bytes(expected), "approved receipt differs from verified artifacts")
    require(read_file(out / MARKER, 16384) == receipt, "approval completion marker differs from receipt")
    return expected
