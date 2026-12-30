"""Run the offline fusion lab or record an explicit analyst training disposition."""
import argparse
import importlib.util
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from dashboard import render
from fusion import InputError, analyze, digest, normalized

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = Path(__file__).resolve().parent / "fixtures/events.jsonl"
DECISIONS = ("escalate_for_review", "close_benign", "needs_more_evidence")
# Use the same read-only verifier and adapter as the existing SOC workflow.
spec = importlib.util.spec_from_file_location("gsoc_soc_adapter", ROOT / "soc-command-center/src/adapter.py")
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


def write(path, content):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(content)


def write_json(path, payload):
    write(path, json.dumps(payload, indent=2, ensure_ascii=True) + "\n")


def replay(path, out):
    report = analyze(path)
    alerts = normalized(report)
    out = Path(out)
    if out.is_symlink():
        raise ValueError("output directory must not be a symlink")
    out = out.resolve()
    out.mkdir(mode=0o700, exist_ok=False)
    write_json(out / "fusion-report.json", report)
    write(out / "alerts.jsonl", "".join(json.dumps(a, ensure_ascii=True) + "\n" for a in alerts))
    subprocess.run([sys.executable, str(ROOT / "soc-event-ingestion/src/batch_health.py"),
                    str(out / "alerts.jsonl"), "--out-dir", str(out / "sealed-soc")], check=True)
    subprocess.run([sys.executable, str(ROOT / "soc-command-center/src/adapter.py"),
                    "--batch-dir", str(out / "sealed-soc"), "--out", str(out / "command-center.json")], check=True)
    snapshot = json.loads((out / "command-center.json").read_text(encoding="utf-8"))
    if (snapshot["alerts"] != alerts or snapshot["cases"] != [] or
            any(c["classification"] != "unverified" for c in snapshot["candidates"]) or
            sorted(aid for c in snapshot["candidates"] for aid in c["alert_ids"]) != sorted(a["event_id"] for a in alerts)):
        raise ValueError("unexpected SOC bridge output")
    write(out / "dashboard.html", render(report, snapshot))
    summary = {"status": "complete", "mode": report["mode"], "records": report["record_count"],
               "duplicates": report["duplicate_count"], "findings": len(alerts),
               "suppressed": len(report["suppressions"]), "coverage_notes": len(report["coverage_notes"]), "soc_candidates": len(snapshot["candidates"]),
               "official_cases": len(snapshot["cases"]), "report_sha256": digest(report)}
    write_json(out / "summary.json", summary)
    return summary


def verified_replay(path, replay_dir, expected_report_sha256):
    """Recompute the source and verify the exact selected completed replay.

    Local checksums are not signatures. This checks consistency and accidental
    changes in a trusted workspace, not a malicious host that can rewrite all files.
    """
    replay_dir = Path(replay_dir)
    if replay_dir.is_symlink() or not replay_dir.is_dir():
        raise ValueError("replay directory unavailable")
    report = analyze(path)
    if digest(report) != expected_report_sha256:
        raise ValueError("source differs from selected report digest")
    integrity = adapter.integrity
    def read_artifact(name, size):
        return integrity.read_json(integrity.read_regular(replay_dir / name, size))
    if digest(read_artifact("fusion-report.json", 32_000_000)) != expected_report_sha256:
        raise ValueError("fusion report differs from source")
    alerts = normalized(report)
    expected_alert_bytes = "".join(json.dumps(a, ensure_ascii=True) + "\n" for a in alerts).encode()
    if integrity.read_regular(replay_dir / "alerts.jsonl", 32_000_000) != expected_alert_bytes:
        raise ValueError("projected alerts differ from source")
    ingestion, correlation = integrity.verified_reports(replay_dir / "sealed-soc")
    snapshot = adapter.build(ingestion, correlation)
    if (snapshot["alerts"] != alerts or
            sorted(aid for c in snapshot["candidates"] for aid in c["alert_ids"]) != sorted(a["event_id"] for a in alerts) or
            digest(snapshot) != digest(read_artifact("command-center.json", 32_000_000))):
        raise ValueError("SOC snapshot differs from verified projection")
    if integrity.read_regular(replay_dir / "dashboard.html", 32_000_000) != render(report, snapshot).encode("utf-8"):
        raise ValueError("dashboard differs from verified replay")
    expected_summary = {"status": "complete", "mode": report["mode"], "records": report["record_count"],
                        "duplicates": report["duplicate_count"], "findings": len(alerts),
                        "suppressed": len(report["suppressions"]), "coverage_notes": len(report["coverage_notes"]),
                        "soc_candidates": len(snapshot["candidates"]), "official_cases": 0,
                        "report_sha256": expected_report_sha256}
    if digest(read_artifact("summary.json", 4096)) != digest(expected_summary):
        raise ValueError("replay completion summary differs")
    return report, snapshot


def record_review(path, finding_id, out, *, replay_dir, expected_report_sha256, read=input, display=print):
    report, snapshot = verified_replay(path, replay_dir, expected_report_sha256)
    f = next((f for f in report["findings"] if f["id"] == finding_id), None)
    if f is None:
        raise ValueError("unknown finding")
    candidate = next(c for c in snapshot["candidates"] if finding_id in c["alert_ids"])
    out = Path(out)
    if out.resolve().is_relative_to((Path(replay_dir) / "sealed-soc").resolve()):
        raise ValueError("review must not be written into sealed batch")
    if out.exists() or out.is_symlink():
        raise ValueError("review output already exists")
    display(json.dumps(f, indent=2))
    display(f"Selected report: {expected_report_sha256} · SOC candidate: {candidate['candidate_id']}")
    display("Training review only; this writes a new local record, not a Command Center case.")
    decision = read("Disposition (" + ", ".join(DECISIONS) + "): ").strip()
    if decision not in DECISIONS:
        raise ValueError("invalid disposition")
    reason = read("Reason using synthetic facts only (10–500 printable ASCII characters): ").strip()
    if not 10 <= len(reason) <= 500 or any(not 32 <= ord(c) <= 126 for c in reason):
        raise ValueError("invalid rationale")
    binding = digest({"report": digest(report), "finding": f["id"], "candidate": candidate["candidate_id"], "candidate_sha256": digest(candidate),
                      "decision": decision, "reason": reason})
    display(f"Review commitment: {binding}")
    if read("Type REVIEW " + binding + " to record: ") != "REVIEW " + binding:
        raise ValueError("review not confirmed")
    # Detect changes while the operator is deciding; do not publish a stale disposition.
    fresh_report, fresh_snapshot = verified_replay(path, replay_dir, expected_report_sha256)
    if fresh_report != report or fresh_snapshot != snapshot:
        raise ValueError("replay changed during review")
    payload = {"version": "1.1", "mode": "synthetic_training_review", "finding_id": f["id"], "candidate_id": candidate["candidate_id"],
               "candidate_sha256": digest(candidate), "snapshot_sha256": digest(snapshot),
               "input_sha256": report["input_digest"], "report_sha256": digest(report),
               "review_commitment": binding, "decision": decision, "rationale": reason,
               "recorded_at": datetime.now(timezone.utc).isoformat(),
               "actor_authentication": "none_local_operator", "official_case_created": False}
    write_json(Path(out), payload)
    return payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("replay")
    p.add_argument("--input", type=Path, default=FIXTURE)
    p.add_argument("--out-dir", type=Path, required=True)
    p = commands.add_parser("review")
    p.add_argument("--input", type=Path, default=FIXTURE)
    p.add_argument("--finding", required=True)
    p.add_argument("--replay-dir", type=Path, required=True)
    p.add_argument("--report-sha256", required=True)
    p.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "replay":
            print(json.dumps(replay(args.input, args.out_dir), indent=2))
        else:
            record_review(args.input, args.finding, args.out, replay_dir=args.replay_dir,
                          expected_report_sha256=args.report_sha256)
            print("Local training disposition recorded; no official case created.")
    except (OSError, InputError, ValueError, subprocess.CalledProcessError, EOFError) as exc:
        parser.exit(2, f"Stopped ({type(exc).__name__}); do not reuse incomplete output.\n")

if __name__ == "__main__":
    main()
