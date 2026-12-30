"""Run the offline fusion lab or record an explicit analyst training disposition."""
import argparse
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


def write(path, content):
    with path.open("x", encoding="utf-8") as stream:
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
               "suppressed": len(report["suppressions"]), "soc_candidates": len(snapshot["candidates"]),
               "official_cases": len(snapshot["cases"]), "report_sha256": digest(report)}
    write_json(out / "summary.json", summary)
    return summary


def record_review(path, finding_id, out, *, read=input, display=print):
    report = analyze(path)
    f = next((f for f in report["findings"] if f["id"] == finding_id), None)
    if f is None:
        raise ValueError("unknown finding")
    # Recompute from the source fixture rather than trusting an edited report.
    if Path(out).exists() or Path(out).is_symlink():
        raise ValueError("review output already exists")
    display(json.dumps(f, indent=2))
    display("Training review only; this writes a new local record, not a Command Center case.")
    decision = read("Disposition (" + ", ".join(DECISIONS) + "): ").strip()
    if decision not in DECISIONS:
        raise ValueError("invalid disposition")
    reason = read("Reason using synthetic facts only (10–500 printable ASCII characters): ").strip()
    if not 10 <= len(reason) <= 500 or any(not 32 <= ord(c) <= 126 for c in reason):
        raise ValueError("invalid rationale")
    binding = digest({"report": digest(report), "finding": f["id"], "decision": decision, "reason": reason})
    display(f"Review commitment: {binding}")
    if read("Type REVIEW " + binding + " to record: ") != "REVIEW " + binding:
        raise ValueError("review not confirmed")
    payload = {"version": "1.0", "mode": "synthetic_training_review", "finding_id": f["id"],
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
    p.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "replay":
            print(json.dumps(replay(args.input, args.out_dir), indent=2))
        else:
            record_review(args.input, args.finding, args.out)
            print("Local training disposition recorded; no official case created.")
    except (OSError, InputError, ValueError, subprocess.CalledProcessError, EOFError) as exc:
        parser.exit(2, f"Stopped ({type(exc).__name__}); do not reuse incomplete output.\n")

if __name__ == "__main__":
    main()
