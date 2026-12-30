"""Convert a completed, fixed synthetic simulator export to the existing sealed SOC lab.

No network, case promotion, reviewer authorization, live SIEM, or external logs.
The declared alerts and analyst notes are never trusted as source telemetry.
"""
import argparse
import hashlib
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

from engine import SCENARIOS, SPEEDS, scenario
from fusion import analyze, digest, normalized, unique_pairs
from run import replay

MAX_EXPORT_BYTES = 4 * 1024 * 1024


def read_export(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("export must be a regular file")
    with path.open("rb") as stream:
        data = stream.read(MAX_EXPORT_BYTES + 1)
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode) or len(data) > MAX_EXPORT_BYTES:
            raise ValueError("export exceeds bounds")
    def reject_constant(_):
        raise ValueError("nonfinite JSON")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_pairs,
                      parse_constant=reject_constant), hashlib.sha256(data).hexdigest()


def handoff(path, out_dir):
    export, export_hash = read_export(path)
    if (not isinstance(export, dict) or export.get("export_version") != "1.1"
            or export.get("mode") != "local_synthetic_training_not_official_cases"
            or export.get("status") != "complete" or not isinstance(export.get("scenario"), str)
            or export["scenario"] not in SCENARIOS or type(export.get("speed")) is not int
            or export["speed"] not in SPEEDS):
        raise ValueError("only complete v1.1 synthetic replays are accepted")
    schedule, _ = scenario(export["scenario"])
    arrivals = export.get("arrivals")
    if (not isinstance(arrivals, list) or len(arrivals) != len(schedule)
            or type(export.get("total")) is not int or export["total"] != len(schedule)):
        raise ValueError("incomplete or unexpected scenario record count")
    expected = [event for _, event in schedule]
    for item, (offset, event) in zip(arrivals, schedule):
        if (not isinstance(item, dict) or digest(item.get("record")) != digest(event)
                or type(item.get("scheduled")) not in (float, int)
                or item["scheduled"] != offset):
            raise ValueError("unexpected synthetic arrival")
    # Rebuild exact records from the immutable fixture, not analyst-supplied notes,
    # case state, timing claims, score, or projected alerts.
    with tempfile.TemporaryDirectory(prefix="gsoc-handoff-") as tmp:
        source = Path(tmp) / "scenario.jsonl"
        source.write_text("".join(json.dumps(event) + "\n" for event in expected), encoding="utf-8")
        report = analyze(source)
        if (export.get("fusion_report_sha256") != digest(report)
                or digest(export.get("normalized_current_alerts")) != digest(normalized(report))):
            raise ValueError("export's report or alerts do not match the recomputed scenario")
        summary = replay(source, out_dir)
    return {"mode": "completed_synthetic_export_to_offline_soc", "source_export_sha256": export_hash,
            "scenario": export["scenario"], "summary": summary,
            "analyst_notes_imported": False, "automatic_cases": 0, "live_siem": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(handoff(args.export, args.out_dir), indent=2))
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        parser.exit(2, f"Handoff stopped ({type(exc).__name__}); do not reuse incomplete output.\n")


if __name__ == "__main__":
    main()
