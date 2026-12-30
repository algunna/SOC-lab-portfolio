"""Project bundled synthetic exercise findings to the existing SOC Event Contract.

The output is an offline training projection, never an authenticated source feed.
No live inputs, provider calls, or automatic case promotion.
"""
import argparse
import hashlib
import importlib.util
import json
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lab = load("enterprise_lab", ROOT / "lab.py")
contract = load("enterprise_contract", ROOT.parent / "soc-event-contract/src/validate.py")
POSTURE = {
    "linux": "Linux posture review",
    "network": "Network inventory review",
    "aws": "AWS posture review",
    "assessment": "Assessment observation review",
}
AUTH = {
    "failed-auth-burst": ("low", "Synthetic authentication failure burst"),
    "success-after-failed-auth-burst": ("medium", "Synthetic success following authentication failures"),
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def bridge(data):
    if data.get("synthetic") is not True:
        raise ValueError("synthetic fixture required")
    results = lab.run(data)
    snapshot = digest(data)
    stamp = data["posture_snapshot_at"]
    if datetime.fromisoformat(stamp.replace("Z", "+00:00")).utcoffset() is None:
        raise ValueError("snapshot time must include timezone")
    event_times = {row["id"]: row["timestamp"] for row in data["windows_events"]}
    alerts = []

    def emit(track, control, ordinal, source, title, severity, when, **extra):
        basis = digest([data["scenario_id"], track, control, ordinal])
        alert = {"schema_version":"1.0", "event_id":"enterprise-lab-" + basis[:24],
                 "occurred_at":when, "source":{"system":source, "record_id":"fixture-" + basis[:32]},
                 "rule_id":"lab.enterprise." + track + "." + control,
                 "severity":severity, "title":title,
                 "evidence":[{"reference":"synthetic-enterprise:" + basis[:32] + "-" + snapshot[:32],
                              "description":"Bundled training scenario; no live or independently verified evidence."}],
                 **extra}
        if contract.validate(alert):
            raise ValueError("invalid generated alert")
        alerts.append(alert)

    # Do not treat a control gap, unknown or fixture-supplied severity as an incident verdict.
    for track,title in POSTURE.items():
        rows = results[track]["observations"] if track == "assessment" else results[track]
        for index,row in enumerate(rows):
            if track != "assessment" and row["status"] == "pass":
                continue
            # AWS posture is not a CloudTrail event: preserve the source distinction.
            emit(track, "observation", index, "other", title, "informational", stamp)
    for index,row in enumerate(results["detection"]):
        severity,title = AUTH[row["rule"]]
        emit("windows", row["rule"], index, "windows", title, severity,
             event_times[row["event_ids"][-1]], actor=row["account"], asset=row["host"],
             attack_techniques=["T1110"])
    if len(alerts) > 200:
        raise ValueError("too many training alerts")
    return alerts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        raw = (ROOT / "fixtures/scenario.json").read_bytes()
        if len(raw) > 100_000:
            raise ValueError("unbounded fixture")
        alerts = bridge(json.loads(raw))
        with args.out.open("x", encoding="utf-8") as out:
            for alert in alerts:
                out.write(json.dumps(alert, separators=(",", ":")) + "\n")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error("Training projection refused (" + type(exc).__name__ + ")")


if __name__ == "__main__":
    main()
