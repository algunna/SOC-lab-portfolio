"""Compare a baseline to one tuning choice using hand-authored scenario labels."""
import json
from pathlib import Path
from fusion import analyze, load_events

ROOT = Path(__file__).resolve().parent

def evaluate(path=ROOT / "fixtures/events.jsonl", labels=ROOT / "fixtures/labels.json"):
    rows = json.loads(labels.read_text(encoding="utf-8"))
    events, _ = load_events(path)
    expected = {(rule, e["id"]) for e in events
                for rule in (("FUS-01",) if e["source"] == "auth" else
                             ("FUS-02", "FUS-03") if e["kind"] == "door_alarm" else ())}
    truth = {}
    for row in rows:
        key = (row["rule"], row["anchor"])
        if key in truth or type(row["positive"]) is not bool:
            raise ValueError("invalid or duplicate label")
        truth[key] = row["positive"]
    if set(truth) != expected:
        raise ValueError("labels must cover all evaluated anchors exactly")
    results = {}
    for name, tune in (("baseline", False), ("tuned", True)):
        report = analyze(path, tune=tune)
        predicted = {(f["rule"], f["anchor"]) for f in report["findings"]}
        if not predicted <= expected:
            raise ValueError("unexpected prediction")
        counts = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
        errors = []
        for key, positive in sorted(truth.items()):
            match = key in predicted
            outcome = "tp" if match and positive else "fp" if match else "fn" if positive else "tn"
            counts[outcome] += 1
            if outcome in {"fp", "fn"}:
                errors.append({"rule": key[0], "anchor": key[1], "outcome": outcome})
        results[name] = {**counts, "errors": errors, "suppressed": len(report["suppressions"])}
    return {"mode": "small_hand_authored_fixture_not_independent", "evaluated": len(truth), **results}

if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
