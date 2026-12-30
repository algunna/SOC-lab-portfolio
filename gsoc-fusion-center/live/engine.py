"""Finite, accelerated, synthetic GSOC replay; all state is local and ephemeral."""
import copy
import json
import secrets
import sys
import tempfile
import threading
import time
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from fusion import analyze, digest, load_events, normalized

SCENARIOS = {"mixed": ("Mixed shift", set(range(1, 13))),
             "identity": ("Identity desk", set(range(1, 7))),
             "facilities": ("Facilities desk", set(range(7, 13)))}
SPEEDS = (1, 2, 4)
STATUSES = ("investigating", "needs_evidence", "closed_benign", "escalated")
SEVERITIES = ("low", "medium", "high", "critical")
MAX_ACTIONS = 20

class Conflict(ValueError):
    pass

def scenario(name):
    if name not in SCENARIOS:
        raise ValueError("unknown scenario")
    days = SCENARIOS[name][1]
    events, _ = load_events(LAB / "fixtures/events.jsonl")
    labels = json.loads((LAB / "fixtures/labels.json").read_text(encoding="utf-8"))
    def included(record_id):
        return int(record_id.split("-")[1]) in days
    events = [e for e in events if included(e["id"])]
    labels = [r for r in labels if included(r["anchor"])]
    # Schedule on arrival time, deliberately distinct from source event time.
    # Delay existing grant/restore observations (do not create real logs).
    delayed = {"lab-02-grant", "lab-09-online"}
    ordered = []
    for day in sorted(days):
        rows = [e for e in events if int(e["id"].split("-")[1]) == day]
        normal = [e for e in rows if e["id"] not in delayed]
        late = [e for e in rows if e["id"] in delayed]
        ordered.extend(normal + late)
    return [(round((i + 1) * 0.8, 2), e) for i, e in enumerate(ordered)], labels

def key(f):
    return f"{f['rule']}:{f['anchor']}"

def printable(value, minimum, maximum):
    return (isinstance(value, str) and minimum <= len(value.strip()) <= len(value) <= maximum
            and all(ch.isprintable() for ch in value))

class Engine:
    def __init__(self, clock=time.monotonic):
        self.lock = threading.RLock()
        self.clock = clock
        self.run = None

    def start(self, name, speed, previous=None):
        if type(speed) is not int or speed not in SPEEDS or not isinstance(name, str):
            raise ValueError("invalid scenario or speed")
        schedule, labels = scenario(name)
        with self.lock:
            if self.run is not None:
                if self.run["status"] == "running" or previous != self.run["id"]:
                    raise Conflict("stop or finish current shift and confirm replacement")
            elif previous is not None:
                raise Conflict("shift no longer exists")
            self.run = {"id": secrets.token_hex(16), "scenario": name, "speed": speed,
                        "status": "running", "started": self.clock(), "finished": None,
                        "schedule": schedule, "labels": labels, "arrivals": [], "cases": {},
                        "report": None}

    def stop(self, run_id):
        with self.lock:
            r = self._require(run_id)
            if r["status"] != "running":
                raise Conflict("shift is not running")
            r["status"] = "stopped"
            r["finished"] = self.clock()

    def _require(self, run_id):
        if self.run is None or self.run["id"] != run_id:
            raise Conflict("stale shift")
        return self.run

    def _elapsed(self, r):
        return max(0, (r["finished"] if r["finished"] is not None else self.clock()) - r["started"])

    def _history(self, c, event, at, **details):
        c["history"].append({"event": event, "elapsed": round(at, 3), **details})

    def _reconcile(self, r, report, elapsed):
        cases = r["cases"]
        findings = {key(f): f for f in report["findings"]}
        suppressions = {key(s): s for s in report["suppressions"]}
        arrival = {a["record"]["id"]: a["elapsed"] for a in r["arrivals"]}
        for k, f in findings.items():
            c = cases.get(k)
            if c is None:
                c = {"key": k, "version": 1, "active": True, "finding": f,
                     "severity": f["severity"], "status": "open", "first_detected": round(elapsed, 3),
                     "detection_seconds": round(max(0, elapsed - arrival[f["anchor"]]), 3),
                     "first_review": None, "notes": [], "history": [], "actions": 0,
                     "evidence_revision": 1, "revision_actions": 0,
                     "withdrawal": None}
                cases[k] = c
                self._history(c, "lead_opened", elapsed, finding_id=f["id"])
            elif not c["active"] or c["finding"]["id"] != f["id"]:
                self._history(c, "evidence_revised", elapsed, prior_status=c["status"],
                              prior_finding=c["finding"], prior_severity=c["severity"])
                c.update(active=True, finding=f, severity=f["severity"], status="needs_evidence",
                         version=c["version"]+1, withdrawal=None,
                         evidence_revision=c["evidence_revision"]+1, revision_actions=0)
        for k, c in cases.items():
            if k not in findings:
                why = suppressions.get(k, {"reason": "current evidence no longer satisfies the rule"})
                if c["active"] or c["withdrawal"] != why:
                    self._history(c, "lead_withdrawn" if c["active"] else "withdrawal_revised", elapsed,
                                  prior_status=c["status"], prior_finding=c["finding"],
                                  prior_severity=c["severity"], prior_withdrawal=c["withdrawal"], reason=why)
                    c.update(active=False, status="needs_evidence", version=c["version"]+1,
                             severity=c["finding"]["severity"], withdrawal=why,
                             evidence_revision=c["evidence_revision"]+1, revision_actions=0)
        r["report"] = report

    def tick(self):
        with self.lock:
            r = self.run
            if r is None or r["status"] != "running":
                return
            try:
                while len(r["arrivals"]) < len(r["schedule"]):
                    offset, event = r["schedule"][len(r["arrivals"])]
                    elapsed = self._elapsed(r)
                    if elapsed * r["speed"] < offset:
                        break
                    r["arrivals"].append({"elapsed": round(elapsed, 3), "scheduled": offset, "record": event})
                    # Reuse the exact reviewed offline correlation engine. No external input.
                    with tempfile.TemporaryDirectory(prefix="gsoc-live-") as tmp:
                        p = Path(tmp) / "synthetic.jsonl"
                        p.write_text("".join(json.dumps(a["record"]) + "\n" for a in r["arrivals"]), encoding="utf-8")
                        report = analyze(p)
                    self._reconcile(r, report, self._elapsed(r))
                if len(r["arrivals"]) == len(r["schedule"]):
                    r["status"] = "complete"
                    r["finished"] = self.clock()
            except Exception:
                # Partial input must not be interpreted as a completed drill.
                r["status"] = "failed"
                r["finished"] = self.clock()
                raise

    def action(self, run_id, case_key, version, action, value, rationale):
        if type(version) is not int or not isinstance(case_key, str):
            raise ValueError("invalid revision")
        if not printable(rationale, 10, 500):
            raise ValueError("use 10–500 printable characters of synthetic rationale")
        if not isinstance(action, str) or not isinstance(value, str):
            raise ValueError("invalid action")
        with self.lock:
            self.tick()
            r = self._require(run_id)
            if r["status"] == "failed":
                raise Conflict("failed replay cannot be reviewed")
            c = r["cases"].get(case_key)
            if c is None or version != c["version"]:
                raise Conflict("stale or unknown finding; refresh before review")
            if c["revision_actions"] >= MAX_ACTIONS:
                raise Conflict("training action limit reached")
            if action == "note" and value == "":
                pass
            elif action == "severity" and value in SEVERITIES and c["status"] not in ("escalated", "closed_benign"):
                pass
            elif action == "status" and value in STATUSES:
                if value == "escalated" and (not c["active"] or c["status"] != "investigating"):
                    raise Conflict("active finding must be in investigation before escalation")
                if c["status"] in ("escalated", "closed_benign") and value != "investigating":
                    raise Conflict("reopen investigation before changing a completed disposition")
                if value == c["status"]:
                    raise Conflict("disposition unchanged")
            else:
                raise ValueError("unsupported action")
            at = self._elapsed(r) if r["status"] == "running" else max(0, self.clock() - r["started"])
            self._history(c, "analyst_" + action, at, value=value, rationale=rationale.strip(),
                          version=version, finding_id=c["finding"]["id"], active=c["active"])
            if action == "note":
                c["notes"].append({"elapsed": round(at, 3), "text": rationale.strip(), "finding_id": c["finding"]["id"]})
            else:
                c[action] = value
            if c["first_review"] is None:
                c["first_review"] = round(max(0, at - c["first_detected"]), 3)
            c["version"] += 1
            c["actions"] += 1
            c["revision_actions"] += 1

    def snapshot(self, *, include_export=False, expected_run_id=None):
        with self.lock:
            r = self.run
            if include_export and (r is None or expected_run_id != r["id"]):
                raise Conflict("stale or missing export shift; refresh before exporting")
            if r is None:
                return {"status": "idle", "scenarios": {k: v[0] for k, v in SCENARIOS.items()}}
            cases = list(r["cases"].values())
            view = {"id": r["id"], "scenario": r["scenario"], "speed": r["speed"],
                    "status": r["status"], "elapsed": round(self._elapsed(r), 2),
                    "total": len(r["schedule"]), "arrivals": r["arrivals"], "cases": cases,
                    "active_count": sum(c["active"] for c in cases),
                    "withdrawn_count": sum(not c["active"] for c in cases),
                    "escalated_count": sum(c["status"] == "escalated" for c in cases),
                    "score": None, "coverage_notes": r["report"]["coverage_notes"] if r["report"] else []}
            # Labels remain concealed until replay has completed (not stopped or failed).
            if r["status"] == "complete":
                truth = {key(l): l["positive"] for l in r["labels"]}
                def counts(pred):
                    result = dict(tp=0, fp=0, tn=0, fn=0)
                    for k, positive in truth.items():
                        match = k in pred
                        result["tp" if match and positive else "fp" if match else "fn" if positive else "tn"] += 1
                    return result
                view["score"] = {"evaluated": len(truth), "ever_emitted": counts(set(r["cases"])),
                                 "final_active": counts({c["key"] for c in cases if c["active"]}),
                                 "labels": r["labels"],
                                 "analyst_dispositions": [
                                     {"key": c["key"], "status": c["status"], "positive": truth.get(c["key"])}
                                     for c in cases]}
            if include_export:
                view["normalized_current_alerts"] = normalized(r["report"]) if r["report"] else []
                view["mode"] = "local_synthetic_training_not_official_cases"
                view["export_version"] = "1.1"
                view["fusion_report_sha256"] = digest(r["report"]) if r["report"] else None
            return copy.deepcopy(view)
