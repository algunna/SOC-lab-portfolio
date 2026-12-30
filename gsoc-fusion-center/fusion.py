"""Bounded, offline cyber-physical training correlation. No live connectors."""
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

MAX_BYTES = 256 * 1024
MAX_ROWS = 512
MAX_LINE = 1024
ZONES = ("alpha", "bravo", "charlie")
INVENTORY = {f"{prefix}-{zone}": (source, zone) for zone in ZONES
             for prefix, source in [("reader", "access"), ("camera", "video"), ("station", "auth")]}
SUBJECTS = {"person-a", "person-b", "person-c"}
KINDS = {"access": {"badge_denied", "badge_granted", "door_alarm"},
         "video": {"motion_observed", "camera_offline", "camera_online"},
         "auth": {"local_success", "remote_success"}}
RULES = {
    "FUS-01": ("Badge denials and local authentication", "high",
               "Identity and zone match; three distinguishable denial observations precede a local sign-in without a later observed badge grant.",
               "Reader malfunction, shared credential, inventory error, or missing grant telemetry.",
               "Verify badge assignment, access logs, endpoint session and approved activity; consult cyber and physical teams."),
    "FUS-02": ("Door alarm and camera observation", "medium",
               "Door alarm and a synthetic motion observation share a zone and a two-minute window; there is no identity link.",
               "Authorized maintenance, incidental movement, or sensor fault.",
               "Request authorized footage review and confirm door sensor status; do not identify a person from motion metadata."),
    "FUS-03": ("Door alarm with recent camera outage", "high",
               "Latest unambiguous prior camera health observation is offline within five minutes of a door alarm.",
               "Network outage, scheduled servicing, clock skew, or incomplete restoration logs.",
               "Confirm maintenance and current camera status; request an authorized physical check and preserve relevant logs."),
}

class InputError(ValueError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError("duplicate JSON key")
        result[key] = value
    return result


def instant(event):
    return datetime.strptime(event["ts"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def validate(event):
    if not isinstance(event, dict) or any(type(v) is not str for v in event.values()):
        raise InputError("record fields must be strings")
    if set(event) not in ({"id", "ts", "source", "kind", "asset"},
                          {"id", "ts", "source", "kind", "asset", "subject"}):
        raise InputError("unknown or missing field")
    if not re.fullmatch(r"lab-[a-z0-9-]{1,48}", event["id"]):
        raise InputError("invalid synthetic record ID")
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", event["ts"]):
        raise InputError("timestamp must be UTC whole seconds")
    try:
        instant(event)
    except ValueError as exc:
        raise InputError("invalid timestamp") from exc
    source, kind = event["source"], event["kind"]
    if kind not in KINDS.get(source, set()) or INVENTORY.get(event["asset"], (None,))[0] != source:
        raise InputError("unknown asset, source or event kind")
    requires_subject = source == "auth" or kind in {"badge_denied", "badge_granted"}
    if (requires_subject and event.get("subject") not in SUBJECTS) or (not requires_subject and "subject" in event):
        raise InputError("invalid subject for event kind")
    return event


def load_events(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise InputError("input must be a regular non-symlink file")
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise InputError("input too large")
    lines = data.splitlines()
    if not 1 <= len(lines) <= MAX_ROWS:
        raise InputError("input row count out of bounds")
    seen = {}
    duplicates = 0
    for line_no, line in enumerate(lines, 1):
        try:
            if not 1 <= len(line) <= MAX_LINE:
                raise InputError("line length out of bounds")
            event = validate(json.loads(line.decode("utf-8"), object_pairs_hook=unique_pairs))
            old = seen.get(event["id"])
            if old is not None:
                if old != event:
                    raise InputError("conflicting record ID")
                duplicates += 1
            else:
                seen[event["id"]] = event
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise InputError(f"invalid input row {line_no}") from exc
    return sorted(seen.values(), key=lambda event: (instant(event), event["id"])), duplicates


def zone(event):
    return INVENTORY[event["asset"]][1]


def analyze(path, *, tune=True):
    events, duplicates = load_events(path)
    times = {e["id"]: instant(e) for e in events}
    findings, suppressions, coverage = [], [], []
    def elapsed(anchor, e):
        return (times[anchor["id"]] - times[e["id"]]).total_seconds()
    def note(rule, anchor, reason, records=()):
        coverage.append({"rule": rule, "anchor": anchor["id"], "reason": reason,
                         "evidence_ids": [anchor["id"], *(e["id"] for e in records)]})
    def add(rule, anchor, matched, subject=None, baseline=False):
        title, severity, explanation, alternatives, next_step = RULES[rule]
        if baseline:
            explanation = "Identity and zone match; three distinguishable denial observations precede a local sign-in. Baseline does not check for later grants."
        evidence = sorted([anchor, *matched], key=lambda e: (times[e["id"]], e["id"]))
        # Full record content, rule and anchor are bound to the finding identity.
        ident = "fusion-" + digest([rule, anchor["id"], evidence])[:32]
        findings.append({"id": ident, "rule": rule, "anchor": anchor["id"], "zone": zone(anchor),
                         "subject": subject, "severity": severity, "title": title,
                         "classification": "unverified", "explanation": explanation,
                         "alternatives": alternatives, "suggested_next_step": next_step,
                         "evidence": [{"record": e, "sha256": digest(e)} for e in evidence]})
    for anchor in events:
        peers = [e for e in events if zone(e) == zone(anchor) and e["id"] != anchor["id"]]
        if anchor["kind"] == "local_success":
            same = [e for e in peers if e.get("subject") == anchor["subject"] and 0 < elapsed(anchor, e) <= 300]
            raw_denials = [e for e in same if e["kind"] == "badge_denied"]
            # Whole-second data supplies no sequence ID beyond a record ID. Different IDs
            # cannot establish distinct actions when the observable fields are identical.
            distinct = {}
            for e in raw_denials:
                key = (e["asset"], e["subject"], e["ts"])
                distinct.setdefault(key, e)
            denials = list(distinct.values())
            if len(raw_denials) > len(denials):
                note("FUS-01", anchor, "Indistinguishable denial observations: event multiplicity unknown; counted once per reader/subject/second.",
                     raw_denials)
            if 0 < len(denials) < 3:
                note("FUS-01", anchor, "Below the three-observation threshold; missing telemetry or benign retries cannot be distinguished.",
                     denials)
            if len(denials) >= 3:
                later_grants = [e for e in same if e["kind"] == "badge_granted" and
                                times[e["id"]] > max(times[d["id"]] for d in denials)]
                if tune and later_grants:
                    suppressions.append({"rule": "FUS-01", "anchor": anchor["id"], "reason": "observed later grant",
                                         "evidence_ids": [anchor["id"], *(e["id"] for e in denials + later_grants)]})
                else:
                    add("FUS-01", anchor, denials[-3:], anchor["subject"], baseline=not tune)
        elif anchor["kind"] == "door_alarm":
            motion = [e for e in peers if e["kind"] == "motion_observed" and abs(elapsed(anchor, e)) <= 120]
            if motion:
                add("FUS-02", anchor, [min(motion, key=lambda e: (abs(elapsed(anchor,e)), e["id"]))])
            health = [e for e in peers if e["kind"] in {"camera_offline", "camera_online"} and 0 <= elapsed(anchor, e) <= 300]
            if not health:
                note("FUS-03", anchor, "No camera health observation within the prior five minutes; visibility unknown.")
            else:
                latest = max(times[e["id"]] for e in health)
                states = [e for e in health if times[e["id"]] == latest]
                if latest == times[anchor["id"]]:
                    note("FUS-03", anchor, "Camera health and door alarm have tied timestamps; ordering unknown.", states)
                elif len({e["kind"] for e in states}) > 1:
                    note("FUS-03", anchor, "Conflicting latest camera health observations; visibility unknown.", states)
                elif states[0]["kind"] == "camera_offline":
                    add("FUS-03", anchor, [states[0]])
    return {"version": "1.1", "mode": "synthetic_offline", "tuned": tune, "input_digest": digest(events),
            "record_count": len(events), "duplicate_count": duplicates, "findings": findings,
            "records": [{"record": e, "sha256": digest(e)} for e in events],
            "suppressions": suppressions, "coverage_notes": coverage}


def normalized(report):
    alerts = []
    for f in report["findings"]:
        anchor = next(item["record"] for item in f["evidence"] if item["record"]["id"] == f["anchor"])
        a = {"schema_version": "1.0", "event_id": f["id"], "occurred_at": anchor["ts"],
             "source": {"system": "other", "record_id": f["id"]}, "rule_id": f["rule"],
             "severity": f["severity"], "title": f"Synthetic fusion lead: {f['title']}", "asset": f"lab-zone-{f['zone']}",
             "evidence": [{"reference": f"gsoc:{e['record']['id']}:{e['sha256']}",
                           "description": f"Synthetic {e['record']['source']} record: {e['record']['kind']}"}
                          for e in f["evidence"]]}
        if f["subject"] is not None:
            a["actor"] = f["subject"]
        alerts.append(a)
    return alerts
