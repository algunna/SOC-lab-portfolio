"""Offline Windows threat hunting with normalized JSONL events."""
import argparse
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRIVILEGED_GROUPS = ("administrators", "domain admins", "enterprise admins", "schema admins")

_flags_spec = importlib.util.spec_from_file_location(
    'windows_host_flags', ROOT.parent / 'scripts/powershell_flags.py')
_flags = importlib.util.module_from_spec(_flags_spec)
_flags_spec.loader.exec_module(_flags)
_auth_spec = importlib.util.spec_from_file_location(
    'windows_auth_window', ROOT.parent / 'scripts/auth_window.py')
_auth = importlib.util.module_from_spec(_auth_spec)
_auth_spec.loader.exec_module(_auth)


def powershell_indicators(command_line):
    return _flags.indicators(command_line)

def parse_time(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else None

def hunt(events):
    findings = []
    failures = _auth.FailureWindow()
    # Sort on parsed UTC time so mixed offsets stay in order; unparseable times go last.
    latest = datetime.max.replace(tzinfo=timezone.utc)
    for e in sorted(events, key=lambda x: parse_time(x.get("timestamp")) or latest):
        try:
            eid = int(e.get("event_id"))
        except (TypeError, ValueError):
            continue
        host, user, ts = (str(e.get(k, "unknown")) for k in ("host", "user", "timestamp"))
        if eid == 4688:
            image = str(e.get("image", "")).replace("/", "\\").lower().split("\\")[-1]
            hits = powershell_indicators(e.get("command_line", ""))
            if image in ("powershell.exe", "pwsh.exe") and hits:
                findings.append(dict(rule="suspicious_powershell", severity="medium", host=host, user=user, timestamp=ts, evidence=hits, attack="T1059.001"))
        elif eid in (4728, 4732, 4756):
            group = str(e.get("group", "")).lower()
            if group in PRIVILEGED_GROUPS:
                findings.append(dict(rule="privileged_group_change", severity="high", host=host, user=user, timestamp=ts, evidence=[group], attack="T1098"))
        elif eid == 4698:
            findings.append(dict(rule="scheduled_task_created", severity="low", host=host, user=user, timestamp=ts, evidence=[str(e.get("task_name", "unnamed"))], attack="T1053.005"))
        elif eid in (4625, 4624):
            # Fail closed on missing correlation identity. Otherwise unrelated
            # unknown-user/host/source records can be merged into a false burst.
            raw_host, raw_user, raw_ip = (e.get(k) for k in ("host", "user", "source_ip"))
            if any(not isinstance(v, str) or not v.strip() or v.strip().lower() == "unknown"
                   for v in (raw_host, raw_user, raw_ip)):
                continue
            source_ip = raw_ip.strip()
            key = (raw_host.strip().lower(), raw_user.strip().lower(), source_ip)
            now = parse_time(ts)
            if now is None:
                continue
            result = failures.observe(key, now, eid == 4625, ts)
            # Keep the established Windows hunter's public rule/output contract.
            # The shared engine also exposes burst-only leads to other callers.
            if result and result[0] == "success":
                findings.append(dict(rule="success_after_failures", severity="high", host=host, user=user, source_ip=source_ip, timestamp=ts, evidence=[f"{len(result[1])} failures in 5 minutes"], attack="T1110"))
    return findings

def load(path):
    rows = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            value = json.loads(line)
            if not isinstance(value, dict):
                raise ValueError(f"line {n} must be an object")
            rows.append(value)
    return rows

def main():
    parser = argparse.ArgumentParser(description="Offline Windows JSONL event hunting")
    parser.add_argument("--input", type=Path, default=ROOT / "fixtures" / "sample_events.jsonl")
    parser.add_argument("--output", type=Path, default=ROOT / "reports" / "findings.json")
    args = parser.parse_args()
    findings = hunt(load(args.input))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({"count": len(findings), "findings": findings}, indent=2) + "\n", encoding="utf-8")
    print(f"Found {len(findings)} investigation leads")

if __name__ == "__main__":
    main()
