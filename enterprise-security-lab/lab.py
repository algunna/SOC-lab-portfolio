"""Five reproducible security labs over explicitly synthetic, offline evidence."""
import argparse
import importlib.util
import ipaddress
import json
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BLOCK_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
SEVERITIES = ("critical", "high", "medium", "low", "informational")
_spec = importlib.util.spec_from_file_location("enterprise_auth_window", ROOT.parent / "scripts/auth_window.py")
_auth = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_auth)

def require(condition, message):
    if not condition:
        raise ValueError(message)

def text(value):
    require(isinstance(value, str) and bool(value.strip()), "expected nonempty string")
    return value

def flag(value):
    require(type(value) is bool, "expected boolean evidence")
    return value

def port_set(values):
    require(isinstance(values, list), "expected port list")
    require(all(type(p) is int and 1 <= p <= 65535 for p in values), "invalid TCP port")
    return set(values)

def finding(control, status, evidence, recommendation):
    return dict(control=control, status=status, evidence=evidence, recommendation=recommendation)

def check(control, passed, evidence, recommendation):
    return finding(control, "pass" if passed else "review", evidence, recommendation)

def linux_posture(data):
    ssh = data["effective_sshd"]
    require(isinstance(ssh, dict), "expected effective sshd dictionary")
    # An sshd -T result is preferable to a raw config, which may contain overrides.
    return [
        check("root-ssh-disabled", text(ssh["PermitRootLogin"]).lower() == "no",
              ssh["PermitRootLogin"], "Disable direct root SSH login after validating an alternate administrator."),
        check("password-ssh-disabled", text(ssh["PasswordAuthentication"]).lower() == "no",
              ssh["PasswordAuthentication"], "Verify key-based access before disabling password authentication."),
        check("host-firewall-active", flag(data["firewall_active"]),
              data["firewall_active"], "Review required services and restrict inbound access."),
        check("automatic-security-updates", flag(data["automatic_security_updates"]),
              data["automatic_security_updates"], "Confirm the OS security update policy and maintenance windows."),
    ]

def network_inventory(data):
    def index(rows, key):
        require(isinstance(rows, list), "expected host list")
        out = {}
        for row in rows:
            address = str(ipaddress.ip_address(row["address"]))
            require(address not in out, "duplicate host address")
            out[address] = port_set(row[key])
        return out
    expected = index(data["expected_hosts"], "allowed_tcp")
    observed = index(data["observed_hosts"], "open_tcp")
    rows = []
    for address in sorted(expected.keys() | observed.keys(), key=lambda s: (ipaddress.ip_address(s).version, int(ipaddress.ip_address(s)))):
        if address not in expected:
            rows.append(finding("unexpected-host", "review", {"address": address, "open_tcp": sorted(observed[address])}, "Verify ownership and authorization."))
        elif address not in observed:
            rows.append(finding("host-not-observed", "unknown", {"address": address}, "Check inventory freshness and collection scope; absence is not proof of outage."))
        else:
            unexpected = sorted(observed[address] - expected[address])
            rows.append(check("observed-port-policy", not unexpected, {"address": address, "unexpected_tcp": unexpected}, "Confirm business need; restrict unapproved exposed services."))
    return rows

def auth_detection(events):
    require(isinstance(events, list), "expected event list")
    parsed = []
    seen = set()
    for e in events:
        ident = text(e["id"])
        require(ident not in seen, "duplicate event id")
        seen.add(ident)
        when = datetime.fromisoformat(text(e["timestamp"]).replace("Z", "+00:00"))
        require(when.utcoffset() is not None, "timezone required")
        require(type(e["event_id"]) is int, "expected integer event_id")
        host, account = (text(e[k]).strip().lower() for k in ("host", "account"))
        require(host != "unknown" and account != "unknown", "unknown authentication identity")
        key = (host, account, str(ipaddress.ip_address(e["source"])))
        parsed.append((when, ident, e["event_id"], key))
    windows = _auth.FailureWindow()
    result = []
    # Preserve supplied fixture order for identical timestamps, as the Windows
    # hunter does. Real collectors need an independently established order.
    for when, ident, event_id, key in sorted(parsed, key=lambda item: item[0]):
        if event_id not in (4624, 4625):
            continue
        match = windows.observe(key, when, event_id == 4625, ident)
        if match:
            kind, evidence = match
            rule = "failed-auth-burst" if kind == "burst" else "success-after-failed-auth-burst"
            result.append({"rule": rule, "status": "review", "attack_hypothesis": "T1110",
                           "host": key[0], "account": key[1], "source": key[2],
                           "event_ids": evidence + ([ident] if kind == "success" else [])})
    return result

def aws_posture(data):
    block = data["s3_account_public_access_block"]
    flags = {key:flag(block[key]) for key in BLOCK_FLAGS}
    rows = [
        check("root-mfa", flag(data["root_mfa"]), data["root_mfa"], "Review root account protection; avoid routine root usage."),
        check("cloudtrail-logging", flag(data["cloudtrail_logging"]), data["cloudtrail_logging"], "Verify logging scope, delivery, retention and integrity."),
        check("s3-account-public-access-block", all(flags.values()), flags, "Review all four account-level public-access-block controls."),
    ]
    names = set()
    require(isinstance(data["buckets"], list), "expected bucket list")
    for bucket in data["buckets"]:
        name = text(bucket["name"])
        require(name not in names, "duplicate bucket name")
        names.add(name)
        rows.append(check("s3-default-encryption-configured", flag(bucket["encryption_configured"]),
                          {"bucket":name,"configured":bucket["encryption_configured"]},
                          "Verify encryption requirements including existing objects and key policy."))
    return rows

def assessment_report(data):
    asset = text(data["asset"])
    require(isinstance(data["observations"], list), "expected observation list")
    counts = dict.fromkeys(SEVERITIES, 0)
    rows, seen = [], set()
    for obs in data["observations"]:
        row = {key:text(obs[key]) for key in ("id","title","severity","evidence","impact","remediation","verification","status")}
        require(row["id"] not in seen, "duplicate observation id")
        seen.add(row["id"])
        require(row["severity"] in SEVERITIES, "invalid severity")
        require(row["status"] in ("observed","not-retested","retested"), "invalid retest status")
        counts[row["severity"]] += 1
        rows.append(row)
    rows.sort(key=lambda row: (SEVERITIES.index(row["severity"]), row["id"]))
    return {"asset":asset,"scope":"synthetic authorized-assessment exercise; no exploitation performed",
            "severity_counts":counts,"observations":rows}

def assessment_markdown(report):
    """Create a reviewable report from synthetic observations; no exploit or CVSS claims."""
    def safe(value):
        # Keep fixture values on one line and escape Markdown control characters.
        value = " ".join(value.split())
        for ch in ("\\", "\x60", "*", "_", "{", "}", "[", "]", "<", ">", "#", "|"):
            value = value.replace(ch, "\\" + ch)
        return value
    lines = ["# Simulated security assessment report", "",
             "**Evidence:** synthetic training observations; no live assessment conducted.", "",
             "## Executive summary", "",
             f"Asset: {safe(report['asset'])}. Observations: {len(report['observations'])}.",
             "The listed items are review leads; severity is provided by the training fixture and not a validated CVSS score.", "",
             "## Scope and methods", "", safe(report["scope"]),
             "Method: review of provided evidence records only. No attack, scan, or remediation was performed.", "",
             "## Severity summary", "", "| Severity | Count |", "| --- | ---: |"]
    for key,count in report["severity_counts"].items():
        lines.append(f"| {key.capitalize()} | {count} |")
    lines += ["", "## Findings", ""]
    for row in report["observations"]:
        lines += [f"### {safe(row['id'])}: {safe(row['title'])}", "",
                  f"**Severity:** {safe(row['severity'])}", f"**Status:** {safe(row['status'])}", "",
                  f"**Evidence:** {safe(row['evidence'])}", "",
                  f"**Impact:** {safe(row['impact'])}", "",
                  f"**Remediation:** {safe(row['remediation'])}", "",
                  f"**Retest plan:** {safe(row['verification'])}", ""]
    lines += ["## Limitations and follow-up", "",
              "No conclusions about exploitability or absence of vulnerabilities. Obtain written scope, authorized test results and independent retests before publishing a real assessment.", ""]
    return "\n".join(lines)

def run(data):
    require(isinstance(data, dict) and data.get("synthetic") is True, "only explicitly synthetic scenarios accepted")
    return {"scenario_id":text(data["scenario_id"]),"evidence_type":"synthetic-training",
            "linux":linux_posture(data["linux"]),"network":network_inventory(data["network"]),
            "detection":auth_detection(data["windows_events"]),"assessment":assessment_report(data["assessment"]),
            "aws":aws_posture(data["aws"]),
            "limitations":["No live scan, deployment, account API, SIEM, or remediation performed.",
                           "Review findings are hypotheses or control gaps, not confirmed compromises."]}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",type=Path,default=ROOT/"fixtures"/"scenario.json")
    p.add_argument("--output",type=Path,help="new path; existing files never overwritten")
    p.add_argument("--format",choices=("json","assessment-md"),default="json")
    args = p.parse_args()
    try:
        with args.input.open(encoding="utf-8") as f:
            data = json.load(f)
        result = run(data)
        report = assessment_markdown(result["assessment"]) if args.format == "assessment-md" else json.dumps(result,indent=2)+"\n"
        if args.output:
            with args.output.open("x",encoding="utf-8") as f:
                f.write(report)
        else:
            print(report,end="")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        p.exit(2, f"Lab error: {exc}\n")

if __name__ == "__main__":
    main()
