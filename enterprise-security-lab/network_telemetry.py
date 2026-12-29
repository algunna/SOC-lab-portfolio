"""Offline Zeek-shaped connection/DNS analysis, bundled synthetic logs only."""
import argparse
from collections import Counter
import ipaddress
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MAX_BYTES = 100_000
MAX_ROWS = 1000


def load_rows(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("unbounded network fixture")
    rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    if len(rows) > MAX_ROWS or any(not isinstance(row, dict) for row in rows):
        raise ValueError("invalid network fixture")
    return rows


def endpoints(row):
    return tuple(str(ipaddress.ip_address(row[key])) for key in ("id.orig_h", "id.resp_h"))


def uid(row):
    value = row["uid"]
    if not isinstance(value, str) or not value or len(value) > 128:
        raise ValueError("invalid Zeek UID")
    return value


def summarize(connections, dns):
    """Join DNS records by UID plus endpoint agreement; multiple DNS per UID are normal."""
    indexed, services, responses = {}, Counter(), Counter()
    for row in connections:
        key = uid(row)
        if key in indexed:
            raise ValueError("ambiguous connection UID")
        indexed[key] = endpoints(row)
        proto, service = row["proto"], row.get("service", "-")
        if not isinstance(proto, str) or not isinstance(service, str):
            raise ValueError("invalid protocol/service")
        services[(proto, service)] += 1
    matched, unmatched, mismatched = 0, 0, 0
    for row in dns:
        key = uid(row)
        pair = endpoints(row)
        if key not in indexed:
            unmatched += 1
            continue
        if pair != indexed[key]:
            mismatched += 1
            continue
        rcode = row.get("rcode_name", "UNKNOWN")
        if not isinstance(rcode, str) or not rcode or len(rcode) > 32:
            raise ValueError("invalid DNS response code")
        matched += 1
        responses[rcode] += 1
    return {"evidence_type": "synthetic-training",
            "connections": len(connections), "dns_records": len(dns),
            "matched_dns": matched, "unmatched_dns": unmatched,
            "endpoint_mismatch_dns": mismatched,
            "services": [{"protocol": p, "service": s, "count": n}
                         for (p,s),n in sorted(services.items())],
            "matched_dns_response_codes": dict(sorted(responses.items())),
            "limitations": ["No capture, packet inspection, live network or threat verdict performed.",
                            "Missing joins and NXDOMAIN are review context, not proof of an attack."]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = summarize(load_rows((ROOT / "fixtures/zeek-conn.jsonl").read_bytes()),
                           load_rows((ROOT / "fixtures/zeek-dns.jsonl").read_bytes()))
        with args.out.open("x", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error("Network fixture rejected (" + type(exc).__name__ + ")")


if __name__ == "__main__":
    main()
