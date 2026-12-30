"""Verify advisory scan coverage exactly matches the lock; fail on omissions/records."""
import json
from pathlib import Path
import sys
from check_lock import normalize,read_lock

def check(report_path,lock_path):
    lock=read_lock(lock_path)
    report=json.loads(report_path.read_text(encoding="utf-8"))
    rows=report["dependencies"]
    actual={}
    findings=0
    for row in rows:
        name=normalize(row["name"])
        if name in actual or row.get("skip_reason") or type(row.get("vulns")) is not list:
            raise ValueError("duplicate, skipped, or malformed advisory row")
        actual[name]=row["version"]
        findings+=len(row["vulns"])
    if actual!=lock:
        raise ValueError("advisory coverage does not match complete lock")
    if findings:
        raise ValueError(f"{findings} known vulnerability records")
    return len(lock)

if __name__=="__main__":
    if len(sys.argv)!=2:
        raise SystemExit("Pass the scanner JSON report")
    print(f"Advisory coverage verified for {check(Path(sys.argv[1]),Path(__file__).parent/'requirements-lock.txt')} packages")
