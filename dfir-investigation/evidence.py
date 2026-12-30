"""Byte-preserving capture of the repository's fixed synthetic forensic fixture."""
import hashlib
import json
import os
import re
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent / "fixtures"
SOURCES = ("auth.jsonl", "endpoint.jsonl", "network.jsonl", "change.jsonl")
ARTIFACTS = ("artifact-a.txt", "artifact-b.txt")
FILES = SOURCES + ARTIFACTS
MAX_FILE = 128 * 1024
MAX_ROWS = 128
MAX_LINE = 2048
HEX = re.compile(r"[0-9a-f]{64}")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|[+-][0-9]{2}:[0-9]{2})")
BASE_KEYS = {"id", "timestamp", "asset", "subject", "session"}
ID_PATTERNS = {"id": r"dfir-[a-z0-9-]{1,40}", "asset": r"lab-host-[a-d]",
               "subject": r"lab-user-[a-d]", "session": r"lab-session-[a-h]", "process": r"lab-process-[a-h]"}
DESTINATIONS = {"review.example.test": "unreviewed", "maintenance.example.test": "expected"}
class EvidenceError(ValueError):
    pass

def sha(data):
    return hashlib.sha256(data).hexdigest()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")

def digest(value):
    return sha(canonical(value))

def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise EvidenceError("duplicate JSON key")
        result[k] = v
    return result

def reject_constant(value):
    raise EvidenceError("non-finite JSON value")

def decode(data):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise EvidenceError("invalid JSON evidence") from exc

def read_file(path, limit=MAX_FILE):
    """Read bounded regular file bytes once. Parent paths are trusted local workspace only."""
    path = Path(path)
    if path.is_symlink():
        raise EvidenceError("symlink refused")
    # O_NOFOLLOW where available; Windows fallback checks before and after open.
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or path.is_symlink() or info.st_size > limit:
            raise EvidenceError("evidence file type or size refused")
        data = f.read(limit+1)
        if len(data) > limit:
            raise EvidenceError("evidence too large")
        return data

def folder(path):
    path = Path(path)
    if path.is_symlink() or not path.is_dir():
        raise EvidenceError("expected normal local directory")
    return path

def write_new(path, data):
    with Path(path).open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())

def json_bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False)+"\n").encode("ascii")

def write_json(path, value):
    write_new(path, json_bytes(value))

def instant(value):
    if not isinstance(value,str) or not TIMESTAMP.fullmatch(value) or value.endswith("-00:00"):
        raise EvidenceError("timestamp needs explicit known offset")
    if not value.endswith("Z") and (int(value[-5:-3])>23 or int(value[-2:])>59):
        raise EvidenceError("invalid UTC offset")
    try:
        dt = datetime.fromisoformat(value.replace("Z","+00:00"))
        return dt.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise EvidenceError("invalid timestamp") from exc

def utc(value):
    return instant(value).isoformat(timespec="seconds").replace("+00:00","Z")

def validate(name, record):
    if not isinstance(record,dict) or any(type(v) is not str for v in record.values()):
        raise EvidenceError("record must contain only string fields")
    if name == "auth.jsonl":
        expected = BASE_KEYS | {"outcome","context"}
        valid = record.get("outcome") in ("success","failure") and record.get("context") in ("unfamiliar","routine")
    elif name == "endpoint.jsonl":
        if record.get("kind") == "process_start":
            expected = BASE_KEYS | {"process","kind","tool_profile"}
            valid = record.get("tool_profile") in ("unexpected","routine")
        else:
            expected = BASE_KEYS | {"process","kind","artifact","sha256"}
            valid = (record.get("kind") == "file_observed" and record.get("artifact") in ARTIFACTS
                     and HEX.fullmatch(record.get("sha256","")) is not None)
    elif name == "network.jsonl":
        expected = BASE_KEYS | {"process","destination","kind"}
        valid = record.get("kind") == "connection_observed" and record.get("destination") in DESTINATIONS
    elif name == "change.jsonl":
        expected = BASE_KEYS | {"process","kind"}
        valid = record.get("kind") == "approved_lab_change"
    else:
        raise EvidenceError("unknown source")
    if set(record) != expected or not valid:
        raise EvidenceError("unexpected source fields or category")
    for k,p in ID_PATTERNS.items():
        if k in record and not re.fullmatch(p,record[k]):
            raise EvidenceError("outside synthetic identity vocabulary")
    utc(record["timestamp"])

def scope(record):
    return tuple(record[k] for k in ("asset","subject","session"))

def parse_sources(blobs):
    if set(blobs) != set(FILES) or any(not isinstance(x,bytes) or len(x)>MAX_FILE for x in blobs.values()):
        raise EvidenceError("invalid source set or size")
    rows, ids, processes = [], set(), set()
    for name in SOURCES:
        lines = blobs[name].splitlines(keepends=True)
        if len(lines) > MAX_ROWS:
            raise EvidenceError("source row limit exceeded")
        for lineno, line in enumerate(lines,1):
            try:
                if not 1 <= len(line) <= MAX_LINE:
                    raise EvidenceError("line outside bounds")
                record=decode(line)
                validate(name,record)
                if record["id"] in ids:
                    raise EvidenceError("duplicate record identity")
                ids.add(record["id"])
                if record.get("kind")=="process_start":
                    p = (*scope(record),record["process"])
                    if p in processes:
                        raise EvidenceError("ambiguous process identity")
                    processes.add(p)
                rows.append({"source":name,"line":lineno,"line_sha256":sha(line),
                             "source_sha256":sha(blobs[name]),"utc":utc(record["timestamp"]),
                             "raw_line":line.decode("utf-8"),"record":record})
            except (EvidenceError, KeyError) as exc:
                raise EvidenceError(f"invalid synthetic source {name} row {lineno}") from exc
    if not rows:
        raise EvidenceError("empty evidence")
    return sorted(rows,key=lambda e:(e["utc"],e["source"],e["line"]))

def fixture_bytes():
    return {name:read_file(FIXTURE/name) for name in FILES}

def inventory(blobs):
    return {name:{"length":len(blobs[name]),"sha256":sha(blobs[name])} for name in FILES}

def capture(dest):
    blobs = fixture_bytes()
    parse_sources(blobs)
    dest=Path(dest)
    if dest.is_symlink():
        raise EvidenceError("output symlink refused")
    dest.mkdir(mode=0o700,exist_ok=False)
    for name,data in blobs.items():
        write_new(dest/name,data)
    manifest={"version":"1.0","mode":"fixed_synthetic_fixture","capture_id":secrets.token_hex(16),
              "captured_at":datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00","Z"),
              "method":"byte_copy_of_repository_fixture","files":inventory(blobs)}
    # Completion marker is created last.
    write_json(dest/"manifest.json",manifest)
    return manifest

def verified_capture(dest):
    dest=folder(dest)
    if {x.name for x in dest.iterdir()} != set(FILES)|{"manifest.json"}:
        raise EvidenceError("incomplete or unexpected capture files")
    manifest=decode(read_file(dest/"manifest.json",16*1024))
    if (not isinstance(manifest,dict) or set(manifest)!={"version","mode","capture_id","captured_at","method","files"}
            or manifest["version"]!="1.0" or manifest["mode"]!="fixed_synthetic_fixture"
            or manifest["method"]!="byte_copy_of_repository_fixture"
            or not isinstance(manifest["capture_id"],str) or not re.fullmatch(r"[0-9a-f]{32}",manifest["capture_id"])):
        raise EvidenceError("invalid manifest")
    utc(manifest["captured_at"])
    blobs={name:read_file(dest/name) for name in FILES}
    # Compare canonical encoding so booleans cannot impersonate integer lengths.
    if canonical(manifest["files"])!=canonical(inventory(blobs)):
        raise EvidenceError("capture bytes do not match manifest")
    if blobs!=fixture_bytes():
        raise EvidenceError("capture differs from fixed repository fixture")
    return manifest,blobs,parse_sources(blobs)
