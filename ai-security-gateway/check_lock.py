"""Fail if installed environment does not match every platform-resolved dependency pin."""
import importlib.metadata as md
from pathlib import Path
import re

BOOTSTRAP={"pip","setuptools","wheel"}
def normalize(s):
    return re.sub(r"[-_.]+","-",s).lower()

def read_lock(path):
    pins={}
    for raw in path.read_text(encoding="utf-8").splitlines():
        row=raw.strip()
        if not row or row.startswith("#"):
            continue
        if row.count("==")!=1:
            raise ValueError("unrecognized lock entry")
        name,version=row.split("==")
        name=normalize(name)
        if not name or not version or name in pins or name in BOOTSTRAP:
            raise ValueError("invalid or duplicate lock entry")
        pins[name]=version
    return pins

def verify(path):
    pins=read_lock(path)
    actual={}
    for dist in md.distributions():
        name=normalize(dist.metadata["Name"])
        if name in BOOTSTRAP:
            continue
        if name in actual:
            raise ValueError("duplicate installed distribution")
        actual[name]=dist.version
    if pins!=actual:
        raise ValueError("lock coverage mismatch: missing=%s extra=%s version_mismatches=%s" %
                         (sorted(pins.keys()-actual.keys()),sorted(actual.keys()-pins.keys()),
                          sorted(k for k in actual.keys()&pins.keys() if actual[k]!=pins[k])))
    return len(pins)

if __name__=="__main__":
    print(f"Exact lock coverage verified for {verify(Path(__file__).parent/'requirements-lock.txt')} packages")
