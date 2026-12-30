"""Fail closed when the installed training environment differs from its exact lock."""
import re
from importlib.metadata import distributions
from pathlib import Path

BOOTSTRAP = {"pip", "setuptools", "wheel"}


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def read_lock(path):
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+!-]+)", line)
        if not match:
            raise ValueError("lock must contain exact unconditional pins")
        name, version = normalize(match[1]), match[2]
        if name in pins or name in BOOTSTRAP:
            raise ValueError("duplicate or bootstrap lock entry: " + name)
        pins[name] = version
    if not pins:
        raise ValueError("empty lock")
    return pins


def compare(pins, installed):
    observed = {}
    for name, version in installed:
        name = normalize(name)
        if name in BOOTSTRAP:
            continue
        if name in observed:
            raise ValueError("duplicate installed distribution: " + name)
        observed[name] = version
    return {
        "missing": sorted(pins.keys() - observed.keys()),
        "unexpected": sorted(observed.keys() - pins.keys()),
        "mismatch": sorted(name for name in pins.keys() & observed.keys() if pins[name] != observed[name]),
    }


if __name__ == "__main__":
    pins = read_lock(Path(__file__).with_name("requirements-lock.txt"))
    report = compare(pins, [(d.metadata["Name"], d.version) for d in distributions()])
    if any(report.values()):
        raise SystemExit("Installed dependency graph mismatch: " + str(report))
    print(f"Installed dependency graph matches {len(pins)} exact pins")
