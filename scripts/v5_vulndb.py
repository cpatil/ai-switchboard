#!/usr/bin/env python3
"""v5 gate helper: check every module in v5/required-modules.txt against the Go
vulnerability database (https://vuln.go.dev, OSV format), at module level.

Exit 0 when no advisory affects any listed version, 1 when one does, 2 on errors.
Standard library only. Run with python3 -I.
"""
import json
import re
import sys
import urllib.request

DB = "https://vuln.go.dev"
SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def fetch(path):
    with urllib.request.urlopen(DB + path, timeout=30) as r:
        return json.load(r)


def key(v):
    """Semver sort key; a pre-release (including Go pseudo-versions) sorts before its release."""
    m = SEMVER.match(v)
    if not m:
        raise ValueError("not a semver: " + v)
    major, minor, patch, pre = int(m[1]), int(m[2]), int(m[3]), m[4]
    if pre is None:
        return (major, minor, patch, 1, ())
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (major, minor, patch, 0, parts)


def affected(version, ranges):
    """OSV SEMVER ranges: the version is affected if it falls in [introduced, fixed)."""
    v = key(version)
    for rng in ranges:
        if rng.get("type") != "SEMVER":
            continue
        lo = None
        for ev in rng.get("events", []):
            if "introduced" in ev:
                lo = key("v" + ev["introduced"] if ev["introduced"] != "0" else "v0.0.0-0")
            elif "fixed" in ev and lo is not None:
                if lo <= v < key("v" + ev["fixed"]):
                    return True
                lo = None
        if lo is not None and v >= lo:
            return True
    return False


def main(path):
    mods = []
    for line in open(path):
        line = line.strip()
        if line and not line.startswith("#"):
            p, v = line.split()
            mods.append((p, v))
    index = {m["path"]: m for m in fetch("/index/modules.json")}
    found = []
    for p, v in mods:
        for entry in index.get(p, {}).get("vulns", []):
            osv = fetch("/ID/%s.json" % entry["id"])
            for aff in osv.get("affected", []):
                if aff.get("package", {}).get("name") == p and affected(v, aff.get("ranges", [])):
                    found.append("%s %s: %s %s" % (p, v, osv["id"], osv.get("summary", "")))
                    break
    for f in found:
        print(f)
    print("vulndb: %d modules checked, %d advisories affect them" % (len(mods), len(found)))
    return 1 if found else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1]))
    except Exception as e:  # network or format errors fail the gate, never pass it
        print("vulndb error:", e, file=sys.stderr)
        sys.exit(2)
