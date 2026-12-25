#!/usr/bin/env python3
"""Verify the C7 screenshot baseline manifest and state matrix.

Reads the 54 state names and the four variants (dark/light x 1280x800/900x600)
from scripts/ui_shots.sh, checks every expected PNG exists and is non-empty,
and checks SHA256SUMS matches every PNG with no missing or extra entries.
"""
import hashlib
import pathlib
import re
import sys

repo = pathlib.Path(__file__).resolve().parents[1]
shots = repo / "docs" / "screenshots"
script = (repo / "scripts" / "ui_shots.sh").read_text()

m = re.search(r"states=\(\n(.*?)\n\)", script, re.S)
if not m:
    print("FAIL: cannot parse states array from scripts/ui_shots.sh")
    sys.exit(1)
states = [line.strip() for line in m.group(1).splitlines() if line.strip()]
if len(states) != 54:
    print(f"FAIL: expected 54 states, parsed {len(states)}")
    sys.exit(1)

expected = set()
for state in states:
    for suffix in ("", "-light", "-min", "-min-light"):
        expected.add(f"{state}{suffix}.png")
manifest_expected = expected | {
    "hero-c-dark.png", "hero-c-light.png", "win-hello.png"}

failures = []
for name in sorted(manifest_expected):
    p = shots / name
    if not p.is_file() or p.stat().st_size == 0:
        failures.append(f"missing or empty screenshot: {name}")

sums_path = shots / "SHA256SUMS"
if not sums_path.is_file():
    failures.append("missing docs/screenshots/SHA256SUMS")
else:
    listed = {}
    for line in sums_path.read_text().splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            failures.append(f"malformed SHA256SUMS line: {line!r}")
            continue
        digest, name = parts
        listed[name.lstrip("*")] = digest
    if set(listed) != manifest_expected:
        missing = sorted(manifest_expected - set(listed))
        extra = sorted(set(listed) - manifest_expected)
        if missing:
            failures.append(f"SHA256SUMS missing {len(missing)} entries")
        if extra:
            failures.append(f"SHA256SUMS has {len(extra)} unexpected entries")
    for name in sorted(manifest_expected & set(listed)):
        p = shots / name
        if not p.is_file() or p.stat().st_size == 0:
            continue  # already reported above
        got = hashlib.sha256(p.read_bytes()).hexdigest()
        if got != listed[name]:
            failures.append(f"hash mismatch: {name}")

if failures:
    for failure in failures:
        print("FAIL:", failure)
    print(f"screenshots: {len(failures)} check(s) failed")
    sys.exit(1)
print(f"screenshots: {len(states)} states x 4 variants verified; hashes match")
