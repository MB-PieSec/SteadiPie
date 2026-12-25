#!/usr/bin/env python3
"""Verify the curated docs screenshot set and its SHA-256 manifest.

Reads the ten entries from scripts/ui_shots.sh (five dark, five light), checks
each expected PNG exists, is non-empty, is 1280x800, and checks SHA256SUMS
matches every PNG with no missing or extra entries or images.
"""
import hashlib
import pathlib
import re
import struct
import sys

repo = pathlib.Path(__file__).resolve().parents[1]
shots = repo / "docs" / "screenshots"
script = (repo / "scripts" / "ui_shots.sh").read_text()

m = re.search(r"shots=\(\n(.*?)\n\)", script, re.S)
if not m:
    print("FAIL: cannot parse shots array from scripts/ui_shots.sh")
    sys.exit(1)
entries = []
for line in m.group(1).splitlines():
    line = line.strip()
    if not line:
        continue
    match = re.fullmatch(r'"([^":]+):(dark|light):([^":]+)"', line)
    if not match:
        print(f"FAIL: malformed shots entry: {line!r}")
        sys.exit(1)
    entries.append(match.groups())

if len(entries) != 10:
    print(f"FAIL: expected 10 shots, parsed {len(entries)}")
    sys.exit(1)
themes = [theme for _, theme, _ in entries]
if themes.count("dark") != 5 or themes.count("light") != 5:
    print("FAIL: expected 5 dark and 5 light shots, "
          f"got {themes.count('dark')} dark and {themes.count('light')} light")
    sys.exit(1)
names = [name for _, _, name in entries]
if len(set(names)) != len(names):
    print("FAIL: duplicate output name in scripts/ui_shots.sh")
    sys.exit(1)

manifest_expected = {f"{name}.png" for name in names}
actual = {p.name for p in shots.glob("*.png")}

failures = []
extra = sorted(actual - manifest_expected)
if extra:
    failures.append("unexpected screenshot(s): " + ", ".join(extra))

for name in sorted(manifest_expected):
    p = shots / name
    if not p.is_file() or p.stat().st_size == 0:
        failures.append(f"missing or empty screenshot: {name}")
        continue
    data = p.read_bytes()
    if (len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n" or
            data[12:16] != b"IHDR"):
        failures.append(f"not a PNG: {name}")
        continue
    width, height = struct.unpack(">II", data[16:24])
    if (width, height) != (1280, 800):
        failures.append(f"wrong size {width}x{height}: {name}")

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
print("screenshots: 10 curated captures (5 dark, 5 light); hashes match")
