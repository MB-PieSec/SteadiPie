#!/usr/bin/env python3
"""Headless Wine/native screenshot smoke for the full Windows CUI app."""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

STATES = [
    "dashboard-protected",
    "dashboard-unreachable",
    "settings-network",
    "profiles",
    "rules",
    "history",
    "apps",
    "browser",
    "leak-pass",
    "health-pass",
    "eventlog",
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--wine")
    ap.add_argument("--exe", required=True)
    args = ap.parse_args()
    base = "/tmp/opencode" if os.path.isdir("/tmp/opencode") else tempfile.gettempdir()
    tmp = tempfile.mkdtemp(prefix="steadipie-win-ui-", dir=base)
    failed = 0
    try:
        for state in STATES:
            out = os.path.join(tmp, state + ".png")
            if os.path.exists(out):
                os.unlink(out)
            env = os.environ.copy()
            env["MW_UI_DEMO_STATE"] = state
            env["CUI_SCREENSHOT"] = out
            env["CUI_SCREENSHOT_FRAMES"] = "20"
            cmd = ([args.wine] if args.wine else []) + [args.exe]
            try:
                p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, timeout=45)
            except subprocess.TimeoutExpired:
                print("FAIL %s: timeout" % state)
                failed += 1
                continue
            if p.returncode != 0:
                print("FAIL %s: exit %d: %s" %
                      (state, p.returncode,
                       p.stdout.decode("utf-8", "replace")[-300:]))
                failed += 1
                continue
            if not os.path.exists(out):
                print("FAIL %s: no screenshot" % state)
                failed += 1
                continue
            size = os.path.getsize(out)
            with open(out, "rb") as f:
                head = f.read(8)
            if size < 5000 or head[:8] != b"\x89PNG\r\n\x1a\n":
                print("FAIL %s: bad png (%d bytes)" % (state, size))
                failed += 1
                continue
            print("ok %s (%d bytes)" % (state, size))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if failed:
        print("win_ui_screens: %d state(s) failed" % failed)
        return 1
    print("win_ui_screens: %d screens rendered" % len(STATES))
    return 0


if __name__ == "__main__":
    sys.exit(main())
