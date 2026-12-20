#!/usr/bin/env bash
# ORV (TestPhase.md §1.7) for Task C4 scenario group 9: timezone revert on
# panic, on shutdown, and after a crash. The daemon's Linux timezone backend
# (src/net/tz_linux.c) talks to the REAL org.freedesktop.timedate1 D-Bus
# service, which is not present in the unprivileged namespace lab and must
# never be pointed at the host's real timedated per host safety
# (TestPhase.md §1.6) -- changing the host's real clock/timezone service is
# exactly the kind of irreversible-feeling, hard-to-notice change that rule
# exists to prevent. This script changes and restores the VM's own timezone
# only; never run it anywhere the resulting timezone changes would be
# noticed or depended on.
#
# Usage: MW_ALLOW_INTEGRATION=1 MW_ORV_CONFIRMED_VM=1 sudo tests/orv/C4-tz.sh
set -u

if [ "${MW_ALLOW_INTEGRATION:-}" != "1" ]; then
    echo "SKIP: MW_ALLOW_INTEGRATION=1 is not set (changes the system timezone via the real timedate1 D-Bus service)" >&2
    exit 77
fi
if [ "${MW_ORV_CONFIRMED_VM:-}" != 1 ]; then
    echo "REFUSED: set MW_ORV_CONFIRMED_VM=1 only after confirming this is a disposable VM." >&2
    echo "This script changes the system timezone for real via org.freedesktop.timedate1." >&2
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "FAIL: must run as root (timedatectl / D-Bus system bus policy)" >&2
    exit 1
fi
command -v timedatectl >/dev/null 2>&1 || { echo "FAIL: need timedatectl" >&2; exit 1; }
if ! systemctl is-active --quiet systemd-timedated 2>/dev/null && \
   ! busctl status org.freedesktop.timedate1 >/dev/null 2>&1; then
    echo "FAIL: org.freedesktop.timedate1 is not reachable on this system bus" >&2
    exit 1
fi

root=$(cd "$(dirname "$0")/../.." && pwd)
bin=${MW_BIN_DIR:-$root/build}
D=$bin/steadipie-daemon
C=$bin/steadipiectl
for f in "$D" "$C"; do
    [ -x "$f" ] || { echo "FAIL: missing $f; build first" >&2; exit 1; }
done

ts=$(date -u +%Y%m%dT%H%M%SZ)
outdir="$root/test-results"
mkdir -p "$outdir"
bundle="$outdir/C4-tz-$ts.txt"
orig_tz=$(timedatectl show -p Timezone --value 2>/dev/null || echo UTC)

echo "Current system timezone: $orig_tz" >&2
echo "About to do the following (all reversible, original timezone recorded above):" >&2
echo "  1. start the daemon with a profile set to follow-ip / a custom tz" >&2
echo "  2. drive it over IPC (tests/lab/ipc_client.py) to set a different tz, then panic" >&2
echo "  3. check timedatectl after panic, after a clean stop, and after kill -9 + restart" >&2
echo "  4. restore the original timezone with timedatectl explicitly at the end" >&2
read -r -p "Continue? [y/N] " ans
[ "$ans" = y ] || [ "$ans" = Y ] || { echo "aborted by operator"; exit 1; }

cleanup() {
    pkill -9 -f 'steadipie-daemon --socket /run/steadipie-orv-tz.sock' >/dev/null 2>&1 || true
    timedatectl set-timezone "$orig_tz" >/dev/null 2>&1 || true
}
trap cleanup EXIT

{
    echo "# C4 ORV: timezone revert on panic/shutdown/crash -- $(date -u)"
    echo "original timezone: $orig_tz"
    echo
    rm -f /run/steadipie-orv-tz.sock
    "$D" --socket /run/steadipie-orv-tz.sock --fw-backend mock &
    dpid=$!
    sleep 1
    echo "## tz-status before any change"
    python3 "$root/tests/lab/ipc_client.py" /run/steadipie-orv-tz.sock \
        '{"id":1,"cmd":"tz-status"}' 2>&1
    echo "## tz-set to a different zone"
    python3 "$root/tests/lab/ipc_client.py" /run/steadipie-orv-tz.sock \
        '{"id":2,"cmd":"tz-set","tz":"Pacific/Kiritimati"}' 2>&1
    sleep 1
    echo "## timedatectl after tz-set"
    timedatectl 2>&1
    echo "## panic"
    "$C" --socket /run/steadipie-orv-tz.sock panic 2>&1
    sleep 1
    echo "## timedatectl after panic (must equal the original: $orig_tz)"
    timedatectl 2>&1
    echo "## tz-set again, then a clean stop"
    python3 "$root/tests/lab/ipc_client.py" /run/steadipie-orv-tz.sock \
        '{"id":3,"cmd":"tz-set","tz":"Pacific/Kiritimati"}' 2>&1
    sleep 1
    kill "$dpid"
    wait "$dpid" 2>/dev/null
    echo "## timedatectl after a clean stop"
    timedatectl 2>&1
    echo "## tz-set again, then kill -9 (crash)"
    rm -f /run/steadipie-orv-tz.sock
    "$D" --socket /run/steadipie-orv-tz.sock --fw-backend mock &
    dpid=$!
    sleep 1
    python3 "$root/tests/lab/ipc_client.py" /run/steadipie-orv-tz.sock \
        '{"id":4,"cmd":"tz-set","tz":"Pacific/Kiritimati"}' 2>&1
    sleep 1
    kill -9 "$dpid"
    wait "$dpid" 2>/dev/null
    echo "## timedatectl immediately after the crash (is it left overridden?)"
    timedatectl 2>&1
    echo "## restart and check tz-restore / startup reconciliation"
    rm -f /run/steadipie-orv-tz.sock
    "$D" --socket /run/steadipie-orv-tz.sock --fw-backend mock &
    dpid=$!
    sleep 1
    echo "## timedatectl after the restart"
    timedatectl 2>&1
    kill "$dpid"
    wait "$dpid" 2>/dev/null
} > "$bundle" 2>&1

timedatectl set-timezone "$orig_tz" >/dev/null 2>&1
echo "Result bundle: $bundle"
echo "Original timezone ($orig_tz) restored explicitly as a safety net."
echo "Paste the bundle contents back for analysis. Not run by the agent; this is the owner's run."
