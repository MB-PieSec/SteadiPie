#!/usr/bin/env bash
# ORV (TestPhase.md §1.7) for Task C4 scenario group 8: per-app cgroup join
# and --netns isolation via steadipie-run. Needs a delegated cgroup v2
# subtree under the REAL /sys/fs/cgroup, which the unprivileged namespace lab
# (tests/lab/lab.sh) does not set up -- creating and delegating a cgroup is a
# real host resource change, exactly the kind of thing host safety
# (TestPhase.md §1.6) says must not be improvised inside the lab. This script
# only touches a disposable test slice/scope it creates and removes itself;
# it never touches an existing cgroup. Uses the mock firewall backend; it
# tests launcher cgroup joining and network-namespace isolation, not nft
# rule enforcement (that stays owner-run with the kill switch armed).
#
# Usage: sudo env MW_ALLOW_INTEGRATION=1 MW_ORV_CONFIRMED_VM=1 tests/orv/C4-launcher-cgroup.sh
set -u

if [ "${MW_ALLOW_INTEGRATION:-}" != "1" ]; then
    echo "SKIP: MW_ALLOW_INTEGRATION=1 is not set (creates a real cgroup v2 subtree and a network namespace)" >&2
    exit 77
fi
if [ "${MW_ORV_CONFIRMED_VM:-}" != 1 ]; then
    echo "REFUSED: set MW_ORV_CONFIRMED_VM=1 only after confirming this is a disposable VM." >&2
    echo "This script creates/removes its own cgroup v2 slice and launches a netns'd child." >&2
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "FAIL: must run as root (cgroup delegation, CLONE_NEWNET)" >&2
    exit 1
fi
stat -f --format=%T /sys/fs/cgroup 2>/dev/null | grep -q cgroup2fs || {
    echo "FAIL: /sys/fs/cgroup is not cgroup v2 (cgroup2fs)" >&2
    exit 1
}

root=$(cd "$(dirname "$0")/../.." && pwd)
bin=${MW_BIN_DIR:-$root/build}
D=$bin/steadipie-daemon
C=$bin/steadipiectl
RUN=$bin/steadipie-run
for f in "$D" "$C" "$RUN"; do
    [ -x "$f" ] || { echo "FAIL: missing $f; build first" >&2; exit 1; }
done

slice="steadipie-orv-test.slice"
scope="$slice/orv-launcher.scope"
cgroot="/sys/fs/cgroup/$scope"

echo "About to do the following, all removed/reverted at the end:" >&2
echo "  1. create $cgroot (a disposable cgroup v2 subtree)" >&2
echo "  2. run a daemon + steadipie-run --cgroup-root/--netns under it" >&2
echo "  3. remove the test cgroup and kill every process this script started" >&2
read -r -p "Continue? [y/N] " ans
[ "$ans" = y ] || [ "$ans" = Y ] || { echo "aborted by operator"; exit 1; }

ts=$(date -u +%Y%m%dT%H%M%SZ)
outdir="$root/test-results"
mkdir -p "$outdir"
bundle="$outdir/C4-launcher-cgroup-$ts.txt"
W=$(mktemp -d)
sock="$W/orv.sock"
DPID=
RPID=
PASS=0
FAIL=0

cleanup() {
    if [ -n "$RPID" ]; then
        pkill -TERM -P "$RPID" 2>/dev/null
        kill -9 "$RPID" 2>/dev/null
        wait "$RPID" 2>/dev/null
    fi
    if [ -n "$DPID" ]; then
        kill "$DPID" 2>/dev/null
        wait "$DPID" 2>/dev/null
    fi
    rmdir "$cgroot/steadipie-run/orv-launcher-test" 2>/dev/null
    rmdir "$cgroot/steadipie-run" 2>/dev/null
    rmdir "$cgroot" 2>/dev/null
    rmdir "/sys/fs/cgroup/$slice" 2>/dev/null
    rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

chk() { # label, command
    if eval "$2"; then echo "PASS: $1" | tee -a "$bundle"; PASS=$((PASS + 1))
    else echo "FAIL: $1" | tee -a "$bundle"; FAIL=$((FAIL + 1)); fi
}

{
    echo "ORV C4-launcher-cgroup run: $ts"
    echo "host: $(uname -a)"
} > "$bundle"

mkdir -p "$cgroot"
chk "test cgroup subtree exists" "[ -d '$cgroot' ]"

"$D" --socket "$sock" --log "$W/daemon.log" --fw-backend mock \
    --rules "$W/rules.conf" --cgroup-root "$cgroot" \
    --profiles "$W/profiles.conf" --apps "$W/apps.conf" \
    --history "$W/history.bin" --config "$W/settings.conf" \
    >"$W/daemon.out" 2>&1 &
DPID=$!
for _ in $(seq 1 50); do "$C" --socket "$sock" status >/dev/null 2>&1 && break; sleep 0.2; done
ipc_ok() { # JSON request body -> reply has ok:1
    python3 "$root/tests/lab/ipc_client.py" "$sock" "$1" 2>/dev/null |
        grep -q '"ok":1'
}
chk "daemon started with test cgroup root" "$C --socket '$sock' status >/dev/null 2>&1"
chk "throwaway profile created" \
    "ipc_ok '{\"id\":1,\"cmd\":\"set-profiles\",\"profiles\":\"orv-launcher-test|||system||\"}'"

"$RUN" --socket "$sock" --cgroup-root "$cgroot" orv-launcher-test -- \
    /bin/sleep 5 >"$W/run.out" 2>"$W/run.err" &
RPID=$!
sleep 1
chk "steadipie-run launched the child" "kill -0 $RPID 2>/dev/null"
child_pid=$(pgrep -P "$RPID" -x sleep | head -n1)
chk "the launched process actually joined the test cgroup" \
    "[ -n '$child_pid' ] && grep -q 'orv-launcher.scope' /proc/$child_pid/cgroup"

pkill -TERM -P "$RPID" 2>/dev/null; kill -9 "$RPID" 2>/dev/null; wait "$RPID" 2>/dev/null; RPID=

"$RUN" --socket "$sock" --cgroup-root "$cgroot" --netns orv-launcher-test -- \
    /bin/sleep 5 \
    >"$W/netns.out" 2>"$W/netns.err" &
RPID=$!
sleep 1
ns_child=$(pgrep -P "$RPID" -x sleep | head -n1)
chk "the --netns child has a private network namespace" \
    "[ -n '$ns_child' ] && [ \"\$(readlink /proc/$ns_child/ns/net)\" != \"\$(readlink /proc/self/ns/net)\" ]"
chk "the --netns child cannot reach anything beyond loopback" \
    "! nsenter -t $ns_child -n ping -c1 -W1 10.20.0.1 >/dev/null 2>&1"
pkill -TERM -P "$RPID" 2>/dev/null; kill -9 "$RPID" 2>/dev/null; wait "$RPID" 2>/dev/null; RPID=

echo "RESULT pass=$PASS fail=$FAIL" | tee -a "$bundle"
echo "bundle: $bundle"
[ "$FAIL" -eq 0 ]
