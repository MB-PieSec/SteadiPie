#!/usr/bin/env bash
# ORV (TestPhase.md §1.7) for Task C4 (supplemental) scenario group 8: the
# per-app cgroup join and the namespace launcher (M9.2/M9.3,
# steadipie-run --cgroup-root / --netns).
#
# steadipie-run --cgroup-root needs a REAL delegated cgroup v2 subtree: the
# daemon must be able to mkdir "<cgroup-root>/<slug>-run/<profile>" and hand
# it to the calling (unprivileged) user, and steadipie-run must be able to
# write that group's cgroup.procs as that user. The A3 namespace lab
# (tests/lab/) runs everything inside an unprivileged user namespace: the
# "root" it grants is only root *inside that namespace* and carries no real
# privilege over /sys/fs/cgroup, which belongs to the host's initial user
# namespace. tests/lab/lab.sh and tests/lab/labctl were checked beforehand:
# neither sets up a writable cgroup v2 subtree, so there is nothing to test
# against there. Per the Task C4 (supplemental) builder prompt, this is
# prepared here rather than improvised inside the lab. --netns only needs
# CLONE_NEWUSER|CLONE_NEWNET, which could run unprivileged on its own, but
# it is bundled into this same ORV run (not run inside the lab either) so
# the owner gets both launcher results from one pass over the same profile
# and rule.
#
# Never run this against a machine you depend on: it creates a cgroup v2
# child directory and runs real commands under it and under a private
# network namespace. Both are reversible and cleaned up, but read the
# "About to do" list this script prints before confirming.
#
# Usage: MW_ALLOW_INTEGRATION=1 MW_ORV_CONFIRMED_VM=1 \
#        [MW_CGROUP_ROOT=/sys/fs/cgroup] tests/orv/C4-launcher-cgroup.sh
set -u

if [ "${MW_ALLOW_INTEGRATION:-}" != "1" ]; then
    echo "SKIP: MW_ALLOW_INTEGRATION=1 is not set (creates a cgroup v2 child group and a network namespace)" >&2
    exit 77
fi
if [ "${MW_ORV_CONFIRMED_VM:-}" != 1 ]; then
    echo "REFUSED: set MW_ORV_CONFIRMED_VM=1 only after confirming this is a disposable VM or namespace, not a machine you depend on." >&2
    exit 1
fi
if ! grep -qs 'cgroup2' /proc/filesystems; then
    echo "FAIL: cgroup v2 is not available on this kernel" >&2
    exit 1
fi

root=$(cd "$(dirname "$0")/../.." && pwd)
bin=${MW_BIN_DIR:-$root/build}
D=$bin/steadipie-daemon
C=$bin/steadipiectl
RUN=$bin/steadipie-run
for f in "$D" "$C" "$RUN"; do
    [ -x "$f" ] || { echo "FAIL: missing $f; build first" >&2; exit 1; }
done

cgroup_root=${MW_CGROUP_ROOT:-/sys/fs/cgroup}
if [ ! -d "$cgroup_root" ]; then
    echo "FAIL: cgroup root $cgroup_root does not exist" >&2
    exit 1
fi
probe="$cgroup_root/steadipie-run"
if ! mkdir -p "$probe" 2>/dev/null; then
    echo "FAIL: cannot create $probe -- this user has no delegated cgroup v2 subtree under $cgroup_root." >&2
    echo "       Run as root, or point MW_CGROUP_ROOT at a subtree your systemd user slice delegates to you, then re-run." >&2
    exit 1
fi
rmdir "$probe" 2>/dev/null || true

ts=$(date -u +%Y%m%dT%H%M%SZ)
outdir="$root/test-results"
mkdir -p "$outdir"
bundle="$outdir/C4-launcher-cgroup-$ts.txt"

echo "cgroup root: $cgroup_root (confirmed writable by $(id -un))" >&2
echo "About to do the following (all reversible):" >&2
echo "  1. start a daemon (--fw-backend mock, no real firewall) with --cgroup-root $cgroup_root" >&2
echo "  2. create a throwaway profile 'c4-launcher-test' over IPC" >&2
echo "  3. add a cgroup rule for it and check the compiled nft text names its group" >&2
echo "  4. run steadipie-run --cgroup-root $cgroup_root c4-launcher-test -- sleep 2," >&2
echo "     and check cgroup.procs of its group while it runs" >&2
echo "  5. run steadipie-run --netns c4-launcher-test -- a connectivity probe," >&2
echo "     and check it sees loopback only, no route out" >&2
echo "  6. remove the test cgroup and kill the daemon at the end" >&2
read -r -p "Continue? [y/N] " ans
[ "$ans" = y ] || [ "$ans" = Y ] || { echo "aborted by operator"; exit 1; }

cleanup() {
    pkill -9 -f 'steadipie-daemon --socket /run/steadipie-orv-launcher.sock' >/dev/null 2>&1 || true
    rmdir "$cgroup_root/steadipie-run/c4-launcher-test" 2>/dev/null || true
    rmdir "$cgroup_root/steadipie-run" 2>/dev/null || true
}
trap cleanup EXIT

ipc() { python3 "$root/tests/lab/ipc_client.py" /run/steadipie-orv-launcher.sock "$1"; }

{
    echo "# C4 ORV: per-app cgroup join + namespace launcher -- $(date -u)"
    echo "cgroup root: $cgroup_root"
    echo
    rm -f /run/steadipie-orv-launcher.sock
    "$D" --socket /run/steadipie-orv-launcher.sock --fw-backend mock \
        --cgroup-root "$cgroup_root" &
    dpid=$!
    sleep 1
    echo "## set-profiles: create c4-launcher-test"
    ipc '{"id":1,"cmd":"set-profiles","profiles":"c4-launcher-test|||system||"}' 2>&1
    echo "## set-rules: a cgroup rule for it"
    ipc '{"id":2,"cmd":"set-rules","rules":"cgroup|steadipie-run/c4-launcher-test|block|"}' 2>&1
    echo "## rules readback"
    ipc '{"id":3,"cmd":"rules"}' 2>&1
    echo "## nft ruleset after the rule (expect the cgroup path to appear)"
    nft list ruleset 2>&1
    echo
    echo "## steadipie-run --cgroup-root $cgroup_root c4-launcher-test -- sleep 2 (backgrounded)"
    "$RUN" --socket /run/steadipie-orv-launcher.sock \
        --cgroup-root "$cgroup_root" c4-launcher-test -- sleep 2 &
    runpid=$!
    sleep 0.5
    echo "## cgroup.procs of its group while it runs (expect the child's pid, not empty)"
    cat "$cgroup_root/steadipie-run/c4-launcher-test/cgroup.procs" 2>&1
    wait "$runpid" 2>&1
    echo "run exit: $?"
    echo
    echo "## steadipie-run --netns c4-launcher-test -- connectivity probe"
    "$RUN" --socket /run/steadipie-orv-launcher.sock --netns c4-launcher-test -- \
        sh -c 'ip -o addr show 2>&1; echo ---interfaces-above---; \
               (curl -s --max-time 2 http://169.254.0.1/ >/dev/null 2>&1 && \
                echo "REACHED SOMETHING EXTERNAL (leak!)") || \
               echo "no external connectivity reached (expected)"'
    echo "netns run exit: $?"
    kill "$dpid" 2>/dev/null
    wait "$dpid" 2>/dev/null
} > "$bundle" 2>&1

echo "Result bundle: $bundle"
echo "Test cgroup and daemon cleaned up as a safety net (idempotent if already gone)."
echo "Paste the bundle contents back for analysis. Not run by the agent; this is the owner's run."
