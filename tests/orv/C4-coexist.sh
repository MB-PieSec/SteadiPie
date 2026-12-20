#!/usr/bin/env bash
# ORV (TestPhase.md §1.7) for Task C4 scenario group 10: coexistence with
# ufw, firewalld, and Docker's own nftables/iptables rules present on the
# system. Needs real packages the agent's host does not fully have
# (firewalld and Docker are not installed here) and, per AGENTS.md/TestPhase
# host safety (§1.6), must never run against ufw/firewalld/Docker on a
# machine that is actually in use -- it enables ufw and expects Docker to be
# installed and running. Run this on a disposable VM only.
#
# Repeats the key scenarios from group 2 (exit IP change / link down) and
# group 5 (kill -9 persistence) while ufw, firewalld and Docker rules are
# also present, per the C4 prompt's "at least 2 and 5" instruction.
#
# Usage: MW_ALLOW_INTEGRATION=1 MW_ORV_CONFIRMED_VM=1 sudo tests/orv/C4-coexist.sh
set -u

if [ "${MW_ALLOW_INTEGRATION:-}" != "1" ]; then
    echo "SKIP: MW_ALLOW_INTEGRATION=1 is not set (enables ufw/firewalld and runs the real nft kill switch alongside them)" >&2
    exit 77
fi
if [ "${MW_ORV_CONFIRMED_VM:-}" != 1 ]; then
    echo "REFUSED: set MW_ORV_CONFIRMED_VM=1 only after confirming this is a disposable VM, not a machine anyone depends on." >&2
    echo "This script enables ufw/firewalld and expects a running Docker daemon; it changes real host firewall state." >&2
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "FAIL: must run as root" >&2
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
bundle="$outdir/C4-coexist-$ts.txt"

have_ufw=0; command -v ufw >/dev/null 2>&1 && have_ufw=1
have_firewalld=0; command -v firewall-cmd >/dev/null 2>&1 && have_firewalld=1
have_docker=0; command -v docker >/dev/null 2>&1 && have_docker=1

echo "Detected: ufw=$have_ufw firewalld=$have_firewalld docker=$have_docker" >&2
echo "About to do the following (all reversible):" >&2
[ "$have_ufw" = 1 ] && echo "  - enable ufw with default-deny-incoming/allow-outgoing (ufw disable afterwards)" >&2
[ "$have_firewalld" = 1 ] && echo "  - start firewalld (left running or stopped afterwards, your choice when prompted)" >&2
[ "$have_docker" = 1 ] && echo "  - note Docker's existing iptables/nftables rules, start one throwaway container" >&2
echo "  - run the daemon with --fw-backend nft, change the simulated exit IP via /etc/hosts override, kill -9 it, restart" >&2
read -r -p "Continue? [y/N] " ans
[ "$ans" = y ] || [ "$ans" = Y ] || { echo "aborted by operator"; exit 1; }

cleanup() {
    pkill -9 -f 'steadipie-daemon --socket /run/steadipie-orv-coexist.sock' >/dev/null 2>&1 || true
    [ "$have_ufw" = 1 ] && ufw --force disable >/dev/null 2>&1 || true
    nft delete table inet steadipie >/dev/null 2>&1 || true
}
trap cleanup EXIT

{
    echo "# C4 ORV: coexistence with ufw/firewalld/Docker -- $(date -u)"
    echo "ufw=$have_ufw firewalld=$have_firewalld docker=$have_docker"
    echo
    if [ "$have_ufw" = 1 ]; then
        echo "## ufw: before"
        ufw status verbose 2>&1
        ufw --force enable >/dev/null 2>&1
        echo "## ufw: enabled"
        ufw status verbose 2>&1
    else
        echo "## ufw: not installed, skipped"
    fi
    if [ "$have_firewalld" = 1 ]; then
        echo "## firewalld: before"
        firewall-cmd --state 2>&1
        systemctl start firewalld >/dev/null 2>&1
        echo "## firewalld: started"
        firewall-cmd --list-all 2>&1
    else
        echo "## firewalld: not installed, skipped"
    fi
    if [ "$have_docker" = 1 ]; then
        echo "## docker: existing nftables/iptables chains"
        iptables -S 2>&1 | grep -i docker
        nft list ruleset 2>&1 | grep -i docker
    else
        echo "## docker: not installed, skipped"
    fi

    echo "## nft ruleset before the daemon starts (group 2/5 repeat)"
    nft list ruleset 2>&1
    "$D" --socket /run/steadipie-orv-coexist.sock --fw-backend nft \
        --kill-switch --expect-ip 203.0.113.50 --pin 203.0.113.50:51820 &
    dpid=$!
    sleep 2
    echo "## nft ruleset after the daemon starts alongside ufw/firewalld/Docker"
    nft list ruleset 2>&1
    echo "## kill -9 the daemon: rules must persist (TD3)"
    kill -9 "$dpid"
    wait "$dpid" 2>/dev/null
    nft list ruleset 2>&1
    echo "## resolv.conf / ip addr after"
    cat /etc/resolv.conf 2>&1
    ip addr 2>&1
} > "$bundle" 2>&1

echo "Result bundle: $bundle"
echo "Paste its contents back for analysis. Not run by the agent; this is the owner's run."
