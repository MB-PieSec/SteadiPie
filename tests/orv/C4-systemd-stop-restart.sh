#!/usr/bin/env bash
# ORV (TestPhase.md §1.7) for Task C4 scenario group 5: the specific
# "systemctl stop" vs "systemctl restart" distinction from decision TD3
# (TestPhase.md §9/D8). The agent has no root and no real systemd unit
# control on this host; kill -9 and a bare process restart ARE covered by
# tests/lab/killswitch_matrix.sh (group 5 remainder, run in the namespace
# lab, no systemd involved there).
#
# This script must run on the OWNER'S machine: a disposable VM or a
# container with its own systemd (systemd-nspawn, a cloud VM, etc.), never
# the agent's/owner's main host, and it installs a REAL systemd unit. Run it
# there, then paste the result bundle path (or its contents) back.
# D8/TD3 contract: restart and crash leave the installed ruleset (armed
# baseline while ARMED_OK, blocked rules while blocked) in place; a clean
# stop disarms by default (unless --block-on-stop is used). DNS and timezone
# are restored on a clean stop/restart stop-half and re-applied on restart.
#
# Usage: MW_ALLOW_INTEGRATION=1 sudo tests/orv/C4-systemd-stop-restart.sh
set -u

strict_fail() { echo "FAIL: $*" >&2; exit 1; }

if [ "${MW_ALLOW_INTEGRATION:-}" != "1" ]; then
    echo "SKIP: MW_ALLOW_INTEGRATION=1 is not set (installs a real systemd unit and runs 'systemctl stop/restart' against it)" >&2
    exit 77
fi

# (a) refuse to run anywhere that looks like the agent's/owner's primary
# host. There is no perfect test for "this is a VM"; require either a clear
# virtualization signal or the owner's explicit confirmation env var, and
# always refuse to run as a non-root user (this needs systemctl against a
# system unit).
virt=$(systemd-detect-virt 2>/dev/null || echo none)
if [ "$virt" = none ] && [ "${MW_ORV_CONFIRMED_VM:-}" != 1 ]; then
    echo "REFUSED: systemd-detect-virt reports 'none' and MW_ORV_CONFIRMED_VM=1 was not set." >&2
    echo "This script installs and stops/restarts a REAL systemd unit -- run it only on a disposable VM/container, and set MW_ORV_CONFIRMED_VM=1 once you have confirmed that yourself." >&2
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    strict_fail "must run as root (systemctl against a system unit, real nft table)"
fi

root=$(cd "$(dirname "$0")/../.." && pwd)
bin=${MW_BIN_DIR:-$root/build}
D=$bin/steadipie-daemon
C=$bin/steadipiectl
for f in "$D" "$C"; do
    [ -x "$f" ] || strict_fail "missing $f; build first: cmake --build build -j"
done

ts=$(date -u +%Y%m%dT%H%M%SZ)
outdir="$root/test-results"
mkdir -p "$outdir"
bundle="$outdir/C4-systemd-stop-restart-$ts.txt"
unit=/run/systemd/system/steadipie.service
conf=/run/steadipie-orv-settings.conf
for u in /run/systemd/system/steadipie.service \
         /etc/systemd/system/steadipie.service \
         /usr/lib/systemd/system/steadipie.service \
         /lib/systemd/system/steadipie.service; do
    if [ -e "$u" ]; then
        strict_fail "$u already exists; use a disposable VM/container with no installed unit"
    fi
done

echo "About to do the following (all reversible):" >&2
echo "  1. write a disposable unit at $unit" >&2
echo "  2. systemctl daemon-reload, start it, then stop and restart it" >&2
echo "  3. record 'nft list ruleset', resolv.conf, timedatectl, ip addr before/after each" >&2
echo "  4. stop the unit, remove $unit, daemon-reload (idempotent recovery)" >&2
read -r -p "Continue? [y/N] " ans
[ "$ans" = y ] || [ "$ans" = Y ] || { echo "aborted by operator"; exit 1; }

cleanup() {
    systemctl stop steadipie.service >/dev/null 2>&1 || true
    rm -f "$unit" "$conf"
    systemctl daemon-reload >/dev/null 2>&1 || true
    nft delete table inet steadipie >/dev/null 2>&1 || true
}
trap cleanup EXIT

{
    echo "# C4 ORV: systemctl stop vs restart (TD3/D8) -- $(date -u)"
    echo "## D8/TD3 contract:"
    echo "systemctl restart -> kill switch rules STAY (no gap); systemctl stop (clean exit) -> DISARMED by default (rules stay only with --block-on-stop); crash leaves rules in place"
    echo
    cat > "$unit" <<EOF
[Unit]
Description=SteadiPie ORV test unit (disposable)
[Service]
Type=simple
ExecStart=$D --socket /run/steadipie-orv-test.sock --config $conf --kill-switch --expect-ip 203.0.113.9 --pin 203.0.113.9:51820 --fw-backend nft
Restart=no
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl start steadipie.service
    sleep 2
    echo "## after start"
    nft list ruleset 2>&1
    systemctl is-active steadipie.service

    echo "## systemctl restart"
    systemctl restart steadipie.service
    sleep 2
    echo "### ruleset immediately after restart (checking for a gap)"
    nft list ruleset 2>&1
    systemctl is-active steadipie.service

    echo "## systemctl stop (default: must disarm)"
    systemctl stop steadipie.service
    sleep 1
    echo "### ruleset after stop (expect no inet steadipie table)"
    nft list ruleset 2>&1
    systemctl is-active steadipie.service 2>&1

    echo "## systemctl stop with --block-on-stop (must keep the table)"
    sed -i 's|--fw-backend nft|--fw-backend nft --block-on-stop|' "$unit"
    systemctl daemon-reload
    systemctl start steadipie.service
    sleep 2
    systemctl stop steadipie.service
    sleep 1
    echo "### ruleset after block-on-stop stop (expect the table still present)"
    nft list ruleset 2>&1
    steadipiectl disarm 2>&1
    echo "### after explicit disarm (expect no inet steadipie table)"
    nft list ruleset 2>&1

    echo "## resolv.conf"
    cat /etc/resolv.conf 2>&1
    echo "## timedatectl"
    timedatectl 2>&1
    echo "## ip addr"
    ip addr 2>&1
} > "$bundle" 2>&1

echo "Result bundle: $bundle"
echo "Paste its contents back for analysis. Not run by the agent; this is the owner's run."
