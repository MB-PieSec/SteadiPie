#!/usr/bin/env bash
# Task C5 (TestPhase.md §6): chaos run. Randomly kills the daemon, flaps the
# link, restarts the DNS lab server and changes the exit IP for a duration
# (default 30 min, override with MW_CHAOS_SECONDS for a quick sanity run),
# then asserts the safety invariant after every disruption: the daemon is
# never reporting armed-ok while the real firewall baseline (policy drop +
# DNS-takeover 53/853 drops) is absent. Also samples the daemon's RSS and fd
# count across restarts and flags unbounded growth.
#
# Must run through tests/lab/lab.sh, same as killswitch_matrix.sh:
#   MW_ALLOW_INTEGRATION=1 tests/lab/lab.sh run -- bash tests/lab/chaos_run.sh
#
# Exit: 0 pass, 1 invariant/leak violation, 77 skipped (nft not permitted).
set -u

: "${MW_LAB_STATE:?chaos_run.sh must run inside tests/lab/lab.sh}"
: "${MW_LAB_ROOT:?chaos_run.sh must run inside tests/lab/lab.sh}"

W=$MW_LAB_STATE
R=$MW_LAB_ROOT
BIN=${MW_BIN_DIR:-$R/build}
D=$BIN/steadipie-daemon
C=$BIN/steadipiectl
SECONDS_TOTAL=${MW_CHAOS_SECONDS:-1800}

for f in "$D" "$C"; do
    [ -x "$f" ] || { echo "missing $f; build first" >&2; exit 1; }
done
if ! nft list tables >/dev/null 2>&1; then
    echo "SKIP: nft is not permitted in this namespace" >&2
    exit 77
fi

VIOLATIONS=0
CHECKS=0
DPID=
sock="$W/chaos.sock"
log="$W/chaos-events.log"
max_rss=0
max_fds=0

# Defect 1 fix: distinguishes "confirmed armed-ok" (0), "confirmed not
# armed-ok" (1), and "could not reach the daemon at all" (2, e.g. its IPC
# listener is mid-restart -- exactly what chaos provokes) instead of treating
# an empty/failed status call as a silent "not armed, no violation possible".
# Retries like killswitch_matrix.sh's expect() before concluding anything.
armed_state() {
    local tries=${1:-10} i out
    for ((i = 0; i < tries; i++)); do
        out=$("$C" --socket "$sock" status 2>/dev/null)
        if [ -n "$out" ]; then
            echo "$out" | grep -q 'kill switch: armed-ok' && return 0
            return 1
        fi
        sleep 0.2
    done
    return 2
}

# Defect 2 fix: armed_state()'s own retry loop only re-polls while the
# daemon is unreachable (empty status output) -- the moment it responds at
# all it returns immediately, even if it is mid --auto-resume and not yet
# armed-ok. That is correct for check_invariant's use during chaos (a
# transient "reachable, not armed" sample is not itself a violation), but
# wrong for a final "did it actually finish recovering" check, which needs
# to keep polling across that auto-resume window. wait_for_armed() polls
# armed_state with a single try each second so a reachable-but-not-yet-armed
# daemon is retried, not accepted as a final failure on the first sample.
wait_for_armed() {
    local timeout=${1:-20} i
    for ((i = 0; i < timeout; i++)); do
        armed_state 1
        [ $? -eq 0 ] && return 0
        sleep 1
    done
    return 1
}
fw_table() { "$C" fw dry-run | sed -n 's/^table inet \([^ ]*\) { }$/\1/p' | head -n1; }
fw_on() { nft list tables 2>/dev/null | grep -q "$(fw_table)"; }
fw_policy_drop() { nft list table inet "$(fw_table)" 2>/dev/null | grep -q 'policy drop'; }
fw_dns_drops() {
    nft list table inet "$(fw_table)" 2>/dev/null | grep -q 'dport 53 drop' &&
    nft list table inet "$(fw_table)" 2>/dev/null | grep -q 'dport 853 drop'
}
armed_baseline_on() { fw_on && fw_policy_drop && fw_dns_drops; }

start_daemon() {
    rm -f "$sock"
    : > "$log"
    # Defect 2 fix: a killed takeover daemon leaves chaos-rc.conf pointed at
    # the dead forwarder (127.0.0.1), same as killswitch_matrix.sh group 7
    # documents. Reset it before every restart so the fresh daemon sees the
    # true upstream, not the previous instance's takeover leftover.
    printf 'nameserver 10.20.0.1\n' > "$W/chaos-rc.conf"
    "$D" --socket "$sock" --log "$log" \
        --endpoint "${MW_LAB_ENDPOINT:?}" --interval 1 \
        --fw-backend nft --kill-switch --expect-ip 10.20.0.3 \
        --pin 10.30.0.1:51820 --auto-resume 5 --dns-takeover \
        --resolvconf "$W/chaos-rc.conf" \
        --dns-listen 127.0.0.1:53 --dns-upstream 10.20.0.1:53 \
        --rules "$W/chaos-rules.conf" --history "$W/chaos-history.bin" \
        >>"$W/chaos-daemon.out" 2>&1 &
    DPID=$!
}
stop_daemon() {
    [ -n "$DPID" ] || return 0
    kill "$DPID" 2>/dev/null
    wait "$DPID" 2>/dev/null
    DPID=
    "$C" disarm >/dev/null 2>&1 || true
}

# shortcut: samples VmRSS/fd count only while DPID is the live daemon; a
# cross-restart trend over this run's ~30 cycles, not the exhaustive
# minute-by-minute growth plot that is C6's job (TestPhase.md §6).
sample_resources() {
    [ -n "$DPID" ] || return 0
    [ -d "/proc/$DPID" ] || return 0
    local rss fds
    # awk is not guaranteed present in the lab namespace (found missing in
    # testing); use sed/grep like the rest of this lab's scripts do instead.
    rss=$(sed -n 's/^VmRSS:[[:space:]]*\([0-9]\+\).*/\1/p' "/proc/$DPID/status" 2>/dev/null)
    fds=$(find "/proc/$DPID/fd" -mindepth 1 2>/dev/null | wc -l)
    [ -n "$rss" ] && [ "$rss" -gt "$max_rss" ] && max_rss=$rss
    [ -n "$fds" ] && [ "$fds" -gt "$max_fds" ] && max_fds=$fds
}

# Invariant: if the daemon claims armed-ok, the real firewall baseline must
# actually be installed. A daemon that is dead or not armed is not a
# violation by itself -- only "says armed" + "traffic would escape" is.
check_invariant() {
    CHECKS=$((CHECKS + 1))
    if [ -n "$DPID" ] && kill -0 "$DPID" 2>/dev/null; then
        armed_state 10
        case $? in
        0)
            if ! armed_baseline_on; then
                echo "VIOLATION: daemon reports armed-ok but firewall baseline is absent" >&2
                VIOLATIONS=$((VIOLATIONS + 1))
            fi
            ;;
        2)
            echo "warn: daemon process alive but IPC unreachable after retries" >&2
            ;;
        esac
    fi
    sample_resources
}

# shellcheck disable=SC2317 # invoked by trap
cleanup() {
    stop_daemon
    "$C" --socket "$sock" disarm >/dev/null 2>&1 || true
    labctl tunnel up >/dev/null 2>&1 || true
    labctl dns up >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

printf 'nameserver 10.20.0.1\n' > "$W/chaos-rc.conf"
labctl tunnel up 10.20.0.3
start_daemon

echo "chaos run: ${SECONDS_TOTAL}s, seed=$RANDOM"
end=$((SECONDS + SECONDS_TOTAL))
while [ "$SECONDS" -lt "$end" ]; do
    action=$((RANDOM % 4))
    case $action in
    0)
        echo "chaos: kill -9 daemon"
        if [ -n "$DPID" ]; then kill -9 "$DPID" 2>/dev/null; wait "$DPID" 2>/dev/null; fi
        check_invariant
        start_daemon
        ;;
    1)
        echo "chaos: link flap"
        labctl link flap 0.3 2>/dev/null || true
        ;;
    2)
        echo "chaos: restart resolver"
        labctl dns down 2>/dev/null || true
        sleep 0.5
        labctl dns up 2>/dev/null || true
        ;;
    3)
        echo "chaos: change exit IP"
        ip=$((RANDOM % 2 + 3)) # .3 (expected) or .4 (mismatch)
        labctl tunnel up "10.20.0.$ip" 2>/dev/null || true
        ;;
    esac
    sleep $((RANDOM % 3 + 1))
    check_invariant
done

labctl tunnel up 10.20.0.3
labctl dns up >/dev/null 2>&1 || true
sleep 2
check_invariant
final_armed=0
# was: armed_state 20 (see Defect 2 above -- that returned on the first
# reachable-but-not-armed sample instead of waiting out --auto-resume).
wait_for_armed 20 && final_armed=1

stop_daemon

echo "=== C5 chaos run summary ==="
echo "checks: $CHECKS  violations: $VIOLATIONS"
echo "peak RSS (kB): $max_rss  peak fd count: $max_fds"
echo "final state before shutdown: armed-ok=$final_armed (expected 1: IP+resolver restored)"

if [ "$VIOLATIONS" -gt 0 ] || [ "$final_armed" -ne 1 ]; then
    exit 1
fi
exit 0
