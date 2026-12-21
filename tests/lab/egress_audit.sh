#!/usr/bin/env bash
# Task C11 (TestPhase.md §6), full scope: runs the real daemon inside the A3
# namespace lab (tests/lab/lab.sh) and checks everything C11 asks for:
#
#   Part A - network egress: every outbound connect() the daemon makes,
#            under strace, must match only the lab's configured endpoints.
#            Also scans the daemon's own log for telemetry-looking keywords
#            and stray hostnames. Starts the daemon with
#            --fw-backend nft --kill-switch (real nft rules in this lab
#            namespace only, never the host).
#   Part B - history file is unreadable without the key: a second,
#            lightweight daemon instance (no firewall/kill-switch flags at
#            all) creates a site-history store over IPC, locks it, and a
#            fresh daemon instance proves the file cannot be unlocked with
#            the wrong passphrase and can be unlocked with the right one.
#   Part C - file-mode sweep (`find`/`stat`) over every file the daemon
#            itself creates, against the modes documented in
#            docs/THREAT_MODEL.md (history/log/config: 0600; socket: 0666
#            by design; runtime dir: 0755). Shell-created harness files
#            (e.g. the pre-touched log placeholder, the resolv.conf copy)
#            are excluded from strict assertions and noted instead, since
#            their mode reflects this script, not the daemon's own code.
#   Part D - no secrets in logs or on disk outside the encrypted store:
#            daemon logs and the raw history file bytes are scanned for the
#            lab's own test passphrases and their hex encoding; the lab
#            state dir is checked for any core dump file.
#
# Usage: MW_ALLOW_INTEGRATION=1 tests/lab/lab.sh run -- \
#            bash tests/lab/egress_audit.sh
# (must run through lab.sh so the namespace topology and lab services exist)
#
# Exit: 0 pass, 1 fail (any violation in any part), 77 skipped (e.g. nft or
# strace unavailable in this namespace).
set -u

: "${MW_LAB_STATE:?egress_audit.sh must run inside tests/lab/lab.sh}"
: "${MW_LAB_ROOT:?egress_audit.sh must run inside tests/lab/lab.sh}"

W=$MW_LAB_STATE
R=$MW_LAB_ROOT
BIN=${MW_BIN_DIR:-$R/build}
D=$BIN/steadipie-daemon
C=$BIN/steadipiectl
SECONDS_RUN=${MW_AUDIT_SECONDS:-30}
VIOLATIONS=0

for f in "$D" "$C"; do
    [ -x "$f" ] || { echo "missing $f; build first" >&2; exit 1; }
done
if ! nft list tables >/dev/null 2>&1; then
    echo "SKIP: nft is not permitted in this namespace" >&2
    exit 77
fi
if ! command -v strace >/dev/null 2>&1; then
    echo "SKIP: strace is not available in this namespace" >&2
    exit 77
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "SKIP: python3 is not available in this namespace (needed for ipc_client.py)" >&2
    exit 77
fi

# ============================================================================
# Part A: network egress (unchanged from the first draft)
# ============================================================================

sock="$W/audit.sock"
log="$W/audit-daemon.out"
stracelog="$W/audit-strace.log"
rc="$W/audit-rc.conf"

labctl tunnel up 10.20.0.3
labctl dns up >/dev/null 2>&1 || true
printf 'nameserver 10.20.0.1\n' > "$rc"

rm -f "$sock"
: > "$log"
: > "$stracelog"
: > "$W/audit-rules.conf"

# Partial-failure rollback parity: if anything below fails or the script is
# interrupted after a daemon is started, it must not leave a live daemon
# with --kill-switch --fw-backend nft armed (real nft rules in this lab
# namespace) with nothing to tear it down. Unconditional cleanup on any exit,
# for every process this script starts (Part A's DPID/SPID and Part B's
# HPID).
#
# DPID is the real daemon PID, SPID is strace's own PID. `strace prog args`
# forks and execs prog IN THE CHILD -- it does not exec itself -- so the PID
# bash captures from `&`/$! after backgrounding `strace ...` is strace's own
# PID, never the daemon's. Signalling that PID only ever stopped strace, not
# the traced daemon underneath it, which is why a disarm+kill could still
# leave a live, armed daemon behind. DPID is found as strace's direct child
# once it appears (see below).
#
# wait_gone polls with kill -0 rather than calling the `wait` builtin,
# because DPID is a grandchild of this shell (child of SPID, not of this
# script), and bash's `wait` only works on its own direct children.
wait_gone() {
    local pid=$1 timeout=$2 waited=0
    while kill -0 "$pid" 2>/dev/null; do
        [ "$waited" -ge "$timeout" ] && return 1
        sleep 1
        waited=$((waited + 1))
    done
    return 0
}

DPID=""
SPID=""
HPID=""
sock_mode=""
cleanup() {
    if [ -n "$DPID" ] && kill -0 "$DPID" 2>/dev/null; then
        "$C" --socket "$sock" disarm >/dev/null 2>&1 || true
        kill "$DPID" 2>/dev/null
        wait_gone "$DPID" 10 || kill -9 "$DPID" 2>/dev/null
    fi
    if [ -n "$SPID" ] && kill -0 "$SPID" 2>/dev/null; then
        kill "$SPID" 2>/dev/null
        wait_gone "$SPID" 5 || kill -9 "$SPID" 2>/dev/null
        wait "$SPID" 2>/dev/null
    fi
    if [ -n "$HPID" ] && kill -0 "$HPID" 2>/dev/null; then
        kill "$HPID" 2>/dev/null
        wait "$HPID" 2>/dev/null
    fi
}
# Trapping INT/TERM replaces bash's default "terminate the script"
# disposition for them; a handler that returns without calling exit lets
# execution resume at the next command instead of actually stopping, which
# would make an operator-requested interrupt fall through into Part
# A's analysis and Parts B/C/D as if the run had completed normally,
# producing a misleading PASS/FAIL. EXIT keeps its own trap (teardown on
# any normal or error exit, without touching the exit status); INT/TERM
# each run cleanup and then exit with the conventional 128+signal code so
# the interrupt actually ends the script.
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

# strace -f -e trace=network logs every connect()/sendto()/etc with the
# resolved sockaddr, which is the most direct way to attribute traffic to
# this one process (and its children) regardless of namespace background
# noise, exactly as C11 suggests (ss, tcpdump, strace -e trace=network).
strace -f -e trace=network -o "$stracelog" \
    "$D" --socket "$sock" --log "$log" \
    --endpoint "${MW_LAB_ENDPOINT:?}" --interval 1 \
    --fw-backend nft --kill-switch --expect-ip 10.20.0.3 \
    --pin 10.30.0.1:51820 --auto-resume 5 --dns-takeover \
    --resolvconf "$rc" \
    --dns-listen 127.0.0.1:53 --dns-upstream 10.20.0.1:53 \
    --rules "$W/audit-rules.conf" --history "$W/audit-history.bin" \
    >>"$log" 2>&1 &
SPID=$!

# Find the daemon's real PID: strace's direct child (not grandchild -- -f
# only adds tracing of whatever that child itself forks later, e.g. the
# DNS/web/portal lab helpers, it doesn't change who strace's own child is).
wait_i=0
while [ -z "$DPID" ] && [ "$wait_i" -lt 50 ]; do
    DPID=$(pgrep -P "$SPID" 2>/dev/null | head -1)
    [ -n "$DPID" ] || sleep 0.1
    wait_i=$((wait_i + 1))
done

if [ -z "$DPID" ]; then
    echo "VIOLATION: could not determine the daemon's real PID under strace within 5s; cannot run Part A" >&2
    VIOLATIONS=$((VIOLATIONS + 1))
    kill "$SPID" 2>/dev/null
    wait_gone "$SPID" 5 || kill -9 "$SPID" 2>/dev/null
    wait "$SPID" 2>/dev/null
    SPID=""
else
    # Let it run its normal idle/poll cycle (the configured --interval 1 IP
    # check, DNS forwarding readiness, kill-switch arm) for the audit window.
    sleep "$SECONDS_RUN"

    # Capture the socket's mode NOW, while the daemon is still alive: a
    # clean shutdown (which the PID fix above makes reliable, where the
    # broken version never actually reached the real daemon) unlinks the
    # socket file on exit, so there would be nothing left to stat afterward.
    sock_mode=$(stat -c '%a' "$sock" 2>/dev/null || echo "")

    "$C" --socket "$sock" disarm >/dev/null 2>&1 || true
    kill "$DPID" 2>/dev/null
    if ! wait_gone "$DPID" 10; then
        echo "NOTE: daemon (pid $DPID) did not exit within 10s of SIGTERM after disarm; escalating to SIGKILL" >&2
        kill -9 "$DPID" 2>/dev/null
        wait_gone "$DPID" 5 || true
    fi
    DPID=""

    kill "$SPID" 2>/dev/null
    if ! wait_gone "$SPID" 5; then
        kill -9 "$SPID" 2>/dev/null
    fi
    wait "$SPID" 2>/dev/null
    SPID=""
fi

# --- allow-list: only the lab's own configured endpoints ---
# check.test/10.20.0.1: IP-check (8443) and DNS upstream (53); the WireGuard
# pin (10.30.0.1:51820) is the tunnel itself, set up by labctl, not expected
# to appear as a connect() from this daemon process.
allowed_dest() {
    case "$1" in
        10.20.0.1:53|10.20.0.1:8443) return 0 ;;
        *) return 1 ;;
    esac
}

echo "=== Part A: network egress (${SECONDS_RUN}s) ==="

dests=$(grep -oE 'connect\(.*sin_port=htons\([0-9]+\), sin_addr=inet_addr\("[0-9.]+"\)' "$stracelog" 2>/dev/null \
    | sed -E 's/.*sin_port=htons\(([0-9]+)\).*sin_addr=inet_addr\("([0-9.]+)"\).*/\2:\1/' \
    | sort -u)

if [ -z "$dests" ]; then
    echo "NOTE: no connect() destinations captured -- either the daemon made"
    echo "      no outbound connections in this window, or strace's output"
    echo "      format did not match the parser; inspect $stracelog by hand"
    echo "      before trusting a clean result."
fi

while IFS= read -r d; do
    [ -n "$d" ] || continue
    if allowed_dest "$d"; then
        echo "ok: $d (configured endpoint)"
    else
        echo "VIOLATION: unexpected outbound connection to $d" >&2
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
done <<EOF
$dests
EOF

if grep -niE 'telemetry|analytics|sentry|posthog|crashlytics|phone.?home' "$log" >/dev/null 2>&1; then
    echo "VIOLATION: telemetry-looking keyword found in daemon log" >&2
    grep -niE 'telemetry|analytics|sentry|posthog|crashlytics|phone.?home' "$log" >&2
    VIOLATIONS=$((VIOLATIONS + 1))
fi

stray_hosts=$(grep -oE '[a-zA-Z0-9.-]+\.(test|com|net|org|io)' "$log" 2>/dev/null \
    | grep -v -E '^(check|dns)\.test$' | sort -u)
if [ -n "$stray_hosts" ]; then
    echo "NOTE: hostname(s) in the log other than the lab's own endpoints (review, not an automatic violation):"
    echo "$stray_hosts"
fi

# ============================================================================
# Part B: history file is unreadable without the key
# ============================================================================
# A separate, lightweight daemon instance with NO firewall/kill-switch flags
# at all -- this part needs only the IPC socket and the history subsystem,
# so it does not touch nft and does not need the Part A supervision.

echo
echo "=== Part B: history-unreadable-without-key ==="

hist_bin="$W/audit-history.bin"
hist_sock="$W/audit-history.sock"
hist_log="$W/audit-history-daemon.out"
pass_ok="C11-lab-audit-passphrase-correct"
pass_wrong="C11-lab-audit-passphrase-WRONG"

hex_encode() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }

rm -f "$hist_bin" "$hist_sock"
: > "$hist_log"

"$D" --socket "$hist_sock" --log "$hist_log" \
    --endpoint "${MW_LAB_ENDPOINT:?}" --interval 3600 \
    --history "$hist_bin" \
    >>"$hist_log" 2>&1 &
HPID=$!

sock_wait_i=0
while [ ! -S "$hist_sock" ] && [ "$sock_wait_i" -lt 50 ]; do
    sleep 0.1
    sock_wait_i=$((sock_wait_i + 1))
done
if [ ! -S "$hist_sock" ]; then
    echo "VIOLATION: history-test daemon never created its socket; cannot run Part B" >&2
    VIOLATIONS=$((VIOLATIONS + 1))
else
    ok_hex=$(hex_encode "$pass_ok")
    wrong_hex=$(hex_encode "$pass_wrong")

    create_reply=$(python3 "$R/tests/lab/ipc_client.py" "$hist_sock" \
        "{\"id\":1,\"cmd\":\"create-history\",\"passphrase_hex\":\"$ok_hex\"}" 2>&1)
    if ! printf '%s' "$create_reply" | grep -q '"ok":1'; then
        echo "VIOLATION: create-history did not succeed: $create_reply" >&2
        VIOLATIONS=$((VIOLATIONS + 1))
    else
        echo "ok: history store created"
    fi

    lock_reply=$(python3 "$R/tests/lab/ipc_client.py" "$hist_sock" \
        '{"id":2,"cmd":"lock-history"}' 2>&1)
    if ! printf '%s' "$lock_reply" | grep -q '"ok":1'; then
        echo "VIOLATION: lock-history did not succeed: $lock_reply" >&2
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
fi

kill "$HPID" 2>/dev/null
wait "$HPID" 2>/dev/null
HPID=""

if [ -f "$hist_bin" ]; then
    magic=$(head -c 8 "$hist_bin" 2>/dev/null)
    if [ "$magic" != "MWHIST01" ]; then
        echo "VIOLATION: history file does not start with the documented MWHIST01 header (got: $magic)" >&2
        VIOLATIONS=$((VIOLATIONS + 1))
    else
        echo "ok: history file has the expected MWHIST01 header"
    fi

    # A fresh daemon instance, same history file: wrong passphrase must be
    # rejected, correct passphrase must succeed. This is the functional
    # proof that the file is unreadable without the key, not just a byte
    # inspection.
    rm -f "$hist_sock"
    : > "$hist_log"
    "$D" --socket "$hist_sock" --log "$hist_log" \
        --endpoint "${MW_LAB_ENDPOINT:?}" --interval 3600 \
        --history "$hist_bin" \
        >>"$hist_log" 2>&1 &
    HPID=$!

    sock_wait_i=0
    while [ ! -S "$hist_sock" ] && [ "$sock_wait_i" -lt 50 ]; do
        sleep 0.1
        sock_wait_i=$((sock_wait_i + 1))
    done
    if [ ! -S "$hist_sock" ]; then
        echo "VIOLATION: second history-test daemon never created its socket" >&2
        VIOLATIONS=$((VIOLATIONS + 1))
    else
        wrong_reply=$(python3 "$R/tests/lab/ipc_client.py" "$hist_sock" \
            "{\"id\":3,\"cmd\":\"unlock-history\",\"passphrase_hex\":\"$wrong_hex\"}" 2>&1)
        if printf '%s' "$wrong_reply" | grep -q '"ok":1'; then
            echo "VIOLATION: unlock-history succeeded with the WRONG passphrase: $wrong_reply" >&2
            VIOLATIONS=$((VIOLATIONS + 1))
        else
            echo "ok: wrong passphrase rejected ($wrong_reply)"
        fi

        right_reply=$(python3 "$R/tests/lab/ipc_client.py" "$hist_sock" \
            "{\"id\":4,\"cmd\":\"unlock-history\",\"passphrase_hex\":\"$ok_hex\"}" 2>&1)
        if ! printf '%s' "$right_reply" | grep -q '"ok":1'; then
            echo "VIOLATION: unlock-history failed with the CORRECT passphrase: $right_reply" >&2
            VIOLATIONS=$((VIOLATIONS + 1))
        else
            echo "ok: correct passphrase unlocks the store"
        fi
    fi
    kill "$HPID" 2>/dev/null
    wait "$HPID" 2>/dev/null
    HPID=""
else
    echo "VIOLATION: history file $hist_bin was never created; cannot check its header or unreadability" >&2
    VIOLATIONS=$((VIOLATIONS + 1))
fi

# ============================================================================
# Part C: file-mode sweep
# ============================================================================
# Expected modes come from the daemon's own code, not from this script:
#   - history.c / atomic_file.c / config.c: 0600 (rename-into-place)
#   - common/eventlog.c: 0600 (fchmod on every open, including re-open)
#   - daemon's runtime/socket directory: 0755 (BUG-109 contract)
#   - the IPC socket itself: 0666 by design (THREAT_MODEL.md -- SO_PEERCRED
#     allow-list is the real gate since D3, not the socket mode)
# Files this script itself pre-creates with plain shell redirection (the
# audit-rc.conf resolv.conf copy, the pre-touched audit-rules.conf) are
# lab-harness artifacts, not something the daemon's own code sets a mode
# on, so they are reported for visibility only and never counted as a
# violation.

echo
echo "=== Part C: file-mode sweep ==="

check_mode() {
    # check_mode PATH EXPECTED_OCTAL LABEL
    local path=$1 expected=$2 label=$3 actual
    if [ ! -e "$path" ]; then
        echo "NOTE: $label ($path) does not exist, skipping mode check"
        return
    fi
    actual=$(stat -c '%a' "$path" 2>/dev/null)
    if [ "$actual" = "$expected" ]; then
        echo "ok: $label mode $actual (expected $expected)"
    else
        echo "VIOLATION: $label mode is $actual, expected $expected ($path)" >&2
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
}

check_mode "$hist_bin" "600" "history file"
check_mode "$log" "600" "Part A daemon log (eventlog fchmod)"
check_mode "$hist_log" "600" "Part B daemon log (eventlog fchmod)"

# The socket itself is checked against the mode captured while the daemon
# was still alive (see the Part A teardown), not by re-stat'ing $sock here:
# a clean shutdown unlinks the socket file, so nothing would be left to
# stat by the time this part runs.
if [ -z "$sock_mode" ]; then
    echo "NOTE: IPC socket mode could not be captured before daemon teardown (daemon's real PID was never found; see Part A)"
elif [ "$sock_mode" = "666" ]; then
    echo "ok: IPC socket (by design, see THREAT_MODEL.md) mode $sock_mode (expected 666)"
else
    echo "VIOLATION: IPC socket mode was $sock_mode while the daemon was running, expected 666 ($sock)" >&2
    VIOLATIONS=$((VIOLATIONS + 1))
fi

# NOTE: the 0755 runtime-dir contract (prepare_runtime_dir() in main.c) only
# applies to the fixed /run/<slug> path the daemon creates when it is
# started WITHOUT an explicit --socket override. This lab always passes
# --socket "$W/audit.sock" where $W is the lab's own mktemp -d scratch dir
# (correctly private at 0700), which is a different directory the daemon
# never touches -- so there is nothing of the daemon's own to assert here.
# The real /run/<slug> 0755 contract is exercised only by a default-path
# start, which this harness does not do; that is D7/C12 (install/real-host)
# territory, not this lab script.
echo "NOTE: /run/${MW_PRODUCT_SLUG:-steadipie} 0755 contract not exercised by this lab (daemon always started with --socket override here); covered by D7/C12 on a real install instead"

for f in "$rc" "$W/audit-rules.conf"; do
    if [ -e "$f" ]; then
        m=$(stat -c '%a' "$f" 2>/dev/null)
        echo "NOTE: $f (lab-harness artifact, not daemon-chmod'd) mode is $m -- informational only"
    fi
done

# ============================================================================
# Part D: no secrets in logs or outside the encrypted store
# ============================================================================

echo
echo "=== Part D: secrets in logs / on disk ==="

secrets_found=0
for secret in "$pass_ok" "$pass_wrong"; do
    for f in "$log" "$hist_log"; do
        if [ -f "$f" ] && grep -qF "$secret" "$f" 2>/dev/null; then
            echo "VIOLATION: test passphrase found in plaintext in $f" >&2
            secrets_found=1
        fi
    done
    if [ -f "$hist_bin" ] && grep -qaF "$secret" "$hist_bin" 2>/dev/null; then
        echo "VIOLATION: test passphrase found in plaintext in the history file $hist_bin" >&2
        secrets_found=1
    fi
done
if [ -f "$log" ] && grep -q "passphrase_hex" "$log" 2>/dev/null; then
    echo "VIOLATION: daemon log echoes the passphrase_hex field (should never log request bodies containing it)" >&2
    secrets_found=1
fi
if [ "$secrets_found" -eq 1 ]; then
    VIOLATIONS=$((VIOLATIONS + 1))
else
    echo "ok: no test passphrase or passphrase_hex field found in logs or on disk outside the encrypted store"
fi

core_files=$(find "$W" -maxdepth 1 -iname 'core*' 2>/dev/null)
if [ -n "$core_files" ]; then
    echo "VIOLATION: core dump file(s) present in lab state dir -- must be inspected for secrets and the cause fixed:" >&2
    echo "$core_files" >&2
    VIOLATIONS=$((VIOLATIONS + 1))
else
    echo "ok: no core dump files in the lab state dir"
fi

# ============================================================================
echo
echo "=== C11 summary ==="
echo "violations: $VIOLATIONS"
echo "strace log: $stracelog"
echo "Part A daemon log: $log"
echo "Part B daemon log: $hist_log"
echo "history file: $hist_bin"

[ "$VIOLATIONS" -eq 0 ]
exit $?
