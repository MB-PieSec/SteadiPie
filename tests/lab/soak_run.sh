#!/usr/bin/env bash
# Task C6 (TestPhase.md §6): soak run. Runs the real daemon (nft backend,
# kill switch, DNS takeover, IP checks) and the real CUI UI together in the
# namespace lab for at least one hour (MW_SOAK_SECONDS, default 3600), with
# periodic IP changes and settings applies, sampling RSS, fd count, thread
# count and CPU every minute. The analyzer fails on steady growth.
#
# Must run through tests/lab/lab.sh, with an X display the UI can open:
#   MW_ALLOW_INTEGRATION=1 MW_SOAK_OUT=$(pwd)/test-results/soak-1h \
#     tests/lab/lab.sh run -- bash tests/lab/soak_run.sh
#
# Build the measured binaries without sanitizers (ASan quarantine looks like
# an RSS leak): cmake -S . -B build-soak -DCMAKE_BUILD_TYPE=Release, build
# targets steadipie/steadipie-daemon/steadipiectl, then pass MW_BIN_DIR=...
#
# Short sanity run (MW_SOAK_ALLOW_SHORT=1 is refused for real C6 runs):
#   MW_SOAK_ALLOW_SHORT=1 MW_SOAK_SECONDS=90 MW_SOAK_SAMPLE_SECONDS=10 \
#     MW_SOAK_ACTION_SECONDS=3 MW_ALLOW_INTEGRATION=1 \
#     tests/lab/lab.sh run -- bash tests/lab/soak_run.sh
#
# Exit: 0 pass, 1 growth/process/action failure, 77 skipped (no nft/display).
set -u

: "${MW_LAB_STATE:?soak_run.sh must run inside tests/lab/lab.sh}"
: "${MW_LAB_ROOT:?soak_run.sh must run inside tests/lab/lab.sh}"

W=$MW_LAB_STATE
R=$MW_LAB_ROOT
BIN=${MW_BIN_DIR:-$R/build}
SECONDS_TOTAL=${MW_SOAK_SECONDS:-3600}
IP_PERIOD_S=${MW_SOAK_IP_PERIOD_S:-60}
MISMATCH_S=${MW_SOAK_MISMATCH_SECONDS:-4}
if [ "$SECONDS_TOTAL" -lt 3600 ] && [ "${MW_SOAK_ALLOW_SHORT:-0}" != "1" ]; then
    echo "FAIL: C6 requires >=3600s; set MW_SOAK_ALLOW_SHORT=1 only for sanity runs" >&2
    exit 2
fi
SAMPLE_S=${MW_SOAK_SAMPLE_SECONDS:-60}
ACTION_S=${MW_SOAK_ACTION_SECONDS:-10}
EXPECTED_IP=${MW_SOAK_EXPECTED_IP:-10.20.0.3}
MISMATCH_IP=${MW_SOAK_MISMATCH_IP:-10.20.0.4}
EXPECTED_IP=${EXPECTED_IP%.}
MISMATCH_IP=${MISMATCH_IP%.}
OUT=${MW_SOAK_OUT:-$R/test-results/soak-$(date +%Y%m%d-%H%M%S)}

slug=$(sed -n 's/^set(MW_PRODUCT_SLUG "\([^"]*\)".*/\1/p' "$R/CMakeLists.txt" | head -n1)
product=$(sed -n 's/^set(MW_PRODUCT_NAME "\([^"]*\)".*/\1/p' "$R/CMakeLists.txt" | head -n1)
[ -n "$slug" ] && [ -n "$product" ] || { echo "cannot derive product identity" >&2; exit 1; }
D=$BIN/$slug-daemon
UI=$BIN/$slug
C=$BIN/${slug}ctl
ANALYZE=$R/tests/lab/soak_analyze.py
IPC=$R/tests/lab/ipc_client.py
for f in "$D" "$UI" "$C" "$ANALYZE" "$IPC"; do
    [ -e "$f" ] || { echo "missing $f; build first" >&2; exit 1; }
done
[ -x "$D" ] && [ -x "$UI" ] && [ -x "$C" ] || {
    echo "missing executable in $BIN; build first" >&2
    exit 1
}
if ! nft list tables >/dev/null 2>&1; then
    echo "SKIP: nft is not permitted in this namespace" >&2
    exit 77
fi
if [ -z "${DISPLAY:-}" ]; then
    echo "SKIP: no X display for the UI (set DISPLAY)" >&2
    exit 77
fi
command -v python3 >/dev/null 2>&1 || { echo "missing python3" >&2; exit 1; }
command -v xwininfo >/dev/null 2>&1 || { echo "missing xwininfo for UI proof" >&2; exit 1; }
# ASan quarantine retains freed memory and looks like an RSS leak; C6 must
# measure normal (non-sanitizer) binaries for both daemon and UI.
for f in "$D" "$UI"; do
    if grep -a -q -e '__asan_init' -e '__tsan_init' "$f" 2>/dev/null; then
        echo "FAIL: $f is a sanitizer build; build Release (no ASan/TSan) and pass MW_BIN_DIR=..." >&2
        exit 1
    fi
done

mkdir -p "$OUT"
CSV=$OUT/metrics.csv
: > "$CSV"
: > "$OUT/action_errors.log"

sock="/run/$slug/daemon.sock"
rcfile=$W/soak-rc.conf
printf 'nameserver 10.20.0.1\n' > "$rcfile"
printf 'UTC' > "$W/soak-tz"
rm -f "$W/soak-tz-fail" "$W/soak-history.bin" "$W/soak-settings.conf"
printf 'home|||system||\n' > "$W/soak-profiles.conf"
printf 'site|soak.example|profile|home\n' > "$W/soak-rules.conf"
printf 'browser|/bin/true||home|0\n' > "$W/soak-apps.conf"
mkdir -p "$W/soak-cgroup"
export MW_TZ_MOCK_FILE="$W/soak-tz" MW_TZ_MOCK_FAIL_FILE="$W/soak-tz-fail"

DPID=
UPID=
ACTION_ERRORS=0
SAMPLE_ERRORS=0
PROCESS_FAIL=0
STEPS=0

cleanup() {
    [ -n "$UPID" ] && kill "$UPID" 2>/dev/null && wait "$UPID" 2>/dev/null || true
    [ -n "$DPID" ] && kill "$DPID" 2>/dev/null && wait "$DPID" 2>/dev/null || true
    "$C" disarm >/dev/null 2>&1 || true
    labctl tunnel up "$EXPECTED_IP" >/dev/null 2>&1 || true
    labctl dns up >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

labctl tunnel up "$EXPECTED_IP" >/dev/null 2>&1 || {
    echo "cannot set lab tunnel exit IP $EXPECTED_IP" >&2; exit 1; }
labctl dns up >/dev/null 2>&1 || true

"$D" --log "$OUT/daemon-events.log" \
    --endpoint "${MW_LAB_ENDPOINT:?}" --interval 1 \
    --fw-backend nft --kill-switch --expect-ip "$EXPECTED_IP" \
    --pin 10.30.0.1:51820 --auto-resume 10 \
    --dns-takeover --resolvconf "$rcfile" \
    --dns-listen 127.0.0.1:53 --dns-upstream 10.20.0.1:53 \
    --profiles "$W/soak-profiles.conf" --rules "$W/soak-rules.conf" \
    --apps "$W/soak-apps.conf" --history "$W/soak-history.bin" \
    --config "$W/soak-settings.conf" --cgroup-root "$W/soak-cgroup" \
    --tz-backend mock >>"$OUT/daemon.out" 2>&1 &
DPID=$!

armed=0
for _ in $(seq 1 200); do
    if ! kill -0 "$DPID" 2>/dev/null; then
        echo "FAIL: daemon exited during startup (see $OUT/daemon.out)" >&2
        exit 1
    fi
    if "$C" status 2>/dev/null | grep -q 'kill switch: armed-ok'; then
        armed=1
        break
    fi
    sleep 0.1
done
if [ "$armed" -ne 1 ]; then
    echo "FAIL: daemon did not arm within 20s (see $OUT/daemon.out)" >&2
    exit 1
fi

# Positive IPC handshake proof before starting the UI (same protocol field
# the UI's read_hello sends).
hello=$(python3 "$IPC" "$sock" '{"id":51,"cmd":"hello","protocol":1}' 2>>"$OUT/ipc.err") || {
    echo "FAIL: daemon hello handshake failed" >&2; exit 1; }
if ! python3 -c 'import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d.get("ok")==1 and d.get("protocol")==1 and d.get("version") else 1)' "$hello"; then
    echo "FAIL: daemon hello handshake rejected: $hello" >&2
    exit 1
fi
printf 'hello: %s\n' "$hello" >"$OUT/ui-proof.txt"

DISPLAY=$DISPLAY "$UI" >>"$OUT/ui.out" 2>&1 &
UPID=$!
ui_proof=0
for _ in $(seq 1 50); do
    if ! kill -0 "$UPID" 2>/dev/null; then
        break
    fi
    if DISPLAY=$DISPLAY xwininfo -name "$product" >"$OUT/ui-window.txt" 2>/dev/null &&
       grep -q 'Map State: IsViewable' "$OUT/ui-window.txt" &&
       grep -Eq 'Width: [1-9]' "$OUT/ui-window.txt"; then
        ui_proof=1
        break
    fi
    sleep 0.1
done
if [ "$ui_proof" -ne 1 ]; then
    echo "FAIL: UI window '$product' did not map (see $OUT/ui-window.txt, $OUT/ui.out)" >&2
    exit 1
fi
printf 'ui window: %s pid %s\n' "$product" "$UPID" >>"$OUT/ui-proof.txt"

ipc_ok=1
ipc_cmd() { # body
    local body=$1 out
    out=$(python3 "$IPC" "$sock" "$body" 2>>"$OUT/ipc.err") || {
        echo "ipc error: $body" >>"$OUT/action_errors.log"
        ACTION_ERRORS=$((ACTION_ERRORS + 1))
        return 1
    }
    case "$out" in
    *'"ok":1'*) return 0 ;;
    *)
        echo "ipc rejected: $body -> $out" >>"$OUT/action_errors.log"
        ACTION_ERRORS=$((ACTION_ERRORS + 1))
        return 1
        ;;
    esac
}

do_action() { # step
    local step=$1 kind phase body profiles apps rules
    kind=$((step % 6))
    phase=$(( (step / 6) % 2 ))
    case "$kind" in
    0)
        body=$(printf '{"id":40,"cmd":"set-settings","interval":%d,"endpoint_count":1,"endpoint0":"%s"}' "$((1 + phase))" "${MW_LAB_ENDPOINT:?}")
        ipc_cmd "$body"
        ;;
    1)
        if [ "$phase" -eq 0 ]; then
            rules='site|soak.example|profile|home\n'
        else
            rules='domain|*.soak.example|profile|home\nsite|soak-two.example|block|\n'
        fi
        body=$(printf '{"id":48,"cmd":"set-rules","rules":"%s"}' "$rules")
        ipc_cmd "$body"
        ;;
    2)
        if [ "$phase" -eq 0 ]; then
            profiles='home|||system||\nwork|||system||\n'
        else
            profiles='home|||system||\n'
        fi
        body=$(printf '{"id":28,"cmd":"set-profiles","profiles":"%s"}' "$profiles")
        ipc_cmd "$body"
        ;;
    3)
        if [ "$phase" -eq 0 ]; then
            apps='browser|/bin/true||home|0\n'
        else
            apps='browser|/bin/false||home|0\n'
        fi
        body=$(printf '{"id":30,"cmd":"set-apps","apps":"%s"}' "$apps")
        ipc_cmd "$body"
        ;;
    4)
        body=$(printf '{"id":47,"cmd":"set-appearance","theme":%d,"accent":%d,"reduce_motion":%d}' "$phase" "$(( (step / 6) % 8 ))" "$phase")
        ipc_cmd "$body"
        ;;
    5)
        if [ "$phase" -eq 0 ]; then
            body='{"id":43,"cmd":"set-dns","enabled":0,"mode":0,'
            body+='"takeover":0,"listen":"","upstream":"","doh":"","dot":""}'
        else
            body='{"id":43,"cmd":"set-dns","enabled":1,"mode":0,'
            body+='"takeover":1,"listen":"127.0.0.1:53",'
            body+='"upstream":"10.20.0.1:53","doh":"","dot":""}'
        fi
        ipc_cmd "$body"
        ;;
    esac
}

sample() { # elapsed phase
    if ! python3 "$ANALYZE" sample "$CSV" "$1" "$2" "$DPID" "$UPID"; then
        SAMPLE_ERRORS=$((SAMPLE_ERRORS + 1))
    fi
}

start=$SECONDS
next_action=$((start + ACTION_S))
next_sample=$((start + SAMPLE_S))
next_ip_flip=$((start + IP_PERIOD_S))
ip_on_mismatch=0
sample 0 initial

while :; do
    elapsed=$((SECONDS - start))
    [ "$elapsed" -ge "$SECONDS_TOTAL" ] && break
    now=$SECONDS
    if ! kill -0 "$DPID" 2>/dev/null; then
        echo "FAIL: daemon died at ${elapsed}s" >&2
        PROCESS_FAIL=1
        break
    fi
    if ! kill -0 "$UPID" 2>/dev/null; then
        echo "FAIL: UI died at ${elapsed}s" >&2
        PROCESS_FAIL=1
        break
    fi
    if [ "$now" -ge "$next_action" ]; then
        do_action "$STEPS"
        STEPS=$((STEPS + 1))
        next_action=$((now + ACTION_S))
    fi
    if [ "$now" -ge "$next_ip_flip" ]; then
        if [ "$ip_on_mismatch" -eq 0 ]; then
            if labctl tunnel up "$MISMATCH_IP" >/dev/null 2>&1; then
                ip_on_mismatch=1
                next_ip_flip=$((now + MISMATCH_S))
            else
                echo "ip flip error: cannot move tunnel to $MISMATCH_IP" >>"$OUT/action_errors.log"
                ACTION_ERRORS=$((ACTION_ERRORS + 1))
                next_ip_flip=$((now + IP_PERIOD_S))
            fi
        else
            if labctl tunnel up "$EXPECTED_IP" >/dev/null 2>&1; then
                ip_on_mismatch=0
                next_ip_flip=$((now + IP_PERIOD_S - MISMATCH_S))
            else
                echo "ip flip error: cannot restore tunnel to $EXPECTED_IP" >>"$OUT/action_errors.log"
                ACTION_ERRORS=$((ACTION_ERRORS + 1))
                next_ip_flip=$((now + IP_PERIOD_S))
            fi
        fi
    fi
    if [ "$now" -ge "$next_sample" ]; then
        sample "$((now - start))" sample
        next_sample=$((next_sample + SAMPLE_S))
        [ "$next_sample" -le "$now" ] && next_sample=$((now + SAMPLE_S))
    fi
    sleep 0.25
done

if ! labctl tunnel up "$EXPECTED_IP" >/dev/null 2>&1; then
    echo "ip flip error: cannot restore tunnel to $EXPECTED_IP before final sample" >>"$OUT/action_errors.log"
    ACTION_ERRORS=$((ACTION_ERRORS + 1))
fi
sleep 1
elapsed=$((SECONDS - start))
sample "$elapsed" final

[ -n "$UPID" ] && kill "$UPID" 2>/dev/null && wait "$UPID" 2>/dev/null || true
UPID=
[ -n "$DPID" ] && kill "$DPID" 2>/dev/null && wait "$DPID" 2>/dev/null || true
DPID=

echo "=== C6 soak run summary ==="
echo "duration: ${elapsed}s (requested ${SECONDS_TOTAL}s), actions: ${STEPS}, action errors: ${ACTION_ERRORS}, sample errors: ${SAMPLE_ERRORS}"
echo "output: $OUT"
python3 "$ANALYZE" analyze "$CSV" "$OUT"
rc=$?
if [ "$ACTION_ERRORS" -gt 0 ]; then
    echo "FAIL: $ACTION_ERRORS settings/IPC action(s) failed; see $OUT/action_errors.log"
    head -20 "$OUT/action_errors.log" >&2
    rc=1
fi
if [ "$SAMPLE_ERRORS" -gt 0 ]; then
    echo "FAIL: $SAMPLE_ERRORS sample(s) failed"
    rc=1
fi
if [ "$PROCESS_FAIL" -ne 0 ]; then
    rc=1
fi
if [ "$elapsed" -lt "$SECONDS_TOTAL" ] && [ "$PROCESS_FAIL" -eq 0 ]; then
    echo "FAIL: run ended early (${elapsed}s < ${SECONDS_TOTAL}s)"
    rc=1
fi
exit "$rc"
