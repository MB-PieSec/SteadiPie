#!/bin/sh
# Opening the DNS listener before the log is deliberate, but a later startup
# failure must release it rather than leak its heap state.
set -eu

# The daemon's instance lock lives at the product-wide /run/<slug>/daemon.lock.
# Run the test in a private user+mount+net namespace with a fresh tmpfs /run
# so this test can never touch the host's lock or collide with another daemon.
if [ "${MW_TEST_SANDBOXED:-}" != "1" ]; then
    if ! command -v unshare >/dev/null 2>&1; then
        echo "test_daemon_startup: unshare(1) required to isolate /run" >&2
        exit 97
    fi
    exec unshare --user --map-current-user --mount --net --keep-caps \
        sh -c '
set -eu
mount --make-rprivate / || {
    echo "test_daemon_startup: cannot make mount tree private" >&2
    exit 97
}
mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run || {
    echo "test_daemon_startup: cannot mount private tmpfs on /run" >&2
    exit 97
}
base=${1##*/}
slug=${base%-daemon}
[ -n "$slug" ] || slug=$base
mkdir -p "/run/$slug" || exit 97
chmod 0755 "/run/$slug" || exit 97
# Hide an installed package users.conf so source-build tests keep the
# same-euid fallback in this private mount namespace.
if [ -e "/etc/$slug" ]; then
    mkdir -p /run/mw-test-empty-etc || exit 97
    mount --bind /run/mw-test-empty-etc "/etc/$slug" || exit 97
fi
if [ -e "/var/lib/$slug" ]; then
    mkdir -p /run/mw-test-empty-state || exit 97
    mount --bind /run/mw-test-empty-state "/var/lib/$slug" || exit 97
fi
if command -v ip >/dev/null 2>&1; then
    ip link set lo up || exit 97
elif command -v ifconfig >/dev/null 2>&1; then
    ifconfig lo up || exit 97
fi
export MW_TEST_SANDBOXED=1
exec sh "$0" "$@"
' "$0" "$@"
fi

daemon=$1
tmp=$(mktemp -d)
dpid=
cleanup() {
    [ -z "$dpid" ] || kill "$dpid" 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM

if "$daemon" --socket "$tmp/socket" --log "$tmp/missing/events.log" \
    --dns-listen 127.0.0.1:0 \
    --dns-doh https://resolver.test/dns-query >"$tmp/output" 2>&1; then
    echo "daemon unexpectedly started with an unavailable log path" >&2
    exit 1
fi

grep -q 'cannot open log' "$tmp/output" || {
    cat "$tmp/output" >&2
    echo "daemon failed before reaching the log-open check" >&2
    exit 1
}
if grep -q 'LeakSanitizer: detected memory leaks' "$tmp/output"; then
    cat "$tmp/output" >&2
    exit 1
fi

# Unknown timezone backend must be rejected before startup, never treated as
# linux by fallback.
if "$daemon" --socket "$tmp/socket-tz-bad" --log "$tmp/events-tz-bad.log" \
    --fw-backend mock --tz-backend bogus >"$tmp/tz-bad.out" 2>&1; then
    echo "daemon unexpectedly accepted an unknown --tz-backend" >&2
    exit 1
fi
grep -q -- '--tz-backend must be linux or mock' "$tmp/tz-bad.out" || {
    cat "$tmp/tz-bad.out" >&2
    echo "unknown --tz-backend failure did not name allowed backends" >&2
    exit 1
}

# BUG-144: a DoT startup failure must fail clearly, naming the TLS mode and
# upstream rather than falling back to plaintext DNS.
if "$daemon" --socket "$tmp/socket-dot-bad" --log "$tmp/events-dot-bad.log" \
    --dns-listen 127.0.0.1:0 --dns-dot 127.0.0.1:0 \
    >"$tmp/dot-bad.out" 2>&1; then
    echo "daemon unexpectedly started with an invalid DoT upstream" >&2
    exit 1
fi
grep -q 'cannot open DoT (TLS) upstream 127.0.0.1:0 on 127.0.0.1:0' \
    "$tmp/dot-bad.out" || {
    cat "$tmp/dot-bad.out" >&2
    echo "DoT startup failure did not name TLS mode and upstream" >&2
    exit 1
}

# A valid DoT configuration is visibly logged as TLS at startup.
"$daemon" --socket "$tmp/socket-dot" --log "$tmp/events-dot.log" \
    --dns-listen 127.0.0.1:0 --dns-dot 127.0.0.1:853 \
    >"$tmp/dot.out" 2>&1 &
dpid=$!
dot_logged=0
dot_alive=1
for _ in $(seq 1 100); do
    if ! kill -0 "$dpid" 2>/dev/null; then
        dot_alive=0
        break
    fi
    if grep -q 'dns forwarder on 127.0.0.1:0 -> DoT (TLS)' \
        "$tmp/events-dot.log" 2>/dev/null; then
        dot_logged=1
        kill -0 "$dpid" 2>/dev/null || dot_alive=0
        break
    fi
    sleep 0.1
done
if [ "$dot_logged" != 1 ] || [ "$dot_alive" != 1 ]; then
    cat "$tmp/dot.out" >&2
    [ ! -r "$tmp/events-dot.log" ] || cat "$tmp/events-dot.log" >&2
    echo "DoT startup marker=$dot_logged alive=$dot_alive" >&2
    exit 1
fi
kill -TERM "$dpid" 2>/dev/null || true
dot_rc=0
wait "$dpid" || dot_rc=$?
dpid=
if [ "$dot_rc" -ne 0 ]; then
    cat "$tmp/dot.out" >&2
    [ ! -r "$tmp/events-dot.log" ] || cat "$tmp/events-dot.log" >&2
    echo "valid DoT daemon exited with status $dot_rc" >&2
    exit 1
fi
