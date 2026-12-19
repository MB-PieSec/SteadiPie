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
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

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
