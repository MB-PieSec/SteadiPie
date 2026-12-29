#!/usr/bin/env bash
# End-to-end kill-switch test in a throwaway network namespace.
#
# It runs the real nft backend against a real firewall table, but only inside a
# private network namespace: nothing on the host is touched. The test CA and
# resolv.conf are bind-mounted inside a private mount namespace for the same
# reason. The daemon talks to a local HTTPS endpoint and DNS server over a veth
# pair, so every rule is exercised by real packets.
#
# Refuses to run without MW_ALLOW_INTEGRATION=1 (AGENTS.md §12). Needs unshare,
# nft, python3, openssl and curl; user namespaces when not run as root.
# Exit: 0 pass, 1 fail, 77 skipped (gate, missing tool, or nft forbidden here).
set -u

strict_skip() {
    echo "SKIP: $*" >&2
    if [ "${MW_STRICT_SKIPS:-0}" = "1" ]; then
        echo "FAIL: strict mode treats skip as failure: $*" >&2
        exit 1
    fi
    exit 77
}

if [ "${MW_ALLOW_INTEGRATION:-}" != "1" ]; then
    strict_skip "MW_ALLOW_INTEGRATION=1 is not set (creates a real nftables table inside a private network namespace)"
fi

if [ "${1:-}" != "--inside" ]; then
    here=$(cd "$(dirname "$0")" && pwd)
    root=$(cd "$here/../.." && pwd)
    bin=${MW_BIN_DIR:-$root/build}
    self="$here/$(basename "$0")"

    for f in steadipie-daemon steadipiectl; do
        [ -x "$bin/$f" ] || {
            echo "missing $bin/$f; build first: cmake --build build -j" >&2
            exit 1
        }
    done
    for tool in unshare nft python3 openssl curl; do
        command -v "$tool" >/dev/null 2>&1 ||
            strict_skip "need $tool"
    done

    work=$(mktemp -d "${TMPDIR:-/tmp}/mw-int.XXXXXX") || exit 1
    cp "$here/dns_server.py" "$here/https_server.py" \
        "$here/notify_probe.py" "$work/" || exit 1
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/key.pem" \
        -out "$work/cert.pem" -days 2 -subj '/CN=check.test' \
        -addext 'subjectAltName=DNS:check.test,IP:10.9.0.2' >/dev/null 2>&1 || {
        echo "openssl could not create the test certificate" >&2
        rm -rf "$work"
        exit 1
    }
    cp "$work/cert.pem" "$work/bundle.pem"
    chmod 600 "$work/bundle.pem"
    printf 'nameserver 10.9.0.2\n' > "$work/resolv.conf"
    printf 'nameserver 127.0.0.53\n' > "$work/stub.conf"
    printf 'nameserver 10.9.0.2\n' > "$work/upstream.conf"
    : > "$work/empty.conf"
    printf '203.0.113.55\n' > "$work/answer.txt"

    if [ "$(id -u)" -eq 0 ]; then
        unshare -mn env MW_WORK="$work" MW_BIN="$bin" MW_HERE="$here" \
            bash "$self" --inside
    else
        unshare -rmn env MW_WORK="$work" MW_BIN="$bin" MW_HERE="$here" \
            bash "$self" --inside
    fi
    rc=$?
    rm -rf "$work"
    exit $rc
fi

# ---- inside the network and mount namespace ----

# Isolate /run before the daemon creates its product lock: no host state.
# Preserve host /run/systemd underneath the tmpfs so resolved scenario E
# still sees the host's systemd-resolved shape (no host D-Bus is bound).
mount --make-rprivate / || {
    echo "could not make mount namespace private" >&2
    exit 1
}
RUNMIRROR="${MW_WORK:?}/host-run"
mkdir -p "$RUNMIRROR" || exit 1
mount --rbind /run "$RUNMIRROR" || {
    echo "could not mirror /run" >&2
    exit 1
}
mount -t tmpfs -o mode=0755,nodev,nosuid tmpfs /run || {
    echo "could not mount private /run tmpfs" >&2
    exit 1
}
mkdir -p /run/systemd || exit 1
if [ -e "$RUNMIRROR/systemd" ]; then
    mount --rbind "$RUNMIRROR/systemd" /run/systemd || exit 1
fi
umount -l "$RUNMIRROR" || exit 1
rmdir "$RUNMIRROR" || exit 1

W=${MW_WORK:?}
B=${MW_BIN:?}
H=${MW_HERE:?}
D=$B/steadipie-daemon
C=$B/steadipiectl
SLUG=${D##*/}
SLUG=${SLUG%-daemon}
PASS=0
FAIL=0
SKIP=0
DPID=
PEER=
LIS=

set_answer() {
    local tmp="$W/answer.txt.tmp.$$"
    printf '%s\n' "$1" > "$tmp" || return 1
    mv "$tmp" "$W/answer.txt"
}

chk() {
    if eval "$2"; then
        echo "PASS: $1"
        PASS=$((PASS + 1))
    else
        echo "FAIL: $1"
        FAIL=$((FAIL + 1))
    fi
}
skip() {
    echo "SKIP: $*" >&2
    SKIP=$((SKIP + 1))
}
summary() {
    echo "RESULT pass=$PASS fail=$FAIL skip=$SKIP"
    echo "SUMMARY integration_killswitch: run=$((PASS + FAIL)) passed=$PASS failed=$FAIL skipped=$SKIP"
}
fw_on() { "$C" fw status 2>/dev/null | grep -q 'armed: yes'; }
state_is() { "$C" --socket "$W/d.sock" status 2>/dev/null | grep -q "kill switch: $1"; }
expect_state() {
    local i
    for ((i = 0; i < ${2:-100}; i++)); do
        state_is "$1" && return 0
        sleep 0.2
    done
    return 1
}
expect_fw() {
    local i
    for ((i = 0; i < ${1:-100}; i++)); do
        fw_on && return 0
        sleep 0.2
    done
    return 1
}
expect_ready() {
    local i
    for ((i = 0; i < 100; i++)); do
        [ -s "$W/ready.txt" ] && grep -qx 'READY=1' "$W/ready.txt" && return 0
        sleep 0.1
    done
    return 1
}
# An unmarked UDP DNS query must not get an answer while blocked. Raw bytes so
# no NSS module can answer from elsewhere. A drop shows up either as a timeout
# or as EPERM from sendto (what nft's output drop returns to a UDP sender). The
# marked query is the control: the server is up, and only the mark is allowed.
dns_dropped() {
    python3 - <<'PY'
import socket, struct, sys
name = b'\x05check\x04test\x00'
q = (struct.pack('!HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + name +
     struct.pack('!HH', 1, 1))


def ask(marked):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    if marked:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x4d570001)
    try:
        s.sendto(q, ('10.9.0.2', 53))
    except PermissionError:
        return None
    try:
        s.recvfrom(512)
        return True
    except socket.timeout:
        return None


if not ask(marked=True):
    print('control failed: the marked query got no answer')
    sys.exit(1)
sys.exit(0 if ask(marked=False) is None else 1)
PY
}

# Waits for a line in the event log and for a pattern in a file. Both are
# written asynchronously by the daemon, so a bare grep right after starting it
# would race.
expect_log() {
    local i
    for ((i = 0; i < 100; i++)); do
        grep -q "$1" "$W/events.log" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}
expect_file() { # file, pattern
    local i
    for ((i = 0; i < 100; i++)); do
        grep -q "$2" "$1" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}
expect_count() { # file, pattern, minimum count
    local i n
    for ((i = 0; i < 100; i++)); do
        n=$(grep -c "$2" "$1" 2>/dev/null) || n=0
        [ "$n" -ge "$3" ] && return 0
        sleep 0.1
    done
    return 1
}
# Takes over $2 while $3 is the listen spec, so the port-53 rule can be tested.
# Any extra arguments are passed through (e.g. --nm-conf for scenario I).
start_takeover_daemon() { # expected IP, resolv.conf path, listen spec, [extra]
    local ip=$1 rc=$2 lis=$3
    shift 3
    rm -f "$W/d.sock"
    "$D" --socket "$W/d.sock" --log "$W/events.log" \
        --users "$W/users.conf" --nm-conf "$W/nm.conf" \
        --kill-switch --expect-ip "$ip" \
        --dns-listen "$lis" --dns-upstream 10.9.0.2:53 \
        --dns-takeover --resolvconf "$rc" "$@" >>"$W/daemon.out" 2>&1 &
    DPID=$!
}

# A plain unmarked client asks our forwarder over loopback; the forwarder's own
# upstream socket is marked, so it must work while everything else is blocked.
dns_forwarder_works() {
    python3 - <<'PY'
import socket, struct, sys
name = b'\x03www\x04test\x00'
q = (struct.pack('!HHHHHH', 0x4321, 0x0100, 1, 0, 0, 0) + name +
     struct.pack('!HH', 1, 1))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(q, ('127.0.0.1', 15353))
try:
    ans, _ = s.recvfrom(512)
except socket.timeout:
    print('no answer from the forwarder')
    sys.exit(1)
# The test DNS server answers every A query with 10.9.0.2, and the ID must be
# the client's own.
sys.exit(0 if ans[:2] == b'\x43\x21' and ans[-4:] == b'\x0a\x09\x00\x02'
         else 1)
PY
}
start_daemon() { # expected IP
    rm -f "$W/d.sock"
    "$D" --socket "$W/d.sock" --log "$W/events.log" \
        --users "$W/users.conf" \
        --endpoint https://check.test:8443/ip --interval 1 \
        --kill-switch --expect-ip "$1" \
        --auto-resume 30 >>"$W/daemon.out" 2>&1 &
    DPID=$!
}
# No endpoint, so the daemon stays blocked in INIT and only the forwarder runs.
start_dns_daemon() { # expected IP
    rm -f "$W/d.sock"
    "$D" --socket "$W/d.sock" --log "$W/events.log" \
        --users "$W/users.conf" \
        --kill-switch --expect-ip "$1" \
        --dns-listen 127.0.0.1:15353 --dns-upstream 10.9.0.2:53 \
        >>"$W/daemon.out" 2>&1 &
    DPID=$!
}
stop_daemon() {
    if [ -n "$DPID" ]; then
        kill "$DPID" 2>/dev/null
        wait "$DPID" 2>/dev/null
        DPID=
    fi
}
cleanup() {
    local rc=0 pid
    stop_daemon
    if [ -n "$PEER" ]; then
        kill "$PEER" 2>/dev/null
        wait "$PEER" 2>/dev/null
    fi
    if [ -f "$W/dns.pid" ]; then
        pid=$(cat "$W/dns.pid" 2>/dev/null || true)
        [ -n "$pid" ] && kill "$pid" 2>/dev/null
        sleep 0.05
        [ -n "$pid" ] && kill -KILL "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
    fi
    if [ -n "$LIS" ]; then
        kill "$LIS" 2>/dev/null
        wait "$LIS" 2>/dev/null
    fi
    if ! "$C" disarm >/dev/null 2>&1; then
        echo "FAIL: cleanup disarm failed; run steadipiectl disarm" >&2
        rc=1
    fi
    return "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

# A kernel or LSM that forbids nft inside a user namespace is not a bug in us.
if ! nft list tables >/dev/null 2>&1; then
    skip "nft is not permitted in this namespace"
    summary
    if [ "${MW_STRICT_SKIPS:-0}" = "1" ]; then
        echo "FAIL: strict mode rejects skipped scenarios" >&2
        exit 1
    fi
    exit 77
fi

mount --bind "$W/bundle.pem" /etc/ssl/certs/ca-certificates.crt || {
    echo "cannot bind the test CA" >&2
    exit 1
}
mount --bind "$W/resolv.conf" /etc/resolv.conf || exit 1
# Keep the host's systemd-resolved upstream list out of the way; scenario E
# mounts its own files under the same paths.
if [ -e /run/systemd/resolve/resolv.conf ]; then
    mount --bind "$W/empty.conf" /run/systemd/resolve/resolv.conf || exit 1
fi

# Use a private allow-list file so a host installation's /etc/<slug>/users.conf
# cannot make this namespace daemon refuse to start.
: > "$W/users.conf"
chmod 0600 "$W/users.conf"
TABLE=$("$C" fw dry-run | sed -n 's/^table inet \([^ ]*\) { }$/\1/p' | head -n 1)
if [ -z "$TABLE" ]; then
    echo "cannot read the table name from 'fw dry-run'" >&2
    exit 1
fi
ip link set lo up

echo "== A: boot with no network"
start_daemon 203.0.113.55
chk "blocks before any check succeeded" "expect_fw 100"
chk "state is blocked-no-connection" "expect_state blocked-no-connection 100"
chk "the startup failure is logged" "expect_log 'ip check failed'"

ip link add veth0 type veth peer name veth1 || exit 1
ip addr add 10.9.0.1/24 dev veth0
ip link set veth0 up
unshare -n sh "$H/ns_peer.sh" "$W" & PEER=$!
for _ in $(seq 1 50); do
    [ "$(readlink "/proc/$PEER/ns/net")" != "$(readlink /proc/self/ns/net)" ] &&
        break
    sleep 0.1
done
ip link set veth1 netns "$PEER" || exit 1
chk "arms once the network returns" "expect_state armed-ok 150"
chk "armed baseline ruleset is installed" fw_on
stop_daemon

echo "== B: mismatch, leak check, auto-resume"
set_answer 198.51.100.7
start_daemon 198.51.100.7
chk "arms with the matching address" "expect_state armed-ok 100"
chk "armed baseline ruleset exists" fw_on
set_answer 203.0.113.55
chk "a changed address blocks" "expect_fw 100"
chk "unmarked DNS is dropped" dns_dropped
chk "unmarked HTTPS is dropped" \
    "! curl -sS --max-time 2 --cacert '$W/bundle.pem' \
        --resolve check.test:8443:10.9.0.2 https://check.test:8443/ip \
        >/dev/null 2>&1"
set_answer 198.51.100.7
chk "the marked check auto-resumes" "expect_state armed-ok 150"
chk "armed baseline returns after resume" fw_on
stop_daemon

echo "== C: rules survive a crash; a restart reconciles them"
set_answer 203.0.113.55
start_daemon 198.51.100.7
chk "mismatch blocks" "expect_fw 100"
stop_daemon
chk "rules are still there after the daemon exits" fw_on
start_daemon 203.0.113.55
chk "restart arms and installs the armed baseline" \
    "expect_state armed-ok 100 && fw_on"
stop_daemon

echo "== D: READY is sent only after the ruleset exists"
set_answer 203.0.113.55
rm -f "$W/ready.txt" "$W/ready_nft.txt" "$W/notify.sock"
python3 "$W/notify_probe.py" "$W/notify.sock" "$W" "$TABLE" & LIS=$!
for _ in $(seq 1 50); do [ -S "$W/notify.sock" ] && break; sleep 0.1; done
rm -f "$W/d.sock"
NOTIFY_SOCKET="$W/notify.sock" "$D" --socket "$W/d.sock" \
    --log "$W/events.log" --users "$W/users.conf" --endpoint https://check.test:8443/ip --interval 1 \
    --kill-switch --expect-ip 198.51.100.7 \
    --auto-resume 30 >>"$W/daemon.out" 2>&1 &
DPID=$!
chk "READY=1 is received" expect_ready
chk "the ruleset existed at READY" "grep -q 'policy drop' '$W/ready_nft.txt'"
chk "the daemon is blocked" "expect_state blocked-ip-changed 100"
stop_daemon
kill "$LIS" 2>/dev/null
LIS=

echo "== E: systemd-resolved shape"
if [ ! -e /run/systemd/resolve/resolv.conf ]; then
    skip "no systemd-resolved on this host"
else
    mount --bind "$W/stub.conf" /etc/resolv.conf || exit 1
    mount --bind "$W/upstream.conf" /run/systemd/resolve/resolv.conf || exit 1
    set_answer 198.51.100.7
    start_daemon 203.0.113.55
    chk "blocks on the mismatch" "expect_fw 100"
    set_answer 203.0.113.55
    chk "resolves through the upstream list while blocked" \
        "expect_state armed-ok 150"
    chk "armed baseline ruleset exists" fw_on
    stop_daemon
fi

echo "== F: the local forwarder works while blocked"
start_dns_daemon 198.51.100.7
chk "blocks on startup" "expect_fw 100"
chk "forwarder answers over loopback" dns_forwarder_works
chk "the same query sent directly is still dropped" dns_dropped
chk "direct TCP DNS is dropped" \
    "! timeout 2 bash -c 'exec 3<>/dev/tcp/10.9.0.2/53' >/dev/null 2>&1"
chk "direct DoT TCP 853 is dropped" \
    "! timeout 2 bash -c 'exec 3<>/dev/tcp/10.9.0.2/853' >/dev/null 2>&1"
stop_daemon

echo "== G: resolv.conf takeover on port 53"
# NetworkManager is not running in this private network namespace; stub its
# CLI so the drop-in path is exercised without host D-Bus (scenario I replaces
# this stub with a logging one).
mkdir -p "$W/bin"
printf '#!/bin/sh\nexit 8\n' > "$W/bin/nmcli"
chmod +x "$W/bin/nmcli"
export PATH="$W/bin:$PATH"
printf 'nameserver 192.0.2.53\nsearch takeover.test\n' > "$W/rc.conf"
cp "$W/rc.conf" "$W/rc.orig"
rm -f "$W"/rc.conf.*-backup
start_takeover_daemon 198.51.100.7 "$W/rc.conf" 127.0.0.1:53
chk "takeover points resolv.conf at the forwarder" \
    "expect_file '$W/rc.conf' 'nameserver 127.0.0.1'"
chk "the file is marked as a takeover" \
    "grep -q 'DNS takeover active' '$W/rc.conf'"
stop_daemon
chk "a clean stop puts the original back" "cmp -s '$W/rc.conf' '$W/rc.orig'"

# A killed daemon must leave the file pointing at the forwarder (fail closed),
# and "ctl dns-restore" must recover it with no daemon running.
start_takeover_daemon 198.51.100.7 "$W/rc.conf" 127.0.0.1:53
chk "takeover applied again" \
    "expect_file '$W/rc.conf' 'nameserver 127.0.0.1'"
kill -9 "$DPID" 2>/dev/null
wait "$DPID" 2>/dev/null
DPID=
chk "a crash leaves the takeover in place" \
    "grep -q 'DNS takeover active' '$W/rc.conf'"
"$C" dns-restore "$W/rc.conf" >/dev/null 2>&1
chk "dns-restore recovers it without the daemon" \
    "cmp -s '$W/rc.conf' '$W/rc.orig'"

# resolv.conf has no port field, so a forwarder on another port must not take
# over: silently pointing the system at port 53 there would be wrong.
printf 'nameserver 192.0.2.53\n' > "$W/rc2.conf"
cp "$W/rc2.conf" "$W/rc2.orig"
rm -f "$W"/rc2.conf.*-backup
start_takeover_daemon 198.51.100.7 "$W/rc2.conf" 127.0.0.1:15353
chk "a listener off port 53 refuses the takeover" \
    "expect_log 'dns takeover incomplete' && expect_log 'dns startup takeover rolled back' && cmp -s '$W/rc2.conf' '$W/rc2.orig'"
stop_daemon

echo "== H: systemd-resolved takeover through resolvectl"
# A fake resolvectl records what the daemon asks for. This tests our argv and
# lifecycle, not systemd's behaviour (there is no resolved in this namespace).
mkdir -p "$W/bin"
printf '#!/bin/sh\nif [ "$1" = dns ] && [ "$#" -eq 2 ]; then printf "Link 1 (%%s):\\n" "$2"; exit 0; fi\nprintf "%%s\\n" "$*" >> "${MW_RESOLVED_LOG:?}"\nexit 0\n' \
    > "$W/bin/resolvectl"
chmod +x "$W/bin/resolvectl"
: > "$W/resolved.calls"
export MW_RESOLVED_LOG="$W/resolved.calls"
export PATH="$W/bin:$PATH"
printf 'nameserver 192.0.2.53\n' > "$W/rc3.conf"
cp "$W/rc3.conf" "$W/rc3.orig"
rm -f "$W"/rc3.conf.*-backup
ip route add default via 10.9.0.2 dev veth0 || exit 1
start_takeover_daemon 198.51.100.7 "$W/rc3.conf" 127.0.0.1:53
chk "the default-route link is pointed at the forwarder" \
    "expect_file '$W/resolved.calls' '^dns veth0 127.0.0.1$'"
# A route flap must set it again: DHCP or NetworkManager replaces link DNS.
ip route replace default via 10.9.0.2 dev veth0 metric 50 || exit 1
chk "an existing link is set again after a route change" \
    "expect_count '$W/resolved.calls' '^dns veth0 127.0.0.1$' 2"
# A new default route on another link must be picked up while running.
ip link add veth2 type veth peer name veth3 || exit 1
ip addr add 10.10.0.1/24 dev veth2
ip link set veth2 up
ip route replace default via 10.10.0.2 dev veth2 || exit 1
chk "a new default route is picked up from the netlink event" \
    "expect_file '$W/resolved.calls' '^dns veth2 127.0.0.1$'"
# A policy-routed VPN uses non-main tables (Throne table 2022), not /proc/net/route.
ip link add veth4 type veth peer name veth5 || exit 1
ip addr add 10.11.0.1/24 dev veth4
ip link set veth4 up
ip route add 10.99.0.0/16 via 10.11.0.2 dev veth4 table 2022 || exit 1
chk "a policy-table route link is picked up" \
    "expect_file '$W/resolved.calls' '^dns veth4 127.0.0.1$'"
stop_daemon
chk "all links have their earlier DNS restored on a clean stop" \
    "grep -qx 'dns veth0 ' '$W/resolved.calls' && grep -qx 'dns veth2 ' '$W/resolved.calls' && grep -qx 'dns veth4 ' '$W/resolved.calls'"
chk "the resolv.conf takeover was restored too" \
    "cmp -s '$W/rc3.conf' '$W/rc3.orig'"

echo "== I: NetworkManager DNS suppression"
# A fake nmcli records the reload; what is checked is our drop-in lifecycle, not
# NetworkManager's behaviour (there is none in this namespace).
cat > "$W/bin/nmcli" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "${MW_NM_LOG:?}"
if [ "${MW_NM_FAIL:-0}" = 1 ]; then exit 1; fi
exit 0
EOF
chmod +x "$W/bin/nmcli"
: > "$W/nm.calls"
export MW_NM_LOG="$W/nm.calls"
printf 'nameserver 192.0.2.53\n' > "$W/rc5.conf"
cp "$W/rc5.conf" "$W/rc5.orig"
printf '[main]\n# the user dropped this in\n' > "$W/nm.conf"
cp "$W/nm.conf" "$W/nm.orig"
start_takeover_daemon 198.51.100.7 "$W/rc5.conf" 127.0.0.1:53 \
    --nm-conf "$W/nm.conf"
chk "NetworkManager is told to stop managing DNS" \
    "expect_file '$W/nm.calls' '^general reload$' && expect_file '$W/nm.conf' '^dns=none$'"
chk "the drop-in carries the takeover marker" \
    "grep -q 'DNS takeover active' '$W/nm.conf'"
stop_daemon
chk "the previous drop-in is restored on a clean stop" \
    "cmp -s '$W/nm.conf' '$W/nm.orig'"
chk "NetworkManager is reloaded after the restore" \
    "[ \$(grep -c '^general reload$' '$W/nm.calls') -ge 2 ]"
chk "resolv.conf was restored as well" \
    "cmp -s '$W/rc5.conf' '$W/rc5.orig'"

# A nmcli that cannot reach NetworkManager must not leave a drop-in behind.
export MW_NM_FAIL=1
rm -f "$W/nm2.conf"
start_takeover_daemon 198.51.100.7 "$W/rc5.conf" 127.0.0.1:53 \
    --nm-conf "$W/nm2.conf"
chk "a refusing nmcli leaves no drop-in and no backup" \
    "expect_log 'cannot make NetworkManager leave DNS alone' && [ ! -e '$W/nm2.conf' ] && [ ! -e '$W/nm2.conf.$SLUG-backup' ]"
stop_daemon
unset MW_NM_FAIL

echo "== J: IPv6 block and tunnel exception"
# Default rules must contain an explicit IPv6 drop. In the opt-in mode the
# output-interface name set accepts newly-created tunnels without index updates.
printf '%s\n' "$("$C" fw dry-run)" > "$W/ipv6.default.txt"
chk "IPv6 is dropped by default rules" \
    "grep -q 'meta nfproto ipv6 drop' '$W/ipv6.default.txt'"
printf '%s\n' "$("$C" fw dry-run --allow-ipv6-tunnel)" > "$W/ipv6.tunnel.txt"
chk "IPv6 tunnel exception uses interface-name globs" \
    "grep -q 'meta nfproto ipv6 oifname.*\"tun\*\".*\"wg\*\"' '$W/ipv6.tunnel.txt'"
chk "IPv6 default drop remains after the tunnel exception" \
    "grep -q 'meta nfproto ipv6 drop' '$W/ipv6.tunnel.txt'"

unset MW_NM_FAIL

echo "== K: DNS-over-HTTPS upstream"
export SSL_CERT_FILE="$W/bundle.pem"
rm -f "$W/d.sock"
"$D" --socket "$W/d.sock" --log "$W/events.log" \
        --users "$W/users.conf" \
    --kill-switch --expect-ip 198.51.100.7 \
    --dns-listen 127.0.0.1:15353 \
    --dns-doh https://10.9.0.2:8443/dns-query \
    >>"$W/daemon.out" 2>&1 &
DPID=$!
chk "DNS-over-HTTPS daemon starts while blocked" "expect_fw 100"
chk "DoH startup reports HTTPS, not a plain upstream" \
    "expect_log 'dns forwarder on 127.0.0.1:15353 -> DoH (HTTPS)'"
chk "a DNS query is answered through DoH POST" dns_forwarder_works
stop_daemon
unset SSL_CERT_FILE

echo "== L: DNS-over-TLS upstream"
export SSL_CERT_FILE="$W/bundle.pem"
rm -f "$W/d.sock"
"$D" --socket "$W/d.sock" --log "$W/events.log" \
        --users "$W/users.conf" \
    --kill-switch --expect-ip 198.51.100.7 \
    --dns-listen 127.0.0.1:15353 --dns-dot check.test:853 \
    >>"$W/daemon.out" 2>&1 &
DPID=$!
chk "DNS-over-TLS daemon starts while blocked" "expect_fw 100"
chk "DoT startup reports TLS, not a plain upstream" \
    "expect_log 'dns forwarder on 127.0.0.1:15353 -> DoT (TLS)'"
chk "a DNS query is answered through TLS framing" dns_forwarder_works
stop_daemon
unset SSL_CERT_FILE

summary
if [ "$FAIL" -ne 0 ]; then
    exit 1
fi
if [ "$SKIP" -gt 0 ] && [ "${MW_STRICT_SKIPS:-0}" = "1" ]; then
    echo "FAIL: strict mode rejects $SKIP skipped scenario(s)" >&2
    exit 1
fi
exit 0
