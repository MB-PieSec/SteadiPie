#!/usr/bin/env bash
# Namespace lab: client <-> VPN gateway <-> internet, with a WireGuard tunnel,
# controlled exit IP, local IP-check/DNS/DoT/DoH servers and failure controls.
#
#   tests/lab/lab.sh check            # run the built-in self-check
#   tests/lab/lab.sh run -- <cmd...>  # run a command inside the client namespace
#
# Everything lives in a private user/mount/net/PID namespace and is destroyed
# when the command ends, including a failed run. MW_ALLOW_INTEGRATION=1 gates
# it (AGENTS.md §12); it never touches the host network or host /etc.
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
    strict_skip "MW_ALLOW_INTEGRATION=1 is not set (creates namespaces and nftables rules inside a private namespace)"
fi

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

usage() {
    echo "usage: tests/lab/lab.sh check | run -- <command...>" >&2
    exit 2
}

for tool in unshare ip nft wg tc python3 openssl curl; do
    command -v "$tool" >/dev/null 2>&1 || strict_skip "need $tool"
done

if [ "${1:-}" = "--inside" ]; then
    shift
    mode=${1:-check}
    [ $# -gt 0 ] && shift
else
    mode=check
    case "${1:-check}" in
    check)
        [ $# -le 1 ] || usage
        ;;
    run)
        shift
        [ "${1:-}" = "--" ] && shift
        [ $# -gt 0 ] || usage
        mode=run
        ;;
    *) usage ;;
    esac

    work=$(mktemp -d "${TMPDIR:-/tmp}/steadipie-lab.XXXXXX") || exit 1
    child=
    # shellcheck disable=SC2317 # invoked by traps
    # unshare ignores TERM while waiting; KILL makes --kill-child reap the
    # whole private PID namespace, which is the cleanup guarantee.
    outer_cleanup() {
        [ -n "$child" ] && kill -KILL "$child" 2>/dev/null
        rm -rf "$work"
    }
    # shellcheck disable=SC2317
    outer_stop() {
        if [ -n "$child" ]; then
            kill -KILL "$child" 2>/dev/null
            wait "$child" 2>/dev/null
            child=
        fi
        exit "$1"
    }
    trap outer_cleanup EXIT
    trap 'outer_stop 130' INT
    trap 'outer_stop 143' TERM HUP
    umask 077
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/key.pem" \
        -out "$work/cert.pem" -days 2 -subj '/CN=check.test' \
        -addext 'subjectAltName=DNS:check.test,DNS:dns.test,IP:10.20.0.1,IP:10.30.0.1' \
        >/dev/null 2>&1 || {
        echo "openssl could not create the lab certificate" >&2
        exit 1
    }
    cp "$work/cert.pem" "$work/bundle.pem"
    printf 'nameserver 10.20.0.1\n' > "$work/resolv.conf"
    wg genkey > "$work/client.key"
    wg pubkey < "$work/client.key" > "$work/client.pub"
    wg genkey > "$work/gw.key"
    wg pubkey < "$work/gw.key" > "$work/gw.pub"
    set -- "$mode" ${1+"$@"}
    if [ "$(id -u)" -eq 0 ]; then
        unshare -mnp --fork --kill-child --mount-proc env \
            MW_LAB_STATE="$work" MW_LAB_ROOT="$root" \
            bash "$here/lab.sh" --inside "$@" &
    else
        unshare -rmnp --fork --kill-child --mount-proc env \
            MW_LAB_STATE="$work" MW_LAB_ROOT="$root" \
            bash "$here/lab.sh" --inside "$@" &
    fi
    child=$!
    wait "$child"
    rc=$?
    child=
    exit "$rc"
fi

# ---- inside the private namespaces ----

set -e
W=${MW_LAB_STATE:?}
R=${MW_LAB_ROOT:?}

cleanup() {
    local p ns
    for p in "$W"/*.pid; do
        [ -f "$p" ] || continue
        kill "$(cat "$p" 2>/dev/null)" 2>/dev/null || true
    done
    for ns in client gw internet; do
        ip netns del "$ns" 2>/dev/null || true
    done
    return 0
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

mount --make-rprivate /
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /etc
mount -t tmpfs tmpfs /var/lib
mount -t tmpfs tmpfs /var/log
# On a real install systemd's StateDirectory= creates /var/lib/<slug> before
# the daemon ever starts (packaging/systemd/service.in). The private tmpfs
# mounted above has no such mechanism, so recreate that one directory here;
# the daemon itself never mkdir's its own state dir.
mkdir -p /run/netns /etc/ssl/certs /var/lib/steadipie
cp "$W/resolv.conf" /etc/resolv.conf
cp "$W/bundle.pem" /etc/ssl/certs/ca-certificates.crt
printf '127.0.0.1 localhost\n::1 localhost\n' > /etc/hosts
printf 'passwd: files\ngroup: files\nhosts: files dns\n' > /etc/nsswitch.conf
printf 'root:x:0:0:root:/root:/bin/sh\n' > /etc/passwd
printf 'root:x:0:\n' > /etc/group

export MW_LAB_STATE="$W" MW_LAB_ROOT="$R" MW_LAB_DIR="$here" \
    MW_LAB_CA="$W/bundle.pem" \
    MW_LAB_ENDPOINT="https://check.test:8443/ip" \
    MW_LAB_DNS_UPSTREAM="10.20.0.1:53" \
    MW_LAB_DNS_DOT="check.test:853" \
    MW_LAB_DNS_DOH="https://check.test:8443/dns-query" \
    MW_LAB_GW_NS=gw MW_LAB_INET_NS=internet
export PATH="$here:$PATH"

ip netns add client
ip netns add gw
ip netns add internet

ip link add ceth type veth peer name gwlan
ip link set ceth netns client
ip link set gwlan netns gw
ip link add gweth type veth peer name inet
ip link set gweth netns gw
ip link set inet netns internet

nsrun() { ip netns exec "$1" "${@:2}"; }

nsrun client ip link set lo up
nsrun client ip addr add 10.30.0.2/24 dev ceth
nsrun client ip link set ceth up
nsrun client ip route add default via 10.30.0.1 dev ceth

nsrun gw ip link set lo up
nsrun gw ip addr add 10.30.0.1/24 dev gwlan
nsrun gw ip addr add 10.20.0.2/24 dev gweth
nsrun gw ip addr add 10.20.0.3/32 dev gweth
nsrun gw ip link set gwlan up
nsrun gw ip link set gweth up
nsrun gw ip route add default via 10.20.0.1 dev gweth
nsrun gw sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
nsrun gw nft -f - <<'EOF'
table ip labnat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "gweth" ip saddr 10.77.0.0/24 snat to 10.20.0.3
        oifname "gweth" ip saddr 10.30.0.0/24 snat to 10.20.0.2
    }
}
EOF
echo 10.20.0.3 > "$W/exit_ip"

nsrun internet ip link set lo up
nsrun internet ip addr add 10.20.0.1/24 dev inet
nsrun internet ip link set inet up
nsrun internet ip route add default via 10.20.0.2 dev inet

nsrun gw ip link add wg0 type wireguard
nsrun gw wg set wg0 private-key "$W/gw.key" listen-port 51820 \
    peer "$(cat "$W/client.pub")" allowed-ips 10.77.0.2/32
nsrun gw ip addr add 10.77.0.1/24 dev wg0
nsrun gw ip link set wg0 up

nsrun client ip link add wg0 type wireguard
nsrun client wg set wg0 private-key "$W/client.key" \
    peer "$(cat "$W/gw.pub")" endpoint 10.30.0.1:51820 \
    allowed-ips 0.0.0.0/0 persistent-keepalive 1
nsrun client ip addr add 10.77.0.2/32 dev wg0

labctl dns up
labctl web up
labctl portal up
nsrun client labctl tunnel up

ok=0
for _ in $(seq 1 60); do
    if nsrun client curl -fsS --max-time 1 --cacert "$W/bundle.pem" \
        https://check.test:8443/ip >/dev/null 2>&1; then
        ok=1
        break
    fi
    sleep 0.2
done
if [ "$ok" -ne 1 ]; then
    echo "lab: endpoints did not come up" >&2
    for f in "$W"/*.log; do
        [ -f "$f" ] && { echo "== $f"; tail -20 "$f"; } >&2
    done
    exit 1
fi

if [ "$mode" = check ]; then
    nsrun client bash "$here/selfcheck.sh"
    rc=$?
else
    nsrun client "$@"
    rc=$?
fi
exit "$rc"
