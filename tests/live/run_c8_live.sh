#!/bin/sh
# C8 (TestPhase.md section 6) live Brave test orchestrator. Starts an
# unprivileged (--fw-backend mock) scratch daemon and a real Brave instance
# under a scratch HOME (never the owner's real $HOME -- AGENTS.md section 1.6),
# drives them via tests/live/c8_live.mjs over CDP, and writes a result
# bundle under test-results/, the same convention as the ORV scripts.
set -eu

# The daemon's instance lock/runtime dir is the product-wide /run/<slug>,
# which needs root outside a private namespace. Only the daemon gets a
# private user+mount namespace with a fresh tmpfs /run (never the host's
# /run or sudo). Brave and Node stay in the normal session so the browser's
# Wayland/X11/headless stack and loopback CDP work; the socket, profiles and
# cgroup root all live under the shared /tmp scratch directory.
if ! command -v unshare >/dev/null 2>&1; then
    echo "run_c8_live: unshare(1) required to isolate the daemon's /run" >&2
    exit 97
fi

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

node_bin=$(command -v node || true)
if [ -z "$node_bin" ]; then
    echo "run_c8_live: node not found" >&2
    exit 97
fi
brave_bin=$(command -v brave-browser || command -v brave || true)
if [ -z "$brave_bin" ]; then
    echo "run_c8_live: brave-browser not found; nothing to test live" >&2
    exit 98
fi
firefox_bin=$(command -v firefox || true)
pick_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}
cdp_port=$(pick_port)
echo_port=$(pick_port)
while [ "$echo_port" = "$cdp_port" ]; do echo_port=$(pick_port); done

mkdir -p "$root/test-results"

echo "run_c8_live: building current sources..." >&2
if ! cmake --build build -j"$(nproc)" >"$root/test-results/C8-build.log" 2>&1; then
    tail -n 60 "$root/test-results/C8-build.log" >&2
    echo "run_c8_live: build failed, see test-results/C8-build.log" >&2
    exit 1
fi

tmp=$(mktemp -d)
fakehome="$tmp/home"
mkdir -p "$fakehome"
daemon_dir="$tmp/daemon"
mkdir -p "$daemon_dir"
userdata="$tmp/brave-profile"
mkdir -p "$userdata"

socket="$daemon_dir/daemon.sock"
log="$daemon_dir/events.log"
profiles="$daemon_dir/profiles.conf"
rules="$daemon_dir/rules.conf"
apps="$daemon_dir/apps.conf"
history="$daemon_dir/history.bin"
config="$daemon_dir/settings.conf"
users="$daemon_dir/users.conf"
cgroup_root="$daemon_dir/cgroup"
mkdir -p "$cgroup_root"

id -u > "$users"
cat > "$profiles" <<'EOF'
# c8 live test profile: name|ip|country|tz_mode|tz_custom|locale
c8test|||custom|Europe/Paris|fr_FR.UTF-8
EOF
cat > "$rules" <<'EOF'
site|c8-local-sim.test|profile|c8test
site|example.com|profile|c8test
EOF
: > "$apps"
: > "$history"
: > "$config"
chmod 600 "$users" "$profiles" "$rules" "$apps" "$history" "$config"

daemon_bin="$root/build/steadipie-daemon"
native_host_bin="$root/build/steadipie-native-host"
extension_dir="$root/extension/chromium"
manifest_src="$root/build/steadipie-native-host.chromium.json"

[ -x "$daemon_bin" ] || { echo "run_c8_live: $daemon_bin missing" >&2; exit 97; }
[ -x "$native_host_bin" ] || { echo "run_c8_live: $native_host_bin missing" >&2; exit 97; }
[ -f "$extension_dir/manifest.json" ] || { echo "run_c8_live: $extension_dir/manifest.json missing" >&2; exit 97; }
[ -f "$manifest_src" ] || { echo "run_c8_live: $manifest_src missing" >&2; exit 97; }

# Wrapper so the real browser (which cannot pass our --socket flag) still
# talks to this scratch daemon instead of any system one.
wrapper="$tmp/native-host-wrapper.sh"
cat > "$wrapper" <<EOF
#!/bin/sh
exec "$native_host_bin" --socket "$socket" "\$@"
EOF
chmod +x "$wrapper"

# Native-messaging manifest, written only under the FAKE home (never the
# real one), reusing the real "name"/"allowed_origins" so the extension's
# fixed key-derived id still matches.
nmh_dir="$fakehome/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
mkdir -p "$nmh_dir"
nmh_name=$(sed -n 's/.*"name": *"\([^"]*\)".*/\1/p' "$manifest_src" | head -n1)
ext_id=$(sed -n 's/.*chrome-extension:\/\/\([^"/]*\).*/\1/p' "$manifest_src" | head -n1)
python3 - "$manifest_src" "$wrapper" "$nmh_dir/$nmh_name.json" <<'PYEOF'
import json, sys
src, wrapper, dst = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src) as f:
    m = json.load(f)
m["path"] = wrapper
with open(dst, "w") as f:
    json.dump(m, f)
PYEOF

daemon_pid=""
cleanup() {
    [ -z "$daemon_pid" ] || kill "$daemon_pid" 2>/dev/null || true
    pkill -f -- "--socket $socket" 2>/dev/null || true
    pkill -f -- "--user-data-dir=$userdata" 2>/dev/null || true
    i=0
    while pgrep -f -- "--user-data-dir=$userdata" >/dev/null 2>&1 &&
          [ "$i" -lt 20 ]; do
        sleep 0.1
        i=$((i + 1))
    done
    rm -rf "$tmp" 2>/dev/null || true
}
trap cleanup EXIT HUP INT TERM

unshare --user --map-current-user --mount --keep-caps sh -c '
    mount --make-rprivate / || exit 97
    mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run || exit 97
    exec "$@"
' sh "$daemon_bin" --socket "$socket" --log "$log" --profiles "$profiles" \
    --rules "$rules" --apps "$apps" --history "$history" \
    --config "$config" --users "$users" --fw-backend mock \
    --cgroup-root "$cgroup_root" >"$daemon_dir/daemon.out" 2>&1 &
daemon_pid=$!
i=0
while [ ! -S "$socket" ]; do
    i=$((i + 1))
    if [ "$i" -ge 200 ]; then
        echo "run_c8_live: daemon never opened its socket" >&2
        cat "$daemon_dir/daemon.out" >&2
        exit 1
    fi
    sleep 0.05
done

bundle="$root/test-results/C8-live-$(date +%Y%m%d-%H%M%S).txt"

rc=0
env \
  C8_CDP_PORT="$cdp_port" \
  C8_ECHO_PORT="$echo_port" \
  C8_PUBLIC_HOST=example.com \
  C8_LOCAL_HOST=c8-local-sim.test \
  C8_EXTENSION_ID="$ext_id" \
  C8_FIREFOX_BIN="$firefox_bin" \
  C8_BRAVE_BIN="$brave_bin" \
  C8_USER_DATA_DIR="$userdata" \
  C8_FAKE_HOME="$fakehome" \
  C8_DAEMON_BIN="$daemon_bin" \
  C8_DAEMON_SOCKET="$socket" \
  C8_DAEMON_LOG="$log" \
  C8_DAEMON_PROFILES="$profiles" \
  C8_DAEMON_RULES="$rules" \
  C8_DAEMON_APPS="$apps" \
  C8_DAEMON_HISTORY="$history" \
  C8_DAEMON_CONFIG="$config" \
  C8_DAEMON_USERS="$users" \
  C8_DAEMON_CGROUP_ROOT="$cgroup_root" \
  C8_EXTENSION_DIR="$extension_dir" \
  C8_DAEMON_PID="$daemon_pid" \
  DISPLAY="${DISPLAY:-:0}" \
  "$node_bin" "$root/tests/live/c8_live.mjs" >"$bundle" 2>&1 || rc=$?
cat "$bundle"
echo "result bundle: $bundle"
exit "$rc"
