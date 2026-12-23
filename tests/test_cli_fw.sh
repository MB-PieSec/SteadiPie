#!/usr/bin/env bash
# CLI firewall reporting/failure regressions (BUG-050, BUG-051).
# Runs in a private user+net namespace as namespace root, with a fake nft on
# PATH so no host firewall state is touched.
set -u

if [ "${1:-}" != "--inside" ]; then
    if [ "$#" -ne 1 ]; then
        echo "usage: test_cli_fw.sh /path/to/steadipiectl" >&2
        exit 2
    fi
    ctl=$1
    [ -x "$ctl" ] || {
        echo "test_cli_fw: missing executable $ctl" >&2
        exit 1
    }
    for tool in unshare timeout mount; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "test_cli_fw: $tool unavailable; skipping" >&2
            exit 77
        fi
    done
    if ! unshare --user --map-root-user --mount --net true >/dev/null 2>&1; then
        echo "test_cli_fw: user/mount/net namespace unavailable; skipping" >&2
        exit 77
    fi
    exec unshare --user --map-root-user --mount --net \
        bash "$0" --inside "$ctl"
fi
shift

if [ "$#" -ne 1 ]; then
    echo "usage: test_cli_fw.sh --inside /path/to/steadipiectl" >&2
    exit 2
fi
ctl=$1
if [ ! -x "$ctl" ]; then
    echo "test_cli_fw: missing executable $ctl" >&2
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "test_cli_fw: namespace did not map uid 0" >&2
    exit 1
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/cli-fw-XXXXXX") || exit 1
cleanup() {
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$tmp/bin"
# Isolate the product runtime marker path (BUG-161) from host /run.
mount --make-rprivate / || {
    echo "test_cli_fw: cannot make mounts private" >&2
    exit 1
}
mount -t tmpfs tmpfs /run || {
    echo "test_cli_fw: cannot mount private /run" >&2
    exit 1
}
cat > "$tmp/bin/nft" <<'EOF'
#!/bin/sh
count_file=${MW_FAKE_NFT_COUNT:?}
count=$(cat "$count_file" 2>/dev/null || echo 0)
count=$((count + 1))
printf '%s\n' "$count" > "$count_file"
if [ "${1:-}" = "list" ]; then
    if [ "${2:-}" = "tables" ]; then
        printf '%s\n' "${MW_FAKE_TABLES_OUTPUT:-table inet filter}"
        exit "${MW_FAKE_LIST_TABLES_EXIT:-0}"
    fi
    printf 'FAKE_NFT_TABLE_OUTPUT\n'
    exit "${MW_FAKE_LIST_EXIT:-1}"
fi
if [ "${MW_FAKE_CLEAR_FAIL:-0}" = "1" ] && [ "$count" -ge 2 ]; then
    exit 1
fi
exit "${MW_FAKE_APPLY_EXIT:-0}"
EOF
chmod 0755 "$tmp/bin/nft"
export PATH="$tmp/bin:$PATH"
export MW_FAKE_NFT_COUNT="$tmp/count"

fail() {
    echo "test_cli_fw: $*" >&2
    exit 1
}

# BUG-050: a failed revert clear must not report success or exit 0.
rm -f "$MW_FAKE_NFT_COUNT"
MW_FAKE_CLEAR_FAIL=1 timeout 15 "$ctl" fw apply --dev-revert-after=1 \
    >"$tmp/apply_fail.out" 2>"$tmp/apply_fail.err" </dev/null
rc=$?
[ "$rc" -ne 0 ] || fail "failed revert clear exited zero"
grep -Fq "COULD NOT REMOVE rules: revert timer failed; run 'steadipiectl disarm'" \
    "$tmp/apply_fail.err" ||
    fail "failed revert clear omitted exact failure/disarm message"
if grep -Fq "rules removed again" "$tmp/apply_fail.err"; then
    fail "failed revert clear claimed rules removed again"
fi
if grep -Fq "timer expired, rules removed" "$tmp/apply_fail.err"; then
    fail "failed revert clear reported timer expiry success"
fi
[ "$(cat "$MW_FAKE_NFT_COUNT")" = "2" ] ||
    fail "failed revert scenario did not run apply and clear"

# Clean revert still reports success and exits zero.
rm -f "$MW_FAKE_NFT_COUNT"
MW_FAKE_CLEAR_FAIL=0 timeout 15 "$ctl" fw apply --dev-revert-after=1 \
    >"$tmp/apply_ok.out" 2>"$tmp/apply_ok.err" </dev/null
rc=$?
[ "$rc" -eq 0 ] || fail "clean revert exited $rc"
grep -Fq "timer expired, rules removed" "$tmp/apply_ok.err" ||
    fail "clean revert did not report rules removed"
if grep -Eq "COULD NOT REMOVE|cannot start revert timer|revert timer failed" \
    "$tmp/apply_ok.err"; then
    fail "clean revert emitted error text"
fi
[ "$(cat "$MW_FAKE_NFT_COUNT")" = "2" ] ||
    fail "clean revert scenario did not run apply and clear"

# BUG-051: quiet nft probe must suppress nft stdout in fw status.
rm -f "$MW_FAKE_NFT_COUNT"
MW_FAKE_LIST_EXIT=0 timeout 15 "$ctl" fw status >"$tmp/status_yes.out" \
    2>"$tmp/status_yes.err"
rc=$?
[ "$rc" -eq 0 ] || fail "armed status exited $rc"
[ "$(cat "$tmp/status_yes.out")" = "armed: yes" ] ||
    fail "armed status output was $(cat "$tmp/status_yes.out")"
if grep -Fq "FAKE_NFT_TABLE_OUTPUT" "$tmp/status_yes.out"; then
    fail "armed status leaked nft table stdout"
fi
[ ! -s "$tmp/status_yes.err" ] ||
    fail "armed status wrote unexpected stderr"

rm -f "$MW_FAKE_NFT_COUNT"
MW_FAKE_LIST_EXIT=1 timeout 15 "$ctl" fw status >"$tmp/status_no.out" \
    2>"$tmp/status_no.err"
rc=$?
[ "$rc" -eq 0 ] || fail "unarmed status exited $rc"
[ "$(cat "$tmp/status_no.out")" = "armed: no" ] ||
    fail "unarmed status output was $(cat "$tmp/status_no.out")"
if grep -Fq "FAKE_NFT_TABLE_OUTPUT" "$tmp/status_no.out"; then
    fail "unarmed status leaked nft table stdout"
fi
[ ! -s "$tmp/status_no.err" ] ||
    fail "unarmed status wrote unexpected stderr"

# BUG-133: first lookup failing while the table is present in list tables
# still reports armed from the authoritative table listing.
rm -f "$MW_FAKE_NFT_COUNT"
MW_FAKE_LIST_EXIT=1 MW_FAKE_TABLES_OUTPUT="table inet steadipie" \
    timeout 15 "$ctl" fw status >"$tmp/status_present.out" \
    2>"$tmp/status_present.err"
rc=$?
[ "$rc" -eq 0 ] || fail "present-table probe status exited $rc"
[ "$(cat "$tmp/status_present.out")" = "armed: yes" ] ||
    fail "present-table probe status output was $(cat "$tmp/status_present.out")"

# BUG-133: nft probe failure must fail fw status instead of printing unarmed.
rm -f "$MW_FAKE_NFT_COUNT"
MW_FAKE_LIST_EXIT=1 MW_FAKE_LIST_TABLES_EXIT=1 \
    timeout 15 "$ctl" fw status >"$tmp/status_err.out" \
    2>"$tmp/status_err.err"
rc=$?
[ "$rc" -ne 0 ] || fail "probe-failure status exited zero"
[ ! -s "$tmp/status_err.out" ] ||
    fail "probe-failure status printed stdout"
grep -Fq "cannot read firewall state" "$tmp/status_err.err" ||
    fail "probe-failure status omitted error message"

# D7: tz-restore is a local recovery command for prerm; it restores the saved
# original zone via timedatectl argv and clears tz_applied. No host clock or
# timezone is touched because timedatectl is faked on PATH.
cat > "$tmp/bin/timedatectl" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "${MW_FAKE_TIMEDATECTL_LOG:?}"
exit "${MW_FAKE_TIMEDATECTL_EXIT:-0}"
EOF
chmod 0755 "$tmp/bin/timedatectl"
export MW_FAKE_TIMEDATECTL_LOG="$tmp/timedatectl.log"
cat > "$tmp/tz-settings.conf" <<'EOF'
tz_original = UTC
tz_applied = Europe/Berlin
EOF
chmod 0600 "$tmp/tz-settings.conf"
rm -f "$MW_FAKE_TIMEDATECTL_LOG"
timeout 15 "$ctl" tz-restore --config "$tmp/tz-settings.conf" \
    >"$tmp/tz.out" 2>"$tmp/tz.err"
rc=$?
[ "$rc" -eq 0 ] || fail "tz-restore exited $rc: $(cat "$tmp/tz.err")"
grep -Fq "timezone restored to UTC" "$tmp/tz.out" ||
    fail "tz-restore did not report restored zone"
grep -Fxq -- "--no-ask-password set-timezone UTC" "$MW_FAKE_TIMEDATECTL_LOG" ||
    fail "tz-restore did not call timedatectl with saved original"
grep -Fq "tz_applied = " "$tmp/tz-settings.conf" ||
    fail "tz-restore did not clear tz_applied"
timeout 15 "$ctl" tz-restore --config "$tmp/tz-settings.conf" \
    >"$tmp/tz2.out" 2>"$tmp/tz2.err" || fail "second tz-restore failed"
grep -Fq "timezone unchanged" "$tmp/tz2.out" ||
    fail "second tz-restore was not a no-op"
[ "$(wc -l < "$MW_FAKE_TIMEDATECTL_LOG")" -eq 1 ] ||
    fail "second tz-restore called timedatectl again"
timeout 15 "$ctl" tz-restore --help >"$tmp/tzhelp.out" 2>&1 ||
    fail "tz-restore --help failed"
grep -Fq "tz-restore" "$tmp/tzhelp.out" ||
    fail "tz-restore --help omitted command name"

# BUG-161: disarm writes the root-owned runtime marker before clearing so a
# live daemon disables its kill switch instead of reapplying rules later.
rm -f "$MW_FAKE_NFT_COUNT"
timeout 15 "$ctl" disarm >"$tmp/disarm.out" 2>"$tmp/disarm.err"
rc=$?
[ "$rc" -eq 0 ] || fail "disarm exited $rc: $(cat "$tmp/disarm.err")"
[ "$(cat "$tmp/disarm.out")" = "disarmed" ] ||
    fail "disarm output was $(cat "$tmp/disarm.out")"
[ ! -s "$tmp/disarm.err" ] ||
    fail "disarm wrote unexpected stderr: $(cat "$tmp/disarm.err")"
[ "$(cat "$MW_FAKE_NFT_COUNT")" = "1" ] ||
    fail "disarm did not run one nft clear transaction"
[ -f /run/steadipie/local-disarm ] ||
    fail "disarm did not write local-disarm marker"
[ "$(cat /run/steadipie/local-disarm)" = "1" ] ||
    fail "local-disarm marker content wrong"

# Marker write failure still clears (recovery must not be blocked) and warns.
rm -rf /run/steadipie
ln -s /tmp /run/steadipie
rm -f "$MW_FAKE_NFT_COUNT"
timeout 15 "$ctl" disarm >"$tmp/disarm2.out" 2>"$tmp/disarm2.err"
rc=$?
[ "$rc" -eq 0 ] || fail "disarm with bad runtime dir exited $rc"
[ "$(cat "$tmp/disarm2.out")" = "disarmed" ] ||
    fail "disarm with bad runtime dir lost output"
grep -Fq "could not notify a running daemon" "$tmp/disarm2.err" ||
    fail "disarm with bad runtime dir omitted warning"
[ "$(cat "$MW_FAKE_NFT_COUNT")" = "1" ] ||
    fail "disarm with bad runtime dir did not clear rules"
rm -f /run/steadipie

echo "test_cli_fw: all checks passed"
exit 0
