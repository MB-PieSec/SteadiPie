# Behavior baseline (task A4)

Recorded 2026-12-16 from the tree at `ce6217e` (A3 confirmed) with the
`build-audit/asan-gcc` Debug build (GCC, ASan+UBSan). This file is the
reference for later consistency checks. It records what the code does today,
including its rough edges; later tasks must state clearly when behavior
intentionally changes.

Updated 2026-12-18 for Batch C rework 6: the daemon creates and validates
`/run/<slug>` itself when missing, incremental IPC receives reset framed
state after each frame, accepted sockets fail closed if the requested send
buffer cannot be set, subscribers reject extra input, and runtime DNS
rollback/shutdown recovery failures are covered by tests.

Updated 2026-12-18 for the consolidated Batch C hardening pass (rework 7,
awaiting confirmation): resolver takeover operations are descriptor-relative
and never follow resolver/backup/temp/parent symlinks, backup recovery
validates metadata and payload, daemon DNS status separates requested fields
from the active listener snapshot and reports per-backend state, runtime
rollback restores the previous listener/takeover when it can and reports
`rollback_failed` with the actual active snapshot when a rollback branch cannot,
runtime directory/lock validation is stricter, and `SSL_CERT_FILE` is a
validated trust-store replacement shared by HTTPS GET/POST/DoH and DoT.

Updated 2026-12-18 for the Batch C rework 7 follow-up (awaiting confirmation):
resolver marker writes classify the target on one `O_NOFOLLOW` descriptor and
reject hardlinked regular targets (capture also rejects hardlinked resolver
targets); backup ownership accepts root or effective uid and ignores gid;
backup unlink followed by directory `fsync` keeps (or recreates) the backup if
the `fsync` fails; temp names use 128-bit random suffixes and stale product
temp files from other pids are swept and each temp rename/sweep path
revalidates the captured inode/type before acting; `mw_rc_recover`/`steadipiectl
dns-restore` take/create and hold the same `/run/<slug>/daemon.lock` for the
recovery (one lock now spans resolv.conf plus NetworkManager leftovers on the
default command), refuse with `MW_ERR_BUSY` while the daemon lock is live, and
`dns-restore --help|-h` exits 0; daemon DNS updates the active kill-switch
ruleset config before commit and uses the precise rollback branches below,
preserves the first backend `last_error`, and uses a durable NetworkManager
reload-pending marker; runtime/lock permissions migrate legacy modes as
described below; empty `SSL_CERT_FILE` and any `SSL_CERT_DIR` fail closed,
libcurl CAPATH is disabled under an override, and DoH validates the CA override
at startup; the integration test mounts a private tmpfs `/run` and checks the
updated off-port takeover log lines and NM reload-refusal log.

Updated 2026-12-18 for the Batch C rework 7 review fixes (awaiting confirmation):
`mw_ksctl_set_config` explicitly reapplies the previous backend ruleset
snapshot after a failed new-config apply (and clears applied/rules flags if
that restore also fails, so a later sync retries); runtime DNS disable removes
firewall takeover rules before stopping takeover and restores the firewall
config if stop fails; fallback new listener restarts the requested takeover and
reconciles firewall takeover config; `mw_rc_recover` fails closed when the
product lock/runtime directory/lock cannot be created or acquired; default IPC
socket replacement is atomic via `renameat2` with stale-inode verification and
legacy fallback only when `renameat2` flags are unsupported; the mock firewall
backend supports `MW_FW_MOCK_FAIL_FILE` fault injection for tests; and tests
cover these paths plus local DoT TLS handshakes.

Updated 2026-12-18 for Batch C rework 8 (awaiting confirmation): runtime DNS
commits requested fields before refreshing rules/exempt hosts, resynchronizes
the active kill-switch ruleset config, separates requested from active state,
preserves the first specific `last_error`, and reports precise rollback and
fallback listener state; NetworkManager distinguishes absent `nmcli`/parent
from a present `nmcli` refusing reload and keeps a durable reload-pending
marker; resolver marker writes classify one `O_NOFOLLOW` fd, reject hardlinked
regular targets, sweep stale product temps with 128-bit names, recreate a
backup if directory `fsync` fails after unlink, and `mw_rc_recover`/`dns-restore`
create or open and hold the product lock; runtime directory/lock validation
migrates legacy 0750 dirs and 0640/0660/0400/0200 locks; empty `SSL_CERT_FILE`
and any `SSL_CERT_DIR` fail closed, libcurl CAPATH is disabled under an
override, and DoH validates the override at startup.

Updated 2026-12-18 for Batch C rework 10 (awaiting confirmation): default IPC
socket creation/close uses a nonblocking directory flock and atomic temp-bind +
`renameat2` publish with inode verification (details below); `mw_ksctl_set_config`
restores the old backend snapshot (or clears an absent table), sets
`resync_pending` when that restore fails so a later non-forced sync retries in
PAUSED/ARMED-empty states, and clears it only on successful sync; runtime DNS
disable removes firewall takeover rules before stopping takeover, and a failed
stop restores old firewall config; fallback reconciles requested takeover and
firewall config; on a failed firewall restore/reconcile sync the daemon sets
`d->nft_cfg` to the actual pre-restore snapshot that `mw_ksctl_set_config`
restored; recovery lock keeps the runtime dir fd open through acquisition and
re-anchors the lock path identity after flock with full metadata checks after
`fchmod`; tests add runtime firewall-update failure rollback, disable
stop-failure plus firewall-restore-failure snapshot, fallback reconcile
failure, paused retry, resolver marker/symlink rename failures with same-pid
temp skip, and IPC close-after-replacement, legacy close, CLOEXEC and stale
replacement coverage. `test_http` uses `MW_OPENSSL_EXECUTABLE`, builds API-only
checks without python/openssl, and its CAPATH strace assertion preflights/skips
when strace or ptrace is unavailable and checks common existing system CA
directories (not unconditional proof). The integration `/run` mirror uses
`--rbind` and preserves only host `/run/systemd` via rbind (no host `/run/dbus`
rw bind); an empty resolv bind failure exits.

Updated 2026-12-18 for Batch C rework 11 (awaiting confirmation):
`mw_ksctl_set_config` snapshots `old_pending` and, while pending, restores the
logical old blocked or user-rules ruleset instead of treating cleared 0/0
flags as "no product table"; `resync_pending` clears only after that exact
restore succeeds, or stays set on failure. The default IPC temp socket path
inode is captured immediately after bind behind a `have_ours` guard so failure
cleanup never compares uninitialized memory; dirfd close unlinks only when the
directory flock was acquired, and legacy close takes a nonblocking parent-dir
flock and verifies the recorded parent and socket identities before unlinking.
The integration `/run` mirror uses a lazy (`umount -l`) teardown. Tests add
pending blocked/user-rules second-`set_config` cases, `open_at` fchmod/listen
failure temp cleanup, close lock-busy (dirfd and legacy), mock-firewall
state-file snapshot assertions plus disable/fallback retry convergence,
failed-rename temp-removal assertions, and CMake-provided strace path/syscall
list. `docs/DNS.md` deduplicates the shared DoH/DoT CA-policy paragraph.

Updated 2026-12-18 for Batch D+E rework 2 (awaiting confirmation): the shared
atomic save helper splits parent/base, opens the parent once with `O_NOFOLLOW`
and validates that it is a directory owned by root or the effective uid and
not world-writable (group-writable trusted-group parents accepted; symlinked
ancestors remain a documented trusted-parent ceiling stated in the header and
threat model), then uses that same dirfd for `openat` temp creation
(`O_EXCL|O_NOFOLLOW|O_CLOEXEC`, random retry, `created` guard so failed
creation never unlinks anything), `renameat` publish and `unlinkat` cleanup
only of its own unique temp; temp fsync then parent fsync follows. Failures
before rename leave the target untouched and return `MW_ERR_IO`; a
post-rename directory fsync failure returns `MW_ERR_DURABILITY` with the
target already replaced, and all save callers (config/profiles/rules/apps/
history/daemon handlers) treat that as committed-with-warning instead of
rolling back memory or reporting failure. `eventlog` rejects `\n`/`\r` in a
write (`MW_ERR_INVALID`, nothing written) and `tail` drops an unterminated
newest line, then uses the byte preceding the window to decide whether the
oldest line is partial so exact-boundary/cut-newline windows stay correct;
daemon `log_line` scrubs CR/LF and marks its 256-byte truncation with `...`
for both sinks. `pin_host` parses optional userinfo (host after the last
`@`), bracket-validated IPv6 literals, and strict ASCII-digit ports 1..65535
(leading whitespace/`+`/junk rejected) even for numeric IPv4/IPv6 hosts,
returning `MW_ERR_INVALID` before any lookup or libcurl call; `mw_http_post`
unconditionally rejects `body_len > LONG_MAX` with `MW_ERR_RANGE`.

Updated 2026-12-18 for Batch H rework 4 (awaiting confirmation):
`set-kill-switch` on an already-enabled kill switch live-reconfigures without
reinitializing state, syncs the backend with the new config/expected IP, and
restores the old in-memory snapshot plus old backend ruleset on any apply
failure (`cannot update kill switch`); if even that restore fails it clears
applied flags and sets `resync_pending` with an explicit restore target
(clear, blocking rules, or user rules); shutdown warns, and the daemon poll
loop retries that target on its own timer regardless of IP-check endpoints.
Pending retry state resets its deadline and logged-failure flag whenever any
handler clears pending, and a previously logged failure logs one recovery line
when cleared outside the retry loop. When pending was already set, an actual
state transition replaces the pending target; if its sync fails and the
transition is not rolled back, the target follows the new current state, while
rolled-back transitions restore their prior pending target. Config-only,
initial-reconfigure, observe-unchanged, rule-update and other non-transition
syncs keep the existing pending target, so a disabled controller always retries
CLEAR even with stale blocked/armed state. A state transition failure with no
prior pending leaves pending clear for the next observation. When the expected
IP changes and a known public IP is available, the
handler re-observes that IP inside the same transaction (rollback on failure)
and schedules an immediate check when endpoints exist; without a known IP it
keeps state awaiting the next check, and a blocked state changing to match the
known IP still stays blocked unless auto-resume/user resume allows it (before
the controller's first `ARMED_OK`, startup wait permits that match to arm). The
controller init storage contract requires zero-initialized fresh storage;
re-init is transactional, and fresh zeroed init failure explicitly clears the
attempted backend; if clear fails, retained attempted cfg/expected/fw state
keeps fail-closed INIT with `resync_target=blocking` and
`resync_pending=1`, then retries blocking rules independently of endpoints
(daemon startup init failure still exits as before). Disabling calls
`mw_fw_clear` unconditionally when a firewall backend exists (nothing to clear
when no backend was opened) and replies `cannot disable kill switch` on clear
failure, keeping enabled/armed state and rules intact for retry. Shutdown warns
whenever the controller still has a blocked table, user-rules table, or
pending resync. Explicit CLI flags `--auto-resume`, `--allow-lan`,
`--allow-ipv6-tunnel` and `--pin` take precedence over persisted `ks_*` keys
(and `ks_expected` already loads only without `--expect-ip`), while config-only
exemptions still load. Re-pausing keeps the later of the existing deadline and
`now+seconds`; shorter/equal re-pauses leave the deadline unchanged rather than
shortening it.


Updated 2026-12-18 for Batch I (awaiting confirmation):
`mw_nft_ruleset` emits the first-match chain with explicit exception accepts
before the blanket drops they exempt: pins precede the DNS-takeover 53/853
drops and the IPv6 drop, IPv6 tunnel and allow-LAN accepts precede the IPv6
drop, and DNS-takeover drops remain before allow-LAN so direct LAN DNS stays
blocked. `mw_ksctl_set_user_rules` snapshots the whole controller and logical backend
flags before an ARMED_OK update; on apply/clear failure it restores the previous
controller snapshot and explicitly restores the old backend ruleset (or clears
the table when the old snapshot was empty), setting an explicit pending restore
target if that backend restore also fails; an empty update clears any
previously installed user-rules table instead of leaving it stale, and an empty
old user-rules snapshot normalizes to clear rather than a bogus user-rules
target. `steadipiectl fw apply --dev-revert-after` propagates a
failed timer clear through the child exit status, prints a COULD NOT REMOVE
message with the disarm hint and exits nonzero (the fork-failure fallback
checks its clear result too). Quiet `nft` probes (`nft_armed`, `fw status`,
daemon selftest) redirect stdout as well as stderr to `/dev/null`.

Updated 2026-12-19 for Batch J (awaiting confirmation):
Invalid `dns_mode` skips only the DNS block, so valid reconnect command keys
later in the same settings file still load. History put/forget/wipe operations
now have transactional `mw_history_put_save`, `mw_history_forget_save` and
`mw_history_wipe_save` variants: changes are made to a copy and adopted only
after the encrypted file save commits (`MW_OK` or `MW_ERR_DURABILITY`), while a
pre-commit failure leaves memory and disk unchanged. `site-action` rejects
empty, malformed or non-canonical site keys and requires the mismatch to still
match the current IP and remembered differing record; a fresh same-site report
other than the exact previous mismatch refreshes the stored seen/now IPs and
sequence number, while allow/remember late no-ops are preserved. The resolver exempt-host list and extension `site-visit`
exemption now share one collector, including configured reputation source hosts
when enabled plus requested and active DNS DoH/DoT hosts.

Updated 2026-12-19 for Batch T1 (awaiting confirmation):
`mw_rules_dns_decide` fails closed (`MW_RULES_DNS_REFUSE`) on any NULL
argument (set, profiles, qname, current IP or country); resolver tests cover
first-match ordering, multi-label wildcards and every NULL argument. A
disabled reconnect command is never executed, including manual `reconnect-run`
(which replies `reconnect command is disabled`), and the Run now button stays
disabled while reconnect is off; tests cover disabled no-run, validation
edges and the 15 s timeout/SIGKILL path.

Updated 2026-12-19 for Batch S (awaiting confirmation):
The Event log page keeps the newest 24 non-empty lines of the daemon tail
(skipping oldest overflow) instead of the oldest 24. `MW_UI_WINDOW_SIZE` is
guarded alongside `MW_UI_DEMO_STATE` by `#ifndef NDEBUG` so Release builds
ignore both debug-only UI env vars. Demo `fill_profiles` only populates the
second profile when count >= 2. `decode_passphrase` rejects bytes >= 0x7f as
well as controls and wipes the destination on decode failure; the UI
`history_call` wipes hex/request buffers on every exit after encoding
(including snprintf failure/truncation). UI IPC readers reject truncated
replies and validate into temporary state before committing, so malformed
replies leave live settings/mismatch state untouched; `read_selftest_check`,
`read_tz_status` and `read_reputation_settings` follow the same transactional
pattern.

Updated 2026-12-19 for Batch R (awaiting confirmation):
Extension manifest/background `configure_file` calls use `@ONLY`, preserving
JS template literals in generated files. The Chromium extension manifest
carries a fixed public `key` whose SHA-256-derived id is used in the
Chrome/Chromium native-messaging manifest `allowed_origins`; the package
installs that manifest under both `/etc/opt/chrome/native-messaging-hosts`
and `/etc/chromium/native-messaging-hosts` (Brave per-user path documented in
RECOVERY). Packaging now installs a desktop entry and SVG icon under
`share/applications` and `share/icons/hicolor/scalable/apps`, and a logrotate
snippet for `/var/log/<slug>/events.log` (weekly, 8 copies, compress,
copytruncate, root su) under `/etc/logrotate.d/<slug>`.

Updated 2026-12-19 for Batch P (awaiting confirmation):
The extension background updates its cached browser mode from every
`browser-context` reply and re-applies the WebRTC policy live when mode turns
on; a failed/rejected apply stays pending so a later reply for the same mode
retries (turning off logs that a previously applied browser setting remains
until the browser resets it). Native-host requests are bounded by a 5 s timeout
that resolves `{ok:0}`, warns and disconnects; callback-style
`runtime.sendMessage` callers send once and chain a returned thenable behind a
settled guard. Accept-Language dynamic-rule reconciliation runs through a
promise-chain queue so concurrent per-tab context lookups cannot allocate the
same rule id and lose one host's rule.

Updated 2026-12-19 for Batch O (awaiting confirmation):
The Firefox manifest requests `nativeMessaging`, `declarativeNetRequest` and
`host_permissions: ["<all_urls>"]` (Chromium keeps
`declarativeNetRequestWithHostAccess`); the README permission table documents
both browser models. Page-world `Date` is callable without `new` and returns
the target-zone string, while `new Date(...)`/statics keep native behavior.
`FakeDate.toLocaleString`/`toLocaleDateString`/`toLocaleTimeString` pass
through to the real Date methods with resolved options: explicit `timeZone`
wins, no option defaults to the target zone, omitted `locales` defaults to
the profile locale when present (explicit locales remain untouched), and
native default date/time fields (including `toLocaleString`'s time component)
are preserved. The
background removes/skips the per-host Accept-Language dNR rule when a
`browser-context` reply has mode 0 (off) or 2 (hardened-only), and installs
as before for modes 1, 3 and legacy replies without a mode.

Updated 2026-12-19 for Batch N (awaiting confirmation):
`mw_tz_capture` validates the backend's reported zone before storing it and
`mw_tz_restore` validates the stored original before calling `set`; the Linux
backend `set` validates its argument before invoking `timedatectl`, and its
`/etc/timezone` fallback rejects malformed/unknown ids. The IPv6
`/proc/net/if_inet6` parser skips tentative, optimistic, DADFAILED and
deprecated addresses (permanent/temporary usable addresses still count). The
IPFighter reputation parser stops score digits once the value exceeds 100, so
long digit runs cannot wrap into a fabricated verdict.

Updated 2026-12-19 for Batch M rework 1 (awaiting confirmation):
`steadipie-run` refuses a non-directory or final-symlink browser profile
directory, tightens an openable existing final directory to exact mode 0700,
and returns the validated directory fd instead of closing it. Firefox
`user.js` is written with `openat` relative to that fd, and the browser
profile argument is pinned via `/proc/self/fd/<N>` with the fd inherited
across exec, so swapping the path after validation cannot redirect prefs or
launch. `launch-prep` migrates the launcher process into its profile cgroup in
the root daemon (pidfd-pinned PID, peer UID check), so the forked child
inherits membership; a preparation or migration failure warns and launches
environment-only. A `waitpid` failure warns and exits 1 instead of reporting
status 0. `steadipie-hotkey` enables detectable auto-repeat and tracks the pressed
key state (with same-timestamp repeat-pair fallback), so holding the combo
sends one panic request per physical press.

Updated 2026-12-19 for Batch L (awaiting confirmation):
`set-profiles` rejects removing or renaming a profile still referenced by a
`require-profile` rule or a saved app, leaving profiles, rules, apps and disk
unchanged. `app` match rules are rejected as unsupported at parse/save time
(parser returns `MW_ERR_UNSUPPORTED`, `set-rules` replies
`app match rules are not supported`), removed from the Rules UI/header, and
documented as not enforced; `cgroup` rules remain the Tier-2 match key.
Legacy `rules.conf` app-match lines are discarded on load so valid
site/domain/cgroup rules still load.

Updated 2026-12-19 for Batch K (awaiting confirmation):
JSON parser limits now cover every declared IPC shape: `MW_JSON_MAX_MEMBERS`
is 29 at that point (now 30 with D8's `block_on_stop`; see the D8 update
above: 10 base kill-switch fields + 4 pins + 16 exemptions; status reaches 20)
and `MW_JSON_STR_MAX` is 16385 capacity (16384 decoded bytes, covering rules
text and event-log/paging strings); `events-export` reserves the trailing NUL byte for `mw_eventlog_read`.
`site-mismatches` JSON-escapes `seen_ip` and `now_ip` like the other mismatch
fields, so stored IPs with quotes/backslashes still produce valid JSON.
Clients and command-level tests use one fixed request id per command from the
shared table in §6 (including extension browser commands, selftest and
dashboard controls); native-host passthrough tests intentionally probe arbitrary
ids to verify transparent echo.

Updated 2026-12-22 for D8 (awaiting confirmation):
JSON `MW_JSON_MAX_MEMBERS` is 30 (10 kill-switch base fields now including
`block_on_stop` + 4 pins + 16 exemptions; status still reaches 20).
`ks_block_on_stop` defaults to 0; `--block-on-stop` is accepted only with
`--kill-switch`; `set-kill-switch` accepts optional numeric `block_on_stop`
0/1 (string/non-numeric or >1 rejected) and `kill-switch-settings` reports it.
A clean stop (SIGTERM/SIGINT) disarms unless `ks_block_on_stop` is on; a
systemd restart job (`$INVOCATION_ID` plus `systemctl list-jobs` showing
`restart`) leaves rules in place so the restart has no gap; under systemd an
unclear/failed job query leaves rules fail-closed; `kill -9` still leaves
rules. Fatal internal exits never run the clean-stop disarm. Clean stop
continues restoring DNS and timezone; crash leaves them for next-start
recovery. Documented in `docs/SHUTDOWN.md` and tested by
`tests/test_shutdown_semantics.c`.

Updated 2026-12-21 for Fix-V2 (BUG-140/141, awaiting confirmation):
`ARMED_OK` now always installs a persistent default-deny armed baseline
(`mw_nft_ruleset_armed()`), even with no user cgroup rules; the earlier
`ARMED_OK`-with-empty-rules "no table/policy-accept user-rules only" behavior
recorded in older notes is intentionally superseded. Output policy is `drop`;
first-match order is loopback accept, daemon mark accept, configured exempt
interfaces, pinned endpoints (tcp+udp), DNS-takeover udp/tcp 53 and 853 drops
when enabled, compiled user cgroup block/direct statements, IPv4
tunnel-interface accept over kernel link kinds `tun`, `wireguard`, `vti`,
`gre`, `sit`, `ip6tnl`, `ipip` and the recognized patterns, IPv6
tunnel-interface accept only with
`ipv6_allow_tunnel`, optional LAN, final IPv6 drop.
DNS-takeover drops precede user cgroup rules so a `direct` cgroup accept
cannot bypass them. `target_for_controller` returns the armed-baseline target
for `ARMED_OK` even with empty user rules; `rules_applied` is 1 in `ARMED_OK`
and 0 in blocked/cleared states; empty user-rule updates re-render the
baseline; `apply_backend_snapshot` restores the baseline when the old snapshot
had `rules_applied`. Only `PAUSED_BY_USER` and disabled states clear the
product table; resume/expiry/auto-resume restores the previous armed baseline
or blocked rules; clean exit or crash leaves the installed ruleset in place.
`docs/BEHAVIOR_BASELINE.md` historical entries above are left as written; §8
reflects the current contract.

Updated 2026-12-21 for Fix-W (BUG-084/092/137/142/143/144/146/147, awaiting confirmation):
Windows WFP render buffer now uses `MW_WFP_RULESET_MAX` (32 max-length app rules)
and the backend filter cap is 32*4+1=129 preserving filter key 0; Windows tests
split text-only `-win-test-wfp-rules` from read-only backend open/status smoke
`-win-test-wfp-backend`, and privileged timezone tests require explicit
`MW_STRICT_SKIPS=1` strict readback rather than passing on either outcome. The
test sandbox no longer self-reexecs after unshare (Valgrind default child tracing
stops at exec), retaining needed namespace-scoped caps in-place. DNS takeover
on port 53 keeps resolv.conf pointed at the forwarder when `resolvectl` refuses
(nonfatal warning, `resolved_state=2`/partial), DoT startup failures name
`DoT (TLS)`/upstream/listen/cause, and a successful DoT forwarder logs
`DoT (TLS)`. Gateway-less tunnel pin matching queries the owning interface's
WireGuard peer endpoints over generic netlink with a 500 ms bounded deadline
and requires every configured pin address+port to match a canonically compared
peer endpoint; missing/error/non-WireGuard peer lookup fails closed. The stale
INIT pause expectation in `test_daemon_controls` is removed (endpoint failure
already transitions to `blocked-no-connection` per BUG-138).

Contents:

1. Screenshot baseline
2. Binary help / no-help behavior and exact usage text
3. IPC protocol and the complete command list
4. Command-line flags and environment variables
5. Settings file keys (`settings.conf`)
6. Who calls which IPC command (client usage map)
7. Recorded inconsistencies / candidate bugs
8. Daemon lock, DNS takeover and lifecycle

---

## 1. Screenshot baseline

Harness: `scripts/ui_shots.sh <build-dir>` renders every state in
`src/ui/demo.c` selected by `MW_UI_DEMO_STATE`, with `CUI_THEME=dark|light`,
`MW_UI_WINDOW_SIZE=1280x800|900x600`, `CUI_SCREENSHOT`, `CUI_SCREENSHOT_FRAMES=180`,
using `build-audit/asan-gcc/steadipie`. In demo mode the UI opens no daemon
socket. On a display smaller than 1280x800 the script starts a nested
`Xephyr :99 -screen 1600x1000` (the host display here is 1366x768).

- **50 states × 4 variants = 200 images** in `docs/screenshots/`.
  Naming: `<state>.png` (1280x800 dark), `<state>-light.png` (1280x800 light),
  `<state>-min.png` (900x600 dark), `<state>-min-light.png` (900x600 light).
- Non-state images: `hero-c-dark.png`, `hero-c-light.png` (hand-made,
  R3), `win-hello.png` (Windows hello window). `README.md` and
  `SHA256SUMS` are not images. Tracked total: 204 files before adding
  `SHA256SUMS` (203 PNGs + README).
- Hashes of every PNG recorded in `docs/screenshots/SHA256SUMS`
  (`cd docs/screenshots && sha256sum *.png > SHA256SUMS`; 203 entries).
- Re-render changed all 200 state PNG bytes compared with the previously
  committed images (`git diff --stat docs/screenshots`: 200 files changed);
  the two hero images and `win-hello.png` were unchanged.

States (50, in script order):

```
dashboard-unreachable, dashboard-loading, dashboard-inactive,
dashboard-protected, dashboard-reduced-motion, dashboard-paused,
dashboard-blocked-ip, dashboard-blocked-no-connection,
dashboard-reputation-flagged,
eventlog, eventlog-empty, eventlog-loading, eventlog-unsafe,
eventlog-unsafe-empty,
settings, settings-dns, settings-loading, settings-unsaved,
settings-network, settings-network-unsaved, settings-appearance,
settings-timezone, settings-reconnect, settings-unreachable,
profiles, profiles-empty, profiles-loading, profiles-unsaved,
rules, rules-empty, rules-loading, rules-unsaved,
apps, apps-empty, apps-loading, apps-unsaved,
browser, browser-empty, browser-loading, browser-unsaved,
leak, leak-empty, leak-loading,
history, history-empty, history-loading, history-unlocked,
history-unreachable, history-list, history-mismatch
```

`docs/screenshots/README.md` still documents 45 states / 180 images and an
older state list (see §7, BUG-003).

Verification run: `scripts/ui_shots.sh "$PWD/build-audit/asan-gcc"` exited 0;
200 PNGs written, all non-empty; log in `/tmp/steadipie-a4-shots.log`.

---

## 2. Binary help / no-help behavior

All binaries built by CMake on Linux: `steadipie`, `steadipiectl`,
`steadipie-daemon`, `steadipie-run`, `steadipie-hotkey`,
`steadipie-native-host`. Windows cross-build binaries (built under
`build-win/`, not exercised under Wine in A4): `steadipie-win.exe`,
`steadipie-win-fw.exe`, `steadipie-win-svc.exe`, plus test executables.

| Binary | `--help` / `-h` behavior | Exit | Streams |
| --- | --- | --- | --- |
| `steadipiectl` | prints usage | 0 | usage on stderr, stdout empty |
| `steadipie-daemon` | prints usage | 0 | usage on stderr, stdout empty |
| `steadipie-hotkey` | prints usage | 0 | usage on stderr, stdout empty |
| `steadipie-run` | `--help`/`-h` prints usage; no arguments prints usage | 0 for `--help`/`-h`, 2 with no arguments | usage on stderr, stdout empty |
| `steadipie-native-host` | ignores every argument except `--socket PATH`; `--help` produces no output and waits on stdin until EOF | 0 | nothing |
| `steadipie` (UI) | ignores all CLI arguments; `--help` starts the GUI (timed out under `timeout 2`) | 124 (killed by timeout) | nothing |

Additional help/usage behavior:

- `steadipiectl --help` works only before a command; `fw`, `disarm`,
  `dns-restore` are dispatched before the global parser and handle
  `--help`/`-h` locally, printing usage and exiting 0 (including
  `fw dry-run --help`).
- `steadipiectl fw apply` without `--dev-revert-after` exits 2.
- `steadipie-daemon` unknown option prints usage and exits 1 (EXIT_FAILURE);
  `steadipie-hotkey` unknown option/argument prints usage and exits 2;
  `steadipie-run` unknown option prints usage and exits 2.
- UI debug-only env vars (compiled out with `NDEBUG`): `MW_UI_DEMO_STATE`
  (unknown name prints `unknown MW_UI_DEMO_STATE: <name>` and exits 1),
  `MW_UI_WINDOW_SIZE="WxH"` (`900..4096`; invalid values ignored; default
  1100x720).

### Exact usage text

`steadipiectl --help` (stderr):

```
usage: steadipiectl [--socket PATH] status
       steadipiectl fw dry-run [--pin IP:PORT]... [--allow-lan] [--dns-takeover] [--allow-ipv6-tunnel]
       steadipiectl fw apply --dev-revert-after SEC [--pin IP:PORT]... [--allow-lan] [--dns-takeover] [--allow-ipv6-tunnel]
       steadipiectl fw status
       steadipiectl disarm
       steadipiectl dns-restore [PATH]
       steadipiectl selftest [--drill]
       steadipiectl panic
       steadipiectl events-export [FILE]
```

`steadipie-daemon --help` (stderr):

```
usage: steadipie-daemon [--socket PATH] [--log PATH] [--profiles PATH] [--rules PATH] [--apps PATH] [--history PATH] [--endpoint URL]... [--interval SECONDS] [--geo-url URL] [--geo-db PATH]
       steadipie-daemon --kill-switch --expect-ip IP [--pin IP:PORT]... [--allow-lan] [--allow-ipv6-tunnel] [--auto-resume SEC] [--block-on-stop] [--fw-backend nft|mock] ...
       steadipie-daemon --dns-listen ADDR:PORT (--dns-upstream ADDR:PORT | --dns-doh HTTPS_URL | --dns-dot HOST:PORT) [--dns-takeover [--resolvconf PATH] [--nm-conf PATH]] ...
  --endpoint may be repeated (max 4); no endpoint is contacted by default.
  --interval is the fallback poll, 1-3600 seconds (default 5); network events trigger a check after 1s.
  --geo-url is an https:// URL containing {ip}; --geo-db is a MaxMind DB file.
  Use one geo source at most; neither is on by default.
  --dns-listen opens the plain-DNS forwarder and --dns-upstream is the
  server it forwards to (both literal IP:PORT; v6 in brackets). Or use --dns-doh for HTTPS or --dns-dot HOST:PORT for verified TLS. Port 53
  needs root, so the forwarder is off unless listen plus one upstream is given.
  --dns-takeover points steadipie at the forwarder and restores it when the
  daemon stops; it needs one listen address on port 53 (resolv.conf has
  no port field). It also points systemd-resolved at the forwarder when
  resolvectl is usable, and stops NetworkManager from changing DNS.
  --resolvconf and --nm-conf override those files, for containers and tests.
  The kill switch needs root with the nft backend; it holds traffic until the observed IP matches --expect-ip.
  --profiles is the profile file (default /var/lib/steadipie/profiles.conf);
  the UI writes it over IPC.
  --rules is the rule file (default /var/lib/steadipie/rules.conf);
  the UI writes it over IPC.
  --apps is the launchable app file (default /var/lib/steadipie/apps.conf);
  the Apps screen writes it over IPC.
  --history is the encrypted site history file (default
  /var/lib/steadipie/history.bin); a private key file (<path>.key) auto-unlocks
  it so site checks start on.
  --config is the settings file (default /var/lib/steadipie/settings.conf); it is loaded at startup and rewritten on every settings save.
  --cgroup-root is the cgroup v2 mount for per-app groups (default /sys/fs/cgroup).
```

`steadipie-run --help` (stderr, exit 0) and `steadipie-run` with no arguments (stderr, exit 2):

```
usage: steadipie-run [--socket PATH] [--cgroup-root PATH] [--netns]
            [--browser firefox|chromium] [--browser-root PATH]
            <profile> -- <command> [args...]
  Runs the command with the profile's timezone and locale in its
  environment, in the profile's cgroup group when the daemon
  prepared one. --netns isolates it in a private network
  namespace with loopback only (no external connectivity).
  --browser launches that browser kind with a dedicated
  per-profile profile directory and preset prefs/flags instead
  of a command (extra args after -- go to the browser).
  --browser-root overrides the browser profile directory and
  requires --browser.
  -h, --help  show this usage and exit.
```

`steadipie-hotkey --help` (stderr):

```
usage: steadipie-hotkey [--socket PATH] [--combo TEXT]
  combo: modifiers plus one key, e.g. Super+Shift+P (default Super+Shift+P)
```

`steadipiectl status` (stderr on failure; normal usage) shows current status
from the daemon; `steadipiectl fw dry-run` prints the nft ruleset to stdout.

Windows binaries (static usage from source; not runnable under Wine here):

- `steadipie-win-fw` (from `src/win/fw_main.c`):
  `<slug>-win-fw dry-run [--allow-lan] [--pin IP:PORT]... [--allow-interface NAME]... [--app-block PATH]... [--app-allow PATH]... [--app-only]`;
  `apply [same options] --dev-revert-after=<1..3600>`; `status | disarm`.
  No `--help` branch.
- `steadipie-win-svc` (from `src/win/svc_main.c`):
  `<slug>-win-svc install | uninstall | start | stop | status`. No
  `--help` branch; unknown args print usage and exit 2.
- `steadipie-win.exe` is the CUI window; `main(void)` style entry, no CLI
  arguments.

---

## 3. IPC protocol and command list

Implementation: `src/daemon/ipc_linux.c` (Unix socket) and
`src/daemon/ipc_win32.c` (named pipe). Requests are handled per connection in
`src/daemon/main.c` `handle_conn()`. A non-subscriber connection serves
exactly one request: once its reply is queued the daemon stops requesting
`POLLIN`, polls `POLLOUT` until the frame flushes, then closes; pipelined
requests are not read (the client gets at most the first reply and EOF).
`subscribe` keeps the connection open for pushed events.

Wire format (both directions):

```
2 bytes  version (big-endian) = MW_IPC_VERSION 1
4 bytes  body length (big-endian), max MW_IPC_MAX_BODY = 64 KiB
N bytes  JSON object body
```

- Windows named-pipe IPC: explicit peer-identity token check before reading a
  request (BUG-108): client process token must be SYSTEM, carry an enabled
  Administrators group, or carry an enabled INTERACTIVE group SID (S-1-5-4);
  disabled or deny-only group entries do not count; token query failures fail
  closed and the connection is closed without a reply.
  The DACL still restricts the pipe to SYSTEM/Administrators/INTERACTIVE and
  `PIPE_REJECT_REMOTE_CLIENTS` rejects remote clients (interactive-user parity
  model, no separate Windows SID allow-list file).
- Linux socket path default `/run/<slug>/daemon.sock`; runtime dir mode
  `0755` and socket mode `0666`, so any local user can connect and the
  `SO_PEERCRED` uid allow-list (TD2) is the sole authorization gate (rejects
  before parsing). Accepted daemon IPC sockets request a small kernel
  `SO_SNDBUF` (4096 bytes;
  the kernel may round/double/min-clamp it, so this is an approximate cap)
  so queued replies quickly apply `POLLOUT` backpressure instead of sitting
  in a large kernel buffer while the userspace one-frame queue stays empty.
  If that `setsockopt` fails the accepted connection is closed and the accept
  reports an error. The daemon takes a product-wide instance lock at
  `/run/<slug>/daemon.lock` before DNS/firewall/timezone/rules/socket setup
  (opened `openat` relative to the validated runtime-directory fd with
  `O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK` under a temporary
  `umask(0)` so the created mode is exactly `0600`). The lock must be a
  regular single-link file owned by root or the daemon euid with no special
  bits; existing locks matching legacy/restrictive modes `0640`, `0660`,
  `0400` or `0200` are migrated to `0600` with `fchmod`, and any other mode is
  rejected. A second daemon with any `--socket` value is rejected before those
  effects; only `EWOULDBLOCK`/`EAGAIN` is reported as "another instance is
  already running", other `flock` errors report the errno. After `flock` succeeds
  the daemon re-anchors the locked inode by `fstatat` relative to the
  runtime-dir fd and requires the same dev/ino/owner/nlink/no-special-bits/0600
  metadata; the EACCES legacy reopen also verifies the reopened fd is the same
  inode that was migrated. `/run/<slug>` is
  created by systemd `RuntimeDirectory` (0755), by a test's private `/run`
  namespace, or by the daemon itself (`mkdirat` under `/run` with a temporary
  `umask(0)` so the mode is exactly `0755` regardless of the process umask)
  when direct/manual startup finds it missing; an existing directory is opened
  with `O_DIRECTORY|O_NOFOLLOW`, must be owned by root or the daemon user and
  have no special bits (`mode & 07000 == 0`); an owned legacy `0750` directory
  is migrated to `0755` with `fchmod`, and any other mode is rejected,
  otherwise startup fails with a recovery hint. For the default socket path the daemon uses
  `mw_ipc_server_open_at(runtime_dir_fd, "daemon.sock", ...)`: it takes a
  nonblocking exclusive directory flock to serialize cooperating creators,
  binds a private temp socket in the validated directory
  (`/proc/self/fd/N/.<slug>-sock-<pid>-<random>`), captures the temp path
  inode with `fstatat` immediately after bind (not `fstat(fd)`, because a
  Linux socket fd reports the sockfs inode) behind a `have_ours` guard so
  failure cleanup never compares uninitialized identity, sets mode `0666`
  with `fchmod`, listens, then publishes atomically with
  `renameat2(RENAME_NOREPLACE)` when absent or `RENAME_EXCHANGE` over a stale
  socket. Temp and published paths are
  re-verified against the captured `ours` inode (socket type and exact
  dev/ino) before rename/unlink; after exchange it also verifies the displaced
  temp inode matches the inspected stale socket. Swap-back happens only when
  both the published name and displaced inode match; cleanup never unlinks an
  unknown entry or temp path unless its socket inode is verified. Failure
  cleanup and close stay anchored to the validated runtime-directory fd; the
  server retains a duplicate dir fd via `F_DUPFD_CLOEXEC` until close, and the
  daemon closes its own copy after the socket opens. Dirfd close unlinks only
  when its nonblocking directory flock was acquired; legacy path close takes a
  nonblocking parent-directory flock and verifies the recorded parent-dir
  dev/ino plus the published socket dev/ino before unlinking. Only when
  `renameat2` flags are unsupported (`ENOSYS`/`EINVAL`/`EOPNOTSUPP`)
  does it fall back to the legacy path-based bind/unlink helper. Custom
  `--socket` paths remain on the legacy helper. The lock fd is held for daemon
  lifetime and the lock file is never unlinked (it may remain after clean
  exit).
- `SO_PEERCRED` pid/uid/gid collected on Linux (`mw_ipc_ctx_peer`); peer uid
  is used by `launch-prep` to verify the migrated PID, and is checked at accept,
  before reading or parsing any frame, against root, the allow-list
  (`--users`, default `/etc/<slug>/users.conf` when present), or the daemon
  euid fallback when no strict users file exists. A strict users file must be
  a regular file owned by root or the daemon euid and not group/world
  writable. Authorized peers pass a per-uid token-bucket rate limit (burst
  1024, refill 16 connections/s) and a per-uid cap of 16 pending slots
  (global cap 32), so one uid cannot starve another. Unauthorized, rate-limited
  and over-cap peers are closed before entering a pending slot and logged at
  most five lines per uid per minute (with suppressed summaries).
- Request body must be a flat JSON object: `{"id":<uint>,"cmd":"<name>", ...}`.
  `id` and `cmd` are required for dispatch; replies echo the same `id`.
- Success reply: `{"id":N,"ok":1, ...fields}`. Error reply:
  `{"id":N,"ok":0,"error":"<text>"}`.
- `subscribe` success: `{"id":N,"ok":1,"subscribed":1}`, then the daemon keeps
  the connection open and pushes `ip-changed` events:
  `{"event":"ip-changed","ip":"...","family":<int>,"tunnel":<int>,"since":<uint>,"country":"...","city":"...","timezone":"..."[,"loc":"lat,lon"]}`
  (geo fields only when geo has data; `loc` only when coordinates exist).
  Subscribers share the daemon's 32 bounded IPC slots (`MW_IPC_PENDING`,
  at most 16 per uid) with ordinary requests. Idle/incomplete requests
  expire after 2 s.
  Subscriber events use a one-frame output queue; while output is pending
  only `POLLOUT` is polled. `mw_ipc_conn_send` queues one frame and returns
  `MW_ERR_TIMEOUT` while it is queued, or `MW_ERR_BUSY` if a frame is already
  queued. Queued subscriber output expires 2 s after it is queued and the
  subscriber is closed/logged; a broadcast event hitting a full subscriber
  queue is dropped (logged) without closing the subscriber. A subscriber
  whose ack cannot be queued (busy/error) is not marked subscribed.
  Subscribers are push-only after subscribe: the connection polls `POLLIN`
  only to notice a peer close or reject an extra frame (closed and logged as
  unexpected input). Non-subscriber replies also flush via `POLLOUT` and are
  closed once the frame is delivered. `mw_ipc_conn_recv_nonblocking` resets
  its frame state after `MW_OK`, so a second call reads the next frame; the
  returned body pointer remains valid until the next receive call or close.
- Max flat JSON decoded string value length is 16384 (`MW_JSON_STR_MAX = 16385`
  includes the trailing NUL), member count `MW_JSON_MAX_MEMBERS = 30` (10
  kill-switch base members including `block_on_stop`, 4 pins, 16 exemptions);
  numbers are
  unsigned ints in the parser.

### Commands (53 dispatches in `handle_conn`)

Notation: fields are exact JSON keys. "req" = request; "rep" = reply beyond
`id`/`ok`. Error text examples are exact where quoted.

#### Status, events, self-test

| Command | Request | Reply | Notes |
| --- | --- | --- | --- |
| `status` | none | `pid`, `version`, `status:"running"`, `ip`, `family` (0/4/6 int), `tunnel` (0/1), `since` (epoch s); optional geo: `country`, `region`, `city`, `timezone`, `loc` ("lat,lon" 6dp); when KS enabled: `killswitch` state name, `expected`, optional `pause_seconds`, optional `panic:1`; always `reputation` (`off`/`unknown`/`clean`/`flagged`), `reputation_detail` only when flagged with detail | `ip:""`/`family:0`/`since:0` before first valid IP |
| `events` | none | `events`: escaped tail of event log (max half `MW_JSON_STR_MAX` raw) | error `cannot read event log` |
| `events-export` | `offset` uint | `chunk`: escaped log page (<=4096 raw bytes), `next` uint | `missing export offset`; `cannot read event log` |
| `unsafe-periods` | none | `periods`: `"start|end|cause\n"` lines, ongoing last with `end=0` | max 32 stored periods |
| `selftest` | `index` uint; optional `drill` (any nonzero enables drill) | `count`, `index`, `name`, `status` (`pass`/`fail`/`warn`/`skip`), `title`, `detail`, `fix` | One check per request; `no such check` when `index >= count`; `count` = base + 1 when drill |
| `diagnostics` | none | `count`, `entries` (`STATUS\tname\tdetail\tfix\n` lines, up to 12) | Restricted to authorized peers; runs the installation Health checks inside the privileged daemon; CLI `doctor` and UI Health request it and fall back locally only when the daemon is unreachable |

#### Settings and network

| Command | Request | Reply | Notes |
| --- | --- | --- | --- |
| `settings` | none | `interval` int seconds, `endpoint_count`, `endpoint0`..`endpointN-1`, `interfaces` (`"name kind\n"` lines, `kind` int) | interfaces from current system |
| `set-settings` | `interval` 1..3600, `endpoint_count` 0..4, `endpoint0..N-1` each https URL | none | Errors: `interval out of range`, `bad endpoint count`, `endpoint must be an https:// URL`; saves config; changing the endpoint list clears known public IP, geo and reputation state, ignores stale in-flight results (cancels the worker when replacement endpoints are set) and re-syncs rules |
| `kill-switch-settings` | none | `enabled` 0/1, `auto_resume` uint, `block_on_stop` 0/1, `expected`, `allow_lan` 0/1, `allow_ipv6_tunnel` 0/1, `pin_count`, `pin0..`, `exempt_count`, `exempt0..` | pins omitted when disabled; expected `""` when disabled |
| `set-kill-switch` | `enabled` 0/1, `auto_resume` 0..86400, optional `block_on_stop` 0/1 (absent preserves current), `allow_lan` 0/1, `allow_ipv6_tunnel` 0/1, `pin_count` 0..4, `pin0..`, `exempt_count` optional (default 0, max 16), `exempt0..` valid ifnames, `expected` valid IP required when `enabled=1` | none | Errors include `invalid kill switch settings`, `invalid stop setting`, `invalid LAN setting`, `invalid IPv6 setting`, `bad pinned endpoint count`, `invalid pinned endpoint`, `bad exempt interface count`, `invalid exempt interface`, `invalid expected IP`, `cannot arm kill switch`, `cannot update kill switch` (transactional live reconfigure/observation failure restores old settings/state/backend, or sets explicit pending resync target that the loop retries independently of endpoints if restore also fails), `cannot disable kill switch` (unconditional clear when backend exists; failure keeps enabled/armed state for retry); enabled updates preserve current state, failed init/re-init restores old controller/backend, fresh failed init with failed clear keeps fail-closed blocking target pending, disabled rollback keeps explicit clear target pending across non-transition syncs and retries clear, and disarming clears armed firewall |
| `reconnect-settings` | none | `enabled` 0/1, `argc`, `attempts`, `last_ok` 0/1, `last_age` seconds, `arg0..` | |
| `set-reconnect` | `enabled` 0/1, `argc` 0..8, `arg0..` strings | none | `invalid reconnect settings`, `missing reconnect argument`, `invalid reconnect command` |
| `reconnect-run` | none | `exit_ok` 0/1 | `no reconnect command is set`, `reconnect command is disabled`; requires enabled and runs command regardless of KS state |
| `dns-settings` | none | legacy: `enabled` 0/1, `mode` 0/1/2, `listening` 0/1, `takeover` 0/1, `listen`, `upstream`, `doh`, `dot`; added: `requested_takeover` 0/1, `resolvconf_state` 0..2, `nm_state` 0..4, `resolved_state` 0..4, `takeover_active` 0/1, `takeover_state`, `active_config`, `last_error` | All strings are JSON-escaped. `mode`/`listen`/`upstream`/`doh`/`dot` are requested/persisted fields. Legacy `enabled` = requested forwarder configured (`listen` non-empty), `listening` = active listener open, legacy `takeover` = `resolv.conf` active or retained (`resolvconf_active` or open handle). `resolvconf_state`: 0 off, 1 active, 2 error/retained; `nm_state`: 0 off, 1 active, 2 error, 3 restore pending, 4 skipped/absent; `resolved_state`: 0 off, 1 active, 2 error/partial, 3 restore pending, 4 active no default-route links; `resolved_links` is internal only (not in the reply). `takeover_active` = any backend takeover state/handle is present (a bare forwarder listener with no takeover does not count). `takeover_state` = `ok`, `degraded`, `partial`, or `rollback_failed`. `active_config` is newline-separated `mode\nlisten\nupstream\ndoh\ndot` from the active listener snapshot, or `""` with no listener. `last_error` preserves the first/specific backend cause of the failed operation instead of being overwritten by a generic wrapper, and is cleared at the start of a new operation and on success. |
| `set-dns` | `enabled` 0/1, `mode` 0..2, `takeover` 0/1, `listen`, `upstream`, `doh`, `dot` strings | none; error replies for `cannot change dns settings` / `cannot stop dns forwarder` add `rollback_failed`, `listener_active`, `takeover_active`, `requested_takeover`, `takeover_state`, `last_error` | `mode 0` requires non-empty `upstream`, `mode 1` requires `doh` starting `https://`, `mode 2` requires non-empty `dot`; errors `invalid dns settings` (plain error), `cannot change dns settings`, `cannot stop dns forwarder`. Success commits requested `listen`/mode/upstream/doh/dot/takeover only after listener, takeover, and active kill-switch ruleset config (`mw_ksctl_set_config`) succeed, then commits before `apply_rules`/`sync_dns_exempt` and saves. Rollback/failure branches are detailed in §8. Disable removes firewall takeover rules before `stop_takeover`; if firewall update fails, takeover/listener are untouched and the error is returned; if `stop_takeover` fails, old firewall config is restored; only full success closes the listener and clears requested fields, sets `dns_takeover = 0`, and saves. Failed restore or firewall update keeps the listener/requested state and retry state where applicable and reports error. |
| `geo-settings` | none | `mode` 0/1/2, `url`, `path` | |
| `set-geo` | `mode` 0..2, `url`, `path` | none | mode 1 requires `https://` + `{ip}`; mode 2 opens MaxMind DB before swapping; errors `invalid geo settings`, `cannot change geo source` |
| `reputation-settings` | none | `enabled` 0/1, `count`, `url0..`, `result` (`off`/`unknown`/`clean`/`flagged`), `detail`, `ip`, `checked` 0/1, `age` seconds, `at` mono time, `running` 0/1 | result reports `unknown` when enabled before first check or when the cached verdict's `ip` differs from the current known public IP; cleared on IP change, endpoint change and `set-reputation`; `running` reports a queued/running reputation fetch |
| `set-reputation` | `enabled` 0/1, `count` 0..4 (enabled requires count>0), `url0..` valid | none | `invalid reputation settings`, `invalid reputation source`; clears cached verdict, fetches after reply when enabled |
| `reputation-run` | none | `result:"started"`; fetch runs after reply | errors `reputation check is off`, `no public IP known yet` |
| `ip-check` | none | `result:"started"`; check runs after reply | error `no IP check endpoints` |
| `appearance-settings` | none | `theme` 0..2 (0 light, 1 dark, 2 system), `accent` 0..7, `reduce_motion` 0/1 | |
| `set-appearance` | `theme` 0..`MW_APPEARANCE_THEME_MAX` (2), `accent` 0..`MW_APPEARANCE_ACCENT_MAX` (7), `reduce_motion` 0/1 | none | `invalid appearance settings` |

#### Profiles, rules, apps

| Command | Request | Reply | Notes |
| --- | --- | --- | --- |
| `profiles` | none | `count`, `profiles` (profile text) | |
| `set-profiles` | `profiles` text (<= `MW_PROFILE_TEXT_MAX` 3072) | none | parses + saves before applying; referenced profiles cannot be removed or renamed: `profile is still used by a rule or app`; errors `missing profiles`, `bad profile list`, `cannot save profiles`; applies rules and profile-driven TZ |
| `rules` | none | `count`, `rules` (rule text) | |
| `set-rules` | `rules` text (<= `MW_RULE_TEXT_MAX` 16384) | none | rejects `app` match rules: `app match rules are not supported`; `require-profile` target must exist: `rule names an unknown profile`; errors `missing rules`, `bad rule list`, `cannot save rules` |
| `apps` | none | `count`, `apps` (app text) | |
| `set-apps` | `apps` text (<= `MW_APP_TEXT_MAX` 3072) | none | every app's profile must exist: `app names an unknown profile`; errors `missing apps`, `bad app list`, `cannot save apps` |

#### Browser extension support

| Command | Request | Reply | Notes |
| --- | --- | --- | --- |
| `browser-context` | `host` valid DNS-ish hostname (lowercased, one trailing dot stripped, <=253) | `profile`, `tz`, `locale`, `lat`, `lon`, `country`, `seed` (uint FNV-1a), `mode` 0..3 | fields are strings (`""` = no override); jitter on lat/lon ±0.030° (4dp) deterministic per profile name; `bad host` |
| `site-visit` | `host` | `blocked` 0/1, `checked` 0/1, `seq`, `site`, `seen_ip`, `now_ip`, `seen_where`, `now_where` (empty unless blocked) | mirrors resolver checking; `bad host` |
| `browser-status` | none | `mode` 0..3, `last_seen` epoch s, `contexts` count, `visits` count, `version`, `ip`, `family` 0/4/6, `tunnel` 0/1, `country`, `region`, `city`, `timezone`, `lat`, `lon`, `profile`, `tz`, `tz_mode` (`follow-ip`/`system`/`custom`/empty), `locale` | read-only identity snapshot for the extension popup; empty fields mean unavailable; mirrors `browser-context` matching and profile timezone resolution |
| `set-browser-mode` | `mode` 0..3 | none | `invalid browser mode`; saves config |

All settings-mutating commands above (`set-settings`, `set-kill-switch`,
`set-reconnect`, `set-browser-mode`, `set-dns`, `set-geo`, `set-reputation`,
`set-appearance`, `tz-settings`) reply `cannot save settings` when the
pre-commit config write fails, instead of reporting success with unchanged
disk (a committed-with-warning `MW_ERR_DURABILITY` save still replies ok).
In-memory/runtime changes already applied before that save failure are not
rolled back by this error path; the daemon logs the save error. Timezone
persistence from `tz-set`/`tz-restore` only logs a pre-commit save failure
because the timezone change itself already succeeded.

#### Site history (encrypted)

| Command | Request | Reply | Notes |
| --- | --- | --- | --- |
| `history-status` | none | `locked` 0/1, `exists` 0/1, `count`, `has_key` 0/1, `checks_on` 0/1 | `locked` is the UI list lock or encryption lock; `count` hidden (0) while locked; `has_key` reports whether `<history>.key` exists; `checks_on` reports whether resolver site checks are active |
| `unlock-history` | `passphrase_hex` (even-length hex, decoded <256 bytes, no decoded byte <0x20), or `use_key:1` with no passphrase | none | errors `bad passphrase encoding`, `wrong passphrase`, `cannot unlock history`, `cannot save settings`; when already auto-unlocked, passphrase must match the store key; clearing the list lock persists `history_locked = 0`; successful passphrase unlock/create saves `<history>.key` (mode 0600/private ACL); clears allow-once list |
| `create-history` | `passphrase_hex` | none | `bad passphrase encoding`, `cannot create history`; startup normally auto-creates history and its key, so this is only for an explicit manual create after auto-create failed |
| `lock-history` | none | none | persists `history_locked = 1` in settings.conf; hides the list and rejects `history-sites`/`forget-site`/`wipe-history` with `history locked`; site checks stay on when the key file is available, and remain off for a legacy keyless store (which clears pending mismatch); errors `cannot save settings` |
| `history-sites` | `offset` uint (optional, default 0; clamped to count) | `total`, `next`, `chunk` (`host\tip\n` lines) | `history locked` when the list or store is locked |
| `forget-site` | `host` | none | `history locked` while locked; `cannot forget site` |
| `wipe-history` | none | none | `history locked` while locked; `cannot wipe history` |
| `site-mismatches` | none | `seq`, `site`, `seen_ip`, `seen_where`, `now_ip`, `now_where`, `outcome` | `site:""` when none pending; `outcome` is `""`, `allow-once`, `remember`, `block`, `resolved`, or `cleared` |
| `site-action` | `site`, `mode` 0 allow once / 1 remember current IP / 2 add block rule | none | errors `invalid site action`, `history locked`, `no such mismatch`, `too many allowed sites` (max 16), `cannot remember site`, `rule list is full`, `cannot save the block rule`; allow/remember on a site already matching current IP are accepted no-ops; block strict |

#### Timezone and launcher

| Command | Request | Reply | Notes |
| --- | --- | --- | --- |
| `tz-status` | none | `readable` 0/1, `changed` 0/1, `revert_on_exit` 0/1, `follow_profile` 0/1, `original`, `applied`, `current` | |
| `tz-set` | `zone` IANA id | none | `missing zone`, `cannot set timezone` |
| `tz-restore` | none | none | `cannot restore timezone` |
| `tz-settings` | at least one of `revert_on_exit` 0/1, `follow_profile` 0/1 (absent field unchanged) | none | `invalid timezone setting`; saves config |
| `launch-prep` | `profile` (must exist; no `/`, and not `.`/`..`) | `group` path `"<slug>-run/<profile>"` | `missing profile`, `no such profile`, `profile cannot have a cgroup`, `cgroup path too long`, `cannot prepare cgroup`; creates root-owned group, reclaims legacy caller-owned group to root:root 0755, and moves the owning peer PID into `cgroup.procs` (pidfd-pinned, `/proc` owner checked); group and parent stay root-owned |

#### Control / subscription

| Command | Request | Reply | Notes |
| --- | --- | --- | --- |
| `subscribe` | none | `subscribed:1`, then `ip-changed` events on same connection | `too many subscribers` (shared 32-slot IPC pool) |
| `pause` | `seconds` 1..86400 (`MW_KS_PAUSE_MAX`) | none | requires KS enabled: `kill switch is not enabled`; `pause seconds must be 1..86400`; failure `kill switch action failed` |
| `resume` | none | none | requires KS enabled; failure `kill switch action failed` |
| `panic` | none | none | requires KS enabled; forces blocked and reverts timezone; failure `kill switch action failed` |

Unknown command: `unknown command`.

---

## 4. Command-line flags and environment variables

### `steadipiectl`

Global: `--socket PATH` (parsed in global loop for `status`, `selftest`,
`panic`, `events-export`; usage line only shows it on `status`), `-h/--help`
(exit 0), `--drill` (only with `selftest`). Dispatch flags:

- `status` (default command): sends `{"id":1,"cmd":"status"}`; prints key
  fields; exits 1 when daemon unreachable.
- `fw dry-run [--pin IP:PORT]... [--allow-lan] [--dns-takeover] [--allow-ipv6-tunnel]`:
  prints ruleset to stdout; no root required; `--dev-revert-after` rejected.
- `fw apply --dev-revert-after SEC[=] [same options]`: root required
  (`this command needs root (try sudo)`), SEC 1..3600; applies rules,
  starts detached reverter, interactive `keep` cancels removal.
- `fw status`: root required; prints `armed: yes|no`, or exits nonzero with
  `cannot read firewall state` when the nft table probe/list-tables confirmation
  fails or returns malformed output.
- `disarm`: root required; writes the local-disarm marker and clears nft rules;
  prints `disarmed` (warns on stderr if the marker could not be written).
- `dns-restore [PATH]`: root required; `--help|-h` prints usage and exits 0;
  takes the product lock once, calls `mw_rc_recover_locked` for the default
  `/etc/resolv.conf` or given path, and on the default invocation calls
  `mw_nm_recover_locked` for leftover product NetworkManager drop-in/marker and
  reload a running manager before releasing the lock.
  Refuses with `MW_ERR_BUSY` while `/run/<slug>/daemon.lock` is held by a live
  daemon. If the product runtime directory or lock cannot be created, opened,
  validated, or acquired (for example an inaccessible or invalid
  `/run/<slug>`), recovery fails closed with `MW_ERR_IO` and does not touch
  resolver state; there is no unlocked fallback. Without a takeover backup it
  is a no-op that leaves the target
  untouched and prints `<path> unchanged (no takeover backup)`. With a valid
  backup it restores it, unlinks the backup, and fsyncs the directory; if the
  directory fsync fails after the unlink it recreates the backup from retained
  state and returns `MW_ERR_IO`, so the backup remains for a retry. Success
  prints `<path> restored`; a failed restore or backup unlink keeps the backup
  for a retry. Invalid metadata/payload or backups not matching regular 0600
  single-link root-or-euid ownership are refused; resolver/backup symlinks are
  never followed.
- `selftest [--drill]`: pages `selftest` requests with id 39 starting index 0;
  prints PASS/FAIL/WARN/SKIP and summary; exit 1 if any check fails.
- `panic`: sends `{"id":38,"cmd":"panic"}`; exit 1 on refusal/unreachable.
- `events-export [FILE]`: default `./steadipie-events.log`; atomic 0600 write
  via UI `export_events` helper (id 10); prints path on success.

### `steadipie-daemon`

All options must be followed by a value unless noted; unknown option prints
usage and exits 1; `--help`/`-h` exits 0.

| Flag | Value / range | Default | Notes |
| --- | --- | --- | --- |
| `--socket PATH` | path | `/run/<slug>/daemon.sock` | |
| `--log PATH` | path | `/var/log/<slug>/events.log` | |
| `--profiles PATH` | path | `/var/lib/<slug>/profiles.conf` | |
| `--rules PATH` | path | `/var/lib/<slug>/rules.conf` | |
| `--apps PATH` | path | `/var/lib/<slug>/apps.conf` | |
| `--history PATH` | path | `/var/lib/<slug>/history.bin` | key file is `<PATH>.key` (0600/private ACL); missing history + key are auto-created at startup |
| `--config PATH` | path | `/var/lib/<slug>/settings.conf` | loaded at startup, rewritten on settings save; missing from synopsis line 1 |
| `--endpoint URL` | repeatable up to 4; `https://`, <256 bytes | none | no default endpoint |
| `--interval SEC` | 1..3600 | 5 | fallback poll; overrides config |
| `--geo-url URL` | `https://`, contains `{ip}`, <256 | none | mutually exclusive with `--geo-db` |
| `--geo-db PATH` | <256 bytes | none | mutually exclusive with `--geo-url` |
| `--kill-switch` | flag | off | requires `--expect-ip` (or stored `ks_expected`? no: config is only read for KS when flag already set, and stored ks_expected can supply it); nft backend needs root |
| `--expect-ip IP` | IPv4/IPv6 | none | requires `--kill-switch` unless config sets KS enabled (it cannot) |
| `--pin IP:PORT` | repeatable max 4; IPv6 bracketed | none | requires `--kill-switch` |
| `--allow-lan` | flag | off | requires `--kill-switch` |
| `--allow-ipv6-tunnel` | flag | off | requires `--kill-switch`; omitted from synopsis line 2 |
| `--auto-resume SEC` | 0..86400 | 0 | requires `--kill-switch` |
| `--block-on-stop` | flag | off | requires `--kill-switch`; keeps rules on a clean stop (see `docs/SHUTDOWN.md`) |
| `--fw-backend nft\|mock` | string | `nft` | unknown name fails after parsing |
| `--dns-listen ADDR:PORT` | literal IP:port | off | needs exactly one of the three upstream flags; port 53 needs root |
| `--dns-upstream ADDR:PORT` | literal IP:port, v6 bracketed | none | mode 0 |
| `--dns-doh HTTPS_URL` | `https://` | none | mode 1 |
| `--dns-dot HOST:PORT` | host:port | none | mode 2 |
| `--dns-takeover` | flag | off | requires `--dns-listen`; points resolv.conf/resolved/NM at forwarder and restores on stop |
| `--resolvconf PATH` | path | `/etc/resolv.conf` | requires `--dns-takeover` |
| `--nm-conf PATH` | path | NM conf path | requires `--dns-takeover` |
| `--cgroup-root PATH` | path | `/sys/fs/cgroup` | documented in help footer, omitted from synopsis |

Default paths for files not passed via flags are computed with the product
slug. `--kill-switch` without any valid expected IP exits 1 with
`steadipie-daemon: --kill-switch needs --expect-ip`. Options `--expect-ip`,
`--pin`, `--allow-lan`, `--allow-ipv6-tunnel`, `--auto-resume`,
`--block-on-stop` without
`--kill-switch` exit 1 (`... need --kill-switch`). Those explicit kill-switch
flags override the matching persisted `ks_*` config keys; config-only
exemptions still load when flags are given.

### `steadipie-run`

Options (any order, before `<profile>`): `--socket PATH`;
`--cgroup-root PATH` (accepted for compatibility; daemon's flag selects the
cgroup tree); `--netns` (private network
namespace with loopback only); `--browser firefox|chromium` (optional `--`
and command; remaining args go to browser); `--browser-root PATH` (requires
`--browser`; rejected as a usage error otherwise). Positional
`<profile> -- <command> [args...]`; with `--browser`, `<profile>` alone is
enough. Exit 2 on usage errors, 1 on daemon/profile failures, child exit code
otherwise (netns setup failure exits 125). Environment set in child: `TZ` from
profile (custom/follow-ip; `system` unsets it), `LANG` and `LC_ALL` from
profile locale when non-empty. Browser dirs: `--browser-root`, else
`$XDG_DATA_HOME/<slug>/browsers`, else `$HOME/.local/share/<slug>/browsers`,
then `<profile>/<firefox|chromium>`. Reads `HOME`, `XDG_DATA_HOME`. A
regular file or final symlink at the browser dir is refused; an openable
existing directory has its mode tightened to exact 0700 (an unreadable
existing directory also refuses). The validated dirfd is retained for the
Firefox `user.js` `openat` and the browser receives a pinned
`/proc/self/fd/<N>` profile path with the fd inherited across exec. A failed
`waitpid` warns and exits 1.

### `steadipie-hotkey`

`--socket PATH`; `--combo TEXT` (default `Super+Shift+P`); `-h/--help`
(exit 0). Unknown args exit 2. On `WAYLAND_DISPLAY` being set it warns (X11
grabbing not available under Wayland). On one physical trigger sends
`{"id":38,"cmd":"panic"}` over IPC; held auto-repeat KeyPress events are
suppressed until the key is released. Runs until exit; requires X11 display.

### `steadipie-native-host`

Parses only `--socket PATH`; every other argument (including Chromium's
origin argument) is ignored. Protocol: 4-byte little-endian length + JSON
body on stdin/stdout. Accepts flat JSON objects with string `cmd` and numeric
`id`; forwards the message byte-for-byte to the daemon over IPC and frames the
daemon's reply back; validates the reply has matching `id`. On failure replies
`{"id":N,"ok":0,"error":"..."}` with `daemon unreachable`, `daemon did not
answer`, `bad daemon reply`, or validation error strings from its own
validation; diagnostics on stderr only. Max message `MW_IPC_MAX_BODY` = 64 KiB.
No `--help`.

### `steadipie` (UI)

No CLI arguments used. Environment variables:

- `MW_UI_DEMO_STATE` (debug builds only): one of the 50 demo state names in
  §1; unknown prints `unknown MW_UI_DEMO_STATE: <name>` and exits 1. In demo
  mode no daemon socket is opened.
- `MW_UI_WINDOW_SIZE` (debug builds only): `"WxH"`, 900..4096 each, default
  1100x720; invalid ignored.
- CUI library env vars observed in use: `CUI_THEME` (`dark`/`light`),
  `CUI_ACCENT`, `CUI_RENDERER` (`software`, `gpu`, `opengl`, backend name),
  `CUI_GPU`, `CUI_SCALE`, `CUI_SCREENSHOT`, `CUI_SCREENSHOT_FRAMES`.
- Uses `HOME`/XDG for platform settings; UI itself only uses the default
  socket path (`mw_ipc_default_path`), no `--socket` option.

### Other environment variables in the codebase

- `NOTIFY_SOCKET`: daemon `sd_notify` readiness (when set).
- `WAYLAND_DISPLAY`: hotkey warns on Wayland.
- `HOME`, `XDG_DATA_HOME`: launcher browser profile directory.
- `SSL_CERT_FILE`: optional CA-bundle override for outbound HTTPS GET/POST/DoH
  and DNS-over-TLS. Must be an absolute, readable, regular, non-symlink,
  non-empty file owned by root or the effective uid and not group/world
  writable; an empty value or any invalid value fails closed (`MW_ERR_IO`),
  never falling back to the system store. It replaces (not augments) the trust
  store and is passed to libcurl as CAINFO with `CURLOPT_CAPATH` set to NULL
  (disabling libcurl's build-time `/etc/ssl/certs` CApath) and to OpenSSL via
  `/proc/self/fd/N` while the descriptor stays open. Any presence of
  `SSL_CERT_DIR` (even empty) fails closed because directory trust anchors are
  not validated. DoH validates the override at startup just like DoT; peer and
  hostname verification remain enabled.
- `MW_FW_MOCK_FAIL_FILE` (mock firewall backend only; tests/dev): when set to
  a non-empty path and that file exists, mock `apply`/`clear` fail with
  `MW_ERR_IO` without changing mock state; real backends ignore it.
- Windows GUI uses service named pipe default path.

---

## 5. Settings file keys (`settings.conf`)

Format (`src/common/config.c`): plain text `key = value` per line; `#`
comments; whitespace trimmed; later duplicate keys win; max 256 entries,
line 1024 bytes, key 128 bytes, value 1024 bytes; missing file is not an
error; written atomically mode `0600` on every save. The shared atomic helper
uses one validated parent dirfd for `openat`/`renameat`/`unlinkat`: unique
`O_EXCL` temp file (0600, close-on-exec, no pre-unlink; random retry; only a
created temp is ever removed), temp fsync, rename over the target, then
parent-directory fsync. Failure before rename removes only that own temp and
closes fds (`MW_ERR_IO`); failure of the post-rename directory fsync returns
`MW_ERR_DURABILITY` with the target already replaced, treated as
committed-with-warning. All keys are strings parsed by
`load_config`/`save_config` in `src/daemon/main.c`.

| Key | Read at startup | Written on save | Accepted values / meaning |
| --- | --- | --- | --- |
| `interval` | only if `--interval` flag absent | yes | 1..3600 seconds |
| `ui_theme` | yes | yes | 0 light, 1 dark, 2 system (`MW_APPEARANCE_THEME_MAX`=2); default daemon value 1 |
| `ui_accent` | yes | yes | 0..7 (`MW_APPEARANCE_ACCENT_MAX`=7) |
| `ui_reduce_motion` | yes | yes | 0/1 |
| `endpoint_count` | only if no `--endpoint` flags were given | yes | 0..4 |
| `endpoint0`..`endpoint3` | only if no `--endpoint` flags | yes | each must pass https URL validation; loading stops at first invalid |
| `geo_mode` | only if no `--geo-url`/`--geo-db` flag set | yes | 0 off, 1 online URL, 2 MaxMind DB |
| `geo_url` | with `geo_mode=1` | yes | `https://` containing `{ip}`, <256 |
| `geo_db` | with `geo_mode=2` | yes | <256 path; opened at startup, fatal if invalid |
| `reputation_count` | yes | yes | 0..4 |
| `reputation_enabled` | yes (with valid `reputation_count`) | yes | `"1"` = on |
| `reputation_url0`..`N` | yes | yes | valid reputation URLs; any invalid disables load of the list (warn) |
| `dns_listen` | only if no `--dns-listen` flag | yes | non-empty address:port; requires matching `dns_mode` and upstream field |
| `dns_mode` | with `dns_listen` | yes | 0 upstream, 1 doh, 2 dot |
| `dns_upstream` / `dns_doh` / `dns_dot` | with `dns_listen` | yes | strings; chosen mode requires its field |
| `dns_takeover` | with `dns_listen` | yes | `"1"` = on; tracks runtime takeover setting (updated in memory and saved on successful `set-dns`, including disable to `0`) |
| `dns_enabled` | **never read** | yes | written (`1` when listen text non-empty else `0`), no load path reads it |
| `reconnect_authorized` | yes (marker required to load reconnect keys) | yes (written `"1"` only after root/admin `set-reconnect`) | `"1"` = reconnect command explicitly authorized by root/admin |
| `reconnect_enabled` | yes (with marker) | yes | `"1"` = on |
| `reconnect_argc` | yes (with marker) | yes | 0..8 |
| `reconnect_arg0`..`N` | yes (with marker) | yes | argv strings; invalid set is ignored with warning; unmarked legacy values are ignored with warning |
| `ks_enabled` | **never read** | yes | written `d->ks_enabled`; startup only honors KS fields when `--kill-switch` is passed |
| `ks_expected` | only when `--kill-switch` and no `--expect-ip` | yes | IPv4/IPv6; can satisfy required expected IP |
| `ks_auto_resume` | only when `--kill-switch` and no `--auto-resume` flag | yes | 0..86400 seconds |
| `ks_allow_lan` | only when `--kill-switch` and no `--allow-lan` flag | yes | `"1"` = on |
| `ks_allow_ipv6_tunnel` | only when `--kill-switch` and no `--allow-ipv6-tunnel` flag | yes | `"1"` = on |
| `ks_block_on_stop` | only when `--kill-switch` and no `--block-on-stop` flag | yes | `"1"` = keep rules on a clean stop (default 0) |
| `ks_pin_count` | only when `--kill-switch` and no `--pin` flag | yes | 0..4 |
| `ks_pin0`..`N` | only when `--kill-switch` and no `--pin` flag | yes | `IP:PORT` formatted (`mw_nft_pin_format`); invalid stops list |
| `ks_exempt_count` | only when `--kill-switch` | yes | 0..16 |
| `ks_exempt0`..`N` | only when `--kill-switch` | yes | valid interface names; invalid stops list |
| `tz_revert_on_exit` | yes | yes | 0/1, default 1 |
| `tz_follow_profile` | yes | yes | 0/1, default 0 |
| `tz_original` | yes | yes | valid IANA zone id; persisted original zone |
| `tz_applied` | yes | yes | valid IANA zone id; persisted applied zone for retry |
| `browser_mode` | yes | yes | 0..3, default 3 |

Note: `load_config` around `reputation_count` and `tz_original`/`tz_applied`;
`dns_enabled` and `ks_enabled` are write-only keys today (see §7, BUG-005).

---

## 6. Client usage map (IPC request ids)

IDs are per request and echoed by the daemon. Clients and command-level tests
use this one shared fixed id per command (native-host passthrough tests use
arbitrary ids to verify transparent echo):

| Command | ID | Command | ID |
| --- | --- | --- | --- |
| `status` | 1 | `pause` | 2 |
| `events` | 3 | `settings` | 4 |
| `kill-switch-settings` | 6 | `dns-settings` | 7 |
| `geo-settings` | 8 | `appearance-settings` | 9 |
| `events-export` | 10 | `unsafe-periods` | 11 |
| `rules` | 12 | `history-status` | 13 |
| `unlock-history` | 14 | `create-history` | 15 |
| `lock-history` | 16 | `site-mismatches` | 17 |
| `history-sites` | 18 | `forget-site` | 19 |
| `wipe-history` | 20 | `site-action` | 21 |
| `tz-status` | 22 | `tz-set` | 23 |
| `tz-restore` | 24 | `tz-settings` | 25 |
| `apps` | 26 | `profiles` | 27 |
| `set-profiles` | 28 | `launch-prep` | 29 |
| `set-apps` | 30 | `resume` | 31 |
| `browser-context` | 32 | `site-visit` | 33 |
| `browser-status` | 34 | `reconnect-settings` | 35 |
| `reconnect-run` | 36 | `reputation-settings` | 37 |
| `panic` | 38 | `selftest` | 39 |
| `set-settings` | 40 | `set-kill-switch` | 41 |
| `set-reconnect` | 42 | `set-dns` | 43 |
| `set-geo` | 44 | `set-reputation` | 45 |
| `reputation-run` | 46 | `set-appearance` | 47 |
| `set-rules` | 48 | `set-browser-mode` | 49 |
| `subscribe` | 50 | `ip-check` | 52 |
| `diagnostics` | 53 | | |

Clients:

- UI (`src/ui/daemon_client.c`, `page_*.c`): follows the table. `selftest`
  uses id 39 for every page; dashboard controls use `pause` 2, `resume` 31,
  `panic` 38. The UI does not call `launch-prep` directly: Apps and Browser
  pages fork/exec the `<slug>-run` binary (`--socket`, optional
  `--netns`/`--browser`), which calls `profiles` 27, `status` 1, and
  `launch-prep` 29 itself.
- CLI (`src/cli/main.c`): `status` 1; `selftest` 39; `panic` 38;
  `events-export` via UI helper 10.
- Launcher (`src/launcher/main.c`): `profiles` 27; `status` 1; `launch-prep`
  29.
- Hotkey (`src/hotkey/main.c`): `panic` 38.
- Native host: forwards the six allow-listed extension commands' payload id
  unchanged and rejects other commands before connecting.
- Extension (`extension/*/background.js`): `browser-context` 32; `site-visit`
  33; `site-action` 21; `browser-status` 34; `site-mismatches` 17 (read-only
  interstitial state poll; desktop actions update the open interstitial tab);
  `rules` 12 (read-only rule list for the Sites popup tab).
- Windows GUI (`src/win/main.c`): `status` 1; `tz-status` 22; `tz-set` 23;
  `tz-restore` 24.
- Windows service (`src/win/svc_main.c`): serves `status`, `tz-status`,
  `tz-set`, `tz-restore` (same fields as Linux; fixed `revert_on_exit:1`,
  `follow_profile:0`).
- Tests: command-level daemon/extension tests use the same table id; the
  native-host passthrough tests use arbitrary ids (41/44/47/45) to prove the
  host echoes ids transparently, and the refused `panic` case uses id 38.

UI page → main operations:

- Dashboard: `status`, `events`, `unsafe-periods`, `pause`/`resume`/`panic`.
- Event log: `events`, `unsafe-periods`, `events-export`.
- Settings: `settings`/`set-settings`, `kill-switch-settings`/`set-kill-switch`,
  `reconnect-settings`/`set-reconnect`/`reconnect-run`,
  `dns-settings`/`set-dns`, `geo-settings`/`set-geo`,
  `reputation-settings`/`set-reputation`/`reputation-run`,
  `appearance-settings`/`set-appearance`, `tz-status`/`tz-set`/`tz-restore`/`tz-settings`.
- Profiles: `profiles`/`set-profiles`.
- Rules: `rules`/`set-rules` + `profiles` for names.
- Apps: `apps`/`set-apps` + `profiles`; launches via `steadipie-run` path.
- Browser: `browser-status`/`set-browser-mode` + `profiles`.
- Leak test: `selftest` paged by index (optionally `drill:1`).
- Health: `diagnostics` for the check report; event log/status reads for the copy bundle.
- History: `history-status`, `unlock-history`/`create-history`,
  `lock-history`, `history-sites`, `forget-site`, `wipe-history`,
  `site-action`, `site-mismatches`, `rules` for block results.

---

## 7. Recorded inconsistencies / candidate bugs

These were recorded in `bugReports.md` as BUG-003..BUG-006 (no product code
changed in A4):

- **BUG-003 (S4)**: `docs/screenshots/README.md` is stale: says 45 states /
  180 images while the script and tree now have 50 states / 200 state images;
  says "eight dashboard states" while there are nine (omits
  `dashboard-reputation-flagged`); omits the `leak`, `leak-empty`,
  `leak-loading`, `settings-reconnect` states from its list.
- **BUG-004 (S4)**: help/usage handling is inconsistent across binaries:
  `steadipie-run --help` prints usage and exits 2 (not 0);
  `steadipie` ignores args and starts the GUI; `steadipie-native-host` ignores
  `--help` and all unknown args silently; `steadipie-daemon` synopsis omits
  `--config` (line 1), `--cgroup-root` (synopsis), and
  `--allow-ipv6-tunnel` (line 2) even though they are supported and described
  in the footer; `steadipiectl` synopsis shows `--socket` only for `status`
  (all local help commands now exit 0); Windows `win-fw`/`win-svc` have no
  `--help`.
- **BUG-005 (S4)**: persisted config keys are write-only:
  `dns_enabled` is saved by `save_config` but never read by `load_config`;
  `ks_enabled` is saved but startup only honors kill-switch keys when
  `--kill-switch` is given. (DNS still turns off/on correctly because
  `dns_listen` is cleared on disable and read on startup; the dead keys are
  confusing for anyone reading the settings file.)
- **BUG-006 (S4, fixed in Batch K)**: IPC request ids were inconsistent
  across clients/tests (`apps` 26 vs 30/31, `tz-settings`/`tz-restore` swapped,
  `browser-context` 1 vs 32, unrelated commands sharing id 2). Clients and
  command-level tests follow the shared table in §6; native-host passthrough
  tests intentionally use arbitrary ids to verify transparent echo.

---

## 8. Daemon lock, DNS takeover and lifecycle

- **Instance lock:** product-wide fixed `/run/<slug>/daemon.lock` (not
  `<socket>.lock`), acquired before DNS open, firewall init, timezone capture,
  rules apply, or IPC bind. `/run/<slug>` is opened/created relative to
  `/run` with `O_DIRECTORY|O_NOFOLLOW`, must be owned by root or the daemon
  user and have no special bits (`mode & 07000 == 0`); missing direct-start
  directories are created `0755` with a temporary `umask(0)` so the mode is
  exact regardless of the caller's umask. An existing owned legacy `0750`
  directory is migrated to `0755` with `fchmod`, then any other mode is
  rejected. The lock is opened with
  `openat(runtime_dir_fd, "daemon.lock",
  O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK, 0600)` under a temporary
  `umask(0)` so creation yields mode `0600`; `fstat` must report a regular
  single-link file owned by root or the daemon euid with no special bits.
  Existing locks with legacy/restrictive modes `0640`, `0660`, `0400` or
  `0200` are migrated to `0600` via `fchmod`; other modes are rejected.
  `flock(LOCK_EX|LOCK_NB)` is held for daemon lifetime; only
  `EWOULDBLOCK`/`EAGAIN` means another instance is running. Any duplicate
  with any `--socket` value exits before effects. For the default socket the
  validated runtime-dir fd anchors atomic publication
  (`mw_ipc_server_open_at`): take a nonblocking exclusive directory flock, bind
  a private temp socket (`/proc/self/fd/N/.<slug>-sock-<pid>-<random>`),
  capture the temp path inode with `fstatat` immediately after bind (not the
  socket fd's sockfs inode) behind a `have_ours` guard so failure cleanup never
  compares uninitialized identity, `fchmod 0666`, `listen`, then
  `renameat2(RENAME_NOREPLACE)` when absent or
  `RENAME_EXCHANGE` over a stale socket. Temp and published paths are verified
  against the captured `ours` socket dev/ino before any rename/unlink; after
  exchange verify the displaced temp inode matches the inspected stale socket.
  Swap-back only happens when the published name and displaced inode match;
  cleanup never unlinks an unknown entry or temp path unless verified. Only
  `ENOSYS`/`EINVAL`/`EOPNOTSUPP` falls back to the legacy path-based
  bind/unlink helper;
  custom `--socket` paths remain legacy. The retained server dir fd uses
  `F_DUPFD_CLOEXEC`; dirfd close unlinks only when its nonblocking directory
  flock was acquired, and legacy path close takes a nonblocking parent-dir
  flock and verifies the recorded parent-dir dev/ino plus the published socket
  dev/ino before unlinking. The daemon closes its own copy
  after open. The lock fd stays open until shutdown and the lock file is never
  unlinked.
- **Resolver takeover hardening:** `resolv.conf`, backup and temp operations
  are descriptor-relative under a parent directory fd kept in the handle
  (`mw_resolvconf.dir_fd` until `mw_rc_free`). Path components are walked
  with `openat`/`O_NOFOLLOW`/`O_DIRECTORY`; resolver, backup, temp and parent
  symlinks are never followed. Paths are accepted up to
  `MW_RC_PATH_MAX - strlen(slug) - 9` bytes (`494` for the current slug);
  symlink target payloads are bounded at `511` bytes consistently.
  Backup loading rejects non-regular files, symlinks, wrong owner (root or
  effective uid; gid is ignored), mode other than `0600`, `nlink != 1`, bad
  magic/reserved bytes, invalid kind, out-of-range mode, or payload
  bounds/format violations (including over-long symlink targets, which are
  rejected rather than truncated). Marker writing opens an existing target
  once with `O_NOFOLLOW` and classifies it on that same fd (no
  `fstatat`-to-`open` race): regular targets are rejected when `nlink != 1`
  (hardlinked targets refused) and rewritten in place; symlink or missing
  targets use a temp file + `renameat`. Capture likewise rejects hardlinked
  regular resolver targets. Temp names use a 128-bit random suffix; stale
  files carrying the product temp prefix from other pids are swept when a
  temp write/replace starts and during standalone recovery with a backup, while
  the current pid's temp files are skipped. Error codes preserve the specific `NOTFOUND`/`INVALID`/`RANGE`/
  `NOMEM`/`IO` cause rather than collapsing to a generic error. File
  writes/reads check close errors; file and directory `fsync` failures and
  unlink/rename errors are returned explicitly. After restore or recovery,
  the target is restored, the backup is unlinked, then the directory is
  fsynced; if that directory fsync fails after the unlink, the backup is
  recreated from retained state and `MW_ERR_IO` is returned so the backup
  remains and a retry is possible. `mw_rc_recover`/`steadipiectl dns-restore`
  creates/locks `/run/<slug>/daemon.lock` (and its validated 0755 directory
  when absent, migrating owned legacy 0750 dirs and legacy 0640/0660/0400/0200
  locks to 0755/0600 while rejecting other broad modes)
  for the recovery. It keeps the runtime dir fd open through lock acquisition;
  after `flock` it re-checks the anchored `daemon.lock` path with `fstatat`
  (regular type, dev/ino matching the locked fd, owner, `nlink == 1`, no
  special bits, mode `0600`) and performs full metadata checks again after
  `fchmod`. It fails closed (`MW_ERR_IO`) whenever that runtime directory or
  lock cannot be created, opened, validated or acquired (no unlocked fallback),
  refuses with `MW_ERR_BUSY` while that lock is held by a live daemon, and is a
  no-op without a backup; the CLI's `dns-restore --help|-h` prints usage and
  exits 0.
- **Startup wait (M3.8):** until a controller first reaches `ARMED_OK` after
  `mw_ksctl_init()`, an expected-IP observation may arm from `blocked-ip-changed`
  or `blocked-no-connection` without auto-resume or manual resume, provided no
  resync is pending and the panic latch is clear. The first `ARMED_OK` clears
  `startup_wait`; later blocked transitions keep the normal auto-resume/user
  resume rule. Init rollback preserves the snapshot's `startup_wait`.
- **Armed baseline (BUG-140/141, Fix-V2):** `ARMED_OK` always installs the
  persistent default-deny baseline rendered by `mw_nft_ruleset_armed()`
  (policy `drop`; loopback, daemon mark, DHCPv4/DHCPv6 and link-local ICMPv6
  discovery, exempt interfaces, pins, blocked-only DNS-to-default-gateway
  bootstrap (UDP/TCP 53, comment `steadipie-dns-bootstrap`), DNS-takeover 53/853 drops when enabled,
  user cgroup statements, IPv4 tunnel accept, IPv6
  tunnel accept only with `ipv6_allow_tunnel`, optional LAN, final IPv6 drop).
  DNS-takeover drops precede user cgroup rules. The controller targets the
  baseline even with empty user rules (`rules_applied=1`); empty updates
  re-render it; snapshot restore uses the baseline when old `rules_applied`
  was set. Only `PAUSED_BY_USER`/disabled states clear the product table;
  resume/expiry/auto-resume restores the previous baseline or blocked rules;
  a crash (`kill -9`) or systemd restart leaves the installed baseline or
  blocked rules in place; a clean stop disarms them unless `ks_block_on_stop`
  is set (D8, `docs/SHUTDOWN.md`).
- **Startup/shutdown:** post-lock startup failures call `startup_cleanup`,
  closing DNS, firewall, geodb, event log, signal fd, IPC server, runtime dir
  fd (if still open), and lock fd, and (when system state changed) attempting
  DNS takeover stop and timezone restore with failures logged and retry state
  retained. Normal shutdown stops takeover, reverts timezone if
  `tz_revert_on_exit`, disarms the firewall unless `block_on_stop` or a
  systemd restart job is detected, closes DNS/IPC/eventlog, and closes the lock.
- **Restore-state retention:** `mw_rc_restore` restores the original file,
  unlinks the backup, and fsyncs the directory (recreating the backup and
  returning `MW_ERR_IO` if that fsync fails); `takeover_resolvconf` returns
  errors and retains captured state if rollback fails. `mw_nm_restore` keeps
  `nm->active` and the captured/backup state unless both file restore and
  `nmcli general reload` succeed; a reload-only retry does not rewrite an
  already-restored drop-in (`file_restored` flag). Absent `nmcli` (exec exit
  127) or a missing NetworkManager parent directory returns
  `MW_ERR_NOTFOUND` and is recorded as cleanly skipped (`nm_state=4`).
  `nmcli` exit 8 ("NetworkManager is not running", expected at boot before
  `network-pre.target`) keeps the drop-in and succeeds on apply; restore also
  treats absent/not-running manager as no live reload needed. A present
  `nmcli` that refuses reload returns `MW_ERR_IO` and is an error, never
  skipped (`nm_state=2` while retained; after a clean startup rollback it can
  be `nm_state=0`/degraded). When the drop-in file
  has been restored but reload fails, a durable
  `<nm-conf>.<slug>-reload-pending` marker is created beside it (with a
  resolvconf backup recording the marker's absence) and survives process
  exit; the next apply/restore retries the reload first and clears the marker
  only after it succeeds. The restored drop-in backup is not the reload retry
  handle; the marker is. `mw_resolved_revert` keeps links whose
  `resolvectl revert` failed in the revert set and returns `MW_ERR_IO`;
  retry reverts only those links, and link/route events skip re-apply while
  a revert retry is pending (`resolved_restore_pending`). No state is marked
  inactive/freed while unresolved in a running daemon. Runtime disable
  failure due to firewall update or an `nmcli` reload error is retryable;
  shutdown with a failed `resolv.conf` restore leaves the on-disk backup,
  which the next start recovers before taking over again. With persisted
  `dns_takeover=1`, simply restarting the daemon re-applies takeover.
- **DNS status model:** requested/persisted fields (`dns_listen_text`,
  `dns_mode`, upstream/doh/dot, `dns_takeover`) are separate from the active
  listener snapshot (`dns_active_*`, filled on successful listener open and
  used for rollback/status). `resolvconf_active` tracks marker/restore;
  `resolvconf_error` tracks failure/retained handle. `nm_skipped`,
  `nm_error`, `nm_restore_pending` and `resolved_error`,
  `resolved_restore_pending` are tracked per backend; resolved link count is
  exposed through `mw_resolved_link_count`. `takeover_active` reports any
  backend takeover state/handle (a bare forwarder listener does not count);
  `takeover_state` is `ok` (complete for
  the requested setting), `degraded` (incomplete but nothing active/error),
  `partial` (incomplete with residual active/error/pending state), or
  `rollback_failed` (last runtime rollback left residual state). `last_error`
  preserves the first/specific backend cause instead of being overwritten by
  a generic wrapper; it is cleared at the start of a new operation and on
  success.
- **Startup takeover:** `--dns-takeover` uses the same takeover helper as
  runtime `set-dns`. A startup failure is not fatal: the daemon continues
  with explicit degraded/partial state, immediately attempts cleanup rollback
  via `stop_takeover`, and if rollback fails retains all handles/backups and
  exposes residual component state through IPC/selftest. If rollback succeeds
  while takeover is still requested, the main loop retries takeover once per
  second, suppressing component logs and logging only the first retry failure;
  a complete retry clears `last_error` and returns status to `ok`, a partial
  retry keeps the partial/error state for the resolver link/route retry, and a
  later successful runtime set-dns/disable cancels the retry. For an off-port
  listen address the startup log is `dns takeover incomplete` followed by
  `dns startup takeover rolled back` (the file is left untouched); the
  older `dns takeover skipped` line is only for capture failures. Selftest's
  DNS check fails when takeover is requested but not listening or when
  degraded/partial.
- **Runtime DNS transaction:** `set-dns` snapshots the active listener and
  whether any takeover was active, stops the old takeover (failure leaves
  settings unchanged), swaps listeners, then starts the new takeover. After
  listener/takeover succeed, the active kill-switch ruleset config
  (`mw_ksctl_set_config`) is updated and resynchronized before any commit.
  Only after the full listener+takeover+firewall change succeeds are the
  requested fields committed (before `apply_rules`/`sync_dns_exempt`, so the
  exempt list sees the committed DoH/DoT host; `sync_dns_exempt` also includes
  the active listener's DoH/DoT host during failed-rollback fallback), then
  the settings file is saved. Failure policy is precise: if opening the new
  listener fails, restore the previous listener/takeover from the active
  snapshot. If the previous listener cannot be reopened, the fallback new
  listener stays active with `rollback_failed`: it applies rules, retries the
  persisted/requested `dns_takeover` against the fallback listener when still
  `1` (walking back the partial takeover on failure), then explicitly sets
  `nft_cfg.dns_takeover` to the requested snapshot and calls `sync_fw_config`
  (logging `dns: firewall takeover config reconciled to 0/1` when the kill
  switch is enabled); a failure restores the pre-call `nft_cfg` snapshot and
  sets `rollback_failed`. Status reports the
  exact active config plus `requested_takeover`/`takeover_active`/
  `rollback_failed`. If takeover start fails after the new listener opened,
  undo the partial takeover; only when that undo itself fails does the new
  listener stay active (so DNS still answers) with `rollback_failed`. With
  successful undo, close the new listener and restore the previous
  listener/takeover; if reopening the previous listener fails, use the same
  fallback path; if the previous listener reopens but restarting its takeover
  fails, clean up that partial previous takeover and keep the previous
  listener with `rollback_failed`. A firewall-config failure follows the same
  rollback path (undo the new takeover and restore the previous state, or
  report residual `rollback_failed` if undo fails).
  `mw_ksctl_set_config` handles a backend apply failure transactionally
  best-effort: after a failed new-config sync it explicitly reapplies the
  previous backend ruleset snapshot from the old cfg/rules/flags (including
  `mw_fw_clear` only when the old snapshot was `PAUSED_BY_USER` with no
  product table; a restored armed snapshot installs the baseline even with
  empty user rules; a backend may mutate before failing). When
  `resync_pending` was already set, the rollback uses the logical old
  blocked/armed-baseline snapshot rather than the cleared 0/0 flags, so a
  pending failure never collapses to "no table". A successful exact restore
  sets those logical flags and clears `resync_pending`; if even that restore
  fails it clears `applied`/`rules_applied` and keeps `resync_pending`, which
  forces a later non-forced sync to retry even in PAUSED, blocked, or armed
  states; a successful sync clears `resync_pending`. The daemon sets `rollback_failed` on any
  firewall config sync failure (conservative, including when the old restore
  cannot be proven). Disable removes firewall takeover rules BEFORE
  `stop_takeover`: if firewall update fails, nothing DNS was stopped yet
  (takeover/listener unchanged, error returned, `rollback_failed` set). If
  firewall update succeeds but `stop_takeover` fails, old firewall takeover
  config is restored via `sync_fw_config`; if that restore fails, `d->nft_cfg`
  is updated to the actual pre-restore snapshot that `mw_ksctl_set_config`
  restored (0 after the first disable sync, matching the controller/backend),
  `rollback_failed` is set, and the original error is preserved. A fallback
  listener `sync_fw_config` reconcile failure likewise restores the pre-call
  `d->nft_cfg` snapshot and sets `rollback_failed`. Only full success closes the listener,
  clears listen/upstream/doh/dot requested fields, sets `dns_takeover` to `0`,
  clears rollback/error state, and saves. Successful enable updates requested
  fields, `dns_takeover`, firewall config, and clears rollback/error before
  saving. On failure the reply is `cannot change dns settings` (or `cannot
  stop dns forwarder` for disable) and carries `rollback_failed`,
  `listener_active`, `takeover_active`, `requested_takeover`, `takeover_state`,
  `last_error`; the daemon logs the recovery command (`dns-restore`) rather
  than claiming the OS accepted the change.
- **Shutdown/exit cleanup:** `stop_takeover` attempts every component even
  after one fails (resolved, NetworkManager, then `resolv.conf`). In a
  running daemon failed steps keep their handles/backups/retry state; on
  process exit normal shutdown logs unresolved failures and then frees
  memory (`mw_resolved_close`, `mw_nm_free`, `mw_rc_free`) so the process is
  leak-free, while the on-disk `resolv.conf` backup and any durable
  NetworkManager reload-pending marker remain the retry handles for the next
  start or `dns-restore`. After DNS/timezone restore, `stop_firewall` clears
  the product table on an ordinary clean stop, keeps it when
  `ks_block_on_stop` is on, or keeps it when `$INVOCATION_ID` and
  `systemctl list-jobs` show a restart job for `<slug>.service`; the job query
  has a 2 second deadline, and a failed/unclear query under systemd leaves the
  rules fail-closed with a warning. Fatal internal exits do not run the
  clean-stop disarm. A failed clear is logged and leaves the rules installed.
- **TLS CA override:** `mw_tls_ca_override_open` rejects any `SSL_CERT_DIR`
  presence (even empty) and validates `SSL_CERT_FILE` when set (absolute,
  non-symlink regular file, non-empty, owner root or euid, no group/world
  write); an empty or invalid `SSL_CERT_FILE` fails closed (`MW_ERR_IO`). It
  opens the file `O_NOFOLLOW`, passes `/proc/self/fd/N` to libcurl
  `CURLOPT_CAINFO` with `CURLOPT_CAPATH` set to NULL (so libcurl's build-time
  CApath is not consulted; `tests/test_http.c` has a conditional strace check
  for common existing system CA dirs when strace/ptrace is available, not
  unconditional proof), and to OpenSSL
  `SSL_CTX_load_verify_locations` for DoT. DoH validates the same override at
  startup before opening its listener, as DoT does. The override replaces the
  trust store; peer and hostname verification remain enabled for HTTPS GET,
  POST/DoH, and DoT.
