# Settings matrix

Single source of truth for every user setting: where the UI edits it, the
IPC field, daemon runtime state, settings.conf key, CLI flag, default,
validation, whether it is live or restart-only, and documentation. Values are
defined in `include/mw/*.h` and enforced in `src/daemon/main.c`.

## Precedence

**CLI flag > `settings.conf` > built-in default**, per setting.

- `--interval` beats `interval`; `--endpoint` replaces the persisted endpoint
  list; `--geo-url`/`--geo-db` replace the persisted geo source.
- Any DNS CLI flag (`--dns-listen`, `--dns-upstream`, `--dns-doh`,
  `--dns-dot`, `--dns-takeover`) leaves the persisted DNS block unread.
  `--dns-listen` with one matching upstream flag is the required pair; a
  partial DNS flag set now fails startup instead of being silently replaced by
  config values.
- Kill-switch value flags (`--expect-ip`, `--auto-resume`, `--allow-lan`,
  `--allow-ipv6-tunnel`, `--block-on-stop`, `--pin`) beat their matching
  persisted `ks_*` keys; config-only exemptions still load. `--kill-switch`
  is an explicit CLI startup-arm override and the required gate for those
  value flags. With `--kill-switch` given, persisted `ks_enabled` decides the
  startup arm state (absent key defaults to armed for fail-closed CLI use).
  Without `--kill-switch`, startup arming is controlled by the persisted
  **Arm at startup** setting `ks_arm_at_startup` (default off): a
  missing/fresh config starts disarmed, `ks_arm_at_startup=1` starts armed
  (or fail-closed in INIT if it has no valid expected IP), and an existing
  corrupt/unreadable config starts fail-closed rather than silently dropping
  protection. The firewall backend is opened even without `--kill-switch` so
  the UI can arm/disarm live; `ks_enabled` persists the live arm state.
- Kill-switch form values (`expected`, pins, exemptions, allow flags,
  auto-resume, block-on-stop, arm-at-startup) are stored independently of the
  arm state; `kill-switch-settings` returns them even while disabled, and
  disabling or saving unrelated settings never clears them.
- Changes saved over IPC are live immediately and become the next startup
  value for settings not overridden by a flag.
- `status` returns `flag_overrides` (comma-separated CLI flags) and the UI
  shows "Overridden at startup by command-line flag ...; changes here apply
  live, but the flag wins on restart" under each affected control.

## User settings

| Setting | UI control | IPC field(s) | Daemon runtime | settings.conf key | CLI flag | Default | Validation | Live / restart | Docs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Check interval | Settings -> Network -> Check interval | `settings` / `set-settings`: `interval` | `check_interval_ms` | `interval` | `--interval` | 5 s (`MW_CHECK_INTERVAL_MS`) | 1..3600 | live; restart | `docs/IPC_PROTOCOL.md`, README |
| IP check endpoints | Settings -> Network -> Endpoint N | `settings` / `set-settings`: `endpoint_count`, `endpointN` | `endpoint_count`, `endpoints[]` | `endpoint_count`, `endpointN` | `--endpoint` (repeatable) | none (off) | count 0..4; `https://` URL <256, no spaces/quotes/backslash | live (schedules check); clearing/replacing clears known IP+geo+reputation; restart | `docs/IPC_PROTOCOL.md`, README |
| Geo mode | Settings -> Network -> Geo source | `geo-settings` / `set-geo`: `mode` | `geo_mode` | `geo_mode` | `--geo-url` / `--geo-db` imply 1/2 | 0 off | 0 off, 1 online, 2 offline | live (opens DB/fetches); restart | `docs/GEO.md` |
| Geo online URL | Settings -> Network -> Geo URL | `geo-settings` / `set-geo`: `url` | `geo_url_text` | `geo_url` | `--geo-url` | empty | `https://`, contains `{ip}`, <256, no control chars | live; restart | `docs/GEO.md` |
| Geo offline DB path | Settings -> Network -> Geo path | `geo-settings` / `set-geo`: `path` | `geodb_path_text`, `geodb` | `geo_db` | `--geo-db` | empty | <256, openable MaxMind MMDB | live; restart | `docs/GEO.md` |
| Reputation enabled | Settings -> Network -> IP reputation check | `reputation-settings` / `set-reputation`: `enabled` | `reputation_enabled` | `reputation_enabled` | none | 0 off | 0/1; enabling requires >=1 source | live (reply then fetch); restart | `docs/REPUTATION.md` |
| Reputation sources | Settings -> Network -> service addresses | `reputation-settings` / `set-reputation`: `count`, `urlN` | `reputation_count`, `reputation_urls[]` | `reputation_count`, `reputation_urlN` | none | 0 | count 0..4; each valid `https://` template containing `{ip}` | live; restart | `docs/REPUTATION.md` |
| DNS enabled | Settings -> DNS -> Enable | `dns-settings` / `set-dns`: `enabled` | `dns_listen_text[0]` / `dns != NULL` | derived from non-empty `dns_listen`; no `dns_enabled` key | DNS flags imply | 0 off | 0/1; enabling needs listener + one upstream | live transactional; restart | `docs/DNS.md` |
| DNS listen | Settings -> DNS -> Listen | `dns-settings` / `set-dns`: `listen` | `dns_listen_text` | `dns_listen` | `--dns-listen` | empty (off) | `ADDR:PORT`, literal IP, bounded 64 | live; restart | `docs/DNS.md` |
| DNS mode | Settings -> DNS -> mode | `dns-settings` / `set-dns`: `mode` | `dns_mode` | `dns_mode` | `--dns-upstream` / `--dns-doh` / `--dns-dot` imply 0/1/2 | 0 plain | 0 plain, 1 DoH, 2 DoT | live; restart | `docs/DNS.md` |
| DNS plain upstream | Settings -> DNS -> Upstream | `dns-settings` / `set-dns`: `upstream` | `dns_upstream_text` | `dns_upstream` | `--dns-upstream` | empty | `IP:PORT` (bracketed IPv6), required mode 0 | live; restart | `docs/DNS.md` |
| DNS DoH URL | Settings -> DNS -> DoH URL | `dns-settings` / `set-dns`: `doh` | `dns_doh_text` | `dns_doh` | `--dns-doh` | empty | starts `https://`, required mode 1 | live; restart | `docs/DNS.md` |
| DNS DoT host | Settings -> DNS -> DoT host | `dns-settings` / `set-dns`: `dot` | `dns_dot_text` | `dns_dot` | `--dns-dot` | empty | `HOST:PORT`, required mode 2 | live; restart | `docs/DNS.md` |
| DNS takeover | Settings -> DNS -> Take over system DNS | `dns-settings` / `set-dns`: `takeover`, `requested_takeover` | `dns_takeover`, `nft_cfg.dns_takeover` | `dns_takeover` | `--dns-takeover` | 0 off | 0/1; requires listener and upstream | live transactional; restart | `docs/DNS.md`, `docs/FIREWALL.md` |
| Reconnect enabled | Settings -> Reconnect -> Enable | `reconnect-settings` / `set-reconnect`: `enabled` | `reconnect.enabled` | `reconnect_enabled`, `reconnect_authorized` | none | 0 off | 0/1; enabled requires >=1 arg; writes require root/admin IPC or root config marker | live; restart | `docs/FIREWALL.md`, `docs/PRIVILEGES.md` |
| Reconnect command | Settings -> Reconnect -> Command (one arg per line) | `reconnect-settings` / `set-reconnect`: `argc`, `argN` | `reconnect.argc/argv[]` | `reconnect_argc`, `reconnect_argN`, `reconnect_authorized` | none | empty | 0..8 args, each non-empty printable ASCII without quote/backslash, <128; unmarked legacy values ignored | live; restart | `docs/FIREWALL.md`, `docs/PRIVILEGES.md` |
| Kill switch enabled | Settings -> Kill switch -> Arm kill switch | `kill-switch-settings` / `set-kill-switch`: `enabled` | `ks_enabled`, `ksctl` | `ks_enabled` (read as startup state only with `--kill-switch`) | `--kill-switch` explicit startup override | 0 disarmed (fresh service/no config); with `--kill-switch` absent key defaults armed | 0/1; enabling requires valid expected IP and mock/nft backend | live reconfigure; restart | `docs/FIREWALL.md`, `docs/SHUTDOWN.md` |
| Arm kill switch at startup | Settings -> Kill switch -> Arm the kill switch at startup | `kill-switch-settings` / `set-kill-switch`: `arm_at_startup` | `arm_at_startup` | `ks_arm_at_startup` | none (`--kill-switch` overrides startup arming) | 0 off | 0/1 | restart (next service start; missing config starts disarmed, corrupt config fails closed) | `docs/SHUTDOWN.md`, `docs/FIREWALL.md` |
| Kill switch expected IP | Settings -> Kill switch -> Expected IP | `kill-switch-settings` / `set-kill-switch`: `expected` | `ksctl` expected | `ks_expected` | `--expect-ip` | none (required when armed) | IPv4/IPv6 literal | live reconfigure; restart | `docs/FIREWALL.md` |
| Kill switch auto-resume | Settings -> Kill switch -> Auto-resume seconds | `kill-switch-settings` / `set-kill-switch`: `auto_resume` | `auto_resume` | `ks_auto_resume` | `--auto-resume` | 0 (off) | 0..86400 seconds | live; restart | `docs/FIREWALL.md` |
| Kill switch allow LAN | Settings -> Kill switch -> Allow LAN traffic | `kill-switch-settings` / `set-kill-switch`: `allow_lan` | `nft_cfg.allow_lan` | `ks_allow_lan` | `--allow-lan` | 0 off | 0/1 | live; restart | `docs/FIREWALL.md` |
| Kill switch allow IPv6 in tunnel | Settings -> Kill switch -> Allow IPv6 through tunnel names | `kill-switch-settings` / `set-kill-switch`: `allow_ipv6_tunnel` | `nft_cfg.ipv6_allow_tunnel` | `ks_allow_ipv6_tunnel` | `--allow-ipv6-tunnel` | 0 off | 0/1 | live; restart | `docs/FIREWALL.md`, `docs/DNS.md` |
| Kill switch block on clean stop | Settings -> Kill switch -> Block traffic after a clean stop | `kill-switch-settings` / `set-kill-switch`: `block_on_stop` | `block_on_stop` | `ks_block_on_stop` | `--block-on-stop` | 0 off | 0/1 | live; restart | `docs/SHUTDOWN.md` |
| Kill switch pinned endpoints | Settings -> Kill switch -> Pinned endpoint N | `kill-switch-settings` / `set-kill-switch`: `pin_count`, `pinN` | `nft_cfg.pin_count/pins[]` | `ks_pin_count`, `ks_pinN` | `--pin` (repeatable) | none | count 0..4; each `IP:PORT` (bracketed IPv6) | live; restart | `docs/FIREWALL.md` |
| Kill switch exempt interfaces | Settings -> Kill switch -> interface switches | `kill-switch-settings` / `set-kill-switch`: `exempt_count`, `exemptN` | `nft_cfg.exempt_count/exempt[]` | `ks_exempt_count`, `ks_exemptN` | none | none (protect all) | count 0..16; valid interface names | live; restart | `docs/FIREWALL.md` |
| Appearance theme | Settings -> Appearance -> Theme | `appearance-settings` / `set-appearance`: `theme` | `ui_theme` | `ui_theme` | none | 1 dark | 0 light, 1 dark, 2 follow system | live UI apply; restart | README |
| Appearance accent | Settings -> Appearance -> Accent | `appearance-settings` / `set-appearance`: `accent` | `ui_accent` | `ui_accent` | none | 0 neutral | 0..7 | live UI apply; restart | README |
| Reduced motion | Settings -> Appearance -> Reduce motion | `appearance-settings` / `set-appearance`: `reduce_motion` | `ui_reduce_motion` | `ui_reduce_motion` | none | 0 | 0/1 | live UI apply; restart | README |
| Timezone revert on exit | Settings -> Timezone -> switch | `tz-status` / `tz-settings`: `revert_on_exit` | `tz_revert_on_exit` | `tz_revert_on_exit` | none | 1 on | 0/1 | live; restart | `docs/SHUTDOWN.md` |
| Profile-driven timezone | Settings -> Timezone -> switch | `tz-status` / `tz-settings`: `follow_profile` | `tz_follow_profile` | `tz_follow_profile` | none | 0 off | 0/1 | live; restart | `docs/FIREWALL.md` |
| Timezone original | Timezone page display | `tz-status`: `original` | `tz_saved_original` | `tz_original` | none | captured at first change | valid IANA id (or empty) | internal persisted state; restart restore | `docs/SHUTDOWN.md` |
| Timezone applied | Timezone page display | `tz-status`: `applied` | `tz_saved_applied` | `tz_applied` | none | empty | valid IANA id (or empty) | internal persisted state; restart restore | `docs/SHUTDOWN.md` |
| Browser protection mode | Browser -> mode selector | `browser-status` / `set-browser-mode`: `mode` | `browser_mode` | `browser_mode` | none | 3 both | 0 off, 1 extension, 2 hardened, 3 both | live; restart | `docs/BROWSER.md` |

## Data lists (separate files, not settings.conf)

| Item | UI page | IPC | Daemon memory / file | CLI path flag | Default path | Validation | Docs |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Profiles | Profiles | `profiles` / `set-profiles` (`profiles`) | `profiles`, `profiles.conf` | `--profiles` | `/var/lib/<slug>/profiles.conf` | `name\|expect_ip\|country\|tz_mode\|tz\|locale`, 0..16 | `docs/BEHAVIOR_BASELINE.md` §7 |
| Rules | Rules | `rules` / `set-rules` (`rules`) | `rules`, `rules.conf` | `--rules` | `/var/lib/<slug>/rules.conf` | `match\|pattern\|action\|target`, 0..64 | `docs/FIREWALL.md` |
| Apps | Apps | `apps` / `set-apps` (`apps`) | `apps`, `apps.conf` | `--apps` | `/var/lib/<slug>/apps.conf` | `name\|command\|args\|profile\|netns`, 0..8 | `docs/LAUNCHER.md` |
| Encrypted site history | History | `history-status`, `unlock-history`, `history-sites`, ... | `history`, `history.bin`, `history.bin.key`, `history_locked` in settings.conf | `--history` | `/var/lib/<slug>/history.bin` | hostnames only; passphrase 8..255 bytes; auto-unlock key mode 0600/private ACL; Lock now persists list lock while checks stay on with key available | `docs/BEHAVIOR_BASELINE.md` §7 |

## Startup-only / operational flags

These configure paths and backends, not user-editable settings; they are not
in `settings.conf` and have no UI control by design.

| Flag | Default | Purpose | Docs |
| --- | --- | --- | --- |
| `--socket PATH` | `/run/<slug>/daemon.sock` | IPC endpoint | `docs/IPC_PROTOCOL.md` |
| `--log PATH` | `/var/log/<slug>/events.log` | append-only event log | `docs/BEHAVIOR_BASELINE.md` §4 |
| `--profiles PATH`, `--rules PATH`, `--apps PATH`, `--history PATH` | `/var/lib/<slug>/...` | data list files | table above |
| `--config PATH` | `/var/lib/<slug>/settings.conf` | settings file | this document |
| `--users PATH` | `/etc/<slug>/users.conf` | IPC uid allow-list | `docs/BEHAVIOR_BASELINE.md` §3 |
| `--cgroup-root PATH` | `/sys/fs/cgroup` | per-app cgroup root (launcher accepts its copy for compatibility; daemon owns the tree) | `docs/LAUNCHER.md` |
| `--fw-backend nft\|mock` | `nft` | firewall backend | `docs/FIREWALL.md` |
| `--tz-backend linux\|mock` | `linux` | timezone backend | `docs/SHUTDOWN.md` |
| `--resolvconf PATH`, `--nm-conf PATH` | `/etc/resolv.conf`, NetworkManager drop-in | test/container takeover overrides (need `--dns-takeover` or persisted takeover) | `docs/DNS.md` |

## Documentation sync check (2026-12-23)

Re-checked every `mw_config_get` key read by `load_config` against this
matrix and against the UI/IPC tests: all are listed above, including the
`ks_arm_at_startup` row and the shutdown-related keys. CLI and package
commands quoted in `README.md`, `docs/RECOVERY.md` and `docs/INSTALL_TEST.md`
were exercised where safe (help/usage, lab dry-run and no-op recovery paths,
DESTDIR install, packaging tests and CPack); host-destructive uninstall and
real-systemd checks remain owner-run in `docs/INSTALL_TEST.md`.

## Audit findings and fixes

- **Kill switch arm state was not persisted (UI field not saved):** `ks_enabled`
  is now written by `save_config()` and read by `load_config()` when the
  `--kill-switch` startup gate is present (absent key still defaults to armed
  for old/fail-closed configs). `dns_enabled` remains intentionally absent:
  DNS enablement is derived from non-empty `dns_listen` and disable clears it.
  `ks_expected`/pins/exemptions come from independent persisted fields (not the
  runtime `ksctl`), so disabled restarts, disabled form replies and later
  saves round-trip them; a save without the gate preserves existing `ks_*`
  keys instead of overwriting an armed file.
- **DNS flag precedence was incomplete:** any `--dns-*` flag now skips the
  persisted DNS block; partial DNS flag sets fail startup loudly instead of
  being overwritten by config values.
- **UI override visibility:** `status.flag_overrides` lists the CLI flags that
  win at startup; Settings shows a warning under each affected control via
  `flag_overridden()`.
- **Defaults/validation checked:** theme default 1, interval 5 s, browser mode
  3, timezone revert default 1, follow-profile default 0, all others off/empty;
  `ks_arm_at_startup` defaults off so a fresh service starts disarmed;
  every range matches its shared `MW_*` limit.
- **Test:** `tests/test_settings_matrix.c` (CTest `settings_matrix`) sets every
  persisted setting through IPC (including `arm_at_startup`, timezone apply and
  encrypted history creation), verifies the config/data files, restarts the
  daemon without value flags, reads each setting and data list back over IPC
  (including timezone restore and history unlock), checks disabled
  kill-switch/DNS persistence and form-value preservation across an unrelated
  save, re-enables the kill switch after a disabled restart, checks CLI-over-file
  precedence plus `flag_overrides`, verifies a partial DNS flag set fails
  startup loudly, and checks a no-gate save preserves the persisted `ks_*`
  block. `tests/test_daemon_install_defaults.c` (CTest
  `daemon_install_defaults`) covers fresh no-config disarmed start, READY and
  WATCHDOG notifications, persisted `arm_at_startup=1` arming, fail-closed INIT
  without an expected IP, and corrupt-config fail-closed startup.
  `tests/test_ui_readers.c` checks the exact-token override lookup used by the
  UI notes, `tests/test_dashboard_ui.c` covers the first-run screen and
  Settings -> Network action, and `tests/test_settings_ui.c` captures rendered
  text to assert the exact override note on each affected tab and silence on
  unaffected tabs.
