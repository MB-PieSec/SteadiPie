# Progress

Status values: `pending`, `in-progress`, `awaiting-confirmation`, `confirmed`.

The owner, not the agent, marks a task `confirmed`. The agent moves a task to
`awaiting-confirmation` and stops.

| Task  | Title                                                                                                                                           | Status    |
| ----- | ----------------------------------------------------------------------------------------------------------------------------------------------- | --------- |
| M0.1  | Repo scaffold, CMake, compiler flags, PROGRESS.md, THREAT_MODEL.md stub, branding macro                                                         | confirmed |
| M0.2  | Add CUI (pinned), hello window, confirm it builds and runs on Linux                                                                             | confirmed |
| M0.3  | Common library: logging, error codes, safe memory helpers, config loader                                                                        | confirmed |
| M0.4  | Test harness + CI-style script (ctest, ASan/UBSan debug preset)                                                                                 | confirmed |
| M1.1  | Daemon skeleton, main loop, signal handling, systemd unit (not enabled yet)                                                                     | confirmed |
| M1.2  | IPC server/client library (Unix socket, SO_PEERCRED, framing, versioning)                                                                       | confirmed |
| M1.3  | IPC parser unit tests + fuzz target                                                                                                             | confirmed |
| M1.4  | steadipiectl status talking to the daemon                                                                                                      | confirmed |
| M2.1  | Interface enumeration + tunnel/physical classification + netlink events                                                                         | confirmed |
| M2.2  | Public IP querying (configurable endpoints, HTTPS, timeouts)                                                                                    | confirmed |
| M2.3  | mw_ip_state + change detection + IPC events + event log                                                                                         | confirmed |
| M2.4a | Geo derivation — online backend                                                                                                                 | confirmed |
| M2.4b | Geo derivation — offline backend (GeoLite2, user-supplied)                                                                                      | confirmed |
| M3.1  | Firewall backend interface + mock backend                                                                                                       | confirmed |
| M3.2a | nftables ruleset generator + `steadipiectl fw dry-run` (no apply)                                                                              | confirmed |
| M3.2b | nftables backend: atomic apply, `--dev-revert-after`, `disarm`                                                                                  | confirmed |
| M3.3  | Kill switch state machine + unit tests                                                                                                          | confirmed |
| M3.4  | Wire IP monitor to kill switch; VPN endpoint pinning                                                                                            | confirmed |
| M3.5  | Persistence across daemon crash + fail-closed at boot (systemd ordering)                                                                        | confirmed |
| M3.6  | Integration test in a network namespace                                                                                                         | confirmed |
| M3.7  | Fresh-boot kill-switch local DNS bootstrap to default gateway + Health nft check when disabled                                                  | confirmed |
| M3.8  | Fresh-boot kill-switch auto-arm when expected IP appears (startup wait; post-arm mismatch still needs resume)                                     | confirmed |
| M4.1  | Local resolver/forwarder (plain DNS first)                                                                                                      | confirmed |
| M4.2a | resolv.conf takeover + restore (symlink-aware, crash-recoverable)                                                                               | confirmed |
| M4.2b | systemd-resolved integration via resolvectl (revert + re-apply on link events)                                                                  | confirmed |
| M4.2c | NetworkManager integration                                                                                                                      | confirmed |
| M4.3  | DNS leak firewall rules                                                                                                                         | confirmed |
| M4.4  | IPv6 block/allow-in-tunnel                                                                                                                      | confirmed |
| M4.5a | DNS-over-HTTPS upstream (HTTPS POST/GET, certificate verification)                                                                              | confirmed |
| M4.5b | DNS-over-TLS upstream (TCP, TLS framing, certificate verification)                                                                              | confirmed |
| M5.1  | UI app skeleton, daemon connection state, dashboard (read-only)                                                                                 | confirmed |
| M5.2  | Kill switch status + pause/panic controls                                                                                                       | confirmed |
| M5.3  | Event log screen                                                                                                                                | confirmed |
| M5.4  | Settings screen (endpoints, intervals, interfaces to protect)                                                                                   | confirmed |
| M5.5  | UI: kill switch settings (arm, expected IP, pinned endpoints, allow LAN, allow IPv6 in tunnel, auto-resume)                                     | confirmed |
| M5.6  | UI + daemon: choose which interfaces the kill switch protects                                                                                   | confirmed |
| M5.7  | UI: DNS settings (enable the resolver, plain/DoT/DoH upstream, system takeover and restore)                                                     | confirmed |
| M5.8  | UI: geo source settings (online URL, offline DB, or off)                                                                                        | confirmed |
| M5.9  | Settings persistence: config file loaded at startup and rewritten on save                                                                       | confirmed |
| M5.10 | UI: export the event log                                                                                                                        | confirmed |
| M5.11 | Unsafe-moments timeline in the event log                                                                                                        | confirmed |
| M5.12 | UI + daemon: Check my IP button in Settings -> Network with immediate IP check                                                                    | confirmed |
| M5.13 | Health panel + doctor: run privileged diagnostics in the daemon over IPC so UI users do not see root-only warnings                                    | confirmed |
| M5.14 | UI: auto-dismiss dashboard action notices after 60s; drop list-lock history warning when checks stay on                                              | confirmed |
| H3    | UI: button to fill the shipped IP-check endpoints (owner-requested extra)                                                                       | confirmed |
| M6.1a | Profile data model + file storage + IPC (split from M6.1)                                                                                       | confirmed |
| M6.1b | Profiles UI screen                                                                                                                              | confirmed |
| M6.2  | Rule model + compiler + golden tests                                                                                                            | confirmed |
| M6.3  | Rules UI                                                                                                                                        | confirmed |
| M6.4  | Apply rules to firewall/resolver                                                                                                                | confirmed |
| M7.1  | Encrypted history file (libsodium) + unlock flow                                                                                                | confirmed |
| M7.2  | PSL domain extraction                                                                                                                           | confirmed |
| M7.3  | Mismatch detection in the resolver (halt) + UI dialog with descriptive message                                                                  | confirmed |
| M7.4  | Allow once / remember / block actions, wipe/export/forget                                                                                       | confirmed |
| M7.5  | Auto-unlock site history with a private key file (owner chose key-file mode for D3)                                                             | confirmed |
| M7.6  | History list lock independent of site checks (owner option A) + stale notice fix                                                                | confirmed |
| M8.1  | TZ backend (Linux timedate1 D-Bus), store/revert original                                                                                       | confirmed |
| M8.2  | Global toggle + auto-revert + panic revert                                                                                                      | confirmed |
| M8.3  | Profile-driven timezone modes                                                                                                                   | confirmed |
| M8.4  | UI: system-wide timezone toggle, original vs current timezone, instant revert, per-profile mode selector, per-site timezone in the rules screen | confirmed |
| M9.1  | cgroup v2 launcher + env (TZ, LANG)                                                                                                             | confirmed |
| M9.2  | Per-app firewall rules via cgroup match                                                                                                         | confirmed |
| M9.3  | Optional network namespace mode                                                                                                                 | confirmed |
| M9.4  | UI: Apps screen (add/remove apps, assign profile, launch, show running apps and their profile)                                                  | confirmed     |
| M10.1 | Native messaging host (C) + manifests for Firefox/Chromium                                                                                      | confirmed             |
| M10.2 | Extension: WebRTC policy                                                                                                                        | confirmed             |
| M10.3 | Extension: geolocation + timezone + locale overrides                                                                                            | confirmed             |
| M10.4 | Extension: hostname reporting + interstitial page                                                                                               | confirmed             |
| M10.5 | Hardened browser profile launcher                                                                                                               | confirmed             |
| M10.6 | Fingerprint consistency (fixed per-profile seed)                                                                                                | confirmed             |
| M10.7 | UI: browser protection panel (extension status, mode choice, hardened launch)                                                                   | confirmed             |
| M11.1 | Leak self-test + kill switch drill (daemon + `steadipiectl selftest`)                                                                          | confirmed             |
| M11.2 | UI: Leak test screen (run button, PASS/FAIL per check, explanation and fix steps, safe drill button)                                            | confirmed             |
| M11.3 | Reconnect command + endpoint pinning (daemon) and its settings UI                                                                               | confirmed             |
| M11.4 | IP reputation check (optional, off by default) and its settings toggle with the "what will be sent" notice                                      | confirmed             |
| M11.5 | Panic shortcut / global hotkey helper (separate approval)                                                                                       | confirmed             |
| M12.1 | Windows build of UI/CUI                                                                                                                         | confirmed |
| M12.2 | WFP firewall backend + persistent boot filters                                                                                                  | confirmed |
| M12.3 | Windows timezone, named pipe IPC, service                                                                                                       | confirmed |
| M12.4 | Per-app rules via WFP app-id                                                                                                                    | confirmed |
| M13.1 | Security review pass, threat model update, fuzzing run                                                                                          | confirmed |
| M13.2 | Packaging (deb/AppImage/installer), user docs, recovery guide                                                                                          | confirmed |
| M13.3 | Final name decision and rename                                                                                          | confirmed |

## UI redesign

Design authority is `DESIGN.md`. The RD tasks below are complete; their temporary roadmap file was removed after completion. Same confirmation protocol as everything else: one task at a time, report to `bugReports.md` during TestPhase, owner confirms.

| Task  | Title                                                                                                                                           | Status      |
| ----- | ----------------------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| R1    | Refactor the UI into modules (no visual or behavioral change)                                                                                    | confirmed |
| R2    | Screenshot and demo-state harness (`MW_UI_DEMO_STATE`, `scripts/ui_shots.sh`, `docs/screenshots/`)                                               | confirmed |
| R3    | Palette module, spacing/radius constants, gradient capability spike (options A/B/C; owner picks)                                                 | confirmed |
| R4    | App shell with sidebar and data-driven page registry                                                                                             | confirmed |
| R5a   | Dashboard hero card (`page_dashboard.c`): five static states from the status reply only; strings added, two removed, `dashboard_ui` state-mapping test, six dashboard shots | confirmed |
| R5b   | Dashboard animation/transitions and metric cards                                                                                                   | confirmed |
| R6    | Event log restyle                                                                                                                                | confirmed |
| R7a   | Settings structure: tabs, Kill switch and DNS tabs, unsaved-changes feedback, toasts and inline errors (behavior unchanged)                      | confirmed   |
| R7b1  | Appearance end to end: daemon stores theme (light/dark/system), accent and reduce motion over IPC; UI applies them and adds the Appearance tab        | confirmed   |
| R7b2  | Settings, Network tab restyle: hints, one dirty-gated Apply for IP checks and geo, toast/inline feedback, read-only interface cards                  | confirmed   |
| R8    | Profiles restyle: name as card title, two-column field grid, timezone segmented control, stable per-profile widget ids, dirty-gated Apply, empty state | confirmed   |
| R9    | Polish pass: loading/empty/error states, contrast in both themes, focus order, minimum size, reduced motion, software renderer; "as built" notes  | confirmed     |
| RD1   | Kill switch card grouping and spacing                                                                                                           | confirmed   |
| RD2   | Hint hierarchy and selective warning treatment                                                                                                  | confirmed   |
| RD3   | Settings typography pass                                                                                                                        | confirmed   |
| RD4   | Remaining Settings tabs consistency                                                                                                             | confirmed   |
| RD5   | Sidebar footer treatment and 900x600 fit                                                                                                        | confirmed   |
| RD6   | Empty/loading/error state consistency and final polish                                                                                          | confirmed   |

New UI pages from later feature tasks (M5.10, M5.11, M6.3, M7, M8.4, M9.4, M11.2) are built after R1–R4 so they land in the new module structure and shell. The owner decides that ordering.

## Test phase

Defined by `TestPhase.md` (process authority for this phase). Reports go to `bugReports.md`, not `reports.md`.

| Task | Title                                                                   | Status      |
| ---- | ----------------------------------------------------------------------- | ----------- |
| A1   | Baseline: build matrix, test counts, LOC, open decisions                | confirmed   |
| A2   | Tool approval and `scripts/audit/` scripts                              | confirmed   |
| A3   | Namespace lab and old-name leftover check                               | confirmed   |
| A4   | Baseline snapshot of behavior (screenshots, `--help`, IPC/flags/config) | confirmed   |
| B1   | Audit: common library                                                   | confirmed   |
| B2   | Audit: IPC (with command/field cross-check table)                       | confirmed   |
| B3a  | Audit: daemon core — startup/shutdown, config, kill-switch and reconnect handlers | confirmed   |
| B3b  | Audit: daemon core — remaining handlers and dispatcher/event loop       | confirmed   |
| B4   | Audit: network layer                                                    | confirmed   |
| B5   | Audit: firewall layer                                                   | confirmed   |
| B6   | Audit: core logic                                                       | confirmed   |
| B7   | Audit: helpers (launcher, hotkey, native host)                          | confirmed   |
| B8   | Audit: UI                                                               | confirmed   |
| B9   | Audit: browser extension                                                | confirmed   |
| B10  | Audit: build, packaging, service files                                  | confirmed   |
| B11  | Audit: Windows code (static only)                                       | confirmed   |
| B12  | Audit: the tests themselves                                             | confirmed   |
| B13  | Audit: docs vs reality                                                  | confirmed   |
| Fix-A | Fix batch A: IPC peer authorization (BUG-015/021/023/024)              | confirmed   |
| Fix-A1 | Batch A rework 1: socket/dir modes, allow-list file policy (BUG-104/105/110, BUG-023 rest) | confirmed |
| Fix-A2 | Batch A rework 2: review findings (per-uid limiter, S_ISREG, docs, test races) | confirmed |
| Fix-C | Fix batch C: daemon loop, startup ordering, resolved-link capacity, reply truncation (BUG-034/042/018/033/025) | confirmed |
| Fix-D+E | Fix batch D+E: config integrity + shared atomic save (BUG-008/009/010/012/013/032/048/052/005) | confirmed   |
| Fix-H | Fix batch H: kill-switch live reconfigure, disable errors, CLI flag precedence, pause extension (BUG-028/029/030/047) | confirmed |
| Fix-I | Fix batch I: firewall ordering, user-rules state, revert failure and quiet nft probe (BUG-046/049/050/051) | confirmed |
| Fix-J | Fix batch J: site history transactions, site-action validation, reputation exemption parity, reconnect config load (BUG-031/036/037/038) | confirmed |
| Fix-K | Fix batch K: IPC JSON limits, mismatch IP escaping, shared request-id table (BUG-007/040/006; BUG-019 already confirmed) | confirmed |
| Fix-L | Fix batch L: profile-reference guard on set-profiles, reject app match rules (BUG-035/054) | confirmed |
| Fix-M | Fix batch M: browser dir validation, cgroup join warnings, waitpid failure exit, hotkey auto-repeat (BUG-056/057/058/059) | confirmed |
| Fix-N | Fix batch N: timezone validation, IPv6 unusable flags, IPFighter score bound (BUG-053/045/055) | confirmed |
| Fix-O | Fix batch O: extension Date/toLocale semantics, Firefox manifest permissions, mode-gated Accept-Language (BUG-065/063/064/066) | confirmed |
| Fix-P | Fix batch P: live WebRTC mode refresh, one-shot message relays, native timeout, serialized dNR rule sync (BUG-067/068/069/070) | confirmed |
| Fix-R | Fix batch R: extension @ONLY, Chromium key/id, desktop entry + icon, Chrome/Chromium manifests, logrotate (BUG-022/076/077/078/080) | confirmed |
| Fix-S | Fix batch S: event-log newest lines, debug-only window env, demo guard, passphrase wipe/validation, transactional UI IPC readers (BUG-060/061/062/026/027/039) | confirmed |
| Fix-Q | Fix batch Q: Windows GUI parse-before-close, WFP revert failure reporting, whole-frame IPC deadlines, pending-connect close wait (BUG-081/082/083/085; BUG-084 deferred) | confirmed |
| Fix-T1 | Fix batch T1 (contracts): NULL DNS rule args fail closed, first-match/deep-wildcard tests, disabled reconnect never runs, 15 s timeout test (BUG-086/087) | confirmed |
| Fix-T2 | Fix batch T2 (oracles): firewall golden/semantic argv + nft -c check, shared UI fake-daemon fixture and draw smoke, extension disconnect/promise/rejection tests (BUG-089/090/091) | confirmed |
| Fix-T3 | Fix batch T3 (coverage): HTTP/DoH/DoT error and success paths, TCP mw_dns_query test, core branch coverage, explicit live-path skips and induced netmon/cgroup checks (BUG-088/094/095) | confirmed |
| Fix-T4 | Fix batch T4 (flake/skip plumbing): strict skip summaries, unique test paths and polling, fuzz harness failures/frame loop/accessors, lab/integration helper hardening (BUG-093/096/098/100) | confirmed |
| Fix-T5 | Fix batch T5 (stub fidelity): click rect asserts, widget-driven edits, render checks, leak draw socket, prototype/taint/DNR/CSP/MAIN/refusal extension test fidelity (BUG-097; BUG-092 deferred) | confirmed |
| Fix-T6 | Fix batch T6 (assertion sweep): strong reply/manifest checks, focus-advance and derived switch ids, full key/salt wipe, tab/NULL split args, host-independent reconnect/fake_run, hour-bracket and stale-generated-file checks (BUG-099/002) | confirmed |
| Fix-U | Fix batch U [rework 1] (docs & branding): post-M13.2 docs/quickstart/daemon.conf steps, current threat model, present-tense DNS/FIREWALL with honest DoH gap, screenshot counts, extension branding templates, ui_shots slug derivation, consistent help exits/synopses, mem comment; rework: mem rationale, reboot guidance, kill-switch wording, Windows subcommand help (BUG-101/102/103/003/004/071/072/079/014; BUG-011 already confirmed) | confirmed |
| Fix-V | Fix batch V (kill-switch/DNS disarm): link-down block, persistent armed baseline firewall table, DNS fail-closed on kill -9 (BUG-138/140/141) | confirmed -- BUG-138 fix+test confirmed by owner 2026-12-21; BUG-140/141 Fix-V2 confirmed (persistent ARMED_OK armed baseline with DNS-takeover 53/853 drops ordered before user cgroup rules; tests/lab and docs updated; see bugReports.md, Task Fix-V2) |
| Fix-X | Fix batch X (kill-switch pin-mismatch arming): default-route gateway resolution gates ARMED_OK when pins are configured (BUG-139) | confirmed |
| Fix-W | Fix batch W (remaining open-bug sweep): Windows 32-app WFP bounds/strict tests, Valgrind sandbox summaries, DNS takeover/DoT/direct-DNS lab fixes, stale daemon-controls test, WireGuard peer-verified gateway-less pin matching (BUG-084/092/137/142/143/144/146/147) | confirmed |
| Fix-G | Fix batch G (resolver correctness): shared UDP/DoT/DoH DNS reply validation, total monotonic deadlines for DNS/DoT/dnsquery and 2 s DoH POST timeouts, slow-drip/silent/event-loop regressions; BUG-119 closed as Batch H overlap (BUG-043/044; BUG-119 already confirmed via Batch H) | confirmed |
| Fix-G2b | Fix batch G2-b (backend state rollback): observe/pause/resume/panic/expire restore full pre-call controller snapshot and backend ruleset (pending target on restore failure); startup cleanup warns about retained firewall rules via shared helper (BUG-120/132) | confirmed |
| Fix-G2c | Fix batch G2-c (settings replies): save_config returns pre-commit errors and settings handlers reply `cannot save settings` instead of false success; geo-settings reply buffer fits both fully escaped max-length strings (BUG-127/134) | confirmed |
| Fix-G3a | Fix batch G3-a (eventlog robustness): NUL/newline precedence and rejection in eventlog write, partial-write truncate rollback, backward last-newline scan for long unterminated newest lines, EINTR/short-read pread loop (BUG-124/125/126/128) | confirmed |
| Fix-G2a | Fix batch G2-a (socket/peer authorization): Windows named-pipe token check (SYSTEM/Administrators/INTERACTIVE parity, fail-closed, reject before recv); Linux socket 0666 + runtime dir 0755 with SO_PEERCRED uid allow-list sole gate, group/sysusers gate removed, docs/tests updated (BUG-108/109) | confirmed |
| Fix-G3b | Fix batch G3-b (path identity / durable rename safety): daemon file-mode audit under permissive umask; product lock post-flock re-anchor and EACCES reopen inode check; renameat2 EOPNOTSUPP fallback; resolvconf temp/sweep inode revalidation before rename/unlink (BUG-107/118/121/122) | confirmed |
| Fix-G3c | Fix batch G3-c (CLI/ksctl/nft validation): explicit --auto-resume 0 rejected without --kill-switch; mw_ksctl_init validates exempt_count; nft_armed distinguishes missing table from probe failure via nft list tables and selftest/leakcheck warns on unreadable firewall state (BUG-130/131/133) | confirmed |
| Fix-G3d | Fix batch G3-d (HTTP URL host/port parsing): pin_host handles userinfo after @, validates bracketed IPv6, strict digit-only ports for numeric and hostname hosts, rejects malformed authorities before DNS/libcurl (BUG-123) | confirmed |
| Fix-G4a | Task G4-a (docs filing completeness): appended full bugReports.md template entries for BUG-123..126; updated BUG-129 index row (BUG-129) | confirmed |
| Fix-B | Fix batch B: packaged service starts (BUG-073/074/075, BUG-106)         | confirmed |
| Fix-B1 | Batch B rework 1: daemon-reload, ProtectSystem decision, deb test (BUG-111..115) | confirmed |
| Fix-B2 | Batch B rework 2: strict deb inspection, anchored order checks, owner-confirmed decisions (BUG-116/117) | confirmed |
| C1   | Sanitizer and valgrind runs                                             | confirmed   |
| C2   | Fuzzing beyond IPC/JSON                                                 | confirmed   |
| C3   | IPC abuse tests                                                         | confirmed |
| C4   | Kill switch lab matrix                                                  | confirmed      |
| C5   | Chaos run                                                               | confirmed   |
| C6   | Soak test                                                               | confirmed   |
| C7   | UI tests                                                                | confirmed   |
| C8   | Browser and extension tests                                             | confirmed   |
| C9   | Resource and performance                                                | confirmed   |
| C10  | Durability                                                              | confirmed   |
| C11  | Privacy and egress audit                                                | confirmed   |
| C12  | Real-host staged test                                                   | confirmed   |
| D1   | IPC contract, single source of truth                                    | confirmed   |
| D2   | Connection lifecycle in the UI                                          | confirmed   |
| D3   | Socket path, permissions, authentication                                | confirmed   |
| D4   | Settings matrix                                                         | confirmed   |
| D5   | Truth check                                                             | confirmed   |
| D6   | Error propagation                                                       | confirmed   |
| D7   | Install wiring (`.deb`)                                                 | confirmed   |
| D8   | Shutdown and crash semantics                                            | confirmed   |
| D9   | Diagnostics (`doctor`, Health panel)                                    | confirmed   |
| D10  | Final acceptance run                                                    | confirmed   |
| E1   | Dead-code removal                                                       | confirmed   |
| E2   | Duplication and consistency cleanup                                     | confirmed   |
| E3   | Stricter compile checks                                                 | confirmed   |
| E4   | Privilege reduction                                                     | confirmed |
| E5   | Release-build checks                                                    | confirmed   |
| F1   | Documentation sync                                                      | confirmed   |
| F2   | Changelog and version                                                   | confirmed   |
| F3   | Final regression                                                        | confirmed   |
| PostF3 | Post-F3 fixes: clear resolved UI error/warning notices and allow DHCP/NDP kill-switch bootstrap | confirmed |

## Fix-phase review queue

Reviewer statuses for fix batches on `fixes-lane1`. All statuses except
`unreviewed` and `reworked-awaiting-rereview` are set by the owner/reviewer.

| Batch | Status |
| --- | --- |
| Batch A | confirmed |
| Batch B | confirmed |
| Batch C | confirmed |
| Batch D+E | confirmed |
| Batch H | confirmed |
| Batch I | confirmed |
| Batch J | confirmed |
| Batch K | confirmed |
| Batch L | confirmed |
| Batch M | confirmed |
| Batch N | confirmed |
| Batch O | confirmed |
| Batch P | confirmed |
| Batch R | confirmed |
| Batch S | confirmed |
| Batch Q | confirmed |
| Batch T1 | confirmed |
| Batch T2 | confirmed |
| Batch T3 | confirmed |
| Batch T4 | confirmed |
| Batch T5 | confirmed |
| Batch T6 | confirmed |
| Batch U | confirmed |
| Batch G | confirmed |
| Batch G2b | confirmed |
| Batch G2c | confirmed |
| Batch G3a | confirmed |
| Batch G2a | confirmed |
| Batch G3b | confirmed |
| Batch G3c | confirmed |
| Batch G3d | confirmed |
| Batch G4a | confirmed |
| Fix-Y | BUG-145: gwmon/ksctl gateway-less tunnel pin match | confirmed |
| Group8-Dedupe | Remove duplicate Group 8 block in tests/lab/killswitch_matrix.sh (create-history collision) | confirmed |

## Open decisions

These are owner decisions; the agent must not guess them (AGENTS.md §15).

| # | Decision | Needed by |
|---|---|---|
| D1 | Geo data source — decided: both, user-selectable. Online first (M2.4a). Offline = user-supplied GeoLite2-City MMDB read by libmaxminddb (Apache-2.0, approved), read-only, never bundled (license forbids redistribution). Language mapping deferred to the locale work. | done |
| D2 | CUI release tag to pin — decided: v1.5.0 | M0.2 |
| D3 | History key storage — decided: passphrase only, Argon2id key in memory while unlocked, no OS keyring. Locked history means site checks are off (queries forward); the kill switch and cgroup firewall rules stay on. Owner changed this 2026-12-29 (M7.5): auto-unlock from a private key file (`<history>.key`, mode 0600 / private ACL), generating a random key for new stores; passphrase unlock still works for legacy files and saves the key. Owner option A (M7.6): Lock now is a persisted UI list lock (`settings.conf` `history_locked`), hiding the list until unlocked while site checks keep running whenever the key file is available; only missing-key legacy stores have checks off. | done (M7.1, M7.5, M7.6) |
| D4 | Preferred IP-check endpoints / own server — decided: no defaults; ship suggestions and allow own HTTPS endpoints | M2.2 |
| D5 | Fuzzing tool (libFuzzer vs AFL) — decided: libFuzzer (Clang) | M1.3 |
| D6 | Final product name | M13.3 |
| D7 | systemd-resolved integration — decided: `resolvectl` through `execve` (argv array, no shell), exit status only. No libsystemd dependency (headers absent on the build host, two calls needed) and no hand-written D-Bus client (≈10x the code and the riskiest thing to own). Undo is the documented `resolvectl revert`, and the setting is re-applied on netlink link/route events so DHCP/NetworkManager churn is repaired. | done (M4.2b) |
| D8 | Timezone backend transport — decided (owner, M8.1): `timedatectl` through `execve` (argv array, no shell), the same exception F5 made room for via D7. No libsystemd (sd-bus headers absent on the build host) and no hand-written D-Bus client. The zone id is validated (shape + must exist under /usr/share/zoneinfo) before any call, and nothing is changed when the original zone cannot be read. | done (M8.1) |

Test-phase decisions (`TestPhase.md` §9), answered 2026-12-16:

| # | Decision | Answer |
|---|---|---|
| TD1 | Target distros | ZorinOS, Debian 12, Ubuntu 24.04; `.deb` only |
| TD2 | IPC authentication | `SO_PEERCRED` + allow-list file, reject before parsing |
| TD3 | stop/restart/crash behavior | the D8 table defaults |
| TD4 | Arm at boot | UI setting, off by default |
| TD5 | Tool approvals | all five approved and installed 2026-12-16: cppcheck 2.13.0, clang-tidy 18.1.3, lcov 2.0-1, shellcheck, lintian 2.117.0ubuntu1.6 |
| TD6 | Captive portal | document + test, propose one-click flow as an ENH |
| TD7 | Event push vs polling | keep polling unless measured costly |
| TD8 | CI workflow file | propose only, do not add |
| TD9 | Dead-code removal | owner approves each batch |
| TD10 | `bugReports.md` committed? | no, git-ignored |
