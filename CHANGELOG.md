# Changelog

All notable changes to SteadiPie are recorded here. Versions follow
[Semantic Versioning](https://semver.org/).

## [0.4.8] - 2027-01-01

### Fixed

- Fresh-boot kill switch no longer stays blocked after the VPN brings up the
  expected IP: before the first `armed-ok` after startup, a matching
  expected-IP check arms automatically even with auto-resume set to 0. Post-arm
  IP changes still require Resume or the configured auto-resume window, and
  panic/pending-resync/empty-expected guards remain fail-closed.
- Dashboard action notices such as "Resume request accepted." now auto-dismiss
  after 60 seconds; reopening the window from the tray clears any old deadline.
- Dashboard no longer shows the expected site-history list-lock warning while
  site checks stay on. The legacy warning for a locked store with checks off
  remains.

### Changed

- Leak self-test drill now exercises a real post-arm mismatch and explicit
  resume path.
- Version bumped from 0.4.7 to 0.4.8.
- Linux and Windows preview packages rebuilt for 0.4.8; Windows remains
  unsigned and pending real elevated VM acceptance.

## [0.4.7] - 2026-12-30

### Fixed

- Fresh-boot kill switch no longer blocks a VPN client's hostname bootstrap:
  while the ruleset is blocked, UDP/TCP port 53 to the current IPv4
  default-route gateway is allowed by a comment-tagged bootstrap rule
  (`steadipie-dns-bootstrap`). The armed baseline does not include this
  exception, DNS-takeover drops still precede it, and the gateway is refreshed
  at startup, on link/route events and on IP-check results.
- Health diagnostics no longer warn about an absent SteadiPie nftables table
  when the kill switch is deliberately disabled or paused; other tables such
  as an active VPN's `inet sing-box` are listed as normal PASS.

### Changed

- Version bumped from 0.4.6 to 0.4.7.
- Linux and Windows preview packages rebuilt for 0.4.7; Windows remains
  unsigned and pending real elevated VM acceptance.

## [0.4.6] - 2026-12-30

### Changed

- Health diagnostics (`steadipiectl doctor` and the UI Health panel) now run
  in the privileged daemon through a new restricted `diagnostics` IPC command,
  so unprivileged users see real nftables and root-only config results without
  false root/CAP_NET_ADMIN warnings. If the daemon is unreachable, both fall
  back to local diagnostics as before.
- Version bumped from 0.4.5 to 0.4.6.
- Linux and Windows preview packages rebuilt for 0.4.6; Windows remains
  unsigned and pending real elevated VM acceptance.

## [0.4.5] - 2026-12-30

### Changed

- History lock and site checks are now independent (owner option A). **Lock
  now** persists `history_locked` in `settings.conf`, hides the remembered-site
  list and refuses list/forget/wipe until unlocked with the saved key or a
  matching passphrase, while site checks keep running from the auto-unlock key
  file across daemon restarts. History status reports `checks_on`, and History
  and Dashboard wording distinguish list-locked-with-checks-on from the legacy
  keyless state where checks are off.
- Version bumped from 0.4.4 to 0.4.5.
- Linux and Windows preview packages rebuilt for 0.4.5; Windows remains
  unsigned and pending real elevated VM acceptance.

### Fixed

- A stale History notice could still say the history was locked after the
  daemon had already unlocked.

## [0.4.4] - 2026-12-29

### Added

- Site history now auto-unlocks at daemon startup using a private key file
  (`history.bin.key`, mode 0600 on Linux / private ACL on Windows). Fresh
  installs generate a random key and create empty history automatically, so
  remembered sites and checks work without a passphrase prompt. Existing
  passphrase-only histories unlock once with their passphrase and then save
  the key for later starts. The History screen shows when a saved key exists,
  allows unlocking with it without retyping a passphrase, and explains that
  Lock now pauses checks until the next daemon start.

### Changed

- Version bumped from 0.4.3 to 0.4.4.
- Linux and Windows preview packages rebuilt for 0.4.4; Windows remains
  unsigned and pending real elevated VM acceptance.

## [0.4.3] - 2026-12-29

### Added

- Settings -> Network now shows the current public IP and a **Check my IP**
  button that schedules an immediate check through the saved endpoints. The
  new authenticated `ip-check` IPC command works on Linux and Windows; the
  button is disabled while the endpoint form has unsaved edits or no endpoint
  is saved.

### Changed

- Version bumped from 0.4.2 to 0.4.3.
- Linux and Windows preview packages rebuilt for 0.4.3; Windows remains
  unsigned and pending real elevated VM acceptance.

## [0.4.2] - 2026-12-29

### Fixed

- Network checks regression from 0.4.1: the short-lived `--internal-netjob`
  worker tried to switch from root to `nobody` after the daemon had already
  dropped `CAP_SETUID`/`CAP_SETGID`, so the worker exited before every IP, geo
  and reputation fetch and the daemon logged `ip check failed (periodic): i/o
  error`. The worker now keeps the current UID, drops every capability, and the
  tiny marker helper retains only `CAP_NET_ADMIN` for the fixed `SO_MARK`
  operation. Added a regression covering the worker/helper path after the
  daemon capability reduction.

### Changed

- Version bumped from 0.4.1 to 0.4.2.
- Linux and Windows preview packages rebuilt for 0.4.2; Windows remains
  unsigned and pending real elevated VM acceptance.

## [0.4.1] - 2026-12-29

### Fixed

- UI notices: successful settings saves, VPN reconnect runs and panic-hotkey
  starts now clear the previous inline error, and dashboard error/warning
  alerts clear when the reported kill-switch or connection state resolves.
- Kill switch boot: blocked and ARMED_OK rulesets now always allow DHCPv4,
  DHCPv6 and link-local IPv6 neighbor discovery so a booting host can renew a
  lease and keep on-link discovery working. The kill-switch hints explain that
  a VPN app connecting by hostname needs Allow LAN traffic or the local DNS
  forwarder for its server lookup.
- Security review follow-ups across the Debian, Arch, RPM and vulnerability
  audit batches: stricter path/file ownership checks, transactional settings
  and firewall updates, hardened IPC and service handling, DNS takeover and
  restore recovery, credential handling and Windows native-host/packaging
  fixes.
- Final packaging checks: Debian lintian metadata and maintainer scripts,
  Windows packaging copy/delete identity checks, sanitizer and Valgrind test
  harness fixes, and updated namespace lab expectations.

### Changed

- Version bumped from 0.4.0 to 0.4.1.
- Linux packages are rebuilt from the Debian 12, Fedora 42 and Arch containers
  for 0.4.1; Windows preview ZIP and setup `.exe` remain unsigned and still
  require real elevated Windows VM acceptance.

## [0.4.0] - 2026-12-28

### Added

- Full Windows 10/11 x64 port: shared CUI desktop app and tray/autostart
  lifecycle, WFP firewall backend with kill-switch parity and per-app
  executable rules, Windows service runtime with SCM recovery and clean-stop
  restore, multiplexed named-pipe IPC with per-user SID allow-list, Windows
  local DNS resolver and per-interface DNS takeover/restore journal, IP/geo
  monitoring, encrypted site history and mismatch actions, profile/rules/apps
  data, browser context/status, geo/reputation, leak self-test, diagnostics,
  Windows native messaging host registration, Tier-2 launcher and hardened
  browser profiles, and the global panic hotkey helper.
- Windows release packaging: icon/version resources on all six production
  executables, `packaging/windows/build_package.py` producing
  `SteadiPie-0.4.0-windows-x64.zip` with bundled MSYS2 runtime DLLs, extension
  bundles, licenses, docs and a full `SHA256SUMS.txt` manifest plus `.sha256`
  sidecar, an elevated PowerShell installer/uninstaller, Authenticode signing
  hook and read-only VM smoke check (`docs/WINDOWS_INSTALL.md`,
  `docs/WINDOWS_VM.md`). An unsigned NSIS setup `.exe` wrapper
  (`packaging/windows/build_setup.py`) embeds the same ZIP payload, requests
  elevation and runs the bundled `install.ps1`; the ZIP remains available for
  manual extraction.
- CI coverage for Windows x64 native MSYS2 builds and Linux-cross MinGW/Wine
  tests, plus a manual Windows release-package workflow and dependency fetch
  helper (`scripts/fetch_windows_cross_deps.py`).
- The unsigned 0.4.0 Windows preview ZIP and all three Linux packages
  (Debian/Ubuntu `.deb`, Fedora/RHEL `.rpm`, Arch `.pkg.tar.zst`) are published
  as GitHub Release assets with SHA256SUMS (plus the Windows ZIP `.sha256`
  sidecar). The Linux packages are built by the new GitHub Actions
  `Linux Packages` workflow; site, README and docs link to all downloads and
  list install/VM guides, platform status and honest limitations.

### Changed

- Version bumped from 0.3.3 to 0.4.0.
- Windows binaries remain unsigned and real elevated VM acceptance of WFP,
  DNS takeover, service/installer and interactive desktop flows is still
  pending; Wine/CI tests cover logic, packaging and fake-service paths only.

## [0.3.3] - 2026-12-26

### Fixed

- Linux cgroup v2 per-app launcher: the root daemon now migrates the calling
  launcher process into `/sys/fs/cgroup/steadipie-run/<profile>` during
  `launch-prep` (cgroup v2 containment forbids unprivileged self-migration),
  so the forked child inherits membership. Legacy caller-owned profile
  groups are reclaimed root-owned 0755; launcher failures still warn and
  launch environment-only.
- IP reputation UI: a successful **Check now** or IP-check endpoint save clears
  the stale red "no public IP known yet" notice; failed reputation saves keep
  their alert.
- IP/reputation state: changing or removing IP-check endpoints now clears the
  cached public IP, geo and reputation verdict, ignores/cancels stale fetches,
  and re-syncs rules. IP changes and `set-reputation` clear old verdicts;
  cached verdicts are shown only when their checked IP matches the current
  known IP. The Settings spinner follows daemon `running` state.

## [0.3.2] - 2026-12-25

### Added

- Dashboard **Background service** card with a Running/Stopped/Stopping/
  Unavailable state, a confirmed **Stop service** action that asks the daemon
  to exit cleanly, and a **Start service** action that runs
  `pkexec --disable-internal-agent /usr/bin/systemctl start steadipie.service`
  without blocking the UI. Stopping follows the clean-stop policy (disarms
  unless block-on-stop is enabled and restores DNS/timezone), and a failed
  start shows the manual command.
- New IPC command `service-stop`: authorized clients get an ok reply, then the
  daemon flushes it and exits through the clean-stop cleanup path. The browser
  native-host allow-list does not expose it.

### Changed

- Tray **Quit** is now `Quit desktop app` and the startup hint explains that
  quitting the UI leaves the background service running.
- Debian recommends `pkexec`; RPM recommends `polkit`; Arch lists `polkit` as
  an optional dependency for starting the service from the app.
- Version bumped from 0.3.1 to 0.3.2.

## [0.3.1] - 2026-12-25

### Changed

- Replaced the 200+ image screenshot matrix with ten curated README captures:
  five dark and five light at 1280×800, covering every top-level page. Demo
  states now honor `CUI_THEME` for real light/dark rendering, and the
  screenshot test checks the ten-image set, 1280×800 dimensions and hashes.
- Updated the sidebar wordmark gradient to the logo's cyan-to-green palette so
  the product name matches the mark beside it.

### Fixed

- RPM and Arch package builds now work on current distros: CUI is compiled
  position-independent for PIE links, `_FORTIFY_SOURCE` is not redefined when
  the toolchain already supplies a hardened value, and DoT hostname
  verification uses `SSL_set1_dnsname` on OpenSSL 4.
- RPM packages are non-relocatable (no partial-relocation warning) and still
  emit Recommends on CMake < 4.1 via `CPACK_RPM_SPEC_MORE_DEFINE`.
- Arch PKGBUILD declares its `gawk` runtime dependency and disables the
  automatic debug split package.
- Added Fedora/RHEL RPM and Arch Linux packages alongside the Debian/Ubuntu
  DEB; the ten curated screenshots and sidebar wordmark update from this cycle
  are included.
- Version bumped from 0.3.0 to 0.3.1.

## [0.3.0] - 2026-12-25

### Changed

- Tidied the Health tab: a summary card now shows overall status and
  pass/warning/failure counts, failed and warning checks appear first with
  clearer fix callouts, passed checks are a compact list, diagnostics copy
  moved to its own strip, and re-running checks keeps the previous report
  visible until the new one lands.
- Added Health demo/screenshot states (`health`, `health-pass`,
  `health-empty`, `health-loading`) and a UI regression test.
- Tidied the Leak test tab: summary card with status rail and pass/fail/
  warning/skipped counts, failures before warnings with clear fix labels,
  compact passed/skipped lists, its own Test options strip for the kill-switch
  drill, and a cleaner empty/error/loading state.
- Added the `leak-pass` demo/screenshot state and extended the Leak UI test.
- Tidied the Profiles tab: Add profile and Apply moved to the header above the
  list, profile cards gained a section divider and quieter timezone hint,
  empty state wrapped in a card, loading state gained a spinner, and the
  outdated "not enforced yet" description and save toast were corrected.
- Tidied the Rules tab: Add rule and Apply moved to the header above the list,
  notices moved under the header, empty state wrapped in a card, loading
  spinner added, rule cards gained a divider between match and action
  sections, and the enforcement note moved into its own info card.
- Tidied the Site history tab: unlocked view now has a summary card with
  count and Lock now, Export/Wipe plus the plain-text export hint moved into a
  History file strip, the remembered-sites list sits in a card with spinner
  and empty state, save notices moved under the header, and the header
  description/count wording was tightened.
- Site history locked/create views now use a status summary card (lock icon,
  concise impact) instead of a warning banner; passphrase errors appear inside
  the passphrase card next to the field.
- Tidied the Apps tab: Add app and Apply moved to the header above the list,
  notices moved under the header, empty state wrapped in a card, loading
  spinner added, a divider added before the network-isolation switch, and the
  description shortened.
- Tidied the Browser tab: Apply moved into the Protection mode card header,
  Launch browser moved into the Hardened launch card header, shared notices
  moved under the page header, loading spinner added, and a divider added
  before the browser selector.
- Tidied the Event log tab: Refresh/Export moved into the header row,
  loading/empty states wrapped in cards with a spinner, unsafe-moments
  timeline and empty state placed in cards, timeline titles now show the
  cause while the date/time stays in the time column, and the final timeline
  item is marked last.
- Tidied Settings: loading skeleton gained a spinner, Network IP endpoints
  use a responsive two-column grid (stacks at the 900px minimum), and
  Reconnect places Run now + Save in one action row instead of stacking them.
- Version bumped from 0.2.8 to 0.3.0.

## [0.2.8] - 2026-12-25

### Added

- Browser extension: added product-mark toolbar icons and a three-tab
  read-only popup (Main, Sites, Details) showing daemon connectivity,
  protection mode, live WebRTC policy, current IP/geo/profile, read-only
  rules and pending site warning, timezone/locale, overridden APIs, daemon
  version and activity counters, with a quiet toolbar badge for
  off/unreachable states. `browser-status` now carries the read-only identity
  snapshot, the extension may read the existing `rules` command, and both
  manifests declare `action` and icons; no new browser permissions are
  requested.

### Changed

- Version bumped from 0.2.7 to 0.2.8.

## [0.2.7] - 2026-12-25

### Changed

- Redesigned the Dashboard: compact neutral hero with a status rail, a
  one-click Arm kill switch action for the inactive state, a fixed 2x2 metric
  grid, one verification truth strip, and an alert stack that shows the first
  alert plus a `+N more` expander.
- Hero status glow now keeps the card surface neutral and carries state color
  in the edge, left rail, icon and gradient headline.
- Version bumped from 0.2.6 to 0.2.7.

## [0.2.6] - 2026-12-25

### Added

- Desktop integration: closing the app window hides it in the system tray
  instead of quitting, with tray menu actions for Open, Settings, Event log
  and Quit; a second launch raises the running window; and Settings → Appearance
  → Window and startup can add a per-user Start at login entry that starts
  minimized to the tray.
- Optional system tray support uses the desktop's Ayatana AppIndicator library
  at runtime when available.
- Version bumped from 0.2.5 to 0.2.6.

### Fixed

- Reverting the system timezone also turns off "Let the matching profile set
  the zone" and persists that choice.

## [0.2.5] - 2026-12-24

### Added

- Sidebar branding: minimal logo mark beside the product name; "Beta" tag on
  the version; GitHub repo icon/link, Donate emoji link and
  "Made by MB-PieSec" credit.
- Version bumped from 0.2.0 to 0.2.5.
- Project license set to GPL-3.0-or-later; `LICENSE` is included in packages.
- Redesigned README with feature overview, screenshots, install guide and a tribute to CUI author yappologistic.
- Added prominent README download/install links for the prebuilt Debian beta and moved the CUI tribute to Credits.
- Added TRON Mainnet (TRC-20) and BNB Smart Chain (BEP-20) donation addresses to README and wired the sidebar Donate link to the README Donate section.
- Added `SECURITY.md`, README private security-reporting guidance and the non-affiliation notice for SteadIP.
- Added GitHub Actions CI (Linux Debug ASan/UBSan tests and Release packaging checks) and README checks badge.

## [0.2.0] - 2026-12-23

This is the Linux test-phase candidate. Release-gate and owner-run
real-host/clean-VM acceptance checks are still pending.

### Added

- Linux daemon with user-configured public-IP monitoring, netlink interface
  detection, tunnel/pin classification, event log, redacted diagnostics
  bundle (`steadipiectl doctor` / Health panel), settings persistence and IPC.
- Kill switch with persistent armed baseline, fail-closed boot behavior,
  gateway-less WireGuard peer verification for pins, DNS/IPv6 leak rules,
  user rules, split tunneling/LAN options, pause/resume/panic and local
  `steadipiectl disarm` recovery.
- Local DNS forwarder with plain UDP, DoT and DoH upstreams, system resolver
  takeover/restore (resolv.conf, NetworkManager drop-in, systemd-resolved),
  site-memory halt and per-site allow/remember/block actions.
- CUI desktop UI: Dashboard, Event log, Settings (Network, DNS, Kill switch,
  Appearance, Timezone, Reconnect), Profiles, Rules, Site history, Apps,
  Browser, Leak test and Health pages with loading/error/empty states,
  software-rendered tests and a 200-image screenshot baseline.
- Tier 2 per-app launcher (`steadipie-run`, cgroup v2, optional network
  namespace), hardened browser launcher, native messaging host and Firefox /
  Chromium extensions (WebRTC policy, timezone/locale/geolocation/fingerprint
  consistency and acceptance headers).
- Optional IP reputation checks, global X11 panic hotkey helper, Debian
  packaging with maintainer scripts, stripped release binaries, systemd
  watchdog heartbeat and first-run UI guidance.

### Changed

- Settings and runtime truth are single-sourced and visible in the UI,
  including CLI flag-override notices and plain-language daemon error
  catalogs.
- Release-build checks, stricter warning flags, shared helpers and the
  performance/UI/stress verification suites were added during the test phase.

### Known limitations / not yet verified

- Windows components are cross-compiled and Wine-tested only; no real Windows
  runtime verification yet.
- Real-host staged firewall, clean-VM install/remove/purge acceptance and
  final regression checks are pending owner execution.
- A startup DNS-takeover failure can report an honest degraded state until
  manual retry; this is an accepted deferred UX limitation.
- DNS-over-HTTPS on port 443 and DoT on non-853 ports are outside firewall
  enforcement; captive portals remain blocked while traffic is blocked.
