<div align="center">

<img src="packaging/desktop/icon.svg" alt="SteadiPie icon" width="96" />

# SteadiPie

**Keep your network identity consistent and leak-free around the connection you already have.**

`0.4.7 Beta` · **Linux + Windows preview** · C99 + CUI · `GPL-3.0-or-later`

<p align="center">
  <a href="https://github.com/MB-PieSec/SteadiPie/actions/workflows/ci.yml"><img src="https://github.com/MB-PieSec/SteadiPie/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
</p>

<p align="center">
  <a href="https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/SteadiPie-0.4.7-windows-x64-setup.exe"><strong>Download 0.4.7 Beta Windows x64 setup (.exe, unsigned)</strong></a><br>
  <a href="https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/steadipie_0.4.7_amd64.deb"><strong>Download 0.4.7 Beta Linux .deb (Debian/Ubuntu amd64)</strong></a>
</p>

<p align="center">
  <sub>All 0.4.7 packages and SHA256SUMS are on the GitHub release.<br>
  Windows is unsigned/VM-pending · <a href="#install">Install</a> · <a href="#build-from-source">Build from source</a></sub>
</p>

<p align="center">
  <a href="#what-it-does">What it does</a> ·
  <a href="#install">Install</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#build-from-source">Build from source</a> ·
  <a href="#browser-extension">Browser extension</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#donate">Donate</a> ·
  <a href="#documentation">Docs</a> ·
  <a href="#credits">Credits</a>
</p>

</div>

> [!WARNING]
> SteadiPie can change firewall, DNS and timezone state. Read the [safety section](#safety-and-recovery) and the [recovery guide](docs/RECOVERY.md) before applying firewall rules.

---

## What it does

SteadiPie works **with** the connection you already use — a VPN tunnel or your own IP. It watches the [public IP](docs/IP_ENDPOINTS.md) that the outside world sees, derives what your machine and browser should look like from that IP, and keeps everything aligned. If the IP changes unexpectedly or the connection drops, the [kill switch](docs/FIREWALL.md) stops traffic until you decide what to do.

| ✅ It does | ❌ It does not |
|---|---|
| Aligns DNS, IPv6, WebRTC, timezone, locale, geolocation and browser fingerprint with the current public IP | Spoof or forge your IP address |
| Kill switch: blocks traffic on an unexpected IP change or connection loss | Act as a VPN client (works *with* your VPN) |
| DNS leak protection with a local resolver/forwarder and system takeover/restore | Promise anonymity — see the [threat model](docs/THREAT_MODEL.md) |
| Identity profiles, ordered rules, per-app launcher and hardened browser profiles | Phone home: no telemetry, analytics, crash reporting or update checks |
| Per-site memory with mismatch warnings and a browser interstitial | Store full URLs — hostnames only, encrypted at rest |
| Leak self-test, diagnostics, event log and one-touch panic | Make script-level browser overrides undetectable by advanced fingerprinting |

### Platform status

| Platform | Status |
|---|---|
| **Linux** | Primary platform. Full daemon, CUI desktop UI, CLI, launcher, systemd unit, browser extension and packaging definitions for DEB, RPM and Arch. |
| **Windows** | **Preview port complete (0.4.7).** Shared CUI desktop app, WFP firewall and per-app rules, Windows service, named-pipe IPC, local DNS resolver and takeover, encrypted site history, browser native host, launcher/hardened browser, hotkey helper, unsigned NSIS setup .exe wrapper and PowerShell ZIP installer are implemented and tested locally with MinGW/Wine; CI jobs are wired for native MSYS2 and Linux-cross/Wine. Real elevated Windows VM acceptance and Authenticode signing still remain; see [Windows build](docs/WINDOWS.md), [Windows install](docs/WINDOWS_INSTALL.md) and [VM checklist](docs/WINDOWS_VM.md). |

---

## Install

### Linux packages — 0.4.7

All three Linux packages are published on the [0.4.7 release](https://github.com/MB-PieSec/SteadiPie/releases/tag/v0.4.7) with [SHA256SUMS](https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/SHA256SUMS):
[steadipie_0.4.7_amd64.deb](https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/steadipie_0.4.7_amd64.deb),
[steadipie-0.4.7-1.x86_64.rpm](https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/steadipie-0.4.7-1.x86_64.rpm) and
[steadipie-0.4.7-1-x86_64.pkg.tar.zst](https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/steadipie-0.4.7-1-x86_64.pkg.tar.zst).

Build a Release tree configured for `/usr` and create a package:

```bash
cmake -S . -B build-pkg -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr
cmake --build build-pkg -j

# Debian / Ubuntu
(cd build-pkg && cpack -G DEB)
sudo apt install ./build-pkg/steadipie_0.4.7_amd64.deb

# RPM (Fedora/RHEL with rpmbuild installed)
(cd build-pkg && cpack -G RPM)

# Arch Linux: generated build-pkg/PKGBUILD + build-pkg/steadipie.install
# See docs/INSTALL_TEST.md for the source tarball + makepkg flow.
```

0.4.7 RPM and Arch packages were built by the GitHub Actions
`Linux Packages` workflow on Fedora 42 and Arch Linux containers; actual
`.rpm`/Arch install/remove/upgrade runs still need disposable VMs. RPM output
is `steadipie-0.4.7-1.x86_64.rpm`; Arch output is
`steadipie-0.4.7-1-x86_64.pkg.tar.zst`. Full commands and the clean-VM
checklist are in [Install and acceptance test](docs/INSTALL_TEST.md).

### Windows 10/11 x64 — preview

The 0.4.7 Windows preview is published as **unsigned GitHub Release assets**:

- [SteadiPie-0.4.7-windows-x64-setup.exe](https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/SteadiPie-0.4.7-windows-x64-setup.exe) ·
  [SHA-256](https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/SteadiPie-0.4.7-windows-x64-setup.exe.sha256)
- [SteadiPie-0.4.7-windows-x64.zip](https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/SteadiPie-0.4.7-windows-x64.zip) ·
  [SHA-256](https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/SteadiPie-0.4.7-windows-x64.zip.sha256)

The setup .exe embeds the same ZIP payload, requests elevation, and runs the
bundled `install.ps1`; the ZIP remains for manual extraction. The packages are
unsigned and real elevated Windows VM acceptance is still pending; use a
disposable VM snapshot. Verify sidecars with `sha256sum -c` before running or
extracting. To build them yourself from Linux (install `nsis` for the setup
wrapper), fetch the MSYS2 libraries and cross-build with the MinGW-w64
toolchain:

```bash
python3 scripts/fetch_windows_cross_deps.py --prefix "$HOME/msys2/mingw64"
MW_MINGW_PREFIX="$HOME/msys2/mingw64" \
cmake -S . -B build-win-release \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-x86_64.toolchain.cmake
cmake --build build-win-release -j
ctest --test-dir build-win-release --output-on-failure
python3 packaging/windows/build_package.py \
  --build-dir build-win-release --output-dir dist/windows
python3 packaging/windows/build_setup.py \
  --zip dist/windows/SteadiPie-0.4.7-windows-x64.zip --output-dir dist/windows
```

Verify the sidecars with `(cd dist/windows && sha256sum -c ./*.sha256)`, then run
the setup `.exe` (or extract the ZIP and run `install.ps1` from an elevated
prompt) on a disposable Windows 10/11 x64 VM snapshot. Follow
[Windows installation](docs/WINDOWS_INSTALL.md) and the
[Windows VM checklist](docs/WINDOWS_VM.md) for install/upgrade/uninstall,
signing and WFP/DNS/timezone verification.

### What gets installed

- Binaries in `/usr/bin`: `steadipie`, `steadipie-daemon`, `steadipiectl`,
  `steadipie-run`, `steadipie-hotkey`; native host in `/usr/libexec`.
- Systemd unit `/usr/lib/systemd/system/steadipie.service`.
- Browser-extension files under `/usr/share/steadipie/extension/` and native
  messaging manifests for Firefox, Google Chrome and Chromium.
- Desktop entry and icon under `/usr/share/applications` and
  `/usr/share/icons/hicolor/scalable/apps`; logrotate snippet under
  `/etc/logrotate.d/`; documentation, `LICENSE` and CUI third-party notices
  under `/usr/share/doc/steadipie/`.
- No AppImage. Windows uses the unsigned NSIS setup `.exe` wrapper around the
  elevated PowerShell installer described in [Windows installation](docs/WINDOWS_INSTALL.md).

### Service and configuration

The package's post-install hook (Debian `postinst`, RPM `%post`, Arch
`post_install`) adds the installing user (`SUDO_USER`, or `PKEXEC_UID` under
pkexec; if neither is usable it prints the exact commands) to
`/etc/steadipie/users.conf` as a root-owned, non-group/world-writable file.
Then it reloads systemd, enables the service and starts it. The daemon starts
**disarmed** by default: a fresh install loads no firewall rules and does
not exit for missing configuration.

- The IPC socket is reachable by local users; every connection is checked
  against the uid allow-list before parsing. After editing `users.conf`
  manually, restart the service — it is read at startup.
- Optional static daemon flags can go in a root-owned
  `/etc/steadipie/daemon.conf` as `MW_DAEMON_ARGS=...`.
- Turn on **Settings → Kill switch → Arm the kill switch at startup** only
  when you want blocking at boot. A wrong expected IP can leave the machine
  offline until `steadipiectl disarm`.
- Closing the app window keeps it in the system tray. The tray menu can open
  the window, jump to Settings or Event log, or **Quit desktop app**; quitting
  the UI leaves the background daemon running. Enable **Settings → Appearance
  → Window and startup → Start at login** to open SteadiPie minimized to the
  tray when you log in. Tray support uses the desktop's Ayatana AppIndicator
  library when installed.
- The Dashboard **Background service** card shows whether the daemon is
  running. **Stop service** asks first, then triggers a clean service stop
  (disarms unless **Block traffic after a clean stop** is on, restores DNS and
  timezone). **Start service** asks for administrator approval through
  `pkexec`, or shows the exact `sudo systemctl start steadipie.service` command
  if that prompt is unavailable.
- A clean `systemctl stop` disarms unless **Block traffic after a clean stop**
  is enabled. `systemctl restart` and crashes keep the rules installed.
  Package upgrades preserve a disabled or stopped unit.
- On final removal, the pre-remove hook (Debian `prerm`, RPM `%preun`, Arch
  `pre_remove`) stops the service, disarms, restores DNS and timezone, and
  disables the unit. Debian `postrm` deletes state only on purge; RPM and Arch
  removal keeps state, config and logs. See [Shutdown semantics](docs/SHUTDOWN.md).

---

## Screenshots

Ten curated captures from real CUI states, generated by `scripts/ui_shots.sh` and stored in [`docs/screenshots/`](docs/screenshots/): five dark and five light at 1280×800, covering every top-level page. See [`docs/screenshots/README.md`](docs/screenshots/README.md) for the list and regeneration steps.

<p align="center">
  <img src="docs/screenshots/dashboard-protected-dark.png" width="49%" alt="SteadiPie dashboard — protected, tunnel present and kill switch armed">
  <img src="docs/screenshots/leak-light.png" width="49%" alt="SteadiPie leak self-test — all checks pass">
</p>
<p align="center">
  <img src="docs/screenshots/rules-dark.png" width="49%" alt="SteadiPie rules — site and cgroup rules">
  <img src="docs/screenshots/profiles-light.png" width="49%" alt="SteadiPie profiles — identity profiles with timezone and locale">
</p>
<p align="center">
  <img src="docs/screenshots/settings-network-dark.png" width="49%" alt="SteadiPie settings — IP check endpoints and polling">
  <img src="docs/screenshots/apps-light.png" width="49%" alt="SteadiPie apps — per-app profiles and launch controls">
</p>
<p align="center">
  <img src="docs/screenshots/eventlog-dark.png" width="49%" alt="SteadiPie event log — recent daemon events">
  <img src="docs/screenshots/browser-light.png" width="49%" alt="SteadiPie browser protection — extension and hardened launch">
</p>
<p align="center">
  <img src="docs/screenshots/history-mismatch-dark.png" width="49%" alt="SteadiPie site history — site blocked after an IP change">
  <img src="docs/screenshots/health-light.png" width="49%" alt="SteadiPie health diagnostics — checks to fix and passed checks">
</p>

<p align="center"><sub><a href="docs/screenshots/"><strong>Browse all 10 screenshots</strong></a> — five dark, five light; one view of every page</sub></p>

---

## Build from source

Prefer a packaged install? [Build or install 0.4.7 packages](#install) instead.

### Requirements

- Linux with a C99 compiler and **CMake ≥ 3.14**
- **libcurl** and **OpenSSL 3** (HTTPS endpoints, DoT/DoH)
- **libsodium** (encrypted site history)
- **libmaxminddb** (optional offline geo database)
- **libX11** (window activation and global panic helper)
- **git** — CUI is fetched by CMake at a pinned release tag on first configure

For Windows builds (MSYS2 MinGW-w64 or Linux cross-build; MSVC is not supported
yet), see [Windows build](docs/WINDOWS.md) for toolchain packages and the Wine
test workflow.

```bash
# Debian / Ubuntu
sudo apt install build-essential cmake git libcurl4-openssl-dev libssl-dev \
  libsodium-dev libmaxminddb-dev libx11-dev

# Fedora / RHEL
sudo dnf install gcc make cmake git libcurl-devel openssl-devel \
  libsodium-devel libmaxminddb-devel libX11-devel

# Arch Linux
sudo pacman -S --needed base-devel cmake git curl openssl libsodium \
  libmaxminddb libx11
```

### Build and test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Debug builds default to ASan + UBSan. The full test suite includes unit tests,
daemon/IPC/extension tests, UI checks and screenshot verification. See
[Development checks](#development-checks) for the sanitizer and fuzzing scripts.

### Run locally

> [!CAUTION]
> Running the daemon with `--kill-switch` and the real `nft` backend installs real firewall rules. A wrong expected IP leaves the machine blocked until you run `steadipiectl disarm` (root). Try the packaged service disarmed, or use `--fw-backend mock` / a disposable VM, until you are ready to test the real firewall.

```bash
# Replace 203.0.113.10 with your actual current public IP.
# With a VPN, also pin its endpoint so reconnect traffic stays allowed:
#   --pin 203.0.113.20:51820
sudo ./build/steadipie-daemon --kill-switch --expect-ip 203.0.113.10 \
    --endpoint https://your-ip-echo.example/ &
./build/steadipie
```

The daemon starts **disarmed** unless `--kill-switch` is given. It refuses
`--kill-switch` without `--expect-ip`, and packages start the service disarmed
by default. Pick your own IP-check endpoints in **Settings → Network** on first
run — SteadiPie contacts nothing by default. See
[IP-check endpoints](docs/IP_ENDPOINTS.md) for suggestions and how to run your
own endpoint.

The desktop window connects with no flags when the packaged service is running.
If the service is not running, the dashboard shows a **Start service** button
(administrator prompt through `pkexec`) plus the exact start command with a
copy button. The UI never runs as root; all privileged work belongs to the
daemon or systemd.

---

## Protection features

| Area | What you get |
|---|---|
| **Identity monitoring** | Configurable HTTPS IP-check endpoints (user-chosen, no defaults), both kernel network events and polling, tunnel interface detection, optional online or offline geo lookup. |
| **Kill switch** | Fail-closed state machine in nftables; persistent armed baseline; boot ordering before the network; expected-IP checks; VPN endpoint pinning; LAN and IPv6-in-tunnel options; auto-resume; pause/resume/panic; blocks traffic on IP change or connection loss. |
| **DNS & IPv6** | Local DNS resolver/forwarder supporting plain DNS, DNS-over-TLS and DNS-over-HTTPS; system resolver takeover and restore with rollback; DNS leak firewall rules; IPv6 blocked outside the tunnel. |
| **Profiles & rules** | Identity profiles bundle expected IP/region, timezone mode, locale, geolocation, fingerprint seed and resolver choice. Ordered rules map sites/apps to profiles or block/direct actions; rules are listable, editable, reorderable and importable/exportable. |
| **Site memory** | Per-registrable-domain history of the IP a site was last visited with, encrypted at rest with libsodium (Argon2id + XChaCha20-Poly1305). A mismatch halts before the connection and offers descriptive Allow once / Remember / Block choices. |
| **Browser protection** | Firefox and Chromium extension via the native messaging host: WebRTC IP handling policy, geolocation, timezone, locale and `Accept-Language` alignment, per-profile fingerprint consistency seed, hostname reporting and a mismatch interstitial that stays in sync with the desktop dialog. |
| **Per-app launcher** | `steadipie-run <profile> -- <command>` launches an app with profile `TZ`/`LANG`, a dedicated cgroup for per-app firewall rules and an optional private network namespace. The Apps page launches and tracks configured apps. |
| **Observability & control** | Append-only local event log with unsafe-moments timeline and export; `steadipiectl doctor` diagnostics and Health panel; `selftest` with leak checks and a safe kill-switch drill; global panic hotkey; one-command `panic`; local `disarm` recovery. |

### Browser extension

The extension files are generated into `extension/chromium/` and
`extension/firefox/` during configure (and installed under
`/usr/share/steadipie/extension/`). Load the **subfolder**, not the `extension/`
root:

- **Chromium / Brave / Chrome:** `chrome://extensions` → enable Developer mode
  → **Load unpacked** → select `extension/chromium/`. Installed Chrome and
  Chromium hosts are registered automatically; Brave users copy the Chromium
  native manifest per-user (see the [recovery guide](docs/RECOVERY.md)).
- **Firefox:** `about:debugging` → This Firefox → **Load Temporary Add-on** →
  select `extension/firefox/manifest.json`.

Choose extension mode, hardened browser-profile mode, or both in the Browser
page. The extension talks to the daemon **only** through the native messaging
host; it never opens network connections itself. See
[extension/README.md](extension/README.md), [Browser modes](docs/BROWSER.md)
and [Native messaging host](docs/NATIVE_HOST.md) for permissions, modes and
honest limits.

---

## How it works

SteadiPie is split so that privileged network changes never run inside the UI:

```
┌──────────────────────────────┐     ┌──────────────────────────────┐
│  CUI desktop app (user)      │     │  steadipiectl / steadipie-run │
│  Browser extension           │     │  Hotkey helper                │
└──────────────┬───────────────┘     └──────────────┬───────────────┘
               │  IPC / native messaging host     │
               └───────────────┬──────────────────┘
                               ▼
              ┌──────────────────────────────────┐
              │  steadipie-daemon (privileged)   │
              │  IP monitor · kill switch/nft    │
              │  DNS resolver · profiles/rules   │
              │  encrypted history · timezone    │
              └──────────────────────────────────┘
```

- **Tier 1 — Network (every app):** kill switch, IP monitoring, DNS enforcement, IPv6 handling and firewall rules.
- **Tier 2 — Process (apps launched through `steadipie-run`):** profile `TZ`/`LANG`, cgroup firewall rules and optional private network namespace.
- **Tier 3 — Browser (Firefox/Chromium):** WebRTC, geolocation, timezone/locale overrides, fingerprint consistency and site-mismatch interstitial.

Native apps outside Tier 2 still receive Tier 1 protection. Tier 2 applies only
to apps launched through the launcher; Tier 3 applies only to supported
browsers. The daemon owns all state-changing operations, and the UI, CLI and
extension can only request changes.

---

## Donate

SteadiPie is a volunteer open-source project. If it is useful to you, you can
support development:

### Tron (TRX / TRC-20)

- **Coin:** Tron (TRX) and TRC-20 tokens
- **Network:** TRON Mainnet
- **Address:**

```
TMJs82odBN8PUcpx7NoDeMEmvRxgjH11TB
```

[View this address on Tronscan](https://tronscan.org/#/address/TMJs82odBN8PUcpx7NoDeMEmvRxgjH11TB)

### BNB (BEP-20)

- **Coin:** BNB and BEP-20 tokens
- **Network:** BNB Smart Chain — BSC Mainnet (chain ID 56)
- **Address:**

```
0x185d943F4E9964038F656578412710212b8b4B29
```

[View this address on BscScan]

Only send each asset on the network shown above: TRX/TRC-20 on **TRON
Mainnet**, and BNB/BEP-20 on **BNB Smart Chain**. Do not send TRON assets to
the BSC address or BSC/other-network assets to the Tron address — cross-network
transfers can be lost. Verify the address before sending; blockchain transfers
are irreversible. Donations are voluntary and do not buy support, priority or
tax-deductible status.

---

## Safety and recovery

> [!WARNING]
> Firewall work can lock you out of your own machine. Never run `nft flush
> ruleset`, and never modify firewall tables SteadiPie did not create. The
> product owns exactly one table: `inet steadipie`.

```bash
steadipiectl disarm          # remove SteadiPie's firewall table immediately (root)
steadipiectl fw dry-run      # print the generated ruleset without applying it
steadipiectl doctor          # diagnostics: daemon, firewall, DNS, files, logs
steadipiectl dns-restore     # undo system DNS takeover (stop daemon if it holds the lock)
steadipiectl tz-restore      # restore the original system timezone
```

- `steadipiectl fw apply` **requires** `--dev-revert-after=<seconds>` and
  removes the rules automatically unless you confirm. Use it for manual
  firewall testing, preferably in a network namespace or disposable VM.
- If the kill switch fires and you need internet back, run `steadipiectl disarm`
  from a root shell. Full troubleshooting — including stale VPN tables, DNS,
  timezone, browser bridge and full removal — is in the
  [Recovery guide](docs/RECOVERY.md).
- The leak self-test and drill are safe on a live machine: `--drill` simulates
  an interface loss with a throwaway mock backend and never touches your real
  firewall. Run `steadipiectl selftest --drill`.

---

## CLI quick reference

| Command | What it does |
|---|---|
| `steadipie` | Open the desktop window. |
| `steadipie-daemon` | Run the daemon; `--help` lists endpoint, firewall, DNS, profile and mock-backend flags. |
| `steadipiectl status` | Show current IP, kill-switch state and daemon status. |
| `steadipiectl selftest [--drill]` | Run leak checks and safe drill; exits nonzero on failure. |
| `steadipiectl doctor` | Read-only diagnostics; add root for firewall details. |
| `steadipiectl disarm` | Emergency local removal of SteadiPie's kill-switch rules. |
| `steadipiectl panic` | Block traffic and restore timezone through the daemon. |
| `steadipiectl events-export [FILE]` | Export the append-only event log. |
| `steadipiectl fw dry-run \| apply \| status` | Manual firewall inspection/testing; `apply` requires `--dev-revert-after`. |
| `steadipiectl dns-restore` / `tz-restore` | Undo DNS takeover or timezone changes locally. |
| `steadipie-run [--netns] <profile> -- <command>` | Launch an app under a profile (Tier 2). |

---

## Documentation

New here? Start with [What it does](#what-it-does) and the [install checklist](docs/INSTALL_TEST.md).
Core concepts are linked where they appear: [public IP](docs/IP_ENDPOINTS.md), [kill switch](docs/FIREWALL.md),
[DNS takeover](docs/DNS.md), [profiles and rules](docs/SETTINGS_MATRIX.md), [Tier 2 launcher](docs/LAUNCHER.md),
[Tier 3 browser protection](docs/BROWSER.md), [site memory](docs/DNS.md#site-memory-and-mismatch-halting) and the
[leak self-test](docs/LEAKCHECK.md). External references used below: [nftables wiki](https://wiki.nftables.org/wiki-nftables/index.php/Main_Page),
[systemd-resolved](https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.service.html),
[MDN WebRTC](https://developer.mozilla.org/en-US/docs/Web/API/WebRTC_API),
[Public Suffix List](https://publicsuffix.org/) and [libsodium](https://doc.libsodium.org/).

### Start here

#### First steps

- [Install and acceptance test](docs/INSTALL_TEST.md) — package build, RPM/Arch flows and clean-VM checklist.
- [Settings matrix](docs/SETTINGS_MATRIX.md) — every setting: UI, IPC, config key, CLI flag, default and validation.

#### Help and policy

- [Recovery guide](docs/RECOVERY.md) — undo the kill switch, DNS, timezone, browser bridge or remove everything.
- [Threat model](docs/THREAT_MODEL.md) — what SteadiPie protects against and what it does not.
- [Security policy](SECURITY.md) — supported versions, private reporting and scope.
- [Changelog](CHANGELOG.md) — release history and changes.

### Protection

#### Network

- [Firewall](docs/FIREWALL.md) — nftables backend, ruleset, kill-switch behavior and boot ordering.
- [DNS](docs/DNS.md) — local forwarder, takeover/restore, leak rules, DoT/DoH and site memory.
- [IP-check endpoints](docs/IP_ENDPOINTS.md) — endpoint suggestions, own server and exact request behavior.
- [Geo lookup](docs/GEO.md) — online and offline IP-to-region/timezone/locale derivation.
- [IP reputation](docs/REPUTATION.md) — optional off-by-default reputation check and what it sends.
- [Leak self-test](docs/LEAKCHECK.md) — `selftest` checks, PASS/FAIL/WARN/SKIP semantics and safe drill.

#### Identity, apps and browser

- [Per-app launcher](docs/LAUNCHER.md) — Tier 2 launcher, cgroup rules and private network namespace.
- [Browser modes](docs/BROWSER.md) — extension, hardened-profile mode, both, conflicts and limits.
- [Browser extension](extension/README.md) — permissions, overrides, fingerprint consistency and limits.
- [Native messaging host](docs/NATIVE_HOST.md) — browser-to-daemon bridge and allowed commands.
- [Global panic hotkey](docs/HOTKEY.md) — X11 panic shortcut helper.
- [Shutdown and crash semantics](docs/SHUTDOWN.md) — stop, restart, crash, boot and package-removal behavior.

### Reference

#### Architecture and trust

- [Architecture and IPC protocol](docs/IPC_PROTOCOL.md) — framing, version handshake and contract tests.
- [Privileges](docs/PRIVILEGES.md) — capability model and daemon privilege separation.
- [Durability](docs/DURABILITY.md) — atomic writes, crash/full-disk/corrupt-file behavior.
- [UI connection](docs/UI_CONNECTION.md) — UI daemon states, timeouts, retries and errors.

#### Diagnostics and testing

- [Diagnostics](docs/DIAGNOSTICS.md) — `doctor`, Health panel and redacted diagnostic bundles.
- [Error catalog](docs/ERROR_CATALOG.md) — daemon wire errors mapped to plain-language UI text.
- [Performance](docs/PERFORMANCE.md) — CPU, memory, startup, DNS/IPC latency and large-history measurements.
- [UI tests](docs/UI_TESTS.md) — click-through, lifecycle, stress and screenshot tests.
- [UI screenshots](docs/screenshots/README.md) — how the curated 10-image screenshot set is generated.

#### Windows preview

- [Windows build](docs/WINDOWS.md) — port architecture, WFP/DNS/service/UI/installer, CI and remaining VM checks.
- [Windows installation](docs/WINDOWS_INSTALL.md) — setup .exe wrapper, ZIP layout, elevated PowerShell install/upgrade/uninstall and signing hook.
- [Windows VM checklist](docs/WINDOWS_VM.md) — elevated real-Windows acceptance checklist and read-only smoke check.

#### Project and maintenance

- [Progress](docs/PROGRESS.md) — milestone and task status.
- [Old-name cleanup](docs/LEFTOVER_CLEANUP.md) — manual cleanup for leftovers from the previous project name.
- [License](LICENSE) — GNU GPL v3.0 or later.

---

## Development checks

```bash
# Full test suite (includes unit, daemon, UI, packaging and screenshot checks)
ctest --test-dir build --output-on-failure

# GCC ASan + UBSan audit build and full suite
scripts/audit/asan.sh gcc

# CI-style configure/build/test
scripts/ci.sh

# Fuzzing targets
scripts/fuzz.sh
```

Privileged firewall/DNS integration tests are intentionally opt-in
(`MW_ALLOW_INTEGRATION=1`) and should run only inside a network namespace or a
disposable VM. Never test firewall rules on your host without the revert timer
and the safety guidance in the [install checklist](docs/INSTALL_TEST.md).

---

## Privacy

**No telemetry. No analytics. No crash reporting. No update checks. No phone-home.**

The only network requests SteadiPie makes are the ones you configure:

- IP-check endpoints you choose (none by default)
- optional online geo lookup or optional IP reputation check
- the DNS upstream you configure (plain DNS, DoT or DoH)
- optional user-configured reconnect command (run as an explicit daemon action)

Logs and site history store **hostnames only**, never full URLs, paths or query
strings. Site history is encrypted at rest with libsodium. The app exposes every
endpoint it can contact in the UI and documents the exact trade-offs in the
[threat model](docs/THREAT_MODEL.md) and [IP-endpoint guide](docs/IP_ENDPOINTS.md).

---

## Reporting security issues

Please report suspected vulnerabilities privately — do not open a public
issue. Use GitHub's private vulnerability reporting/advisory form or email
**MB-PieSec@gmail.com** with `SteadiPie security` in the subject. Include the
version, environment, reproduction and impact; never include passphrases,
history contents, keys or other secrets. See [SECURITY.md](SECURITY.md) for
supported versions, scope, safe-testing rules and what to expect.

---

## Credits

- **SteadiPie** — by MB-PieSec and contributors.
- Runtime libraries: **libcurl**, **OpenSSL 3**, **libsodium**, **libmaxminddb**, **libX11**, **nftables** and **systemd**.
- Built with **CMake** and tested with CTest, ASan/UBSan and Node-based extension tests.

### Built with CUI — thank you, yappologistic

SteadiPie's Linux window is built on **[CUI](https://github.com/yappologistic/CUI)** by
**[yappologistic](https://github.com/yappologistic)** — a native immediate-mode
UI library written for C. CUI gives SteadiPie a lightweight, software-rendered
interface with no heavy toolkit dependency, and its block-based API fits the
project's C99 codebase and small-binary goals.

Thank you, yappologistic, for building CUI and sharing it with the community.
CUI is MIT-licensed; its license, bundled font/icon/Unicode notices and
third-party attributions are installed with SteadiPie's packages under
`/usr/share/doc/steadipie/third-party/cui/`.

---

## License

SteadiPie is licensed under the **GNU General Public License v3.0 or later**
(`GPL-3.0-or-later`). See [LICENSE](LICENSE).

---

SteadiPie is an independent project by MB-PieSec and contributors.
**Not affiliated with SteadIP.**
