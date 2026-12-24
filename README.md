<div align="center">

# SteadiPie

**Keeps your network identity consistent and leak-free around the connection you already have.**

It watches your public IP, aligns DNS, IPv6, WebRTC, timezone, locale and browser behaviour to it,
and blocks traffic if the connection changes or drops unexpectedly.

| Platform | Status |
|---|---|
| **Linux** | ✅ Built and tested — daemon, window, CLI, launcher, browser extension |
| **Windows** | 🔨 Cross-compiled only — not yet run on a real Windows machine ([details](docs/WINDOWS.md)) |

</div>

---

## What it does — and doesn't

| ✅ Does | ❌ Does not |
|---|---|
| Aligns everything around your current public IP | Spoof or forge your IP address |
| Kill switch: blocks traffic if the IP/connection changes | Act as a VPN client (works *with* your VPN) |
| DNS / IPv6 / WebRTC leak protection | Guarantee anonymity — see the [threat model](docs/THREAT_MODEL.md) |
| Per-profile timezone, locale, geolocation, fingerprint | Phone home: no telemetry, no update checks |
| Per-site memory with mismatch warnings | Store full URLs — hostnames only, encrypted at rest |

---

## Quick start (Linux)

**Dependencies** (Debian/Ubuntu): a C compiler, CMake ≥ 3.14, libcurl and
OpenSSL 3 headers, libsodium, libmaxminddb, X11 headers.

```bash
sudo apt install build-essential cmake libcurl4-openssl-dev libssl-dev \
    libsodium-dev libmaxminddb-dev libx11-dev

cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure

# Replace 203.0.113.10 with your real current public IP. Add
# --pin <vpn-ip>:<port> (for example --pin 203.0.113.20:51820) when using
# a VPN tunnel; omit it when not using one. A wrong value blocks traffic
# until `steadipiectl disarm`.
./build/steadipie-daemon --kill-switch --expect-ip 203.0.113.10 \
    --endpoint https://your-ip-echo.example/ &
./build/steadipie
```

> The daemon refuses `--kill-switch` without `--expect-ip` on the explicit CLI
> path. Without `--kill-switch` it starts disarmed but still opens the firewall
> backend, so the UI can arm it live; the packaged service starts disarmed by
> default and uses the persisted **Arm the kill switch at startup** setting
> (Settings → Kill switch, off by default, TD4). `--pin` entries are optional
> and recommended for VPN reconnect. Pick your own IP-check endpoints in
> **Settings → Network** on first run ([why](docs/IP_ENDPOINTS.md)) — by
> default the app contacts nothing; the UI shows a first-run screen with a
> direct path to those settings.

## Install

```bash
cmake -S . -B build-pkg -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_BUILD_TYPE=Release
cmake --build build-pkg -j
sudo cmake --install build-pkg        # or: (cd build-pkg && cpack -G DEB)
```

Installs the binaries to `/usr/bin` (native host in `/usr/libexec`), the
systemd unit to `/usr/lib/systemd/system`, browser-extension manifests for
Firefox, Google Chrome and Chromium (Brave users copy the Chromium manifest
per-user; see the [recovery guide](docs/RECOVERY.md)), the unpacked extension
under `/usr/share/steadipie/extension/`, a desktop menu entry and icon under
`/usr/share/applications` and `/usr/share/icons/hicolor/scalable/apps`, a
logrotate snippet in `/etc/logrotate.d/steadipie`, and the docs under
`/usr/share/doc/steadipie/`. No AppImage yet.

The package's post-install hook (Debian `postinst`, RPM `%post`, Arch
`post_install`) adds the installing user (`SUDO_USER`, or `PKEXEC_UID` under
pkexec; otherwise it prints the exact commands) to `/etc/steadipie/users.conf`
as a root-owned file that is not group/world writable, then reloads systemd,
enables the service and starts it. The daemon starts **disarmed** by default
(TD4): a fresh install has no firewall rules loaded and does not exit for
missing configuration. No socket group membership is needed: the socket is
reachable by any local user and the uid allow-list is checked on every
connection before parsing. After editing `users.conf` manually, restart the
service — it is read once at startup.

Open **SteadiPie** from the desktop menu: it connects with no flags and shows
the **first-run screen** until you configure at least one IP-check endpoint
(Settings -> Network; other tabs stay available). Add HTTPS endpoints or use
the suggested list, and set your expected IP/pins in Settings -> Kill switch.
Turn on **Arm the kill switch at startup** only when you want the service to
arm and block at boot (a wrong expected IP leaves the machine offline until
`steadipiectl disarm`). If you need extra static daemon flags, an optional
root-owned `/etc/steadipie/daemon.conf` supplies `MW_DAEMON_ARGS`:

```
MW_DAEMON_ARGS=--endpoint https://your-ip-echo.example/
```

The UI never elevates privileges; if the service is not running the
dashboard shows the exact start command (`systemctl start steadipie.service`)
with a copy button. A clean `systemctl stop` removes the firewall rules
unless "block on stop" is enabled (CLI `--block-on-stop`, or Settings ->
Kill switch); `systemctl restart` and a crash keep them. The package's
pre-remove hook (Debian `prerm`, RPM `%preun` on final removal, Arch
`pre_remove`) stops the service, disarms, and restores DNS/timezone. Debian's
`postrm` deletes state only on purge; RPM/Arch removal keeps state and logs.
See [docs/SHUTDOWN.md](docs/SHUTDOWN.md) and
[docs/INSTALL_TEST.md](docs/INSTALL_TEST.md).

---

> ⚠️ **Safety first:** firewall work can lock you out of your own machine.
> `steadipiectl fw dry-run` only prints the ruleset; `steadipiectl fw apply`
> **requires** `--dev-revert-after=<seconds>` and undoes itself unless you
> confirm; `steadipiectl disarm` removes the kill-switch rules locally at
> any time (root). Windows equivalent: `steadipie-win-fw.exe disarm` (elevated).
> If anything goes wrong, start with the [recovery guide](docs/RECOVERY.md).

---

## 📚 Documentation

### User guides

| Guide | What it covers |
|---|---|
| [Recovery guide](docs/RECOVERY.md) | Undo everything: disarm, restore DNS/timezone, fix the browser bridge, full removal |
| [Firewall](docs/FIREWALL.md) | nftables backend, manual commands, kill-switch behaviour |
| [DNS](docs/DNS.md) | Local forwarder, system takeover, leak protection, DoT/DoH |
| [Geo lookup](docs/GEO.md) | Turning your IP into country/city/timezone/locale |
| [IP-check endpoints](docs/IP_ENDPOINTS.md) | Which endpoints the app may contact — you choose, nothing by default |
| [Leak self-test](docs/LEAKCHECK.md) | `steadipiectl selftest`: IP, DNS, WebRTC, timezone, kill-switch checks |
| [IP reputation](docs/REPUTATION.md) | Optional, off-by-default IP reputation check |
| [Per-app launcher](docs/LAUNCHER.md) | Tier 2: run apps under a profile (`steadipie-run`) |
| [Global panic shortcut](docs/HOTKEY.md) | Super+Shift+P panic helper |
| [Performance](docs/PERFORMANCE.md) | C9 measurements: CPU, wake-ups, memory, startup, DNS/IPC latency, large history |
| [UI tests](docs/UI_TESTS.md) | C7 click-through, daemon lifecycle, stress/resize/non-ASCII and screenshot baseline |
| [Settings matrix](docs/SETTINGS_MATRIX.md) | Every setting: UI, IPC, config key, CLI flag, default, validation, restart/live |
| [Install and acceptance test](docs/INSTALL_TEST.md) | Package build checks plus the clean-VM install/remove/purge checklist |
| [Health and diagnostics](docs/DIAGNOSTICS.md) | `steadipiectl doctor`, Health panel and redacted diagnostics bundle |
| [Changelog](CHANGELOG.md) | Version history and release notes |

### Browser

| Guide | What it covers |
|---|---|
| [Browser modes](docs/BROWSER.md) | The three Tier 3 modes and how they combine |
| [Native messaging host](docs/NATIVE_HOST.md) | The extension ↔ daemon bridge |
| [Extension README](extension/README.md) | Permissions, overrides, fingerprint consistency |
| [UI screenshots](docs/screenshots/README.md) | How the screenshot matrix is generated |

### Platform & project

| Guide | What it covers |
|---|---|
| [Windows build](docs/WINDOWS.md) | WFP backend, service, named-pipe IPC, timezone — and what's unverified |
| [Threat model](docs/THREAT_MODEL.md) | What SteadiPie protects against, and honestly what it does not |
| [Progress](docs/PROGRESS.md) | Milestone/task status |
| [Screenshots](docs/screenshots/) | 200+ generated UI captures of every state |

---

## Privacy

No telemetry, no update checks, no phone-home. The only network requests
are the ones you configure (IP-check endpoints, optional geo lookup,
optional reputation check, and the DNS upstream when DNS forwarding/DoH/DoT
is enabled). Logs and history store **hostnames only**, never full URLs; the
site history is encrypted at rest.

## License

SteadiPie is licensed under the GNU General Public License v3.0 or later
(`GPL-3.0-or-later`). See [LICENSE](LICENSE). Third-party components retain
their own licenses; CUI's MIT and bundled font/icon/Unicode notices are
installed under `/usr/share/doc/steadipie/third-party/cui/`.
