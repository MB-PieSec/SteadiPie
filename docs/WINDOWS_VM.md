# Windows VM acceptance checklist

Wine tests cover the cross-compiled logic, fake daemons, UI screenshots and
packaging, but real Windows 10/11 x64 behavior must be verified in an
**elevated VM snapshot** (or a dedicated test machine). Use a disposable
snapshot because WFP, DNS takeover and timezone checks change system state.
The read-only smoke script `tools/vm-check.ps1` in the package can be run
after install; it does not apply firewall rules.

## 1. Package and install

1. Verify the archive hash: `Get-FileHash .\SteadiPie-*-windows-x64.zip -Algorithm SHA256`
   matches the `.sha256` sidecar. Extract to a local folder.
2. From an elevated PowerShell run `.\install.ps1` (or `install.cmd` as
   administrator). Expect every `SHA256SUMS.txt` file verified, `installed
   steadipie`, service running, Start Menu shortcuts created, and native-host
   registration succeeded.
3. From the extracted package folder run `tools\vm-check.ps1` (elevated).
   Expect every payload, version resource, extension manifest, service
   running/status, WFP status read, five HKCU native-host keys, `users.conf`
   and current SID checks PASS.
4. Inspect `%ProgramData%\steadipie`: `users.conf` and `logs\events.log` exist;
   the tree is private (SYSTEM/Administrators write access), owned by
   Administrators, and `users.conf` lists the installing user's SID.
   `Get-Service steadipie` shows Running/Automatic (Delayed).

## 2. Service, WFP and recovery

Use a VM snapshot and an elevated prompt. Always keep the `--dev-revert-after`
timer on the first firewall tests.

| Check | Command | Expected |
| --- | --- | --- |
| Dry-run | `%ProgramFiles%\SteadiPie\steadipie-win-fw.exe dry-run --armed --dns-takeover --allow-ipv6-tunnel --allow-lan --pin 203.0.113.9:51820 --allow-interface "Ethernet"` | Prints ruleset; no WFP filters created. |
| Safe blocked apply/revert | `steadipie-win-fw.exe apply --dns-takeover --pin <vpn-ip>:<port> --dev-revert-after=30` | Non-pin traffic blocked; timer removes rules after 30 s; `status` reports `armed: no`. |
| Armed policy | `steadipie-win-fw.exe apply --armed --dns-takeover --allow-ipv6-tunnel --allow-lan --pin <vpn-ip>:<port> --dev-revert-after=60` | Tunnel traffic works; direct DNS 53/853 blocked; status `armed: yes`; timer clears. |
| App rules | While armed, apply `--app-block C:\Apps\x.exe` then reapply policy | App block persists below kill-switch invariants; allow cannot pierce blocked state; missing path aborts transaction. |
| Live truth | In UI Health/Dashboard after arming | Firewall/app/DNS truth fields match or explain degraded state; no stale match. |
| Disarm | `steadipie-win-fw.exe disarm` | `disarmed`; service observes local-disarm marker, disables kill switch, removes marker; reboot stays clear. |
| Crash/fail-closed | Arm kill switch, kill service process (or stop with block-on-stop on) | Persistent WFP base remains blocking non-pin traffic after restart; service restart re-applies policy. |
| Service stop/start | `steadipie-win-svc.exe stop`, then `start`, `status` | Clean stop restores DNS/timezone and disarms (unless block-on-stop); stop/start transitions complete without stale error codes. |
| DNS restore | Trigger DNS takeover, stop service, run `steadipie-win-svc.exe dns-restore` | Interfaces return to original static/DHCP DNS; journal removed; `dnsapi` cache flushed. |
| Timezone | Settings → Timezone or `tz-set` via UI | Windows zone changes; panic/stop restores original; clock/NTP untouched. |

## 3. UI, desktop and helpers

1. Launch `%ProgramFiles%\SteadiPie\steadipie-win.exe`: Dashboard loads with IP
   and kill-switch state; all pages render (no console window). If the service
   is stopped, dashboard shows the red unreachable state and Settings → Start
   service invokes UAC runas for the sibling `steadipie-win-svc.exe start`.
2. Desktop lifecycle: close the window (should hide to tray), double-click
   tray icon/launch second instance (brings first to front), restart Explorer
   (tray icon returns), enable/disable Settings → Start at login and verify
   HKCU Run value; try `--minimized` at login.
3. Apps/Tools: add an absolute executable path (e.g. `C:\Windows\System32\cmd.exe`
   or a test app), launch under a profile; verify running badge, environment
   `TZ/LANG` for MSYS/Cygwin-style child if applicable, exit/stop behavior;
   network isolation switch is disabled/refused. Hardened browser launch must
   create `%LOCALAPPDATA%\steadipie\browsers\<profile>\<kind>` private and
   prefs/flags, with real Firefox/Chromium discovery.
4. Rules: add an executable `block`/`direct` rule for a test executable and
   verify WFP app-id enforcement; site/domain block/require rules through DNS.
5. Browser extension: load staged extension; popup status/interstitial and
   native host bridge work; WebRTC/geolocation/timezone/locale overrides work.
6. Global panic shortcut: Settings → Start helper; minimize everything; press
   Ctrl+Alt+P; traffic blocks and timezone reverts. Start a second helper on
   the same combo (should report taken and exit). Stop helper releases hotkey.
7. Geo/reputation/selftest: configure HTTPS endpoint/offline MMDB/reputation
   service; run Leak test and Health; confirm no unexpected network requests.

## 4. Upgrade and uninstall

1. Install package, configure state/users, run package `install.ps1` again:
   service stops/disarms, files replaced, service updated/started, existing
   `users.conf` SIDs retained.
2. Run `uninstall.ps1` (elevated, or via the Start Menu/Apps & features
   uninstall entry which requests elevation): native host removed, service
   stopped, WFP disarmed, DNS restored, service deleted, shortcuts/Add-Remove
   entry removed, Program Files payload deleted; `ProgramData\steadipie`
   state retained unless `-Purge`.
3. Purge test: reinstall, run `uninstall.ps1 -Purge`; verify ProgramData and
   `%LOCALAPPDATA%\steadipie` removed.
4. Recovery: simulate a locked firewall/service by running `apply` with a
   short `--dev-revert-after` and confirming the timer/disarm path; verify
   `steadipie-win-fw.exe disarm` and `steadipie-win-svc.exe dns-restore` recover
   without a working UI.

## 5. Signing (release only)

After signing the Release executables with `tools\sign.ps1` (or the release
signing pipeline), verify `Get-AuthenticodeSignature` is `Valid` on every
installed `.exe`, and that `SHA256SUMS.txt` matches the signed files. Unsigned
VM tests are acceptable for logic/acceptance but public downloads should be
signed before release.

The 0.4.0 preview artifact is built locally (`SteadiPie-0.4.0-windows-x64.zip`
plus `.sha256`; tracked hash in `packaging/windows/release.sha256` in the
source repository). Verify `Get-FileHash` matches the sidecar and tracked hash
before installing. No v0.4.0 GitHub Release asset is uploaded yet; after the
signed VM-accepted artifact exists, the owner publishes it manually (CI's
release workflow only uploads a workflow artifact):

```bash
gh release create v0.4.0 --title "SteadiPie 0.4.0 Beta" --notes-file CHANGELOG.md
gh release upload v0.4.0 SteadiPie-0.4.0-windows-x64.zip \
  SteadiPie-0.4.0-windows-x64.zip.sha256
```

Only then update site release links from the honest local/dev-preview note.
