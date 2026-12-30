# Windows installation and first run

SteadiPie 0.4.7 for Windows 10/11 x64 is published on the
[0.4.7 release](https://github.com/MB-PieSec/SteadiPie/releases/tag/v0.4.7) as
two unsigned preview downloads:

- **Setup .exe:** `SteadiPie-0.4.7-windows-x64-setup.exe` with a sibling
  `.sha256` sidecar
  ([download setup](https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/SteadiPie-0.4.7-windows-x64-setup.exe) ·
  [SHA-256 sidecar](https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/SteadiPie-0.4.7-windows-x64-setup.exe.sha256)).
  The NSIS wrapper requests elevation, unpacks the same package payload into
  an administrators-only Program Files staging folder and runs its bundled
  `install.ps1` with default options (the staging folder is removed after).
- **ZIP:** `SteadiPie-0.4.7-windows-x64.zip` with a sibling `.sha256` sidecar
  and `SHA256SUMS.txt` inside the archive
  ([download ZIP](https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/SteadiPie-0.4.7-windows-x64.zip) ·
  [SHA-256 sidecar](https://github.com/MB-PieSec/SteadiPie/releases/download/v0.4.7/SteadiPie-0.4.7-windows-x64.zip.sha256)).
  Use the ZIP for manual extraction or the `install.ps1` options below.

The source repository also tracks the current ZIP hash in
`packaging/windows/release.sha256`. Both packages and the setup wrapper are
**unsigned**; real elevated Windows VM acceptance is still pending, and
Windows SmartScreen may warn until a release is
[Authenticode-signed](https://learn.microsoft.com/en-us/windows/win32/seccrypto/authenticode).
Related: [Windows build](WINDOWS.md) · [VM checklist](WINDOWS_VM.md).

## Package contents

The setup `.exe` embeds this same folder and extracts it to a temporary
directory before running `install.ps1`:

```
SteadiPie-<version>-windows-x64/
  install.ps1 / install.cmd       elevated installer/upgrader
  uninstall.ps1 / uninstall.cmd   elevated uninstaller
  README-Windows.md               this guide
  LICENSE, SECURITY.md, CHANGELOG.md
  docs/                           Windows, recovery, VM checklist, threat model
  bin/                            production .exe files + bundled runtime DLLs
  extension/chromium|firefox      unpacked browser extension bundle
  extension/README.md             extension permissions and manual loading
  licenses/                       project, CUI and bundled runtime licenses
  tools/sign.ps1, vm-check.ps1    signing hook and read-only VM smoke check
  SHA256SUMS.txt                  SHA-256 of every packaged file
```

Installed layout on Windows:

| Path | Contents |
| --- | --- |
| `%ProgramFiles%\SteadiPie\` | six binaries + runtime DLLs, `extension\chromium`, `extension\firefox`, docs/licenses, and `uninstall.ps1` |
| `%ProgramData%\steadipie\` | service private state (`settings.conf`, optional `users.conf`, `history.bin`, `history.bin.key`, logs, DNS journal) |
| `%LOCALAPPDATA%\steadipie\` | per-user staged extension/native-host manifests and hardened browser profiles (`browsers\<profile>\<kind>`) |
| Start Menu (`%ProgramData%\Microsoft\Windows\Start Menu\Programs`) | SteadiPie shortcut and Uninstall shortcut |
| Registry `HKLM\...\Uninstall\steadipie` | Add/Remove Programs metadata |
| Registry `HKCU\Software\...\NativeMessagingHosts` | per-user browser native-host registration |

The service runs as LocalSystem with automatic (delayed) startup, recovery
restarts and protected named-pipe IPC. `ProgramData\steadipie` is created
private; the installer takes ownership as Administrators so the LocalSystem
service and elevated administrators can use it. `users.conf` is writable only
by SYSTEM/Administrators and its contents list the user SIDs allowed to send
protected IPC commands; edit it from an elevated prompt, not as a normal user.

## Install or upgrade

1. Snapshot your VM or choose a disposable Windows 10/11 x64 machine.
2. Verify the download against its `.sha256` sidecar (or `SHA256SUMS.txt`).
3. Install with either:
   - **Setup .exe:** double-click `SteadiPie-0.4.7-windows-x64-setup.exe`,
     approve the UAC elevation prompt and follow the wizard. It runs
     `install.ps1` with default options.
   - **ZIP:** extract the archive (do not run from inside the ZIP preview),
     open **PowerShell as Administrator** in the extracted folder and run:

     ```powershell
     powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
     ```

     (or right-click `install.cmd` → **Run as administrator**).

   The script checks every packaged file against `SHA256SUMS.txt` before
   changing the machine, stages and re-hashes the new payload, stops/disarms
   an existing installation before replacing files, runs
   `steadipie-win-svc.exe install`, locks the private ProgramData tree to
   SYSTEM/Administrators, writes the installing user's SID to
   `%ProgramData%\steadipie\users.conf`, starts the service, registers the
   browser native messaging host for the current user (`--register`), creates
   Start Menu shortcuts and adds the uninstall entry. On failure the previous
   installation is restored where possible; firewall rules remain disarmed and
   must be re-armed manually.

Options: `-UserSid S-1-5-...`, `-NoServiceStart`, `-NoNativeHost`. Privileged
daemon commands (reconnect settings/run, service stop, timezone, DNS and geo
settings) require an elevated Windows administrator token; the allowlisted
desktop user still handles ordinary settings and status. Paths are fixed to
`%ProgramFiles%\SteadiPie` and `%ProgramData%\steadipie`. By default
the installing (elevated) user is added to `users.conf`; to allow another
interactive user, pass that user's SID with `-UserSid` or edit the private
`users.conf` from an elevated prompt and restart the service.

Upgrades run the same script: the old service is stopped, WFP rules are
disarmed with `steadipie-win-fw.exe disarm`, files are swapped from the locked
staging directory, the service is updated/started, and existing `users.conf`
SIDs are preserved.

First run: launch **SteadiPie** from the Start Menu, configure IP-check
endpoints in Settings → Network, arm the kill switch in Settings → Kill switch,
and use Health/Leak test. Browser extension: the installer registers the
host for the installing user and stages the extension under
`%LOCALAPPDATA%\steadipie\extension`; load `extension\chromium` or
`extension\firefox` in the browser as described in `extension/README.md`.
Other users on the same PC run
`"%ProgramFiles%\SteadiPie\steadipie-win-native-host.exe" --register` once as
themselves (HKCU registration is per user).

## Signing hook

Sign before packaging for public releases so the ZIP hashes cover the signed
binaries. From an elevated Windows PowerShell prompt with a code-signing
certificate:

```powershell
# optional: after a native Windows Release build, or on extracted/signed flow
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\sign.ps1 `
  -Directory C:\path\to\build-win -CertificateThumbprint <THUMBPRINT>
# or use -PfxPath C:\path\cert.pfx (Get-PfxCertificate prompts for password)
```

`tools\sign.ps1` signs every `<slug>-win*.exe` with SHA-256 and RFC 3161
timestamping (`-SkipTimestamp` is available for offline builds). The signing
hook uses `Set-AuthenticodeSignature`; the CI/release artifact workflow does
not sign or publish releases, so public releases require manual signing and
upload after VM acceptance. Unsigned builds are suitable for local/VM testing
only.

## Release artifact and upload

The 0.4.7 Windows preview artifacts are published on GitHub Release `v0.4.7`:
`SteadiPie-0.4.7-windows-x64-setup.exe` and
`SteadiPie-0.4.7-windows-x64.zip`, each with a `.sha256` sidecar. They were
uploaded unsigned before real-VM acceptance; the landing page and docs label
them as unsigned previews requiring a disposable VM. To publish a fully signed
release after Authenticode signing and real-VM acceptance:

```powershell
tools\sign.ps1 -Directory C:\path\to\build-win-release -CertificateThumbprint <THUMBPRINT>
```

Then rebuild `SteadiPie-0.4.7-windows-x64.zip` with
`packaging/windows/build_package.py`, rebuild the setup wrapper with
`packaging/windows/build_setup.py --zip <zip> --output-dir dist/windows`,
verify the sibling `.sha256` files, update
`packaging/windows/release.sha256`, and upload/replace the release assets with
`gh release upload v0.4.7 --clobber ...`. CI does not sign or publish
releases; the release workflow only uploads a workflow artifact. The setup
wrapper itself is not Authenticode-signed either; sign both the executables and
the setup `.exe` before a signed public release.

## Uninstall and recovery

From an elevated prompt run `uninstall.ps1` (or right-click `uninstall.cmd` →
**Run as administrator**). It unregisters the current user's native host,
stops the service, runs `steadipie-win-fw.exe disarm` (fails before deleting
binaries if WFP cannot be cleared), removes the service via
`steadipie-win-svc.exe uninstall` (which restores DNS and removes empty state
dirs), removes shortcuts and the Add/Remove Programs entry, and deletes the
Program Files payload. `ProgramData\steadipie` state is kept; use `-Purge` to
delete ProgramData and the current user's `%LOCALAPPDATA%\steadipie` data
(hardened browser profiles and staged extension) as well.

Manual recovery when the service will not start or uninstall succeeds only
partially (elevated prompt):

```powershell
"%ProgramFiles%\SteadiPie\steadipie-win-fw.exe" disarm
"%ProgramFiles%\SteadiPie\steadipie-win-svc.exe" dns-restore
"%ProgramFiles%\SteadiPie\steadipie-win-svc.exe" uninstall
```

`disarm` removes all product WFP filters and writes a local-disarm marker so
a running service re-checks and disables the kill switch. `dns-restore`
restores the saved per-interface DNS settings. If DNS or WFP state is corrupt,
stop the service first (`steadipie-win-svc.exe stop`) and inspect the event
log under `%ProgramData%\steadipie\logs\events.log`.

Build/packaging from Linux after a Release cross-build:

```bash
python3 packaging/windows/build_package.py \
  --build-dir /path/to/build-win-release \
  --output-dir dist/windows
python3 packaging/windows/build_setup.py \
  --zip dist/windows/SteadiPie-0.4.7-windows-x64.zip \
  --output-dir dist/windows
```

`build_setup.py` requires `makensis` (Ubuntu: `sudo apt install nsis`; on
Windows install NSIS and put `makensis` on `PATH`). See `docs/WINDOWS_VM.md`
for the elevated real-Windows acceptance checklist.
