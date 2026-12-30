# Install and acceptance test checklist

Use a disposable VM or
snapshot; these steps install and start the service, which changes firewall,
DNS/timezone and systemd state.

## Windows 10/11 x64 acceptance (0.4.7 preview)

Windows uses a separate elevated VM checklist rather than the systemd/Linux
steps below: see [Windows VM acceptance checklist](WINDOWS_VM.md) and
[Windows installation](WINDOWS_INSTALL.md). Summary:

1. Fetch MSYS2 libraries with `scripts/fetch_windows_cross_deps.py`, cross-build
   Release (`-DCMAKE_BUILD_TYPE=Release`) and run CTest (under Wine or Windows
   MSYS2); run `python3 tests/test_windows_package.py --build-dir build-win`.
2. Build `dist/windows/SteadiPie-0.4.7-windows-x64.zip` with
   `packaging/windows/build_package.py --build-dir build-win --output-dir dist/windows`,
   then build `dist/windows/SteadiPie-0.4.7-windows-x64-setup.exe` with
   `packaging/windows/build_setup.py --zip dist/windows/SteadiPie-0.4.7-windows-x64.zip --output-dir dist/windows`
   (requires `nsis`), and verify both `.sha256` sidecars and the tracked
   `packaging/windows/release.sha256`.
3. On an elevated disposable Windows 10/11 x64 VM snapshot, test both the setup
   `.exe` and the ZIP `install.ps1`, `tools\vm-check.ps1`, then the WFP
   `--dev-revert-after` drills, service stop/crash/DNS/timezone checks,
   UI/tray/launcher/browser/hotkey checks and upgrade/uninstall/purge tests in
   `WINDOWS_VM.md`.
4. The 0.4.7 Windows preview setup `.exe` and ZIP are published as GitHub
   Release assets but are **unsigned** and real elevated VM acceptance is still
   pending. Sign with `tools\sign.ps1`, rebuild both artifacts and publish a
   signed release only after the VM run passes.

## Package build and metadata check

```bash
cmake -S . -B build-pkg -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_BUILD_TYPE=Release
cmake --build build-pkg -j
ctest --test-dir build-pkg -R '^(packaging|packaging_scripts|screenshots)$' --output-on-failure
(cd build-pkg && cpack -G DEB)
dpkg-deb -I build-pkg/steadipie_*.deb
dpkg-deb -c build-pkg/steadipie_*.deb | sed -n '1,120p'
```

Release `.deb` builds use the Debian 12 glibc 2.36 baseline (not the host's
newer glibc); the workflow builds inside a `debian:12` container and CI checks
the version floor. Check that `Depends:` includes the linked libraries plus
`nftables`, `systemd`, `mawk | gawk`, and `libc6 (>= 2.36)`,
`Recommends:` includes `ca-certificates`/`logrotate`/`pkexec`, control archive
scripts `postinst`/`prerm`/`postrm` are executable, and `conffiles` lists
`/etc/steadipie/users.conf.example`, `/etc/logrotate.d/steadipie`, and the
Chrome/Chromium native manifests. The package also installs Debian-required
`copyright`, compressed `changelog.gz`/`changelog.Debian.gz`, and the full documentation tree under
`/usr/share/doc/steadipie/`. Maintainer scripts use `deb-systemd-helper` /
`deb-systemd-invoke` (honoring `policy-rc.d` and skipping dynamic host actions
under a non-root `DPKG_ROOT`), record a cleanup-pending marker when DNS/firewall/
timezone restore fails so purge preserves recovery state, and record removal
state so remove-then-reinstall enables/starts fresh while normal upgrades keep
the administrator's disabled/stopped choice. The `packaging` test also checks
release package hygiene: installed binaries are stripped, only the six
production ELF binaries are packaged, and Release binaries contain no
demo/debug hooks, developer paths, or secret patterns. The `screenshots` check
verifies the committed UI screenshot manifest; the maintainer-script and
settings/config tests run in the ordinary test suite (`ctest --test-dir
build-pkg --output-on-failure`).

## Maintainer scripts in a staging root

Verified offline by `tests/test_maintainer_scripts.py` (CTest
`packaging_scripts`), which runs the generated scripts with staged roots and
fake `systemctl`/control binaries: Debian `DPKG_ROOT`, plus path-staged copies
of the RPM `postinstall`/`preuninstall`/`postuninstall` scriptlets and Arch
`post_install`/`post_upgrade`/`pre_remove`/`post_remove` hooks (no host paths
are touched). Scenarios include fresh enable+start, reload-before-restart,
idempotent second configure, SUDO_USER/PKEXEC_UID allow-list insertion,
malformed/unsafe/symlink `users.conf` left untouched with printed manual
commands, fresh install enable/start versus upgrade reload/try-restart without
re-enabling or starting a stopped/disabled unit, final-removal stop,
disarm/dns-restore/tz-restore and disable (upgrades leave the running service
and rules untouched), and state kept on removal; Debian purge deletes state
(including generated users.conf, daemon.conf and stale users.conf temp files)
while RPM/Arch removal keeps state/logs/config.

The package-build and metadata commands above are covered by the packaging
checks; the install/remove/purge commands below still require the owner-run
clean VM/snapshot, because they modify the host firewall, DNS/timezone and
systemd state.

## RPM package build (Fedora/RHEL/openSUSE)

The same `build-pkg` configure (`-DCMAKE_INSTALL_PREFIX=/usr`) generates the
CPack RPM metadata and the POSIX-sh scriptlets `postinstall`, `preuninstall`
and `postuninstall` in `build-pkg/`. Building the `.rpm` needs `rpmbuild`
(Fedora/RHEL: `sudo dnf install rpm-build`; openSUSE package names differ).
This Debian host lacks `rpmbuild`, so its packaging test statically checks the
metadata, conffile list and scriptlets and skips the actual RPM build. On an
RPM-distro VM:

```bash
(cd build-pkg && cpack -G RPM)
rpm -qp --qf '%{NAME}\n%{VENDOR}\n%{LICENSE}\n%{URL}\n%{GROUP}\n%{SUMMARY}\n' build-pkg/steadipie-*.rpm
rpm -qp --requires build-pkg/steadipie-*.rpm
rpm -qp --recommends build-pkg/steadipie-*.rpm
rpm -qp --scripts build-pkg/steadipie-*.rpm
rpm -qp --configfiles build-pkg/steadipie-*.rpm
sudo dnf install ./build-pkg/steadipie-*.rpm
systemctl status steadipie.service
steadipiectl status
sudo dnf remove steadipie
```

- Metadata: name `steadipie`, vendor/summary/description/URL
  `https://github.com/MB-PieSec/SteadiPie`, group `Applications/System`,
  release `1`, and license from the `MW_PACKAGE_LICENSE` cache variable
  (default `GPL-3.0-or-later`).
- Requires use Fedora/RHEL names derived from the linked libraries plus
  runtime tools: `libcurl`, `openssl-libs`, `libsodium`, `libmaxminddb`,
  `libX11`, `gawk` (the post-install script parses `users.conf` with awk),
  `nftables`, `systemd`. Recommends: `ca-certificates`, `logrotate`,
  `(systemd-resolved or NetworkManager)`, `polkit` (for pkexec service start).
  CMake >= 4.1 natively supports `CPACK_RPM_PACKAGE_RECOMMENDS` (local CMake
  is 4.5.1); on older CMake such as Fedora 42's 3.31 the same value is emitted
  through `CPACK_RPM_SPEC_MORE_DEFINE`, so `rpm -qp --recommends` still lists
  it. An older `rpmbuild` without `Recommends` warns and ignores it.
  For openSUSE and other RPM distros with different package names, override
  at configure time; include an awk provider such as `gawk` in the Requires
  override:
  `-DMW_RPM_PACKAGE_REQUIRES='...' -DMW_RPM_PACKAGE_RECOMMENDS='...'`.
- The four `/etc` files (`users.conf.example`, logrotate snippet and
  Chrome/Chromium native messaging manifests) are marked
  `%config(noreplace)` via `CPACK_RPM_USER_FILELIST` /
  `CPACK_RPM_RUNTIME_USER_FILELIST`.
- 0.4.7 package generation is automated by the GitHub Actions `Linux Packages`
  workflow in clean Fedora 42/Arch containers and Ubuntu runners. Previously
  verified at 0.3.3: the tree was built in a clean Fedora 42 x86_64 container
  with `rpm-build` (`steadipie-0.3.3-1.x86_64.rpm`),
  and
  `rpm -qpi`, `--requires`, `--recommends`, `--scripts` and `--configfiles`
  matched the metadata above. The package is non-relocatable (fixed `/usr`).
- Scriptlets: `%post` ensures `/etc/steadipie` is a real root-owned 0755
  directory, safely adds `SUDO_USER`/`PKEXEC_UID` to `users.conf`, and on
  fresh install (`$1 = 1`) runs `systemctl daemon-reload`, enable and start;
  on upgrade (`$1 > 1`) only reloads and `try-restart`s an active service,
  preserving a disabled/stopped unit. `%preun` on final removal (`$1 = 0`)
  stops the service, runs `steadipiectl disarm`, `dns-restore`, `tz-restore`,
  and disables the unit (upgrades do nothing). `%postun` on final removal
  only runs `systemctl daemon-reload`; `/var/lib/steadipie`,
  `/etc/steadipie` and `/var/log/steadipie` are kept on removal.

## Arch Linux PKGBUILD

The build directory also contains configured `PKGBUILD` and
`steadipie.install` (from `packaging/arch/*.in`; generated into the build dir
only). It expects a source tarball `steadipie-<pkgver>.tar.gz` with top-level
directory `steadipie-<pkgver>` whose SHA-256 is supplied to CMake as
`-DMW_ARCH_SOURCE_SHA256=<hash>`; the PKGBUILD also includes the pinned CUI
source tarball and checksum so the build fetches no source during `build()`.
An Arch machine needs `base-devel`, `cmake`, `git`, `curl` and the runtime
deps in `depends`. This host's packaging test only checks the generated files
and shell syntax because `makepkg` is absent. On an Arch VM, from the repo
root:

```bash
mkdir -p /tmp/archbuild
PKGNAME=$(sed -n 's/^set(MW_PRODUCT_SLUG "\([^"]*\)")$/\1/p' CMakeLists.txt | head -n 1)
PKGVER=$(sed -n 's/^project(.* VERSION \([0-9][0-9.]*\).*/\1/p' CMakeLists.txt | head -n 1)
tar --exclude-vcs --exclude='./build*' --exclude='./dist' --exclude='*.tar.gz' \
    --transform "s,^\./,$PKGNAME-$PKGVER/," \
    -czf "/tmp/archbuild/$PKGNAME-$PKGVER.tar.gz" .
SOURCE_SHA=$(sha256sum "/tmp/archbuild/$PKGNAME-$PKGVER.tar.gz" | awk '{print $1}')
cmake -S . -B build-pkg -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/usr -DMW_ARCH_SOURCE_SHA256="$SOURCE_SHA"
cp build-pkg/PKGBUILD "build-pkg/$PKGNAME.install" /tmp/archbuild/
(cd /tmp/archbuild && makepkg -si)
systemctl status steadipie.service
steadipiectl status
```

- The PKGBUILD uses `pkgname=steadipie`, `pkgver` from the CMake project
  version, `pkgrel=1`, `arch=('x86_64' 'aarch64')`, GitHub URL, license from
  `MW_PACKAGE_LICENSE` (default `GPL-3.0-or-later`),
  `depends=('curl' 'openssl' 'libsodium' 'libmaxminddb' 'libx11' 'nftables'
  'systemd' 'ca-certificates' 'logrotate' 'gawk' 'coreutils'
  'hicolor-icon-theme')`, `makedepends=('cmake' 'git')`,
  `install=steadipie.install`, `options=('!debug')` (one package, no debug
  split), `optdepends=('polkit: start the background service from the app
  (pkexec)')`, `sha256sums` with the supplied source hash plus the pinned CUI
  archive hash, and `backup` listing the same four config files without a
  leading slash (so pacman preserves edits and writes `.pacnew`). `build()`
  configures CMake with `-DCMAKE_BUILD_TYPE=Release
  -DCMAKE_INSTALL_PREFIX=/usr` and `FETCHCONTENT_SOURCE_DIR_CUI` pointing at
  the extracted, checksum-verified CUI source, then builds; `package()` runs
  `DESTDIR="$pkgdir" cmake --install build --prefix /usr --component Runtime`
  so CUI's build-only install rules stay out of the package.
- 0.4.7 package generation runs in the GitHub Actions `Linux Packages`
  workflow on current Arch Linux; previously verified at 0.3.3 on Arch x86_64
  (`makepkg` 7.1.0): it produced `steadipie-0.3.3-1-x86_64.pkg.tar.zst`;
  `pacman -Qip`, `.PKGINFO`
  and the archive listing matched the dependencies, backup files, install
  script and Runtime files above.
- `steadipie.install` provides `post_install` (safe users.conf setup,
  daemon-reload, enable/start), `post_upgrade` (safe setup, reload +
  try-restart active only), `pre_remove` (stop, disarm, dns-restore,
  tz-restore, disable) and `post_remove` (daemon-reload only; `/var/lib`,
  `/etc` and logs kept).
- Actual RPM and Arch package installs/removals/upgrades still need a
  disposable Fedora/RHEL and Arch VM run; they were not installed here.

## Clean-VM acceptance checklist

Record the exact command output and any deviation.

1. `sudo apt install ./steadipie_*.deb` pulls dependencies with no errors.
   - `systemctl is-active steadipie.service` is `active` (postinst enabled and
     started it).
   - `steadipiectl status` shows no kill-switch state (disarmed).
   - `cat /etc/steadipie/users.conf` contains your numeric uid, the file is
     root-owned and not group/world-writable; `/var/lib/steadipie` exists
     root-only (0700); `/run/steadipie` is 0755.
   - `/usr/share/applications/steadipie.desktop`,
     `/usr/share/icons/hicolor/scalable/apps/steadipie.svg` and
     `/usr/bin/steadipie` are installed; the menu entry launches the app.
2. Launch **SteadiPie** from the menu as a normal user. It connects with no
   flags and shows the first-run screen.
3. Use **Open Settings -> Network**, set one or more HTTPS IP-check endpoints
   (or the suggested list), and Save. Confirm the public IP appears on the
   Dashboard; first-run screen disappears. Run `steadipiectl doctor` and open
   the Health panel: checks are green (or explained).
4. Set Settings -> Kill switch expected IP and pins, then test Arm/Pause/
   Resume/Panic/Disarm. With the tunnel up, drop/restore the tunnel or change
   the exit IP: the Dashboard follows every step, and `nft list ruleset`
   agrees with the UI status (truth check). Confirm `steadipiectl disarm`
   works locally even with the daemon stopped.
5. Settings -> DNS: enable the local forwarder/takeover, run the leak test;
   disable it and confirm `/etc/resolv.conf` and NetworkManager state are
   restored.
6. Create a profile and a rule, apply, restart the daemon from the UI-visible
   state, and confirm settings/profiles/rules/apps/history persisted.
7. Reboot with **Arm the kill switch at startup** off, then on:
   - off: service active, disarmed, no `inet steadipie` nft table;
   - on: service active, rules installed before network (check logs/timing
     and `nft list table inet steadipie`); disarm works from console.
8. `sudo kill -9 $(pidof steadipie-daemon)` (or `systemctl kill -s KILL`):
   UI shows unreachable then recovers when systemd restarts the service;
   firewall rules persisted through the crash. Also verify a hung daemon is
   restarted by the unit's `WatchdogSec=60` watchdog (the daemon sends
   `WATCHDOG=1` every 20 s; e.g. `SIGSTOP` the daemon and observe systemd
   restart; rules stay installed).
9. Remove: `sudo apt remove steadipie` stops via `prerm`, disarms, restores
   DNS/timezone; state under `/var/lib/steadipie` is kept. Upgrade leaves a
   running daemon/rules/DNS/timezone in place and restarts only an active unit
   after reload, preserving an administrator-disabled or stopped service.
   Purge: `sudo apt purge steadipie` removes state, logs, generated
   `users.conf` and operator `daemon.conf`. Reinstall and launch: first-run
   screen appears again.
10. Egress audit during the run: only configured endpoints (plus OS DNS as
    configured) are contacted; no telemetry/update traffic.

## Hardening directive compatibility

Each effective unit directive was checked statically against the daemon's
code paths and packaged tests (`packaging` asserts the lines and that unsafe
ones are absent). Runtime sandbox behaviour is confirmed in the VM checklist
(items 4, 7 and 9).

| Directive | Set? | Why safe / verification |
|---|---|---|
| `ProtectSystem=yes` | yes | `/usr` read-only; `/etc` stays writable for `resolv.conf`, its backup sibling and the NetworkManager drop-in. `ProtectSystem=full` also mounts `/etc` read-only on systemd and broke DNS takeover. |
| `ProtectSystem=strict` | skipped | Would make `/etc` read-only and break DNS takeover/restore and timezone-adjacent config writes. |
| `ProtectHome=yes` | yes | Daemon state lives in `/var/lib`, `/etc`, `/run`, `/var/log`; no user home access needed. |
| `PrivateTmp=yes` | yes | nft atomic temp ruleset uses the private `/tmp`; no shared temp paths are required. |
| `NoNewPrivileges=yes` | yes | Daemon sets `PR_SET_NO_NEW_PRIVS` itself; helpers do not rely on setuid gains. |
| `ProtectKernelTunables=yes` | yes | nft uses netlink, timedate/resolved/nm use D-Bus/execve; no `/proc/sys` writes by the daemon. |
| `ProtectKernelModules=yes` | yes | No module loading; kernel netlink/WireGuard queries still work. |
| `ProtectKernelLogs=yes` | yes | No `/dev/kmsg` writes; event log is the daemon's own file. |
| `ProtectClock=yes` | yes | Daemon never sets clock; timezone uses `timedatectl` -> systemd-timedated (outside this sandbox). |
| `RestrictRealtime=yes` | yes | No realtime scheduling calls. |
| `LockPersonality=yes` | yes | No personality changes. |
| `MemoryDenyWriteExecute=yes` | yes | No JIT/W+X mappings in C daemon/libs. |
| `SystemCallArchitectures=native` | yes | Package binaries are native amd64/arm64. |
| `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` | yes | Covers IPC socket, nft netlink, DNS/IP sockets, local DNS/listener, and `resolvectl`/`nmcli` sockets. |
| `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_CHOWN` | yes | Exact daemon ledger (docs/PRIVILEGES.md): nft/SO_MARK, low-port DNS, `resolv.conf` restore ownership. |
| `ProtectControlGroups=yes` | skipped | Daemon creates cgroup v2 directories and moves launcher PIDs into per-app groups. |
| `PrivateNetwork=yes` | skipped | Kill switch/NFT, netlink monitoring and DNS/TLS need network sockets. |
| `DynamicUser`/`User`/`Group` | skipped | Daemon owns root-run `/etc` resolver files and invokes root/Polkit helpers. |
| `RuntimeDirectoryMode=0755` | yes | Socket contract: traversable runtime dir, socket 0666 with SO_PEERCRED uid allow-list gate. |
| `StateDirectoryMode=0700` | yes | Root-only `/var/lib/<slug>` state/history/settings; daemon creates files 0600. |
| `ConfigurationDirectoryMode=0755` | yes | Root-owned `/etc/<slug>` container for `users.conf` and optional `daemon.conf`; package directory mode and postinst normalization both enforce 0755. |
| `ExecStartPre=-+/usr/bin/mkdir -p -m 0755 /sys/fs/cgroup/<slug>-run` | yes | Creates the root-owned shared cgroup subtree before the reduced capability set; `/sys/fs/cgroup` is 0555 and per-app grouping stays off without it (non-fatal). |
| `WatchdogSec=60` | yes | Daemon sends `READY=1` and periodic `WATCHDOG=1` on `NOTIFY_SOCKET`; systemd restarts on timeout (`Restart=on-failure`), rules persist. |
