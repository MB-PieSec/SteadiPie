# Install and acceptance test checklist (D7/D10)

Prepared by D7 for the owner's clean-VM run (D10). Use a disposable VM or
snapshot; these steps install and start the service, which changes firewall,
DNS/timezone and systemd state.

## Package build and metadata check

```bash
cmake -S . -B build-pkg -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_BUILD_TYPE=Release
cmake --build build-pkg -j
ctest --test-dir build-pkg -R '^(packaging|packaging_scripts|screenshots)$' --output-on-failure
(cd build-pkg && cpack -G DEB)
dpkg-deb -I build-pkg/steadipie_*.deb
dpkg-deb -c build-pkg/steadipie_*.deb | sed -n '1,120p'
```

Check that `Depends:` includes the linked libraries plus `nftables` and
`systemd`, `Recommends:` includes `ca-certificates`/`logrotate`, control
archive scripts `postinst`/`prerm`/`postrm` are executable, and `conffiles`
lists `/etc/steadipie/users.conf.example`, `/etc/logrotate.d/steadipie`, and
the Chrome/Chromium native manifests. The `packaging` test also checks release
package hygiene (E5): installed binaries are stripped, only the six production
ELF binaries are packaged, and Release binaries contain no demo/debug hooks,
developer paths, or secret patterns. The `screenshots` check verifies the
committed UI screenshot manifest; the maintainer-script and settings/config
tests run in the ordinary test suite (`ctest --test-dir build-pkg
--output-on-failure`).

## Maintainer scripts in a staging root

Verified offline by `tests/test_maintainer_scripts.py` (CTest
`packaging_scripts`), which runs the generated scripts with `DPKG_ROOT` and a
fake `systemctl`/control binary: fresh enable+start, reload-before-restart,
idempotent second configure, SUDO_USER/PKEXEC_UID allow-list insertion,
malformed/unsafe `users.conf` left untouched with printed manual commands,
postinst fresh enable/start versus upgrade reload/try-restart without
re-enabling or starting a stopped/disabled unit, prerm remove/purge/deconfigure
stop/disarm/dns-restore/tz-restore (upgrade leaves the running service and rules
untouched), and postrm state kept on remove and deleted on purge (including
generated users.conf, daemon.conf and stale users.conf temp files).

The package-build and metadata commands above were run during F1 documentation
sync (and by the E5 packaging checks); the install/remove/purge commands below
still require the owner-run clean VM/snapshot (D10), because they modify the
host firewall, DNS/timezone and systemd state.

## Clean-VM acceptance checklist (D10)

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
   agrees with the UI status (D5 truth check). Confirm `steadipiectl disarm`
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

## Hardening directive compatibility (D7)

Each effective unit directive was checked statically against the daemon's
code paths and packaged tests (`packaging` asserts the lines and that unsafe
ones are absent). Runtime sandbox behaviour is confirmed in the VM checklist
(items 4, 7 and 9).

| Directive | Set? | Why safe / verification |
|---|---|---|
| `ProtectSystem=yes` | yes | `/usr` read-only; `/etc` stays writable for `resolv.conf`, its backup sibling and the NetworkManager drop-in. `ProtectSystem=full` also mounts `/etc` read-only on systemd and broke DNS takeover (D10 finding, supersedes BUG-074/112). |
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
| `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_CHOWN` | yes | Exact daemon ledger (docs/PRIVILEGES.md): nft/SO_MARK, low-port DNS, cgroup/`resolv.conf` chown. |
| `ProtectControlGroups=yes` | skipped | Daemon creates/chowns cgroup v2 directories for per-app rules. |
| `PrivateNetwork=yes` | skipped | Kill switch/NFT, netlink monitoring and DNS/TLS need network sockets. |
| `DynamicUser`/`User`/`Group` | skipped | Daemon owns root-run `/etc` resolver files and invokes root/Polkit helpers. |
| `RuntimeDirectoryMode=0755` | yes | Socket contract: traversable runtime dir, socket 0666 with SO_PEERCRED uid allow-list gate. |
| `StateDirectoryMode=0700` | yes | Root-only `/var/lib/<slug>` state/history/settings; daemon creates files 0600. |
| `ConfigurationDirectoryMode=0755` | yes | Root-owned `/etc/<slug>` container for `users.conf` and optional `daemon.conf`; package directory mode and postinst normalization both enforce 0755. |
| `ExecStartPre=-+/usr/bin/mkdir -p -m 0755 /sys/fs/cgroup/<slug>-run` | yes | Creates the root-owned shared cgroup subtree before the reduced capability set; `/sys/fs/cgroup` is 0555 and per-app grouping stays off without it (non-fatal). |
| `WatchdogSec=60` | yes | Daemon sends `READY=1` and periodic `WATCHDOG=1` on `NOTIFY_SOCKET`; systemd restarts on timeout (`Restart=on-failure`), rules persist. |
