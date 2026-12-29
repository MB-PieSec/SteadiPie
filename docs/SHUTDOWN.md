# Shutdown and crash semantics

The defaults below are intentional. The daemon implements the runtime rows;
the package maintainer scripts and persisted "Arm at startup" setting are
included in the package.

| Event | Kill switch rules | DNS and timezone |
|---|---|---|
| Daemon crash (`kill -9`) | **stay** (fail closed) | left as is; restored on the next start or by recovery |
| `systemctl restart` (also `try-restart` / `reload-or-restart`) | **stay** (no gap) | restored on the stop half, then re-applied on the next start |
| `systemctl stop` (clean SIGTERM/SIGINT) | **disarmed** by default; stays if "block on stop" is enabled | restored |
| Dashboard **Stop service** (`service-stop` IPC) | same clean stop as `systemctl stop` | restored |
| Boot | rules installed before `READY=1` when `ks_arm_at_startup=1` (or explicit `--kill-switch`); otherwise disarmed with no product table | nothing restored unless a previous run left DNS/timezone state; then the normal startup recovery applies |
| Package removal | disarmed by the pre-remove hook (Debian `prerm`, RPM `%preun`, Arch `pre_remove`) | restored by the same pre-remove hook |
| Package purge (Debian only) | disarmed by `prerm`; `postrm purge` deletes state | restored by `prerm` |

## Runtime behavior

- **Dashboard Stop service:** `service-stop` is handled in the main loop. The
  ok reply is queued and flushed first (or the 500 ms reply deadline expires);
  then the loop sets `stop_requested` and runs the same cleanup below as
  SIGTERM. `Restart=on-failure` does not restart a clean exit.
- **Clean stop:** after the main loop exits, the daemon restores DNS takeover
  and the original timezone if revert-on-exit is on, then removes the product
  firewall table through the active backend unless `block_on_stop` is set.
  A failed clear is logged and leaves protection in place (fail closed).
- **Systemd restart:** systemd implements `restart` as stop followed by start.
  Both halves send SIGTERM, so the daemon detects the active job type during
  shutdown (`$INVOCATION_ID` plus `systemctl --no-pager --no-legend list-jobs`
  showing a `restart` job for `<slug>.service`). It then keeps the installed
  rules during the stop half, so the new daemon starts with filtering already
  in place. If the `systemctl list-jobs` query fails, is non-zero or does not
  show a clear `stop`/`restart` row for the unit while `$INVOCATION_ID` is
  set, the daemon logs a warning and keeps the rules fail-closed. Without
  systemd (`$INVOCATION_ID` absent), a signal stop is a clean stop and disarms
  by default.
- **Crash (`kill -9`):** no handler runs, so firewall rules, `resolv.conf`
  takeover and timezone state stay as they were. The next daemon start
  recovers leftovers: stale timezone restore is retried before capturing the
  original, DNS takeover is recovered/re-applied, a stale local-disarm marker
  is discarded, and the kill switch starts
  fail-closed (blocking rules are installed before `READY=1`). If a product
  firewall table survives a crash/restart while `ks_arm_at_startup=0` (an
  interactively armed daemon), the daemon adopts/re-arms it before `READY=1`
  instead of reporting disarmed while traffic is still filtered; if it cannot
  verify surviving rules as root it refuses to start rather than claim
  disarmed.
- **Watchdog:** the daemon sends `READY=1` and `WATCHDOG=1` on
  `NOTIFY_SOCKET`. A keepalive thread sends `WATCHDOG=1` only while the main
  loop/network-progress heartbeat is fresh, so slow bounded endpoint checks
  do not kill a healthy daemon but a genuine hang still stops keepalives and
  systemd restarts it after `WatchdogSec=60`; installed rules persist.
- **Boot:** the packaged unit does not pass `--kill-switch`
  (`packaging/systemd/service.in`). A fresh service start with no config opens
  the firewall backend and starts **disarmed**. `ks_arm_at_startup`
  ("Arm the kill switch at startup", default off) arms the kill switch at
  boot and installs blocking rules before `READY=1`; an explicit CLI
  `--kill-switch` still overrides it, and an existing corrupt/unreadable
  config starts fail-closed in INIT rather than silently dropping protection.
- **Package scripts:** The packager's pre-remove hook (Debian
  `prerm remove`/`purge`/`deconfigure`, RPM `%preun` on final removal,
  Arch `pre_remove`) stops the service, runs `<slug>ctl disarm`, `dns-restore`
  and `tz-restore` (idempotent and best-effort); upgrades leave the running
  service, firewall rules, DNS takeover and timezone untouched. Debian's
  `postrm` deletes `/var/lib/<slug>`, `/var/log/<slug>`, `/run/<slug>`,
  generated `users.conf`, operator `daemon.conf` and stale users.conf temp
  files only on purge; if `prerm` failed to restore DNS/firewall/timezone it
  leaves a `/run/<slug>/cleanup-pending` marker and purge preserves the
  recovery state in `/run/<slug>` and `/var/lib/<slug>`. RPM `%postun` and
  Arch `post_remove` only reload systemd and never delete user data, config or
  logs (there is no automatic purge step). The post-install hook (Debian
  `postinst`, RPM `%post`, Arch `post_install`) adds the installing user
  (`SUDO_USER`/`PKEXEC_UID`) to `/etc/<slug>/users.conf` safely and
  normalizes `/etc/<slug>` to 0755. A fresh install reloads systemd, enables
  and starts the service (disarmed by default); an upgrade/reconfigure reloads
  and runs `try-restart` only (RPM `%post`/Arch `post_upgrade`), so a stopped
  or disabled service stays that way. Debian records a removal marker so
  reinstalling after remove (without purge) enables and starts the service
  again as a fresh install.

## Settings

- Config keys: `ks_block_on_stop` (`0` default, `1` keeps rules on a clean
  stop) and `ks_arm_at_startup` (`0` default, `1` arms at service start).
- CLI: `--block-on-stop` (only with `--kill-switch`); `--kill-switch` is the
  explicit startup-arm override and CLI gate for value flags.
- IPC: `set-kill-switch` accepts optional `block_on_stop` and
  `arm_at_startup` (`0`/`1`); `kill-switch-settings` reports both.
- UI: Settings -> Kill switch -> "Block traffic after a clean stop" and
  "Arm the kill switch at startup".

## Tests

- `tests/test_shutdown_semantics.c` (CTest `shutdown_semantics`): mock
  firewall/timezone daemon tests for boot with/without `--kill-switch`, clean
  stop disarm + timezone restore, systemd restart-job rules kept, CLI and
  IPC-persisted `block_on_stop`, and `kill -9` persistence plus re-arm.
- `tests/test_daemon_install_defaults.c` (CTest `daemon_install_defaults`):
  fresh no-config service start disarmed, READY/WATCHDOG keepalive, persisted
  `arm_at_startup` fail-closed arming, corrupt/zero-byte config fail-closed
  startup, and adopting surviving firewall rules before READY after a crash.
- `tests/test_daemon_watchdog.c` (CTest `daemon_watchdog`): a stalled endpoint
  runs in the exec'd IP-check worker while status IPC is answered promptly and
  the keepalive thread still sends `WATCHDOG=1`.
- `tests/test_packaging.py` / `tests/test_maintainer_scripts.py`: generated
  unit hardening/watchdog checks, staged runs of the Debian maintainer scripts
  plus RPM and Arch hooks with fake `systemctl`/control binaries, idempotent
  install/upgrade/remove/purge, repair/recreate guidance for bad
  `users.conf`, pre-remove disable on final removal only, upgrade leaving the
  service running, post-install upgrade preserving disabled/stopped state and
  normalizing `/etc/<slug>` mode, post-install abort-path service restore, and
  packaged script/conffiles/metadata checks.
- `tests/lab/killswitch_matrix.sh` group 5: real nftables namespace lab
  `kill -9` persistence and restart reconciliation.
- `tests/orv/C4-systemd-stop-restart.sh`: owner-run real systemd VM/container
  verification of the firewall rules for restart vs stop vs block-on-stop
  (manual because it installs a unit and uses host `systemctl`); its
  `resolv.conf`/`timedatectl` captures are diagnostic. DNS/timezone restore is
  covered by `tests/test_shutdown_semantics.c`, `tests/test_daemon_dns_runtime.c`
  and `tests/lab/egress_audit.sh`.
