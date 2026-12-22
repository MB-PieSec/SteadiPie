# Shutdown and crash semantics (D8 / decision TD3)

Owner decision TD3 accepts the defaults below. The daemon implements the
runtime rows; the package/maintainer rows and the persisted "Arm at startup"
setting belong to task D7 (`TestPhase.md` §7 D7).

| Event | Kill switch rules | DNS and timezone |
|---|---|---|
| Daemon crash (`kill -9`) | **stay** (fail closed) | left as is; restored on the next start or by recovery |
| `systemctl restart` (also `try-restart` / `reload-or-restart`) | **stay** (no gap) | restored on the stop half, then re-applied on the next start |
| `systemctl stop` (clean SIGTERM/SIGINT) | **disarmed** by default; stays if "block on stop" is enabled | restored |
| Boot | rules installed before `READY=1` when started with `--kill-switch`; otherwise no product table | nothing restored unless a previous run left DNS/timezone state; then the normal startup recovery applies |
| Package removal | disarmed by `prerm` (delivered by D7) | restored by `prerm` (delivered by D7) |
| Package purge | disarmed, state deleted (delivered by D7) | restored (delivered by D7) |

## Runtime behavior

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
  original, DNS takeover is recovered/re-applied, and the kill switch starts
  fail-closed (blocking rules are installed before `READY=1`).
- **Boot:** the packaged unit currently always passes `--kill-switch`
  (`packaging/systemd/service.in`). Starting the daemon with `--kill-switch`
  installs blocking rules before `notify_ready()`; without it no firewall
  backend is opened. The persisted "Arm at startup" setting (default off) and
  package `prerm`/`postrm` scripts are delivered by D7.

## Settings

- Config key: `ks_block_on_stop` (`0` default, `1` keeps rules on a clean stop).
- CLI: `--block-on-stop` (only with `--kill-switch`).
- IPC: `set-kill-switch` accepts optional `block_on_stop` (`0`/`1`);
  `kill-switch-settings` reports it.
- UI: Settings -> Kill switch -> "Block traffic after a clean stop".

## Tests

- `tests/test_shutdown_semantics.c` (CTest `shutdown_semantics`): mock
  firewall/timezone daemon tests for boot with/without `--kill-switch`, clean
  stop disarm + timezone restore, systemd restart-job rules kept, CLI and
  IPC-persisted `block_on_stop`, and `kill -9` persistence plus re-arm.
- `tests/lab/killswitch_matrix.sh` group 5: real nftables namespace lab
  `kill -9` persistence and restart reconciliation.
- `tests/orv/C4-systemd-stop-restart.sh`: owner-run real systemd VM/container
  verification of the firewall rules for restart vs stop vs block-on-stop
  (manual because it installs a unit and uses host `systemctl`); its
  `resolv.conf`/`timedatectl` captures are diagnostic. DNS/timezone restore is
  covered by `tests/test_shutdown_semantics.c`, `tests/test_daemon_dns_runtime.c`
  and `tests/lab/egress_audit.sh`.
