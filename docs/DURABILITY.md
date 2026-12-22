# Durability (C10)

What survives a crash, full disk, read-only state directory, corrupt/truncated
files, a newer-format file, and a wall-clock or timezone change mid-run.

## Writers

Settings, profiles, rules, apps and (encrypted) history all use
`mw_atomic_save()`:

1. validate and open the target's parent directory once (`O_NOFOLLOW`),
2. create a unique `0600` temp file there (`O_EXCL|O_NOFOLLOW|O_CLOEXEC`),
3. write all bytes, `fsync` the file, close it,
4. `renameat` it over the target,
5. `fsync` the parent directory.

A process killed before the rename leaves the old complete target and possibly
one `.tmp.<nonce>` file (never opened or trusted as state, and not swept
automatically). A process killed after the rename leaves the complete new
target. A directory-fsync failure after rename reports `MW_ERR_DURABILITY`
(committed with a warning). Any failure before rename removes the writer's own
temp file and leaves the old target untouched.

The append-only event log is not atomically replaced; a failed/short append
truncates the log back to its pre-append end, and readers ignore an
unterminated newest line.

## Tested cases

- **Kill during write** (`tests/test_durability.c`): for config/settings,
  profiles, rules, apps and history, a child process is killed mid-write,
  after the file fsync (before rename), and after rename. Pre-rename kills keep
  the exact old file; post-rename kills expose the complete new file (history
  still unlocks with the expected record count).
- **Disk full** (`ENOSPC`): wrapped `write`/`fsync` returns `ENOSPC` after a
  partial temp write; every writer returns an error, the old target is byte
  identical, and no temp remains. `tests/test_daemon_durability.c` repeats
  settings/profiles/rules/apps/history-create IPC saves under an `LD_PRELOAD`
  ENOSPC shim: all are rejected, old files stay intact, history is not
  created, and the daemon/kill switch stays up.
- **Read-only directory**: every writer fails with `MW_ERR_IO` and keeps the
  old file; the daemon still starts and protects when its state directory is
  `0500` and rejects IPC saves with old files unchanged.
- **Corrupt/truncated files**: a daemon started with corrupt/truncated
  settings, profiles, rules, apps and a corrupt/newer-history magic still
  starts with the kill-switch blocking rules installed (mock firewall state),
  logs the load errors, stays responsive, and refuses to unlock the damaged
  history. With corrupt/empty `settings.conf` and no `--expect-ip`, it starts
  fail-closed in INIT with an empty expected IP and warns in the log until an
  expected IP is supplied (BUG-152 fix). Saving settings in that state writes
  an empty `ks_expected`; a restart still comes up fail-closed rather than
  exiting, and Resume is refused while expected is empty.
- **Newer-format files**: profiles/rules/apps require exactly their known
  field counts (an extra future field rejects the whole file); history magic
  `MWHIST02` is rejected like any unknown magic; config ignores unknown future
  keys on read (they are dropped on the next save, so downgrades do not keep
  them); the resolv.conf backup engine rejects a newer `MWRB2` magic.
  Text formats have no version header and accept a final line without a
  newline; truncation cleanly on a valid line boundary is not detectable,
  while mid-line corruption is rejected.
- **Clock/timezone mid-run** (`tests/test_daemon_durability.c`): pause expiry
  uses `CLOCK_MONOTONIC`, so a preloaded `time()`/`CLOCK_REALTIME` jump of +1 h
  then -2 h neither expires a 2 s pause early nor prevents its normal expiry.
  An external change of the mock timezone mid-run shows `tz_truth=mismatch`
  while the daemon/kill switch stays up, and `tz-restore` restores the original
  zone.
- Existing coverage complements this: `tests/test_atomic.c` (fsync/open/rename
  faults, world-writable and symlinked parents, parallel saves),
  `tests/test_history.c` (tamper/truncation/wrong magic),
  `tests/test_eventlog.c` (partial append rollback via `RLIMIT_FSIZE`),
  `tests/test_daemon_sites.c` (read-only history saves) and the DNS takeover
  backup tests.

## Known limits

- An **existing** corrupt/unreadable/empty `settings.conf` with no
  `--expect-ip` now starts fail-closed in INIT with blocking rules and an empty
  expected IP (BUG-152). A **missing** settings file and no `--expect-ip`
  starts disarmed in the packaged service (TD4); the explicit CLI
  `--kill-switch` without `--expect-ip` still exits with
  `--kill-switch needs --expect-ip`. An existing corrupt config also starts
  fail-closed without `--kill-switch` (D7).
- Stale `.tmp.<nonce>` files left by `SIGKILL` are ignored but not swept.
  Atomic temp names are random without a PID, so automatic sweeping would risk
  deleting a concurrent writer's temp file.
- Event-log durability is per-append rollback, not `fsync`; a power loss can
  lose recent log lines (the log is not part of the kill-switch state).
- UI export helpers write temp + fsync + rename but do not fsync the output
  directory; a power loss could lose the export directory entry. Process kill
  before rename leaves the destination untouched.
