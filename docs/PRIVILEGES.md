# Privilege model

The daemon is the only privileged process. This file records the capability
ledger, what is dropped, and what would need a separate helper if the daemon
were moved off UID 0.

## What the daemon keeps

The daemon also keeps the site-history auto-unlock passphrase in
`/var/lib/<slug>/history.bin.key` (mode 0600, root-owned; private ACL on
Windows). It is readable only by the privileged daemon and its UID-0
children; copying both the history file and this key file allows decryption.

The service still runs as UID 0 because it writes root-owned `/etc/resolv.conf`
and the NetworkManager drop-in, owns `/run/<slug>`, `/var/lib/<slug>` and
`/var/log/<slug>`, prepares cgroups under the root cgroup tree, and invokes
`timedatectl`, `resolvectl` and `nmcli` through root/Polkit authorization.
At startup the daemon calls `mw_priv_drop()` before any system side effect:

- `PR_SET_NO_NEW_PRIVS` is set (the systemd unit also sets
  `NoNewPrivileges=yes`).
- Every capability outside the allow-list is removed from permitted,
  effective and inheritable, and from the bounding set when the process has
  `CAP_SETPCAP` (a manual root launch; the packaged unit's bounding set is
  already restricted).
- `CAP_NET_ADMIN` stays permitted/effective/inheritable/ambient: it is needed
  by `nft` children, `SO_MARK` sockets for IP checks/DNS, and the WireGuard
  peer lookup.
- `CAP_NET_BIND_SERVICE` stays **permitted only**; it is moved into the
  effective set only around the DNS listener bind when the configured port is
  below 1024, then cleared again. It is not inheritable/ambient. Runtime
  `set-dns` changes therefore still work. If the daemon was started without
  this capability (non-root), binding port 53 fails honestly.
- `CAP_CHOWN` stays permitted/effective: it is needed by `resolv.conf`
  restore when the original resolver file's owner/group differs from root
  (`src/net/resolvconf.c` `fchown`) and to reclaim legacy caller-owned
  per-profile cgroup leaves to root:root 0755 during `launch-prep`. New
  groups are created root-owned; the root daemon migrates the caller's PID
  itself and the launcher no longer chowns groups. Resolver file mode is set
  while root still owns the inode and ownership is changed afterward, so the
  daemon does not need `CAP_FOWNER`; a foreign-owned regular file that cannot
  be opened without `CAP_DAC_OVERRIDE` is replaced by temp+rename where the
  filesystem allows it.
- `CAP_SYS_TIME` is **not** kept: timezone changes go through
  `timedatectl` (root/Polkit) and the daemon never sets the clock.
- `CAP_DAC_OVERRIDE` is not kept. Root-owned `/etc`, `/run`, `/var` paths work
  through UID 0 owner permissions, but a manual daemon launch cannot read or
  traverse user-owned private paths (for example a `0600`/`0700` file under a
  user's home such as `--geo-db` there); place such files somewhere readable
  by root.
- The unit's `CapabilityBoundingSet` is `CAP_NET_ADMIN CAP_NET_BIND_SERVICE
  CAP_CHOWN`.
- Each short-lived `--internal-netjob` worker (IP/geo/reputation HTTPS fetches)
  keeps the daemon's UID (the daemon no longer has `CAP_SETUID`/`CAP_SETGID`)
  and drops every capability; a tiny helper child keeps only `CAP_NET_ADMIN` in
  permitted/effective so the worker's sockets can carry `SO_MARK` for the kill
  switch. The worker has no `CAP_CHOWN`, `CAP_NET_BIND_SERVICE`,
  inheritable/ambient caps or capability-based file overrides. It remains UID 0
  under the packaged service, so remote-answer parsing still relies on memory
  safety and the helper boundary rather than a separate UID.

Bounding-set removal is best-effort when `CAP_SETPCAP` is unavailable (for
example a future unit bounding set that grants an extra cap but drops
`CAP_SETPCAP`): the daemon still intersects permitted/effective/inheritable
and sets `no_new_privs`; with `CAP_SETPCAP` (manual root launch) every other
capability is also removed from the bounding set.

UID 0 itself still has owner-DAC access to root-owned state/config files and
can run the root helpers above; capability reduction narrows what the daemon
and its children can do but is not a substitute for an unprivileged-user
service architecture.

## Helpers needed for a non-root daemon (proposed, not built)

The following cannot be made safe with the narrow daemon capability set and
would each need a small privileged helper or system D-Bus/Polkit policy. They
are listed here for owner decision; no helper is added:

- **DNS takeover files and resolver commands:** writing/restoring
  `/etc/resolv.conf` plus its backup and the NetworkManager drop-in, and
  running `resolvectl`/`nmcli`, need root-owned `/etc` writes and D-Bus/Polkit
  authorization (`CAP_DAC_OVERRIDE`/`CAP_FOWNER`/`CAP_CHOWN` would be broad).
- **Timezone:** `timedatectl set-timezone` checks UID/Polkit, not just
  `CAP_SYS_TIME`.
- **Cgroups / launcher prep:** the packaged unit's `ExecStartPre=+mkdir`
  creates `/sys/fs/cgroup/<slug>-run` before capabilities are reduced, so the
  daemon's root UID can create profile groups beneath it and write the
  launcher PID into `cgroup.procs` during `launch-prep`. Cgroup v2 containment
  blocks unprivileged self-migration from the user slice into that root-owned
  subtree; a future non-root daemon would need a delegated cgroup subtree
  under the user slice (`Delegate=yes`) or a small privileged helper.
- **Reconnect command:** the owner-configured reconnect argv currently runs
  as UID 0 from the daemon (with the reduced capability set and
  `no_new_privs`). When the daemon runs as root, IPC `set-reconnect` and
  `reconnect-run` now accept only a root peer (`uid 0`); an allowlisted
  desktop user in `/etc/steadipie/users.conf` cannot configure or trigger it.
  Root configuration remains possible through a root-owned config file or a
  root client (add `reconnect_authorized = 1` when editing the file by hand).
  Persisted reconnect commands without that root-set marker are ignored on
  load, so a pre-fix allowlisted-user command does not survive an upgrade as
  root code execution. Moving auto-reconnect itself to an unprivileged helper
  with an explicit privilege boundary still needs owner approval.

## Verification

- `tests/test_priv.c` (CTest `priv`): in a root-mapped user namespace checks
  `NoNewPrivs=1`, exact permitted/effective/inheritable/ambient/bounding sets
  with and without `CAP_NET_BIND_SERVICE`, dynamic bind-cap toggling, and
  that an exec child gains no capability outside the reduced bounding set.
- Existing daemon tests (`daemon_dns_runtime`, `daemon_dns_partial`,
  `daemon_controls`, `daemon_killswitch`, `daemon_durability`,
  `shutdown_semantics`, `daemon_sites`, `launcher`, `leakcheck`, etc.) run
  with the daemon calling `mw_priv_drop()`; DNS port-53 tests cover the
  temporary bind-cap path.
- `tests/test_packaging.py` verifies `NoNewPrivileges=yes` and the unit's
  capability bounding set.
- Real root-only paths (real `nft`, `/etc/resolv.conf` takeover, real
  `timedatectl`, root cgroup `launch-prep`) still need the owner-run ORV/lab
  scripts (`tests/orv/C4-*.sh`, `tests/orv/C4-launcher-cgroup.sh`) on a
  disposable VM; they were not run on this host.
