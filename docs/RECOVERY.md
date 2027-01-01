# Recovery guide

Everything the app changes can be undone locally, without the app running.
Binary names below use the product slug (`steadipie`, defined once in
`CMakeLists.txt`); systemd units, file paths and commands follow the slug.

Related: [firewall and kill switch](FIREWALL.md) · [DNS takeover](DNS.md) ·
[Windows build](WINDOWS.md) · [privilege model](PRIVILEGES.md).

## 1. No internet after the kill switch fired (Linux)

This is the fail-closed design working as intended: traffic stays blocked
until you act. In a root shell:

```
steadipiectl disarm
```

`disarm` removes only this product's nftables table (`inet steadipie`). It
writes a local runtime marker first so a live daemon disables its kill switch
instead of re-applying rules on the next state change; no IPC or daemon
connection is needed. If the CLI binary is unavailable, stop the daemon or
service first (so it cannot reapply the table), then the equivalent manual
step is:

```
nft delete table inet steadipie
```

(Delete **only** that table — never flush ruleset-wide; other tables are
not ours. A manual `nft delete` writes no local-disarm marker, so a live
daemon could reapply rules afterwards.)

### Still offline after `disarm`: check for a stale VPN table

If `curl` still fails after `disarm`, first confirm whether the product table
is actually gone and list every table (read-only, root):

```
nft list tables
```

`steadipiectl doctor` (run as root for the firewall read) also prints the
current nftables tables and warns when the product table is absent while other
tables remain. No `table inet steadipie` line means SteadiPie is not blocking.
Other output is allowed: `ip filter`/`ip6 filter` are commonly other firewall
tooling, and a VPN client can own its own table (for example Throne/sing-box
uses `inet sing-box` with redirects to a local proxy port). If the VPN engine
was killed directly instead of shutting it down through its own
Disconnect/Quit, its nft table can survive and redirect traffic to dead local
ports even after SteadiPie's table is gone.

Inspect the suspect table before deleting anything:

```
nft list table inet sing-box
```

Only after confirming it is a stale table belonging to a stopped VPN client,
remove that one table:

```
nft delete table inet sing-box
```

Never run `nft flush ruleset`, and never delete `ip filter` or `ip6 filter`
blindly. If you are unsure, stop the VPN client cleanly or restart the network
manager/machine; on a VM, revert the snapshot. When testing a VPN drop, use the
VPN client's own Disconnect/Quit (or bring its tunnel interface down), not
`kill`/`pkill` of its engine, so it can clean its own nftables state.

If the systemd unit keeps restarting the daemon and re-arming:

```
systemctl stop steadipie.service
steadipiectl disarm
systemctl disable steadipie.service   # until your config is fixed
```

A clean `systemctl stop` already disarms unless "block on stop" is enabled;
running `disarm` afterwards is always safe and also covers a crashed daemon.
If you started a standalone daemon (no systemd), stopping its PID first, then
running `disarm`, is the fastest way to guarantee nothing can re-arm until the
next start.

The packaged service starts disarmed unless "Arm the kill switch at startup"
is on, so a stale setting normally only matters when that setting is enabled.
The explicit CLI `--kill-switch` still refuses to start without `--expect-ip`;
check `settings.conf` or `/etc/steadipie/daemon.conf` (`MW_DAEMON_ARGS`) for a
stale expected IP, pinned endpoint or endpoint URL, fix it, then re-enable.
Full logs: `journalctl -u steadipie.service` and
`/var/log/steadipie/events.log`.

## 2. DNS stopped working after DNS takeover

```
steadipiectl dns-restore
```

This restores the saved `/etc/resolv.conf` from
`/etc/resolv.conf.steadipie-backup` and, for the default invocation, also any
leftover product NetworkManager drop-in backup and reload-pending marker
(root required; holds the product lock once across both recoveries and works
only when the daemon is stopped or at least not holding
`/run/steadipie/daemon.lock`). It refuses with `MW_ERR_BUSY` while a live
daemon holds the product lock, so stop the daemon first if needed. It creates
a missing `0755` runtime directory and lock file, migrates an owned legacy
`0750` runtime directory to `0755` and legacy/restrictive
`0640`/`0660`/`0400`/`0200` lock modes to `0600`, but fails closed with `MW_ERR_IO` if the runtime
directory or lock cannot be created, opened, validated or acquired; it never
falls back to an unlocked restore. Recovery keeps the runtime directory fd
open through lock acquisition, re-checks the locked path with `fstatat` after
`flock` against the locked inode (regular type, dev/ino, owner, single link, no
special bits, mode `0600`), and repeats full metadata checks after `fchmod`.
Without a backup it is a safe no-op that leaves the file untouched and prints
`unchanged (no takeover backup)`. With a backup it validates the regular
`0600` single-link backup owned by root or the effective uid (gid is ignored)
and its metadata/payload, restores the original, unlinks the backup, then
fsyncs the directory; if that directory fsync fails after the unlink it
recreates the backup from retained state and returns `MW_ERR_IO`, leaving the
backup for a retry. Resolver and backup symlinks are never followed; hardlinked
resolver targets are refused. Invalid or corrupt backup files are refused.
Temp names carry a 128-bit random suffix; stale product temp files from other
pids are swept when a temp write/replace starts and during standalone recovery
with a backup, while the current pid's temp names are skipped.
For a custom `--resolvconf PATH` run, pass that path:
`steadipiectl dns-restore /path/to/resolv.conf`. (`dns-restore --help|-h`
prints usage and exits 0.)

The same command is the recovery path for a retained backup after a failed
shutdown restore. A daemon startup also recovers a crash-left `resolv.conf`
backup and any saved systemd-resolved per-link DNS before opening DoT hostnames
or starting a new takeover. `resolv.conf` is never restored through a symlink
or a swapped path. If the daemon reports `restore_pending`/`partial`/
`rollback_failed`, do not simply restart it first: with persisted
`dns_takeover=1`, restarting re-applies takeover immediately. First run
`steadipiectl dns-restore` while the daemon is stopped/not holding the lock,
then disable takeover in the UI or retry `set-dns` to clear the requested
takeover and restore the remaining backends, and only then restart if still
needed. NetworkManager drop-ins and systemd-resolved per-link DNS are restored
separately by the daemon; default `steadipiectl dns-restore` also restores a
saved resolved state file. Per-link DNS lists saved before takeover live in
`/run/steadipie/resolved-dns` (`0600`) and are restored on the next daemon
start, clean `set-dns` disable, or `steadipiectl dns-restore` when the lock is
free (for example after a crash or failed shutdown revert). The packaged unit
preserves `/run/steadipie` across restarts and stops
(`RuntimeDirectoryPreserve=yes`) so recovery state survives until a successful
restore or reboot; package removal's pre-remove hook consumes a remaining
state file. With no daemon running, `systemctl restart systemd-resolved`
clears transient per-link settings. A
durable NetworkManager reload-pending marker is retried on the next
apply/restore, and the event log shows the exact component error. If
`dns-restore` fails with `MW_ERR_IO` before touching the file, check
the `/run/steadipie` directory and `daemon.lock` ownership/mode/permissions
(run as root); the recovery refuses to modify resolver state without the
product lock.

As a temporary last resort you can point `/etc/resolv.conf` at a resolver of
your choice by hand — it is a plain text file whose first `nameserver` line
wins — but prefer `dns-restore` so the daemon's saved state stays consistent.

## 3. Wrong timezone reported

The app only changes the reported zone, never the clock or NTP. Restore
the original zone from the window's Timezone screen (“Restore original”),
or with the local recovery command (also run by package `prerm`):

```
steadipiectl tz-restore [--config PATH]
```

It reads the saved `tz_original` from `/var/lib/steadipie/settings.conf` and
restores it with `timedatectl`; with no saved applied zone it is a safe no-op.
The original zone is shown in the UI; `timedatectl` does not keep a history,
so as a last resort copy it from the window first:

```
timedatectl set-timezone <original-zone-from-the-UI>
```

## 4. Browser extension cannot reach the daemon

1. Is the daemon running (`steadipiectl status`, needs the user socket)?
   If connections fail with permission errors, check daemon authorization:
   your uid must be listed in `/etc/steadipie/users.conf` (root-owned, not
   group/world-writable; see the shipped `.example`). The daemon socket is
   reachable by any local user and the daemon checks the uid on every
   connection before parsing; no socket group membership is needed.
2. Does the native host exist where the manifest points? Compare the
   installed manifests — its `path` must be the installed
   `steadipie-native-host`:
   - Firefox: `/usr/lib/mozilla/native-messaging-hosts/steadipie_native_host.json`
   - Google Chrome: `/etc/opt/chrome/native-messaging-hosts/steadipie_native_host.json`
   - Chromium: `/etc/chromium/native-messaging-hosts/steadipie_native_host.json`

   For Chrome/Chromium the `allowed_origins` entry must match the extension
   id the browser shows on `chrome://extensions`; the unpacked Chromium
   manifest carries a fixed `key`, so a copy loaded from
   `/usr/share/steadipie/extension/chromium` gets that ID. Loading a copy
   without the key gives a different ID and the bridge is refused. Brave
   does not read the Chrome/Chromium system directories: copy the Chromium
   manifest to
   `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/steadipie_native_host.json`
   and confirm the same origin/extension ID.
3. Load the extension unpacked from
   `/usr/share/steadipie/extension/{firefox,chromium}` (or
   `extension/{firefox,chromium}` in a build tree) and reload the page.
4. A user-level manifest overrides the system one — check for a stale copy
   under `~/.mozilla/native-messaging-hosts/`,
   `~/.config/google-chrome/NativeMessagingHosts/`,
   `~/.config/chromium/NativeMessagingHosts/` or
   `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/`.

## 5. Windows

From an **elevated** prompt:

```
steadipie-win-svc.exe stop                           # stop the service first
steadipie-win-fw.exe disarm                          # remove WFP rules
steadipie-win-svc.exe dns-restore [DATA_DIR]          # restore DNS from journal
steadipie-win-svc.exe uninstall                      # remove the service
```

`disarm` removes all product WFP filters (persistent fail-closed base,
runtime policy permits and layered app rules) and first writes a private
local-disarm marker under the product ProgramData directory. The installed
`uninstall.ps1` (and the elevated Start Menu / Apps & features uninstall
entry) runs the same sequence (preflight, stop service, `disarm`, then
`svc uninstall`) and aborts before deleting binaries if `disarm` fails; see
`docs/WINDOWS_INSTALL.md` and the 0.4.8 dev-preview artifact note there. A running
service daemon observes that marker on its next loop pass or IPC request,
clears any concurrently applied table, disables the kill switch and removes
the marker; if clearing fails the marker stays for a later retry. Startup
discards a stale marker and applies normal arming policy. If the machine is
offline, `disarm` is the recovery path — it needs no service running, though
stopping the service first remains a safe option.

If DNS stopped working after a DNS takeover or a crash, stop the service and
run `steadipie-win-svc.exe dns-restore`. It restores every interface recorded
in `%ProgramData%\<slug>\dns-takeover.state` to its captured static DNS
setting (an empty original returns the interface to DHCP), clears the DNS cache
and removes the journal. The service startup runs the same recovery
automatically before accepting work, and clean stop restores DNS first; if
restore partially fails the journal stays in place for a retry. A corrupt
journal is refused without changing DNS; restore/remove it only after checking
the interfaces manually. Uninstall also attempts this restore before deleting
the private data directories. The service daemon keeps its persisted
protection settings in `%ProgramData%\<slug>\settings.conf` and its optional
per-user SID allowlist in `users.conf` in the same private directory.

## 6. Wipe everything (Linux install)

```
systemctl disable --now steadipie.service
steadipiectl disarm
steadipiectl dns-restore
rm -rf /var/lib/steadipie /var/log/steadipie /etc/steadipie /run/steadipie
```

Then remove the package (`sudo apt remove steadipie` / `dpkg -r steadipie`,
or the RPM/Arch package manager's remove command); the pre-remove hook
(Debian `prerm`, RPM `%preun`, Arch `pre_remove`) stops the service, disarms,
restores DNS and timezone, and keeps state on remove. Use
`sudo apt purge steadipie` (`dpkg --purge steadipie`) on Debian to delete
`/var/lib/steadipie`, `/var/log/steadipie`, generated `users.conf` and the
optional `daemon.conf` as well; RPM and Arch removal has no automatic purge
step. If DNS, firewall, or timezone cleanup failed during `prerm`, a
`/run/steadipie/cleanup-pending` marker makes purge preserve `/run/steadipie`
and `/var/lib/steadipie` (and warns) so recovery state is not destroyed;
reinstall the package or finish recovery before removing those directories
manually. The encrypted site history lives under the state directory above;
deleting it is irreversible — use the UI's export first if you need it.
