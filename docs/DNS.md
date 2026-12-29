# DNS

Status: the daemon has a local forwarder, points `/etc/resolv.conf` at it,
and points [systemd-resolved](https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.service.html)
through `resolvectl` and [NetworkManager](https://networkmanager.dev/docs/api/latest/)
through a drop-in. Leak rules and encrypted upstreams are present. The UI
settings card exposes the same settings. Nothing is pointed at the listener
unless you ask for it with `--dns-takeover` or the takeover switch.

## From the UI

Settings → DNS settings drives the same forwarder over
[IPC](IPC_PROTOCOL.md) (`dns-settings` / `set-dns`): enable it, pick plain /
[DoH](https://www.rfc-editor.org/rfc/rfc8484) /
[DoT](https://www.rfc-editor.org/rfc/rfc7858), enter the listen address and the
upstream, and optionally take the system over. Changes are applied immediately
and are persisted: the daemon rewrites its settings file, so the same
setup comes back after a restart. The card mirrors the flags below, so the rest
of this document applies to both. Starting with `--dns-*` seeds the same
fields; the UI can replace them while the daemon runs.

## What runs today

```
steadipie-daemon --dns-listen 127.0.0.1:53 --dns-upstream 203.0.113.9:53
```

- Plain DNS over **UDP and TCP**, one upstream, no cache, no recursion of its
  own. Queries are forwarded byte for byte, so EDNS, DNSSEC records, and every
  record type behave exactly as the upstream says. The listener binds UDP and
  TCP on the same address/port (port conflict returns `MW_ERR_INUSE`); TCP
  clients use two-byte length-prefixed framing with one query per connection.
  A truncated (TC-bit) plain-UDP upstream reply is retried over TCP to the same
  upstream; the full TCP answer replaces it, or a UDP client gets the original
  truncated reply (and can retry TCP against this listener) if fallback fails.
- Both arguments are **literal addresses** (`1.2.3.4:53`, `[2001:db8::1]:53`).
  Hostnames are rejected: the forwarder must not need DNS to find its upstream,
  or a kill switch block could never be resolved. Windows uses the same
  Winsock UDP/TCP implementation, with port conflicts reported as
  `MW_ERR_INUSE` and DoT trust from `SSL_CERT_FILE` or the Windows ROOT store
.
- Port **53 needs root** (the systemd unit already has
  `CAP_NET_BIND_SERVICE`, and the daemon keeps it permitted and enables it in
  the effective set only around a low-port bind). Use a high port for development. Binding to anything
  other than loopback makes an **open resolver** that strangers can use for
  reflection attacks; only do that on a machine you control.
- A query must be a standard query with at least one question. Responses (the
  QR bit), other opcodes, short packets and datagrams over 4096 bytes are
  dropped rather than forwarded, so the listener cannot be used as a reflector.
  DNS-over-TCP client requests and upstream TCP/DoH messages use the DNS
  65535-byte limit instead of the UDP datagram cap.
- The reply must come from the upstream address (`connect()` on the UDP socket)
  and carry the client's transaction ID. Anything else is discarded.
- The upstream socket carries the kill-switch mark (`MW_FW_MARK`), so forwarding
  keeps working while the firewall holds everything else. Clients talk to the
  listener over loopback, which is always allowed.
- **DNS leak rules:** when `--dns-takeover` is active, the kill-switch
  ruleset explicitly drops direct UDP/TCP port 53 and UDP/TCP port 853. This
  applies to both the blocked ruleset and the persistent `ARMED_OK` armed
  baseline (Fix-V2), including with no user cgroup rules and after a daemon
  crash/kill -9. DNS-takeover drops precede compiled user cgroup rules, so a
  `direct` cgroup accept cannot bypass them. The daemon's marked upstream
  sockets remain the only DNS/DoT path; loopback clients reach the local
  forwarder. This is a v1 rule, not an arbitrary-DoH hostname block.
  `steadipiectl fw dry-run --dns-takeover` prints the blocked ruleset.
- **Nothing is logged per query.** Browsing hostnames never reach the event
  log; only the startup line, upstream failures, the shutdown line, and one
  line per newly blocked site (see below) appear.

## Site memory and mismatch halting

When the encrypted history is unlocked and the current public IP is
known, every forwarded query is reduced to its registrable domain with the
bundled [Public Suffix List](https://publicsuffix.org/) and checked against the
remembered sites. A name remembered with a *different* IP is answered
**REFUSED** and never reaches the upstream: the requested halt. New sites are
remembered only through the authenticated browser `site-visit` IPC, so an
unprivileged local process cannot fill or poison site memory through the
unauthenticated DNS listener; resolver queries check existing records only.
The daemon keeps the newest blocked site (name, remembered identity, current
identity) so the UI can explain it, logs one line for it, and skips repeats of
the same name so a retrying browser does not reopen the dialog.

Not every name is a site:

- reverse and DNS-SD names (`.arpa`, `.local`) are left alone;
- the daemon's own endpoints (IP-check URLs, the geo URL, reputation URLs, the
  requested DoH URL and DoT host, and the active listener's DoH/DoT host during
  a failed-rollback fallback) are **exempt**. The daemon's own endpoint
  lookups use its separate minimal client (`src/net/dnsquery.c`, see below);
  keeping these names exempt also avoids blocking them if any local tool
  resolves them through this listener, which would break the very next IP
  check. The exempt list is refreshed after endpoint, geo, reputation and DNS
  changes and on runtime commit; the active listener host stays exempt when
  rollback leaves a different listener active.

Known limits: only the first question of a packet is checked; a name that is
itself a public suffix or longer than a history record is forwarded unchecked;
and `steadipie-run`-style per-app intent is not distinguished.

## Acting on a blocked site

The dialog the daemon's mismatch opens offers three actions, all refused unless
the name is the one the daemon most recently blocked:

- **Allow once** adds the name to an in-memory allow list in the resolver
  (16 names at most). The store keeps the old IP, so the name is not
  re-recorded. The next top-level visit is allowed, and the following visit
  consumes the allowance and is checked again, so a reload warns once more.
  Without the extension (resolver-only) the name stays allowed until the
  identity changes. The list is cleared on an IP change, a history
  lock/unlock/wipe, and a daemon restart. A reload may resolve before the
  next extension site visit consumes the allowance, so the resolver's hard
  halt resumes after that visit while the interstitial still intercepts the
  reload.
- **Remember** rewrites the record to the current IP (`mw_history_put` +
  save): the site is treated as belonging to the new identity from now on.
- **Block** appends a `site <host> -> block` rule to the user rule set, saves
  it, and re-applies the rules, so the resolver refuses the name outright and
  the rule is visible and editable on the Rules page. Like every site rule it
  lives in the plaintext rules file.

The Site history page lists the store's records (paged over IPC, `host<TAB>ip`
lines), with per-site **Forget**, **Wipe history** behind a confirmation, and
**Export** to a plaintext `host<TAB>ip` file (mode 0600, atomic rename) with a
visible warning that the export is not encrypted.

## DNS-over-HTTPS upstream

```
steadipie-daemon --dns-listen 127.0.0.1:53 \
    --dns-doh https://203.0.113.9:443/dns-query
```

- `--dns-doh` is mutually exclusive with `--dns-upstream`. It is not a fallback:
  if HTTPS fails or the resolver rejects the response, the query returns no DNS
  answer; plain UDP is never tried.
- The DoH URL must be HTTPS. libcurl verifies TLS certificates and hostnames,
  disables proxy environment variables and redirects, and uses a two-second
  connect / two-second total timeout for the HTTP exchange. When the URL host
  is a hostname, its marked DNS bootstrap has its own separate bounded (~2 s)
  query deadline, so that lookup can add up to ~2 s. `SSL_CERT_FILE`, when set,
  replaces the
  trust store only if it is an absolute regular non-symlink, non-empty file
  owned by root or the effective uid and not group/world writable; it is
  opened `O_NOFOLLOW` and passed as `/proc/self/fd/N` while the descriptor
  stays open, with `CURLOPT_CAPATH` set to NULL so libcurl's build-time
  `/etc/ssl/certs` CApath is not consulted. An empty or invalid
  `SSL_CERT_FILE`, or any `SSL_CERT_DIR` presence (even empty), fails closed;
  the override is validated at startup before the listener opens, just like
  DoT, so an invalid environment cannot take over DNS with a forwarder that
  only fails on queries. Peer/hostname verification stays on (see the DoT
  section for the shared policy).
- Requests use HTTP POST with `Content-Type: application/dns-message`. Responses
  must be HTTP 200 and a bounded DNS wire message; transaction ID, QR/opcode,
  minimum length and reply-size rules are checked by the shared forwarder
  validator before any reply is sent or a site visit is recorded.
- The upstream HTTPS socket carries `MW_FW_MARK`, like the marked plain-DNS
  socket, so it remains allowed while the kill-switch rules block direct DNS.
  Hostnames are supported: they are resolved through the daemon's marked DNS
  client, while libcurl keeps the hostname for SNI and certificate checks. If
  system DNS has been taken over by this local UDP/TCP forwarder, hostname bootstrap
  may fail; use an available system nameserver or avoid takeover during bootstrap.
  A literal IP only works when the resolver certificate is valid for that IP.

## DNS-over-TLS upstream

```
steadipie-daemon --dns-listen 127.0.0.1:53 \
    --dns-dot one.one.one.one:853
```

- `--dns-dot` is mutually exclusive with `--dns-upstream` and `--dns-doh`.
  There is no plaintext fallback: a failed TLS or DNS exchange returns no answer.
  Startup also fails closed when the DoT upstream/hostname cannot be opened,
  naming `DoT (TLS)`, the upstream and the error; it never starts with a
  plaintext upstream. A successfully configured DoT forwarder logs
  `dns forwarder on <listen> -> DoT (TLS)` at startup.
- The endpoint is `HOST:PORT` (IPv6 literals use `[ADDR]:PORT`). A hostname is
  resolved once at daemon startup through the OS-configured DNS servers, before
  optional DNS takeover; this bootstrap lookup is not encrypted by DoT. Its
  addresses are used until restart. TLS verifies the certificate against the
  configured hostname/IP. TLS 1.2+ and the system CA store are used.
- Each query uses a marked TCP socket, a two-byte DNS length prefix, and a
  bounded DNS message. All addresses, connect, TLS and read/write stages share
  one two-second total readiness deadline. The daemon logs only whether the
  upstream answered, never the queried name.
- DNS-over-TLS uses the same validated `SSL_CERT_FILE`/`SSL_CERT_DIR` policy
  and trust-store replacement described for DoH above: the system trust store
  normally, or the validated `O_NOFOLLOW` bundle loaded via `/proc/self/fd/N`
  when `SSL_CERT_FILE` is set; empty or invalid values, or any `SSL_CERT_DIR`
  presence (even empty), fail closed at startup. Peer and hostname
  verification remain enabled.

## Pointing the system at it

```
steadipie-daemon --dns-listen 127.0.0.1:53 --dns-upstream 203.0.113.9:53 \
    --dns-takeover
```

- **Opt in explicitly.** Without `--dns-takeover` the file is never touched.
- The listen address must be **one address on port 53**: `resolv.conf` has no
  port field, and a wildcard address has no meaning there. Anything else leaves
  the file alone; at startup the daemon logs `dns takeover incomplete` and then
  `dns startup takeover rolled back` (the forwarder stays up with takeover not
  fully applied).
- The file becomes a single `nameserver <listen address>` line with a comment
  saying it is a takeover. The original is saved next to it as
  `/etc/resolv.conf.<slug>-backup` (mode `0600`) **before** the change.
- On a clean stop the original is put back exactly: a symlink stays a symlink
  with the same target (`/run/systemd/resolve/stub-resolv.conf` on most
  systems), a regular file keeps its bytes and mode, and a file that did not
  exist is removed again.
- A file that was a symlink is replaced by a new regular file, never written
  through: the target belongs to systemd-resolved. A regular file is rewritten
  in place (containers often bind-mount resolv.conf, which `rename()` cannot
  replace), but hardlinked regular targets are refused. Marker writing opens
  an existing target once with `O_NOFOLLOW` and classifies it on that same fd
  (no `fstatat`-to-`open` race): regular targets require `nlink == 1`, and
  symlink or missing targets use a temp file plus `renameat`. Capture also
  rejects hardlinked regular resolver targets.
- All resolver/backup/temp operations are descriptor-relative under the
  parent directory fd kept in the handle, using an `openat`/`O_NOFOLLOW`/
  `O_DIRECTORY` component walk. Resolver, backup, temp, and parent symlinks
  are never followed. Paths are accepted up to
  `MW_RC_PATH_MAX - strlen(slug) - 9` bytes (`494` for the current slug), and
  symlink target payloads are bounded at `511` bytes consistently. Backup
  loading validates a regular `0600` single-link file owned by root or the
  effective uid (gid is ignored), header magic/reserved bytes, kind, and
  payload bounds; over-long symlink targets are rejected rather than
  truncated. Temp names carry a 128-bit random suffix; stale files with the
  product temp prefix from other pids are swept when a temp write/replace
  starts and during standalone recovery with a backup, while current pid temp
  files are skipped. Error codes preserve
  the specific `NOTFOUND`/`INVALID`/`RANGE`/`NOMEM`/`IO` cause rather than
  collapsing. File/directory fsync, unlink, rename and file-close failures are
  returned explicitly. After restore or recovery the target is put back, the
  backup is unlinked, and the directory is fsynced; if that directory fsync
  fails after the unlink, the backup is recreated from retained state and
  `MW_ERR_IO` is returned so the backup remains and retry is possible. A
  failed marker write puts the captured original back before removing the
  backup; if that rollback fails the backup stays.
- **Crash recovery:** if the daemon dies, the backup stays behind and the file
  keeps pointing at the dead forwarder (fail closed: no DNS until you fix it).
  The next daemon start restores it first; otherwise run
  `steadipiectl dns-restore` (root, works only with the daemon stopped or not
  holding `/run/<slug>/daemon.lock`), or `steadipiectl dns-restore
  /path/to/resolv.conf` for `--resolvconf` runs.
  `dns-restore` uses `mw_rc_recover`: it takes (creating the 0755 runtime
  directory/lock file when absent, migrating legacy 0750 dirs to 0755) and
  holds the product lock for the
  recovery, refuses with `MW_ERR_BUSY` while a live daemon holds it, and fails
  closed with `MW_ERR_IO` whenever the runtime directory/lock cannot be
  created, opened, validated or acquired (no unlocked fallback). Without a
  backup it is a no-op that leaves the target untouched and reports
  unchanged. With a backup it
  validates, restores, unlinks the backup and fsyncs the directory; if that
  directory fsync fails after the unlink it recreates the backup and returns
  `MW_ERR_IO` for a retry. For the default invocation (no custom path) the
  same product lock is held while `mw_nm_recover_locked` restores any leftover
  product NetworkManager drop-in backup, clears any `reload-pending` marker,
  and reloads a running manager. `dns-restore --help|-h` prints usage and exits
  0.
- `--allow-ipv6-tunnel` is a kill-switch firewall option for IPv6-capable VPNs.
  By default the blocked ruleset drops every IPv6 packet. The opt-in adds
  kernel link kinds `tun`, `wireguard`, `vti`, `gre`, `sit`, `ip6tnl`, `ipip`
  and interface-name globs for `tun*`, `wg*`, `ppp*`, `tap*`, and the common
  Linux tunnel prefixes, so IPv6 is accepted only on an output interface
  matching a tunnel kind or name. Other
  unrecognized virtual interfaces are not allowed until a future
  interface configuration task.
- `--resolvconf PATH` points and restores another file instead. It exists for
  containers and the integration test; the default is the only one the system
  reads.
- **Other managers:** systemd-resolved and NetworkManager are handled by the
  takeover sections below; unsupported managers can still rewrite the file.

## systemd-resolved

On hosts where programs resolve through systemd-resolved (`nss-resolve`), editing
`/etc/resolv.conf` is not enough. With `--dns-takeover` the daemon also points
resolved itself at the forwarder, through the `resolvectl` CLI:

- Only interfaces that currently carry a default route or a universe/link-scope
  unicast route in a non-main/non-local/non-default policy table are changed
  (`resolvectl dns <link> <listen address>`). `/proc/net/route` and
  `/proc/net/ipv6_route` are the source for default routes; loopback and routes
  without the UP flag (the throw routes some managers install for `::/0`) are
  ignored. Interfaces used by policy routes are appended from a bounded
  rtnetlink `RTM_GETROUTE` dump (covering policy-routed VPNs such as Throne's
  split routes in table 2022, which `/proc/net/route` does not show); route
  types other than universe/link-scope unicast, cloned routes,
  host/nowhere-scope routes, and main/local/default tables are skipped. A
  truncated or `NLM_F_DUMP_INTR`-interrupted dump fails the resolved step as
  partial rather than claiming a complete link set. If that dump fails, the
  resolved step reports an error/partial state rather than claiming a complete
  takeover.
- Before overriding a link, the daemon captures that link's current DNS server
  list with `resolvectl dns <link>`. Only the stable `Link N (<name>): server
  ...` token shape is accepted and the interface name must match; unexpected
  output, a missing `resolvectl`, or a list over the bounded per-link cap makes
  that link skipped rather than clobbered. The undo is to restore the exact
  captured list with `resolvectl dns <link> <server...>` (or `resolvectl dns
  <link> ""` when the list was empty), **not** `resolvectl revert`: revert also
  erases runtime DNS/domain/default-route settings installed by VPN clients
  (Throne, wg-quick) instead of restoring them. `/etc/systemd/resolved.conf`
  and per-link static configuration are never edited.
- The captured lists are persisted before each override in
  `/run/<slug>/resolved-dns` (root/euid-owned `0600` single-link regular file,
  written by temp+rename and fsynced under the validated runtime directory
  fd). A clean stop removes it after restoring every link. A failed restore
  keeps the remaining links in memory and in the state file for retry, and a
  link that no longer exists is dropped instead of wedging retries forever.
- At every daemon startup, before DoT hostname resolution or a new snapshot,
  any leftover state file is restored. The packaged unit keeps `/run` across
  restarts and stops (`RuntimeDirectoryPreserve=yes`), so the state survives
  a crash or failed shutdown revert until a later startup, `dns-restore`, or
  reboot removes it. With no daemon running, `systemctl restart
  systemd-resolved` clears transient per-link settings. Corrupt or malformed
  state fails closed and is reported, never guessed.
- The daemon **re-applies after netlink link/route events**. This matters twice:
  at boot the default route usually does not exist yet when the daemon starts,
  and DHCP or NetworkManager replaces the link's DNS whenever the network
  changes. While a previous restore is still pending (failed and retained for
  retry), link/route events do not re-apply the takeover; retry restores only
  the links that failed, and `mw_resolved_link_count` reports the retained
  revert-set size for status.
- No new dependency and no D-Bus client of our own: `execve` of
  `resolvectl` (never a shell). Only the one query verb above is parsed, using
  the fixed `resolvectl dns <link>` output shape from systemd 255; set/restore
  still relies on exit status. A missing or failing `resolvectl` is one
  warning line, not a fatal error — the forwarder keeps running, `resolv.conf`
  still points at it (takeover is not rolled back), and status reports
  `resolved_state=2`/`partial` until a later apply succeeds.
- **Recovery after a crash:** the setting lives in resolved's memory, so a
  crash leaves resolved pointed at a dead listener (fail closed). The next
  daemon start restores the saved original lists, reapplies takeover if still
  requested, and a clean stop restores them again. With no daemon run again,
  `systemctl restart systemd-resolved` clears the transient settings.
- **Error state and retry:** a failed restore keeps the affected links in the
  restore set and returns `MW_ERR_IO`; the daemon reports
  `resolved_state=3` (restore pending) while retry remains. Without a selected
  route link the takeover is reported as active with no links touched
  (`resolved_state=4`).
- **Not covered:** per-link `DNSOverTLS`/`DNSSEC` settings are left as they are
  (a link forcing DoT to our plain-UDP forwarder will fail), and a
  `resolvectl` CLI change would break the calls without breaking the rest of
  the daemon.

## NetworkManager

NetworkManager suppression writes one drop-in and runs `nmcli general reload`
without a shell. Absent `nmcli` (exec exit 127) or a missing drop-in parent
directory returns `MW_ERR_NOTFOUND`/`nm_state=4` (skipped), not a takeover
error. `nmcli` exit 8 ("NetworkManager is not running") at boot—the unit runs
before `network-pre.target`, while NetworkManager starts after it—keeps the
drop-in in place and succeeds: the manager reads it on its next start instead
of the drop-in being rolled back and lost. A present `nmcli` that refuses
reload returns `MW_ERR_IO` and is an error (not skipped), distinct from the
absent case; the status is `nm_state=2` while the error is retained, and after
a clean startup rollback clears it the result can be degraded with
`nm_state=0`. A capture/write/reload failure attempts to restore the
original; restore keeps the drop-in active until both the file is back and the
reload succeeds. Once file restore succeeds, a reload-only retry does not
rewrite the restored drop-in (`nm->file_restored`), and a failed reload leaves
`nm_state=3` (restore pending). During restore, absent `nmcli` or exit 8 means
there is no live manager to reload, so the restored file state is accepted.
In that reload-only case a durable
`<nm-conf>.<slug>-reload-pending` marker is created beside the drop-in (with a
resolvconf backup recording the marker's absence) and survives process exit;
the next apply or restore retries the reload first and clears the marker only
after it succeeds. The restored drop-in's own backup is not the reload retry
handle; the durable marker is.

## Runtime status and rollback

`dns-settings` separates requested/persisted settings from the active listener
snapshot. It reports `requested_takeover`, per-backend states
(`resolvconf_state`: 0 off/1 active/2 error or retained; `nm_state`: 0 off/1
active/2 error/3 restore pending/4 skipped; `resolved_state`: 0 off/1 active/
2 error or partial/3 restore pending/4 active with no default-route links),
aggregate `takeover_active`, `takeover_state`
(`ok`/`degraded`/`partial`/`rollback_failed`), `active_config`
(newline-separated active mode/listen/upstream/doh/dot), and `last_error`.
Legacy `enabled` means the requested forwarder is configured, `listening`
means the listener is active, and legacy `takeover` means `resolv.conf` is
active or retained. `last_error` preserves the first/specific backend cause
instead of being overwritten by a generic wrapper, and is cleared at the start
of a new operation and on success.

Runtime `set-dns` commits requested fields and `dns_takeover` only after the
full listener, takeover, and active kill-switch ruleset config
(`mw_ksctl_set_config`, resynchronized on runtime enable/disable) succeed. The
commit happens before `apply_rules`/`sync_dns_exempt`, so the exempt list sees
the committed DoH/DoT host; `sync_dns_exempt` also includes the active
listener's DoH/DoT host during failed-rollback fallback. On new listener open
failure it restores the previous listener/takeover from the active snapshot;
if that restore cannot reopen the previous listener, the fallback new
listener stays active with `rollback_failed` (or reports no listener if that
also fails). The fallback applies rules, retries the persisted/requested
takeover on the new listener when still `1` (walking back a partial takeover
on failure), then sets `nft_cfg.dns_takeover` to the requested snapshot and
calls `sync_fw_config` (logging `dns: firewall takeover config reconciled to
0/1` when the kill switch is enabled); reconcile failure restores the pre-call
`d->nft_cfg` snapshot (matching the controller/backend snapshot
`mw_ksctl_set_config` restored) and sets `rollback_failed`. On takeover
failure after the new listener opened, a
failed undo of the partial takeover leaves the new listener active with
`rollback_failed`; with a successful undo it closes the new listener and
restores the previous listener/takeover. If the previous listener reopens but
restarting its takeover fails, it cleans up that partial previous takeover
and keeps the previous listener with `rollback_failed`; if reopening the
previous listener fails, it uses the same fallback path and reports
`rollback_failed` with the actual active config. A firewall-config failure
follows the same rollback path (or reports residual state if undo fails).
`mw_ksctl_set_config` reapplies the previous backend ruleset snapshot after a
failed new-config sync (clearing our table only when the old snapshot was
`PAUSED_BY_USER` with no product table; a restored armed snapshot installs the
persistent baseline even with empty user rules). When `resync_pending` was
already set, rollback uses the logical old blocked or armed-baseline snapshot
instead of treating cleared 0/0 flags as no table; a successful exact restore
sets those logical flags and clears `resync_pending`. If that restore also
fails it clears applied/rules flags and keeps `resync_pending`, which forces a
later non-forced sync to retry in PAUSED, blocked, or armed states; a
successful sync clears it. The daemon sets
`rollback_failed` on any firewall config sync failure. Disable removes
firewall takeover rules BEFORE `stop_takeover`: if firewall update fails,
nothing DNS was stopped yet (takeover/listener unchanged, error returned,
`rollback_failed` set). If firewall update succeeds but `stop_takeover` fails,
old firewall takeover config is restored via `sync_fw_config`; if that restore
fails, `d->nft_cfg` is updated to the actual pre-restore snapshot that
`mw_ksctl_set_config` restored (0 after the first disable sync, matching the
controller/backend), `rollback_failed` is set and the error preserved. Only
full success closes the listener and clears requested fields. Error replies
include `rollback_failed`,
`listener_active`, `takeover_active`, `requested_takeover`, `takeover_state`,
and `last_error`. Startup partial
takeover continues with explicit degraded/partial state, immediately attempts
cleanup rollback, and retains handles/backups if rollback fails. If the
rollback succeeds while takeover is still requested, the main loop retries the
takeover once per second, suppressing component logs and logging only the
first retry failure; a complete retry clears `last_error` and restores `ok`
status, while a partial retry keeps the honest partial/error state for the
existing resolver/link retry path. Startup first recovers a crash-left
`resolv.conf` backup and any saved resolved per-link state, then snapshots
endpoint nameservers before opening DoT hostnames. Stop restores components
in the order `resolv.conf`, resolved links (saved prior DNS), NetworkManager,
so no resolvectl/NM-triggered resolved rewrite sees the `127.0.0.1` marker as
a foreign global DNS server; every component is still attempted even after
one fails, and a running daemon never clears/frees unresolved restore
handles. Process-exit cleanup logs and frees memory while the on-disk
`resolv.conf` backup, resolved per-link state and any durable NetworkManager
reload-pending marker stay as retry handles for the next start or
`dns-restore`. With persisted `dns_takeover=1`, simply restarting the daemon
re-applies takeover; see `docs/RECOVERY.md` for the safe order.

## The daemon's own lookups are separate

The daemon still resolves its IP-check endpoints with its own minimal marked
client (`src/net/dnsquery.c`), not through this listener. That keeps its checks
independent of whether a forwarder is configured, and avoids a bootstrap loop.

Before a DNS takeover starts, the daemon snapshots the current system
nameservers (excluding the forwarder's own listen address) into
`/run/<slug>/dns-upstreams` (root/euid-owned `0600` regular file under the
validated runtime directory, written by temp+rename with file and directory
fsync) and this client prefers that snapshot while it exists. This matters
because takeover rewrites both `/etc/resolv.conf` and systemd-resolved's
`/run/systemd/resolve/resolv.conf` (including policy-table links) to point at
the local UDP/TCP `127.0.0.1` forwarder; without the snapshot, the daemon's
own TCP DNS lookup could query its own listener and deadlock the
single-threaded loop. A crash-left resolv.conf backup is restored first so a
marker can never become the snapshot, and a startup with no usable nameserver
fails the snapshot instead of starting takeover with a dead fallback. At
startup the snapshot is created before DoT hostname resolution can need it.
A clean stop removes the snapshot; a crashed run keeps it for the next start's
recovery, and a start without DNS takeover discards any stale snapshot.

## Windows system takeover

On Windows the shared resolver (`src/net/dns.c`) runs over Winsock UDP/TCP and
the system takeover uses `src/net/dns_takeover_win32.c` instead of
`/etc/resolv.conf`: per-interface IPv4/IPv6 DNS is captured/applied/restored
through `GetInterfaceDnsSettings`/`SetInterfaceDnsSettings` (Windows 10 build
19041+), with a durable private journal under `%ProgramData%\<slug>` for crash
recovery and `steadipie-win-svc.exe dns-restore` as the elevated recovery
command. Reapply runs on Windows network monitor events and the resolver cache
is flushed with `DnsFlushResolverCache`. See `docs/WINDOWS.md` for the
journal/partial-failure/truth contract and VM gaps. The Windows daemon
drives the forwarder and takeover from `set-dns`/`dns-settings`, reapplies on
network events, and reports requested/active/truth state in status replies.

## Current coverage and remaining limits

- NetworkManager suppression is implemented (see above); managers that
  rewrite `/etc/resolv.conf` outside NetworkManager/systemd-resolved remain
  uncovered.
- Leak rules block direct port 53/853 traffic when takeover is active in both
  the blocked ruleset and the persistent `ARMED_OK` armed baseline (before
  user cgroup rules), while configured resolver policy and site memory run in
  this listener.
- DoH and DoT upstreams use the same data path and shared reply validation;
  the marked endpoint DNS client also uses a bounded total query deadline.

## Testing

- Unit: `ctest --test-dir build -R '^dns$'` runs the forwarder against a forked
  fake upstream over loopback (forwarding, wrong ID rejected, responses and
  garbage dropped), the rule policy, and the site memory: a site seen with
  another IP is refused without upstream traffic, a new site is forwarded but
  not recorded from the resolver path, the exempt list lets the daemon's own
  hosts through, and a locked store turns the check off.
- Unit: `ctest --test-dir build -R '^resolvconf$'` runs the takeover against
  temporary files: regular file with its mode, symlink, missing file, crash
  recovery, every refusal (bad nameserver, second takeover, corrupt backup,
  our own marker without a backup), and adversarial cases: marker
  single-open/swapped-target and hardlinked target refusal (also at capture),
  backup symlinks (live/dangling), backup metadata checks (mode,
  root/euid-owned, hard links, FIFO; wrong-owner chown rejection runs only
  when the test runs as root (`geteuid() == 0`), and gid-ignored is
  code/documented behavior rather than a direct gid test), pre-created temp
  symlinks, stale temp sweeping with 128-bit names while preserving the
  current pid's own temp names and revalidating each temp's inode/type before
  rename/unlink, symlinked parent directories, over-long
  symlink targets, specific error codes covered by the refusal/fault tests,
  cleanup/fault-injection paths (backup-creation rename failure, marker
  temp-file rename failure for a missing target, symlink restore rename failure
  keeping the backup and removing the temp symlink, unlink/fsync failures
  including backup recreation when dir fsync fails after unlink), and
  `mw_rc_recover` no-op/restore/corrupt-backup/fail-closed `MW_ERR_IO` on
  inaccessible/non-directory/permissive runtime directory or lock behavior,
  0750 directory migration to 0755, permissive lock rejection and legacy
  0640/0400 lock migration. Busy-lock refusal and `dns-restore --help|-h` exit status are
  covered by the sandboxed `daemon_controls` test with a live product lock.
  Not fixture-injected here: a concurrent path swap racing between the
  post-flock anchor check and later operations.
- Unit: `ctest --test-dir build -R '^resolved$'` runs the default-route parser
  on kernel-table layouts (v4 and v6, dedupe, header and throw routes ignored,
  the cap), the rtnetlink policy-route parser (universe/link-scope non-main
  unicast routes, dedupe, loopback/main/local/default/unspec/host-scope/
  truncated skips), checks that names
  parsed from the real `/proc` on the test machine are live interfaces, and
  covers apply-at-capacity, captured prior-DNS restore, persisted-state crash
  recovery and restore-retry link retention/count behavior (including dropping
  a vanished link without wedging retries).
- Unit: `ctest --test-dir build -R '^nm$'` covers absent/existing drop-ins,
  absent `nmcli`/missing parent `MW_ERR_NOTFOUND`, exit 8 keeping the drop-in
  through apply/restore, a present `nmcli` refusing reload (`MW_ERR_IO`),
  rollback/retry, reload-only retry not rewriting the restored file, durable
  reload-pending marker across process exit and retry/clear, offline
  `mw_nm_recover` leftovers, and invalid states.
- Unit: `ctest --test-dir build -R '^http$'` is always built and uses
  `MW_OPENSSL_EXECUTABLE`; without python3/openssl it runs the API-only
  invalid-override/startup checks and skips the loopback-server TLS subtests.
  With tools available it starts a loopback HTTPS/DoT server
  (`tests/test_http_server.py`) and covers GET and POST with a trusted CA,
  untrusted CA, hostname/SAN mismatch, invalid CA-override metadata
  (group/world-writable; wrong-owner only where the test can chown),
  empty `SSL_CERT_FILE` and any `SSL_CERT_DIR` failing closed, CAPATH disabled
  under an active override via a strace assertion that preflights and skips
  when strace/ptrace is unavailable and checks common existing system CA
  directories (not unconditional proof), DoH/DoT startup rejecting an invalid
  CA override, and real local DoT TLS exchanges: trusted CA sends a DNS query
  whose response is verified over loopback TLS, while untrusted CA and
  hostname/SAN mismatch fail closed with no answer.
  These are test definitions; this document does not claim a test run.
- Unit: `daemon_dns_runtime` and `daemon_dns_partial` cover runtime commit
  order, firewall-config update/rollback, runtime firewall-update failure
  rollback and retry, precise rollback branches and
  `rollback_failed`/active-config reporting, `last_error` preservation/clear,
  disable firewall-removal failure leaving takeover/listener untouched and a
  retry succeeding, disable stop-takeover failure plus firewall-restore-failure
  snapshot consistency and retry convergence, fallback-new-listener restarting
  requested takeover and logging firewall reconcile, fallback reconcile failure
  preserving the first backend error and active snapshot, startup
  partial-takeover degraded state and cleanup rollback, absent-NM skip versus
  present-NM refusal, durable reload-pending behavior, runtime DoH hostname
  commit, failed old-takeover restart reporting, and a private dummy
  default-route link exercising daemon `resolved_state` apply/failed restore
  retry (`1 -> 3 -> 0` after retry) with a fake `resolvectl`. Mock firewall
  fault injection for these tests uses `MW_FW_MOCK_FAIL_FILE` (when that file
  exists, mock apply/clear fail with `MW_ERR_IO` without changing mock state),
  and optional `MW_FW_MOCK_STATE_FILE` mirrors the active mock ruleset so
  disable/fallback tests assert backend snapshot content directly.
  `ksctl` also covers mutate-before-fail backend rollback, empty-snapshot clear
  rollback, user-rules rollback, double-failure retry, retry after failed
  restore in PAUSED and armed states, and second-`set_config` pending rollback
  for blocked and armed-baseline snapshots (logical restore including an
  empty-rules armed baseline, no clear, pending retention on failed restore); `ipc` covers default-socket stale-socket
  atomic replacement and cleanup with no temp leftovers, close after external
  socket replacement, legacy close inode check, `open_at` fchmod/listen failure
  temp cleanup, dirfd/legacy close while the parent lock is busy, retained
  dir-fd CLOEXEC and non-socket refusal; `daemon_controls`/`resolvconf` cover
  fail-closed inaccessible/invalid/permissive runtime-lock paths, mode
  migration, failed-rename temp-removal assertions and recovery failure
  cleanup. Not every failure branch has deterministic race injection: a second
  writer racing between exchange verification and unlink/swap-back,
  `renameat2` returning `EOPNOTSUPP`, and a crash between firewall removal and
  `stop_takeover` are not fixture-injected.
- Integration: `tests/integration/killswitch.sh` mirrors host `/run` with
  `--rbind` and mounts a private tmpfs `/run` inside its mount namespace (with
  the private network namespace), preserving only host `/run/systemd` via
  rbind (no host `/run/dbus` rw bind) so daemon lock state does not touch the
  host; it lazily detaches the recursive mirror (`umount -l`), and an empty
  resolv bind failure exits. Scenario E depends on the host
  having systemd-resolved's `/run/systemd/resolve/resolv.conf` shape and
  skips otherwise. Scenario F starts the daemon with the kill switch blocked
  and proves a plain query to the listener is answered while the same query
  sent directly is dropped. Scenario G takes over a resolv.conf, stops
  cleanly, kills the daemon and recovers with `dns-restore`, and for a listener
  off port 53 checks that the file is untouched and the log reports
  `dns takeover incomplete` and `dns startup takeover rolled back`. Scenario H
  puts a fake `resolvectl` first in `PATH` and checks the exact arguments: the
  default-route link is set, a new default route and a policy-table route are
  picked up from netlink events while running, and all links have their empty
  prior DNS restored (`resolvectl dns <link> ""`) on exit. Scenario I checks
  the drop-in lifecycle and, for a present `nmcli` refusing reload, expects
  the NetworkManager refusal log line (`cannot make NetworkManager leave DNS
  alone`) now that reload refusal is `MW_ERR_IO` rather than skipped. (The
  fakes test our wiring, not systemd's or NetworkManager's behaviour.)
