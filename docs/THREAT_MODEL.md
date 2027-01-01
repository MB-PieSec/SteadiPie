# Threat Model

This living document records what SteadiPie protects against, what it does
not cover, and the current trust boundaries. It must stay honest and is
updated whenever the architecture changes (AGENTS.md §8).

## What this project is

A tool that keeps a user's network identity consistent with their current
public IP. It does not change the IP; it aligns everything around it.

Related: [firewall and kill switch](FIREWALL.md) · [DNS](DNS.md) ·
[browser protection](BROWSER.md) · [privileges](PRIVILEGES.md) ·
[recovery](RECOVERY.md).

## What it protects against

- Identity leaks when the connection changes or drops (kill switch, fail closed).
- DNS and IPv6 leaks outside the chosen tunnel.
- WebRTC, geolocation, timezone, locale, and browser fingerprint mismatches.
- Silent changes to protection state: every change is logged.

## What it does NOT protect against

- IP spoofing or hiding the IP from the network. Not a VPN and not an
  anonymity guarantee.
- Malware or privileged attackers on the host, including root or any process
  with `CAP_NET_ADMIN` or, on Linux 5.17+, `CAP_NET_RAW` (it can set the
  daemon's firewall mark or edit the nft table directly).
- Compromise of the user's own VPN, configured DNS upstream, IP-check
  endpoint, geo/reputation service, or browser.
- Advanced fingerprinting that detects script-level overrides, and browser
  facts the self-test reports as SKIP (it does not measure live WebRTC ICE
  candidates or `Accept-Language` from inside a page). Browser policy can be
  overridden by another extension or enterprise configuration.
- DNS/DoH bypasses: with DNS takeover active, the rules drop direct UDP/TCP
  53 and 853, but they do not block DNS-over-HTTPS on 443 or DoT on a
  non-853 port; while takeover is off, direct resolver traffic is not
  redirected. Applications/browsers can therefore reach a third-party
  resolver outside the configured path.
- Per-app isolation for apps not launched through `steadipie-run`; those apps
  still get the network-level kill switch, but not per-app timezone/locale or
  cgroup firewall rules.
- Captive portals while traffic is blocked (no automatic portal-login flow),
  or DNS connectivity when the daemon/forwarder crashes under active DNS
  takeover: fail-closed DNS is intentional. Recover with `steadipiectl
  dns-restore` while the daemon is stopped (or restart the daemon);
  `steadipiectl disarm` only clears the firewall table and does not restore
  `/etc/resolv.conf`.
- Verified Windows runtime behavior: the Windows components are
  cross-compiled and Wine-tested only (see `docs/WINDOWS.md`).

## Trust boundaries

- The daemon is privileged and owns all state changes. It keeps UID 0 for
  root-owned files and D-Bus/Polkit helpers but drops its capabilities to
  `CAP_NET_ADMIN`, permitted-only `CAP_NET_BIND_SERVICE` and `CAP_CHOWN` and
  sets `no_new_privs` at startup; see `docs/PRIVILEGES.md` for the ledger and
  the helper-process proposals for a future non-root daemon. IP/geo/reputation
  HTTPS fetches run in a short-lived `--internal-netjob` worker that drops to
  UID/GID `nobody` (65534 fallback) with only `CAP_NET_ADMIN` for `SO_MARK`
  socket attribution, so remote-answer parsing has no UID 0 or root file
  access.
- The UI, CLI, and browser extension are untrusted clients; they may only
  request changes over IPC.
- All external input (IPC, config, extension messages, DNS, HTTP) is treated
  as hostile and validated.
- The optional offline geo file (MaxMind DB) is user-supplied external input:
  it is memory-mapped and read through libmaxminddb, and only fixed-size text
  and numeric fields are copied out.
- The firewall backend runs the system `nft` binary (found through `PATH`) and
  manages only its own dedicated table. Rulesets are replaced atomically; it
  never flushes or edits tables it did not create.
- A local `steadipiectl disarm` marker (`/run/<slug>/local-disarm`) is honored
  only from the daemon's validated root/euid-owned `0755` runtime directory,
  opened relative to its kept runtime descriptor with `O_NOFOLLOW`, regular
  single-link ownership checks, and removed once handled. Only root can create
  it; root could already clear or edit the firewall directly. Probe failures
  never disable protection; a successful clear disables the kill switch and is
  logged. A stale marker is discarded on daemon startup. The firewall backend
  never reads or modifies foreign rules/tables (including stale VPN tables);
  `steadipiectl doctor` only lists table names read-only via `nft list tables`
  for recovery triage.
- State files (settings/config, profiles, rules, apps, history) are saved
  through one atomic helper that opens the parent directory once (final parent
  symlink rejected; non-canonical parent forms such as trailing slash beyond
  `/` or a final `.`/`..` that would bypass `O_NOFOLLOW` rejected with
  `MW_ERR_IO`), validates its type/owner/mode (root or euid owned, not
  world-writable; group-writable parents accepted under the trusted-group
  assumption), and uses that same dirfd for `openat` temp creation
  (`O_EXCL|O_NOFOLLOW|O_CLOEXEC`, random retry), `renameat` publish and
  `unlinkat` cleanup of only the temp it created. Temp fsync then parent-dir
  fsync follows. Failures before rename leave the target untouched, remove
  only the unique temp and close every fd; a post-rename directory fsync
  failure returns `MW_ERR_DURABILITY` with the target already replaced, and
  save callers treat it as committed-with-warning. Accepted ceiling: symlinked
  ancestor components are not resolved/rejected, so callers must pass a
  trusted parent path that an attacker cannot swap. Event-log writes reject
  `\r`/`\n` with `MW_ERR_INVALID` so one API write is one physical record;
  tail returns complete lines only using the byte before the window to detect
  a partial oldest line, and daemon `log_line` scrubs CR/LF and visibly marks
  its truncation with `...` for both sinks.
- The blocking ruleset and the persistent `ARMED_OK` armed baseline exempt one
  packet mark (`0x4d570001`). Only the daemon sets it, on its own HTTPS and
  DNS sockets. Any process that can create a socket with that mark (root,
  CAP_NET_ADMIN, or CAP_NET_RAW on Linux 5.17+) can bypass the block by
  definition; such a process could also edit the table directly.
- The kill switch installs a persistent default-deny armed baseline whenever
  `ARMED_OK` is reached, even with no user cgroup rules: output policy `drop`,
  with first-match accepts for loopback (output interface `lo` or destination
  127.0.0.0/8 / ::1, covering local nft redirect proxies), the daemon mark,
  DHCPv4/DHCPv6 client packets and link-local ICMPv6 router/neighbor discovery,
  configured exempt interfaces, pinned endpoints (tcp/udp), and IPv4 traffic
  over recognized
  tunnel interfaces (IPv6 over the tunnel only when `ipv6_allow_tunnel` is
  enabled), plus optional LAN ranges and a final IPv6 drop. The blocked form
  additionally permits UDP/TCP 53 to the current IPv4 default-route gateway
  (tracked from netlink route changes via a comment-tagged rule) so a VPN
  client that resolves its server by hostname can reconnect while blocked;
  this is a deliberate DNS-metadata exception while the tunnel is down (DNS
  takeover drops still precede it, and the armed baseline does not include
  it). DNS-takeover
  udp/tcp 53/853 drops come before compiled user cgroup rules, so a `direct`
  cgroup accept cannot bypass them; the live-ruleset truth parser records the
  all-four-drop-line fact, the IPv4/IPv6 tunnel pass-through pairs and the
  final blanket IPv6 drop, and reports a mismatch if they disappear, change
  unexpectedly, or appear in the wrong armed/blocked form. Only
  `PAUSED_BY_USER` and disabled states
  clear the product table while running; a clean stop also clears it unless
  `ks_block_on_stop` is enabled, while a crash (`kill -9`) or systemd
  `restart` leaves the installed baseline or blocked ruleset in place; under
  systemd an unclear job query leaves them fail-closed too.
  For a gateway-less tunnel default route (e.g.
  WireGuard `dev wg0`), pin arming additionally requires every configured pin
  address+port to match an endpoint read from the kernel's WireGuard peer list
  over generic netlink with a bounded 500 ms deadline; a missing family/error/
  timeout/non-WireGuard tunnel fails closed, and gateway-less peer matching is
  capped at four endpoints. For a policy-routed tunnel (main default route
  stays physical, non-main policy tables route through a recognized tunnel
  interface), there is no main-table gateway or WireGuard peer list to
  compare pins against; configured pins are accepted as the explicit user
  endpoint allowlist once such a policy route exists. What this does
  not cover: a wrong or malicious pin cannot be detected until the VPN
  transport fails and expected-IP checks fail closed; policy-route presence
  proves only that some non-main route uses a recognized tunnel interface,
  not that every pin matches it. The baseline trusts
  kernel TUN/TAP/WireGuard/tunnel link kinds (`meta oifkind`) and recognized
  tunnel interface name patterns, so an unintended local tunnel device or
  name-matching interface can pass IPv4; pins gate VPN reconnection, not that
  tunnel pass-through; and `steadipiectl disarm` remains a local root recovery
  action.
- DNS answers for the daemon's endpoint hostnames are untrusted. They are used
  only to pick an address; TLS still verifies the peer and hostname, so a
  forged answer makes the check fail rather than trusting the wrong server.
  Certificate verification uses the system trust store, or `SSL_CERT_FILE`
  when set in the daemon's environment (a standard CA-bundle override used by
  packaged test runs; the environment is controlled by the service/operator).
  The override is validated before use: it must be an absolute, readable,
  regular, non-symlink, non-empty file owned by root or the effective uid and
  not group/world writable; it is opened `O_NOFOLLOW` and passed as
  `/proc/self/fd/N` while the descriptor stays open, so the path cannot be
  swapped during a request. An empty or invalid `SSL_CERT_FILE` fails closed
  with `MW_ERR_IO` instead of falling back to the system store. Any presence of
  `SSL_CERT_DIR` (even empty) also fails closed because directory trust
  anchors are not validated. The override replaces (not augments) the trust
  store: libcurl gets `CURLOPT_CAINFO` with `CURLOPT_CAPATH` set to NULL so
  its build-time CApath is not consulted (`test_http` has a conditional strace
  assertion for common existing system CA dirs when strace/ptrace is
  available; it is not unconditional proof), and OpenSSL loads the override
  for DNS-over-TLS. DoH validates the same override at startup just like DoT.
  The same policy covers HTTPS GET, HTTPS POST/DoH, and DNS-over-TLS. What
  this does not cover: a caller who controls the daemon environment can still
  install a valid CA file and intercept these connections; the environment is
  trusted operator configuration.
- The DNS forwarder answers whoever can reach its listen address over
  UDP or framed TCP (one query per connection, bounded lengths and deadlines).
  It is off unless configured, and the intended address is loopback; binding
  it to a non-loopback address makes it an open resolver. It applies
  configured resolver/site rules and site-memory halting, and forwards
  allowed queries verbatim over plain UDP with TCP fallback on truncation, or
  through the configured DoT/DoH upstream. Anything that can reach it can
  resolve what the upstream allows except names the configured policy refuses.
- The resolver takeover edits `/etc/resolv.conf`, a
  NetworkManager drop-in, and `resolvectl` per-link DNS through helpers that
  return errors and retain undo state. `/etc/resolv.conf` is written only when
  asked for (`--dns-takeover` or a runtime `set-dns`) and keeps the original
  in a `0600` backup beside it. All resolver/backup/temp operations are
  descriptor-relative under a parent directory fd kept in the handle
  (`openat`/`O_NOFOLLOW`/`O_DIRECTORY` component walk); resolver, backup,
  temp, and parent symlinks are never followed. Marker writing opens an
  existing target once with `O_NOFOLLOW` and classifies it on that same fd
  (no `fstatat`-to-`open` race): regular targets require `nlink == 1` and are
  rewritten in place (preserving bind-mounted `resolv.conf`; hardlinked
  targets are refused), while symlink/missing targets use temp file +
  `renameat`. Capture also rejects hardlinked regular resolver targets.
  Paths are accepted up to `MW_RC_PATH_MAX - strlen(slug) - 9` bytes (`494`
  for the current slug), and symlink targets are bounded at `511` bytes
  consistently. Temp names use a 128-bit random suffix; stale files carrying
  the product temp prefix from other pids are swept when a temp write/replace
  starts and during standalone recovery with a backup, while the current
  pid's temp files are skipped. Error codes preserve
  the specific `NOTFOUND`/`INVALID`/`RANGE`/`NOMEM`/`IO` cause rather than
  collapsing. Backup loading validates regular file type, `0600` mode,
  root-or-effective-uid ownership (gid is ignored), `nlink == 1`, header
  magic/reserved bytes, kind, and payload bounds; over-long symlink targets
  are rejected, not truncated. File/directory `fsync`, unlink, rename and
  file-close errors are returned explicitly. After restore or recovery the
  target is restored, the backup is unlinked, then the directory is fsynced;
  if that directory `fsync` fails after the unlink, the backup is recreated
  from retained state and `MW_ERR_IO` is returned so it remains for a retry.
  Startup also recovers a crash-left backup before DoT hostname resolution,
  snapshots endpoint nameservers into `/run/<slug>/dns-upstreams` (0600
  regular file, excluding the forwarder's own listen address, file+dir
  fsynced; reads also validate the directory and file fd via `O_NOFOLLOW`/
  owner/type/link/mode/size) and restores leftover per-link resolved state
  before taking a new snapshot; missing usable nameservers fail the snapshot
  takeover attempt instead of falling back to the local listener. Early
  recovery failures set per-backend error state and surface in status/
  dns-settings/selftest instead of reporting DNS off/ok. The backup contains the
  nameservers that were configured, not secrets, but
  it does confirm what DNS was in use; `mw_rc_recover`/`dns-restore` creates
  or opens the product lock file (and a missing 0755 runtime directory) and
  holds it for the recovery, fails closed with `MW_ERR_IO` if the runtime
  directory or lock cannot be created, opened, validated or acquired (no
  unlocked fallback), refuses with `MW_ERR_BUSY` while the lock is held by a
  live daemon, is a no-op without a backup, and `dns-restore --help|-h`
  prints usage and exits 0. A failed marker write puts the captured original back before dropping the
  backup; if that restore fails, the backup and captured state stay for the
  next start or `dns-restore`. A crash leaves the system pointed at a dead
  forwarder: DNS stops rather than falling back to a resolver outside the
  tunnel, which is the fail-closed choice and is fixed by the next start or
  `dns-restore`. With takeover active, the persistent armed baseline also
  drops direct udp/tcp 53 and 853, so an external resolver rewrite cannot
  reach a resolver outside the tunnel while the daemon is armed or dead.
- NetworkManager suppression uses one drop-in plus `nmcli general reload`,
  never a shell; a capture/write/reload failure attempts to put the original
  back, and if that rollback fails it retains the captured state and backup.
  Absent `nmcli` (exec exit 127) or a missing drop-in parent directory returns
  `MW_ERR_NOTFOUND` and is reported as cleanly skipped (`nm_state=4`) rather
  than an error. `nmcli` exit 8 ("NetworkManager is not running", normal at
  boot before `network-pre.target`) keeps the drop-in for the manager's next
  start instead of rolling it back; restore treats a non-running manager as no
  live reload needed. A present `nmcli` that refuses reload returns
  `MW_ERR_IO` and is an error/partial takeover (`nm_state=2`), never skipped.
  Restore keeps the drop-in active until both the original file is back and
  the reload succeeds. Once the file restore succeeds a
  reload-only retry does not rewrite the restored drop-in (`file_restored`);
  if that reload fails, a durable `<nm-conf>.<slug>-reload-pending` marker is
  created beside the drop-in (with a resolvconf backup recording the marker's
  absence) and survives process exit. The next apply/restore retries the
  reload first and clears the marker only after it succeeds; the restored
  drop-in backup is not the reload retry handle.
  The resolved takeover runs `resolvectl` with an argument vector
  (never a shell). It changes transient per-link DNS on default-route
  interfaces and universe/link-scope unicast policy-route interfaces only. A
  truncated or `NLM_F_DUMP_INTR`-interrupted rtnetlink dump fails partial
  rather than claiming a complete takeover. Before
  overriding a link it reads the existing list with `resolvectl dns <link>`,
  accepting only the fixed `Link N (<name>): server ...` token shape (matching
  interface name, bounded count/length); unexpected output or an unknown link
  is skipped, never guessed. The original list is persisted before each change
  in `/run/<slug>/resolved-dns` (root/euid `0600` regular single-link file
  under the validated runtime directory, temp+rename+fsync), and the undo is
  `resolvectl dns <link> <saved servers...>` or `resolvectl dns <link> ""` for
  an empty list, not `resolvectl revert` (which would erase VPN runtime DNS
  and domain/default-route settings). The state file is loaded and restored at
  startup before new takeover work, removed after a clean restore, and fails
  closed if malformed. At `MW_RESOLVED_MAX_LINKS`, an unknown link is left
  untouched; every changed link is represented in the restore state
  (`mw_resolved_link_count` reports the retained count), re-applies happen on
  link/route events except while a restore retry is pending, and a failed
  restore keeps the link for retry. A vanished interface is dropped instead of
  wedging retries. It cannot stop a manager from re-applying its own DNS
  afterwards. Helper invocations (`resolvectl`, `nmcli`, `timedatectl`,
  `nft`) are bounded by the shared exec timeout (`MW_EXEC_DEFAULT_TIMEOUT_MS`,
  5 s): a wedged helper is SIGKILLed and reaped instead of stalling the daemon
  forever.
- Runtime DNS changes (`set-dns`) are transactional at the daemon level.
  Requested/persisted fields and the active listener snapshot are separate:
  an active snapshot is recorded only when the listener opens, and rollback
  reopens that snapshot rather than the possibly-changed requested fields. An
  enable stops the old takeover first, swaps listeners, starts the new
  takeover, then updates and resynchronizes the active kill-switch ruleset
  config (`mw_ksctl_set_config`) before committing requested fields and
  `dns_takeover`; after commit it calls `apply_rules`/`sync_dns_exempt` so the
  exempt list sees the new DoH/DoT host. `sync_dns_exempt` also includes the
  active listener's DoH/DoT host during failed-rollback fallback. On a new
  listener open failure, the previous listener/takeover is restored; if the
  previous listener cannot be reopened, the fallback new listener stays active
  with `rollback_failed`, retries the persisted/requested takeover when still
  enabled (walking back a partial takeover on failure), reconciles
  `nft_cfg.dns_takeover` to the requested snapshot via `sync_fw_config`
  (reconcile failure restores the pre-call `d->nft_cfg` snapshot matching the
  controller/backend and sets `rollback_failed`), and status reports the exact
  active config. On
  takeover failure after the new listener opened, a failed undo of that
  partial takeover leaves the new listener active so DNS still answers with
  `rollback_failed` and retry state; with a successful undo, the new listener
  is closed and the previous active snapshot/takeover restored. If reopening
  the previous listener fails, it uses the same fallback path; if the previous
  listener reopens but restarting its takeover fails, it cleans up that
  partial previous takeover and keeps the previous listener with
  `rollback_failed`. A firewall-config update failure follows the same
  rollback path (undo the new takeover and restore the previous state, or
  report residual `rollback_failed` if undo fails). `mw_ksctl_set_config`
  reapplies the previous backend ruleset snapshot after a failed new-config
  sync (clearing our table only when the old snapshot was `PAUSED_BY_USER`
  with no product table; a restored armed snapshot installs the baseline even
  with empty user rules); when `resync_pending` was already set it restores
  the logical old blocked or armed-baseline snapshot instead of treating
  cleared 0/0 flags as no table. A successful exact restore sets those logical
  flags and clears `resync_pending`; if that restore also fails it clears
  applied/rules flags and keeps `resync_pending`, which forces a later
  non-forced sync to retry even in PAUSED, blocked, or armed states and clears
  only on successful sync. The daemon
  sets `rollback_failed` on any firewall config sync failure. A disable
  removes firewall takeover rules BEFORE `stop_takeover`: firewall update
  failure leaves takeover/listener untouched, returns the error and sets
  `rollback_failed`; if `stop_takeover` fails, old firewall takeover config is
  restored, and if that restore sync also fails the daemon updates
  `d->nft_cfg` to the actual pre-restore snapshot (matching the controller and
  backend), sets `rollback_failed`, and preserves the original error. Only
  full success closes the listener,
  clears DNS fields, sets `dns_takeover` to 0, and saves. A successful enable commits the requested fields,
  `dns_takeover`, and firewall config only after the full change succeeds,
  then saves the settings file. Restore/reload failures retain
  captured/backup/retry state as above; no takeover, NetworkManager, or
  resolved state is marked inactive or freed while its restore remains
  unresolved in a running daemon. Error replies include `rollback_failed`,
  `listener_active`, `takeover_active`, `requested_takeover`, `takeover_state`,
  and `last_error` so callers can see actual residual/listener state.
  `last_error` preserves the first/specific backend cause instead of being
  overwritten by a generic wrapper, and is cleared at the start of a new
  operation and on success. `dns-settings` reports legacy fields plus
  `requested_takeover`, per-backend states (`resolvconf_state`, `nm_state`,
  `resolved_state`), aggregate `takeover_active`, `takeover_state`
  (`ok`/`degraded`/`partial`/`rollback_failed`), the active config snapshot,
  and `last_error`; legacy `enabled` means requested forwarder configured and
  legacy `takeover` means resolv.conf active/retained.
- Startup takeover reuses the same helper. A startup failure is not fatal:
  the daemon continues with explicit degraded/partial state instead of
  exiting with fail-closed firewall rules but no control plane, immediately
  attempts cleanup rollback, and if rollback fails retains all handles and
  backups and exposes residual component state over IPC/selftest. An off-port
  listen address leaves resolv.conf untouched and logs `dns takeover
  incomplete` followed by `dns startup takeover rolled back`. On process exit
  unresolved restore handles are logged and freed to stay leak-free while the
  on-disk `resolv.conf` backup and any durable NetworkManager reload-pending
  marker remain for the next start or `dns-restore`. With persisted
  `dns_takeover=1`, simply restarting re-applies takeover; the safe recovery
  order is in `docs/RECOVERY.md`. This is rollback and retry state, not magic
  atomicity across independent OS components: if `/etc/resolv.conf`,
  NetworkManager, or `resolvectl` refuses a write or reload, the daemon logs
  the failure and recovery command (for example `dns-restore` and the
  retained backup) and cannot guarantee the OS accepted the change.

- Windows named-pipe IPC enforces an explicit client token check before
  reading a request: SYSTEM, an enabled Administrators group, or an
  enabled INTERACTIVE group SID (S-1-5-4) are admitted (interactive-user
  parity); disabled or deny-only entries do not count and token query failures
  fail closed. Restricted commands additionally require the peer SID to be
  allowlisted (`users.conf`). Reconnect, service-stop, timezone, DNS and geo
  commands require an enabled Administrators token, so an allowlisted
  medium-integrity user cannot configure or execute privileged daemon
  operations. Clients verify the product's default pipe server token is
  LocalSystem (or same process in unit tests) before trusting replies;
  explicit custom diagnostic `--socket` paths (used by tests and advanced
  callers, not by the shipped UI/service) retain same-user trust. The pipe
  DACL still limits local access to SYSTEM/Administrators/interactive users
  and rejects remote clients.
- The daemon takes an exclusive lock on the product-wide fixed path
  `/run/<slug>/daemon.lock` before opening DNS, initializing firewall state,
  capturing or changing timezone state, applying rules, or binding the IPC
  socket. The lock is not tied to `--socket`: a second daemon given any
  `--socket` value while the first is alive is rejected before changing
  firewall, DNS, timezone, or socket state. The runtime directory
  `/run/<slug>` is created by the service's `RuntimeDirectory` or, in tests,
  by the test's private `/run` namespace; a direct/manual startup creates it
  relative to `/run` via `mkdirat` under a temporary `umask(0)` (mode
  exactly 0755) when missing. An existing directory is opened with
  `O_DIRECTORY|O_NOFOLLOW` and must be owned by root or the daemon user and
  have no special bits; an owned legacy `0750` directory is migrated to `0755`
  with `fchmod`, and any other mode is rejected (0755 is reachable but not
  writable by other local users);
  otherwise startup fails before any lock state with a recovery hint. The
  lock file is opened with `openat` relative to that validated directory fd
  with `O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK` under a temporary
  `umask(0)` so creation mode is exactly `0600`. It must be a regular
  single-link file owned by root or the daemon effective uid with no special
  bits; existing locks matching legacy/restrictive modes `0640`, `0660`,
  `0400` or `0200` are migrated to `0600` via `fchmod`, and other modes are
  rejected. `flock(LOCK_EX|LOCK_NB)` is held for the daemon lifetime; only
  `EWOULDBLOCK`/`EAGAIN` is reported as an existing instance. After flock the locked path is
  re-anchored to the open runtime-directory fd and re-checked (same
  dev/ino/owner/nlink/no-special-bits/0600), and an EACCES legacy reopen must
  return the same inode that was migrated. The validated
  default IPC socket setup is descriptor-relative through the validated
  runtime dir fd (`mw_ipc_server_open_at`): it binds a private temp socket in
  the directory (`/proc/self/fd/N/.<slug>-sock-<pid>-<random>`), captures the
  temp path inode with `fstatat` immediately after bind (not the socket fd's
  sockfs inode) behind a `have_ours` guard so failure cleanup never compares
  uninitialized identity, `fchmod` 0666, listens, then publishes atomically
  with `renameat2(RENAME_NOREPLACE)` when absent or `RENAME_EXCHANGE` over a
  stale socket; cooperating calls serialize on a nonblocking exclusive
  directory flock. Temp and published paths are re-verified against the
  captured `ours` socket dev/ino before rename/unlink. After exchange it
  verifies the displaced temp inode and published-name inode; swap-back
  happens only when the published name and displaced inode match, and cleanup
  only unlinks a temp or published entry whose socket inode it verified. Only
  `ENOSYS`/`EINVAL`/`EOPNOTSUPP` falls back to the legacy path-based
  bind/unlink helper;
  custom `--socket` paths remain legacy. The server retains its runtime dir fd
  via `F_DUPFD_CLOEXEC` until close; dirfd close unlinks only when its
  nonblocking directory flock was acquired, and legacy close takes a
  nonblocking parent-directory flock and verifies the recorded parent-dir
  dev/ino plus the published socket dev/ino before unlinking. The daemon
  closes its copy after open. The lock fd stays open until shutdown
  and the lock file is never unlinked. `mw_rc_recover`/`steadipiectl
  dns-restore` creates/opens and holds that lock for the recovery, keeping the
  runtime dir fd open through acquisition, re-anchoring the lock path with
  `fstatat` after `flock` (type/dev/ino/nlink/owner/mode against the locked
  fd), performing full metadata checks after `fchmod`, and migrating legacy
  0750 dirs and 0640/0660/0400/0200 locks; it fails closed with `MW_ERR_IO`
  when the runtime dir/lock cannot be created, opened, validated or acquired
  (no unlocked fallback), and refuses with `MW_ERR_BUSY` while a live daemon
  holds it. Every
  post-lock startup failure releases DNS, firewall, geodb, event log, signal
  fd, IPC server, runtime dir fd (if still open), and lock, and attempts to
  revert any system DNS/timezone state already applied (logging restore
  failures and retaining retry state). The lock file may remain after clean
  exit: the kernel lock, not file existence, represents ownership; it lives
  in the protected runtime directory.

- IPC uses one absolute monotonic deadline for each framed message, for both
  receive and send. Accepted daemon clients are nonblocking and serviced by
  bounded per-connection state in the poll loop (32 slots shared by requests
  and subscribers), so a slow or non-reading client cannot delay other
  clients, netlink, public-IP polling, DNS, timers, kill-switch transitions,
  or subscribers. Deadlines are enforced on every loop pass, including poll
  timeouts, and expire idle/incomplete requests and unflushed subscriber
  output (2 s); each expiry is logged. A non-subscriber connection serves
  exactly one request: once its reply is queued the daemon stops requesting
  `POLLIN` and polls `POLLOUT` until the frame flushes, then closes the
  connection. A pipelined second request is not parsed or handled (the
  client receives at most the first reply and EOF). Incremental framed
  receives reset their header/body state after each delivered frame; the
  returned body pointer stays valid until the next receive call or close.
  Accepted daemon sockets request a small `SO_SNDBUF` (kernel may
  round/double/min-clamp the 4096-byte request, so this is an approximate
  cap) so slow readers meet `POLLOUT` backpressure promptly rather than
  buffering replies in a large kernel queue; if `setsockopt` fails the
  connection is rejected. Subscriber connections receive bounded one-frame
  events; while output is pending only `POLLOUT` is polled. A queued frame
  expires 2 s after it is queued if it cannot be delivered; a full one-frame
  queue reports `MW_ERR_BUSY` rather than buffering without bound. A
  broadcast event that hits a full subscriber queue is logged as dropped and
  the subscriber stays connected; a subscriber whose ack cannot be queued is
  not marked subscribed; a subscriber whose output deadline passes is closed
  and logged. Subscribers are push-only after subscribe: the daemon polls
  input only to notice a peer close or reject an extra frame by closing and
  logging it; it never parses a second subscriber request. Every request that
  reaches a handler (valid or invalid) receives a success or structured error
  reply queued on its connection, or is explicitly logged as dropped if
  delivery fails; partially processed requests are not retained.

- The Dashboard **Background service** card lets an authorized local user
  request a clean daemon stop (`service-stop`), which removes active firewall
  rules unless **Block traffic after a clean stop** is on and restores DNS and
  timezone takeover. A clean IPC stop under systemd still checks the job list:
  an active restart job keeps the rules, while a successful job query with no
  job for this unit is treated as an ordinary clean stop. The browser native
  host allow-list excludes `service-stop`. Starting from the UI runs
  `pkexec --disable-internal-agent /usr/bin/systemctl start steadipie.service`
  with a fixed argv; the UI remains unprivileged and no shell is involved.
- The site history file is one XChaCha20-Poly1305 secretstream
  message. Its key comes from a passphrase with Argon2id; the salt and
  cost parameters are stored in the file. The passphrase is kept in a private
  key file next to it (`history.bin.key`, mode 0600 root-owned on Linux and a
  private ACL on Windows), so the daemon auto-unlocks history at startup; new
  installs generate a random key and create an empty history automatically.
  A manual passphrase unlock/create also saves the passphrase there. A stolen
  copy of the history file alone is useless without that key file, and only
  hostnames and the IP they were seen with are stored, never paths or queries.
  What this does not cover: someone who copies both files, has root, or can
  read the daemon's memory/key file can decrypt it; locking site checks is a
  temporary in-memory lock that lasts until the daemon next starts. While
  locked no key material exists in the daemon and the resolver enforces no
  site policy. Legacy passphrase-only files stay locked until unlocked once
  (which saves a key). The passphrase travels hex-encoded over the local IPC
  socket (the daemon authenticates the peer uid against
  `/etc/<slug>/users.conf` / `--users` at accept, before reading or parsing;
  runtime dir 0755 and socket mode 0666 make the allow-list the sole gate; per-uid
  pending slots and connection rate are capped); after unlock the passphrase
  is in the private key file rather than the daemon's memory. Lock now is a
  persisted UI list lock (settings.conf `history_locked`): it hides the list
  and rejects list/forget/wipe IPC until unlocked with the saved key or a
  matching passphrase, while resolver site checks keep running whenever the
  key file made the store usable. Legacy files without a key still start with
  checks off until unlocked. Deleting the key file makes an auto-generated
  history unrecoverable.

- Site checks run in the daemon's resolver, not in the browser: every
  forwarded query is reduced to its registrable domain (Public Suffix List) and, while the history is unlocked,
  refused with REFUSED when that domain was last answered on a different public IP. That is what keeps one
  site from seeing two identities, which is how accounts get linked and
  fraud checks get tripped. The daemon keeps only the newest blocked name in
  memory for the dialog and logs one line per newly blocked name. What this
  does not cover: it sees names, not pages (a site can be reached over
  already-open connections, and a name is not a session); the daemon's own
  endpoint hosts are deliberately exempt so the IP check and kill switch keep
  working; and a user can always switch the checks off by locking the history.
  The blocked name is a real refusal, not a page the browser can inspect.

- The three dialog actions all require the name the daemon most
  recently blocked, so a client cannot use them to edit the store or the rule
  list for an arbitrary host. "Allow once" is memory-only and dies with the
  identity or the daemon, "Remember" overwrites one record with the current
  IP, and "Block" writes a normal site rule that is visible on the Rules page.
  None of them weakens the kill switch. The extension consumes an allow-once
  entry on the next top-level site visit so a later reload warns again;
  resolver-only clients without the extension keep an allowed name for the
  current identity. What this does not cover: a reload after a one-visit
  allowance may resolve before the next site visit consumes it (the extension
  still intercepts the reload and later lookups are refused); a
  blocked name stays in the plaintext rules file, so the block list is readable
  by anyone who can read that file.

- Timezone changes go through `timedatectl` with an argument vector,
  never a shell, and only to zone ids that are well-formed and exist under
  `/usr/share/zoneinfo`. The daemon captures the original zone at startup and
  refuses to change anything it cannot read, so a change is always undoable;
  the clock itself and NTP are never touched. The toggle's IPC only
  ever applies validated ids, persists the original/applied pair in the
  settings file, reverts automatically on shutdown unless turned off,
  reverts on panic, and retries a leftover applied zone at the next start.
  What this does not cover: while the history is locked no zone is changed at
  all, and a user who manually changes
  the zone while one is applied is overwritten by the next restore.

- The per-app launcher runs user commands with a profile's `TZ`
  and locale in the environment and, when the daemon prepares it, inside the
  profile's cgroup v2 group, which nftables rules can then match
  (`socket cgroupv2`). It never uses a shell: the command is exec'd with an
  argument array. During `launch-prep` the root daemon verifies the
  `SO_PEERCRED` PID belongs to the caller's UID and moves the launcher process
  into the group; the forked child inherits membership. The root migration is
  required because cgroup v2 containment blocks unprivileged self-migration
  from the user session slice into the root-owned product subtree. A same-UID
  process with authorized socket access could ask the daemon to move itself
  into a profile group, so the match is a policy convenience for the user's
  own apps, not a boundary against that user. What this does not cover:
  grouping is best effort (preparation or migration failure warns and
  launches environment-only), and
  Tier 2 applies only to commands launched this way. The optional `--netns`
  mode isolates the child in a loopback-only network namespace; it
  grants no connectivity, to the host or anywhere else. The Apps screen
 launches through the same launcher with an argument array and never
  a shell; the daemon validates that every stored app names an existing
  profile. What this does not cover: the stored command is whatever the
  local user typed (the screen runs as that user, so it grants nothing new),
  and running-state badges are tracked only in the UI process's memory --
  restarting the UI or launching from the command line leaves apps running
  untracked on screen.

- WebRTC handling policy: the extension forces
  `webRTCIPHandlingPolicy` to `disable_non_proxied_udp` via the browser
  privacy API (with the `privacy`, `nativeMessaging`, per-host dNR and
  `<all_urls>` permissions described in `extension/README.md`), so pages see
  no local/private ICE candidates. `proxy_only` is more
  restrictive still but breaks peer connections without TURN-over-TCP, so
  it is not forced. What this does not cover: the setting is per profile
  and resettable outside the extension, another extension or enterprise
  policy can own it (the script then only warns), and the setting hides
  addresses at the browser layer -- whether candidates really are clean is
  not measured yet: the leak self-test reports the browser
  fact as SKIP, it is not assumed here.

- Hardened browser launch: `steadipie-run --browser …` starts
  Firefox/Chromium through the Tier 2 launcher with a dedicated per-profile
  browser directory (validated without following a final symlink, tightened
  to exact mode 0700 and kept pinned by fd) and preset prefs/flags
  (Firefox `user.js`; Chromium `--user-data-dir`/`--lang` only — its
  Preferences file is deliberately not edited).
  `privacy.resistFingerprinting` is never set: it forces UTC and would
  break alignment.
  What this does not cover: preset efficacy and `TZ`-env honoring are
  browser-version behaviour not live-tested by the developer, and a
  second instance on the same directory can corrupt the profile (the
  browsers' single-instance locking is the user's to respect).

- Extension hostname reporting: the content script reports each
  main-frame hostname to the daemon (`site-visit`), which applies the
  resolver's site-memory judgement (locked/unknown-IP/exempt/allowed-once
  pass; new sites are remembered; a site remembered on another IP is
  blocked) and, on blocked, the background redirects the tab to a local
  interstitial page offering Go back / Allow once / Remember / Block via
  the existing `site-action` command (newest blocked site only). Only
  hostnames ever reach the daemon or the log; the original URL is a
  transient interstitial parameter. The interstitial page can poll the
  read-only `site-mismatches` state through the same host while it carries
  the mismatch sequence, so desktop-side Allow once/Remember (or a daemon
  resolution when the remembered IP returns) makes the tab load its target,
  desktop-side Block sends it to `about:blank`, and a cleared or superseded
  warning explains itself instead of acting stale; an unresolved or failed
  desktop action leaves the warning pending. What this does not cover: the
  extension-layer redirect races the page load (the DNS REFUSED remains
  the hard halt when the resolver is in the path), subframe navigations
  are not reported, and a checked mismatch needs a known current IP.

- Leak self-test: `steadipiectl selftest` compares the daemon's own
  view of the world (public IP and pinned expectation, global IPv6 addresses,
  local resolver and takeover state, system timezone, kill-switch state and
  installed rules, extension activity) and prints PASS/FAIL/WARN/SKIP with a
  fix step. It sends no test packets and reads only state the daemon already
  owns plus `/proc/net/if_inet6`; the browser-only facts (ICE candidates and
  `Accept-Language`) are SKIP, on the CLI and on the Leak test screen
, because measuring them from inside the browser is still open. The
  drill runs the real state machine against a throwaway mock
  firewall backend and never touches the real table, so it is safe with a
  live VPN. What it does not cover: that the host kernel accepted a real
  ruleset (the kill-switch check looks at what the configured backend
  reports), routing of IPv6 through a tunnel, and any packet actually
  leaving the machine.

- Browser panel/mode: the daemon persists a browser protection
  mode (`browser_mode` in the settings file) and memory-only extension
  activity counters (last-seen, contexts, visits — the native host is
  the extension's only path, so its traffic is extension activity by
  construction). Mode off disables site-memory recording, overrides and
  WebRTC policy application; lookup traffic still reaches the native host and
  increments the memory-only activity counters. Hardened-only suppresses
  extension overrides. Both off and hardened-only prevent Accept-Language
  header-rule installation and remove an existing rule for a host when its
  context is fetched. The panel
  launches hardened browsers through the same user-side launcher
  as the Apps screen (never from the daemon). Mode changes reported in
  browser-context replies affect a running browser without restart (WebRTC
  is re-applied when enabled; turning off leaves a previously applied privacy
  setting until the browser resets it). Extension native-host requests time
  out after 5 s and degrade to no override/reply, and message relays send
  once in both callback and promise API styles. Counters reset on daemon
  restart; they are liveness evidence, not a log.

- VPN reconnect command: the owner may store one command (up to 8
  arguments, one per line) that the daemon runs without a shell when the
  kill switch newly blocks, at most once a minute and killed after 15
  seconds. When the daemon runs as root, only a root IPC peer can configure
  or trigger it (root-owned config or root client); allowlisted desktop
  users cannot. A persisted command is loaded only when the root/admin-written
  `reconnect_authorized = 1` marker is present; legacy unmarked reconnect
  values are ignored on upgrade until re-authorized. While blocked, the
  firewall still only allows loopback and the
  pinned endpoints, so the command can only bring the tunnel back to a
  pinned server. "Run now" on the same tab runs the saved command on
  request. Every run and setting change is logged with its result. What
  this does not cover: the command itself, its arguments, and whether the
  VPN accepts them are the owner's responsibility, and a command that
  needs a terminal or interactive input will fail.

- IP reputation check: optional, off by default. The owner enables
  it and lists up to four `https://` URL templates containing `{ip}`
  (suggested defaults fill in IPFighter and Scamalytics lookup pages; the
  list is editable). When on, the daemon sends only the current public IP
  to each listed service when the IP changes or on request, reads each
  answer by shape (IPFighter score/blacklist badge, Scamalytics fraud
  score/risk label, or a plain `clean`/`flagged` reply from the owner's own
  endpoint), and flags the IP if any source does (see
  `docs/REPUTATION.md`). A flagged verdict warns on the Dashboard and in
  the event log; the verdict is memory-only across restarts. What this
  does not cover: each listed service learns the IP, sources disagree and
  can be wrong, and a site redesign silently turns that source unknown.

- Global panic hotkey: an optional X11 helper (`steadipie-hotkey`,
  off until started from Settings) grabs Super+Shift+P on the root window
  and sends the daemon the ordinary panic command over IPC — same trust as
  the UI button, no new daemon surface. It runs as the user's own session,
  is visible as its own process, and stops on SIGTERM. What this does not
  cover: autostart (the package installs the helper binary but no session
  autostart unit exists), and Wayland, where the grab cannot see the session
  (the documented path there is a desktop shortcut bound to `steadipiectl
  panic`, see `docs/HOTKEY.md`).

- Windows desktop application: `steadipie-win.exe`
  is the shared full CUI application over the named-pipe service. It never
  runs privileged itself; it talks to the service (`-win-svc`) only and shows
  a red unreachable state when the service is down. The Windows daemon,
  firewall, DNS, history, browser host and desktop helpers behind it are
  described in the Windows entries below and in `docs/WINDOWS.md`; real-VM
  behavior still needs verification.
- Windows WFP backend: `steadipie-win-fw.exe` and the
  service policy path own one persistent WFP provider/sublayer and
  deterministic filter keys. The persistent fail-closed base contains
  block-all at ALE connect/accept for v4/v6, loopback, pinned endpoints, DNS
  53/853 drops, a blanket IPv6 drop, optional LAN ranges and (in blocked mode)
  an override block above the app band; BFE restores this base at boot. The
  dynamic runtime permits (daemon executable ALE app-id exemption, exempt
  interface LUID permits, detected tunnel LUID permits) are non-persistent and
  rebuilt on the next policy apply; after a crash/reboot only the base and
  static permits remain, failing closed until the service reapplies. Weight
  ordering mirrors Linux first-match (loopback, daemon, exempt interfaces,
  pins, DNS drops, app rules, tunnel/LAN, IPv6 drop, base block; blocked mode
  puts the override above app rules and exception/LAN permits above it).
  Policy/app/clear operations are serialized with a cross-session named mutex
  and one transaction so concurrent disarm/apply cannot leave a half-applied
  filter set. Windows local-disarm marker parity works as follows:
  `steadipie-win-fw.exe disarm` writes a private marker in ProgramData before clearing, and the
  daemon verifies/honors it before requests and state transitions, clearing
  concurrently applied tables and disabling the kill switch, with marker
  retention on clear failure and stale-marker discard at startup. What this
  does not cover: WFP live truth and filter semantics require the real
  elevated Windows VM acceptance and have not been run against a
  live BFE here.
- Windows per-app rules: `block-app`/`allow-app` match the ALE
  app-id of one executable on the outbound connect layers. They coexist with
  the kill-switch policy in a reserved key range and weight band rather than
  replacing it: `allow-app` is runtime-only and IPv4-only (Linux `direct`
  parity) and sits below kill-switch invariants and above armed tunnel/LAN
  permits, so it cannot pierce blocked mode; `block-app` is persistent and
  ordered before later app rules. App ids are derived from the file name at
  apply time — the target file must exist then, and a missing file aborts the
  transaction leaving the previous ruleset. The condition GUID and constant
  were taken from the Windows SDK headers (the MinGW headers omit them) and,
  like all WFP calls here, were cross-compiled only, not run against a live
  BFE.
- Windows local DNS resolver: the daemon forwarder binds UDP and TCP
  on the configured loopback/listen address (conflicts return `MW_ERR_INUSE`),
  applies the same standard-query validation, resolver/site policy and
  bounded upstream deadlines as Linux, retries TC-bit UDP replies over TCP,
  and uses the validated `SSL_CERT_FILE` bytes or Windows ROOT store for DoT.
  Its DoT hostname bootstrap queries Windows adapter DNS servers directly over
  TCP with a bounded deadline (skipping loopback/unspecified servers so it
  cannot recurse into itself). What this does not cover: native Windows
  system DNS takeover/restore and journaling are covered by the DNS takeover layer, DoT bootstrap through
  a system resolver that points at this listener can fail, and live Windows
  behavior awaits VM acceptance.
- Windows per-interface DNS takeover: `mw_win_dns_takeover_*` uses the
  Windows 10 19041+ `GetInterfaceDnsSettings`/`SetInterfaceDnsSettings` APIs to
  capture IPv4/IPv6 adapter and profile DNS settings for active non-loopback
  interfaces, writes a bounded checksummed journal atomically under the
  private `%ProgramData%\<slug>` directory before applying loopback resolver
  values, flushes the Windows resolver cache, and restores originals on clean
  stop, startup crash recovery or `steadipie-win-svc.exe dns-restore` (which
  refuses while the service is running). Apply/reapply/restore serialize
  through an exclusive delete-on-close `dns-takeover.lock` file inside the
  SYSTEM/Administrators-only private data directory (not squattable by an
  unprivileged user); journal reads/deletes validate the verified parent
  directory and the opened file's owner/DACL/non-reparse identity, and delete
  is flushed for durability; corrupt journals fail closed without touching DNS.
  Reapply captures and journals newly appeared interfaces before changing them.
  Truth reads through a read-only verified directory handle and compares live
  static and effective adapter DNS servers to the journal, counting unmanaged/
  mismatching interfaces as leaks; the non-elevated UI receives this result
  through service IPC. DLLs are loaded with System32-only search.
  What
  this does not cover: it does not intercept DNS-over-HTTPS on port 443 or
  arbitrary encrypted DNS, adapters that stay hidden from Windows APIs, or a
  local administrator/process with rights to edit interfaces or the journal;
  a takeover applied to only one address family still exposes the other
  family's servers to truth as a leak; live `Get/SetInterfaceDnsSettings`,
  elevation, network-event timing and real adapter restoration await the
  elevated Windows VM acceptance.
- Windows daemon protection/state: the service loads its private
  ProgramData `settings.conf` atomically and an optional `users.conf` SID
  allowlist (invalid/unreadable allowlist fails startup; without the file,
  mutating commands fall back to an Administrator-group peer, while
  read-only queries and panic remain available to authenticated interactive
  users). Every connection is rate-limited per SID. IPC handlers validate all
  JSON fields before changing state, apply the WFP policy through
  `mw_ksctl`, and persist settings before reporting success. Failed handlers
  restore in-memory and persisted settings and retry a failed rollback write
  from the tick loop; empty/corrupt `settings.conf` forces the kill switch
  fail-closed, while a clean startup otherwise arms only with `arm_at_startup`
  or adopted surviving rules and does not re-arm just because the
  persisted live enabled bit was on. IP lookups run
  in a bounded worker thread so a slow endpoint cannot stall status/panic;
  network monitor events schedule checks and DNS reapply. DNS listener swaps
  restore the old takeover and firewall DNS flag on failure; timezone accepts
  mapped IANA ids or Windows zone keys, stores original/applied state and
  reverts on panic/clean stop. What this does not cover: the daemon state
  module and shared IPC service loop are Wine-tested with fake backend
  operations; the `svc_main` SCM wrapper, real WFP/BFE interaction, real
  endpoint fetches, real DNS sockets and real timezone registry writes are
  not exercised under Wine and await elevated VM acceptance;
  local-disarm marker/auto-reapply coordination (verified marker write/read,
  clear/disables/remove, clear-failure retry, stale-marker startup discard),
  profiles/rules/apps/appearance IPC (validated and persisted atomically in
  the private data dir, with resolver rules synced to the forwarder),
  event log/export and unsafe-period tracking, encrypted site history with
  mismatch/action IPC and resolver history checks (auto-unlocked from the
  private `history.bin.key` file, created on first start; manual passphrase
  unlock/create also saves that key; passphrases hex-only and wiped from
  memory, hostnames only; new records come only from authenticated browser
  site-visit IPC), browser
  context/status, geo/reputation, leak self-test and Windows diagnostics are
  all implemented. Installation diagnostics (`diagnostics` IPC) run inside
  the daemon on Linux and Windows so the unprivileged UI does not need raw
  nftables or root-only state access (payload is bounded flat text up to 12
  checks; authorized-peer restricted). Windows executable-path rules map to WFP app-id filters
  and clear/replace the app key range in the same WFP transaction, with live
  truth reconstructed from filter descriptions and checked app-id blobs; real
  WFP app-id behavior is still VM-only. An Administrator fallback while
  `users.conf` is absent is broader than a strict per-user allowlist, though
  the installer now writes `users.conf` for the installing user (other users
  need their SID added explicitly).
- Windows CUI application: the full shared UI runs over the Windows
  named pipe. Off-frame daemon actions use Win32 worker threads with
  thread-local error/cycle state instead of forked address-space isolation;
  replies and worker arguments are copied back through synchronized slots and
  wiped after callbacks. Exports write bounded memory buffers through unique
  temp files + `MoveFileExW(REPLACE_EXISTING|WRITE_THROUGH)` with UTF-8 to
  UTF-16 path conversion. Service start uses `ShellExecuteExW` `runas` on the
  sibling `steadipie-win-svc.exe start` with fixed arguments and no shell; the
  UI stays unprivileged. Health diagnostics use the Windows check set above.
  What this does not cover: Wine renders every demo screen headlessly and
  tests worker threads/process helpers/export paths, but real Windows UI
  behavior, UAC prompt flow, tray/single-instance/autostart interaction with
  Explorer, real browser discovery and WFP
  app-id enforcement, real Windows hotkey delivery
  and conflict reporting, and installer/signing
 require real-VM checks (scripts/packaging are statically tested). The desktop
  layer adds a per-session named mutex and
  activation event (`Local\<slug>-ui-*`), a native tray icon with
  `TaskbarCreated` recovery, HKCU Run autostart (`<slug>` value with quoted
  exe path + `--minimized`), AppUserModelID and icon/version resources; the
  service-start helper's elevated child is trusted only by its sibling path
  resolution and fixed command line.
- Windows native messaging host: the same validating stdio relay runs
  as `steadipie-win-native-host.exe` with binary `_setmode`/`_read`/`_write`
  framing and the same six-command allow-list; it still forwards only
  validated frames to the named pipe. Per-user registration writes manifests
  under `%LOCALAPPDATA%\` and HKCU native-messaging keys for Chrome, Chromium,
  Edge, Brave and Firefox, stages the extension bundle with private ACLs, and
  only uses the current executable's path in the manifest. What this does not
  cover: real browser launch/registration was not exercised live on Windows
  here (Wine tests use a fake named-pipe daemon); registry keys are per-user
  HKCU; the installer registers the installing user, and other users run
  `--register` themselves.
- Windows Tier-2 launcher and hardened browser: `steadipie-win-run.exe`
  never uses a shell; it forwards an argv array to `CreateProcessW` with
  Windows quoting, passes a UTF-16 sorted environment block, and places the
  child in a kill-on-close Job Object. Profile timezone/locale come from the
  service over the named pipe; Windows profile zone keys are mapped through the
  CLDR table to IANA for `TZ`. Browser profile directories are created under
  `%LOCALAPPDATA%\<slug>\browsers\<profile>\<kind>` (or an explicit absolute
  drive `--browser-root`) with a private product DACL; ancestors are validated
  as real directories without being re-tightened, reparse points and relative
  or UNC browser roots are refused, and Firefox prefs are written atomically
  inside the private directory. Windows rules/apps normalize backslash paths
  to `/` and validate absolute executable paths (drive or UNC), rejecting
  wildcard/control characters and `..` components. `--netns` is refused with
  exit 125 (the Apps UI disables the switch and rejects stored netns rows);
  Windows cgroup roots are not used. What this does not cover: real Windows
  WFP app-id enforcement/live truth, real browser discovery/launch and ACL
  behavior, and UAC/Job Object interactions on the target OS were not run
  natively; Wine covers launcher exit codes/quoting/environment, fake browser
  argv/prefs/private dirs, rule parsing and the mock WFP policy path.
- Windows packaging and installer: `packaging/windows/build_package.py`
  packages only the six production executables, their resolved MSYS2 runtime
  DLLs, the generated extension bundles, docs and license files, and checks
  their SHA-256 manifest; it never runs the Windows binaries. The elevated
  `install.ps1` verifies every packaged file against `SHA256SUMS.txt` before
  changing the machine, stages and ACL-locks a new install tree next to
  Program Files, re-hashes staged copies, then stops and disarms existing WFP
  rules, stops product processes and swaps directories; it installs/updates
  the service, replaces the ProgramData tree DACL with SYSTEM/Administrators
  full control and Administrators ownership so LocalSystem can use it
  without granting the installing account's own SID direct write, writes the
  installing user's SID to `users.conf` whose ACL is writable only by
  SYSTEM/Administrators, creates Start Menu shortcuts and an uninstall
  registry entry whose uninstall commands request elevation, and registers the
  per-user browser host for the running account. On failure it restores
  previous binaries/service/users.conf where possible; WFP rules stay disarmed
  for manual re-arm. `uninstall.ps1` preflights missing firewall/service
  tools and reparse-point trees before touching state, unregisters that host,
  stops the service, requires `steadipie-win-fw.exe disarm` to succeed before
  removing binaries, runs the service uninstaller to restore DNS, and removes
  shortcuts/registry/Program Files (ProgramData and LocalAppData kept unless
  `-Purge`, which also rejects reparse-point trees before recursive removal).
  The elevated PowerShell script installer in the ZIP remains the single
  install implementation, and an unsigned NSIS setup wrapper embeds the same
  ZIP payload, requests elevation, extracts to a temporary directory and runs
  `install.ps1` with default options; `<slug>-win*.exe` names are retained.
  The setup wrapper adds no new install privileges or checksums beyond the
  unchanged SHA-256 verification in `install.ps1`.
  `tools/sign.ps1` is an explicit Authenticode signing hook; the current
  cross-built artifact is unsigned. What this does not cover: PowerShell
  scripts and `icacls` ACL/ownership changes were not executed on a real
  Windows host here (static/packaging tests only; use docs/WINDOWS_VM.md on an
  elevated VM), per-user HKCU native-host registration by an elevated
  different admin account belongs to that account (other users run
  `--register`/`--unregister` themselves), and public release artifacts need
  Authenticode signing before upload.
- Windows CI, release metadata and site: `.github/workflows/ci.yml`
  adds a native MSYS2 MinGW-w64 Release job and a Linux MinGW cross-build/Wine
  job whose dependencies come from `scripts/fetch_windows_cross_deps.py`.
  `.github/workflows/release-windows.yml` builds the Release ZIP, runs package
  checks and verifies the `.sha256` sidecar, but only uploads a workflow
  artifact: it never creates a GitHub Release and holds no secrets.
  `packaging/windows/release.sha256` tracks the local 0.4.8 Windows ZIP hash
  for the landing page dev-preview row; the 0.4.8 GitHub Release publishes the
  unsigned ZIP and setup `.exe` wrapper plus the Linux packages and SHA-256
  sidecars/`SHA256SUMS`, and the site links to them and to the install/VM
  docs. What this does not cover: the Windows artifacts are unsigned, and
  real elevated VM acceptance of WFP/DNS/service/installer/desktop paths
  remains required before calling a release signed/accepted.
- Windows global panic hotkey: `steadipie-win-hotkey.exe` runs as the
  normal user in an interactive desktop session and registers one combo via
  `RegisterHotKey(NULL, ..., MOD_NOREPEAT, ...)`; it has no window or shell,
  and on `WM_HOTKEY` sends only the fixed panic JSON request (id 38) over the
  named pipe. At least one modifier is required and parser inputs are bounded;
  a second program owning the combo fails registration loudly. Ctrl+C/Break
  posts `WM_QUIT` and unregisters; Settings starts/stops the helper through
  `ui_process_start` with `CREATE_NO_WINDOW` so no console window appears.
  What this does not cover: real interactive Windows hotkey delivery/conflict
  semantics and injected `WM_HOTKEY` behavior were not run natively (Wine
  tests parser, message loop, conflict and fake service request); the helper
  is not autostarted and a conflict is only visible in helper stderr (start it
  manually from a terminal to see the reason).
- Windows IPC, timezone and service: the named pipe uses a protected
  DACL (System/Administrators full control, interactive users read/write),
  rejects remote clients and is first-instance only, so another process
  cannot squat the pipe name; framing, body cap and JSON validation are the
  same bounds-checked code as Linux, and the server can read the client
  process id (no uid/gid exists on Windows). The service runs as LocalSystem
  (auto-start, installed only from an elevated prompt) and its only
  state-changing surface is the timezone: an id must be a well-formed
  Windows zone key name that exists in the registry (no path separators pass
  the shape check), the clock/NTP are never touched, the original zone is
  captured before any change and restored on stop. What this does not cover:
  the SCM install/start/stop path and live timezone setting were not run on
  a real Windows machine (MinGW compile + Wine pipe/timezone tests only).
  Interactive users can send read-only queries/panic, but state-changing
  commands require an allowlisted SID (`users.conf`), and reconnect,
  service-stop, timezone, DNS and geo commands additionally require an
  elevated Administrators token. IPC clients verify the default product
  pipe server runs as LocalSystem (explicit custom diagnostic `--socket`
  paths used by tests/advanced callers retain same-user trust). This keeps
  allowlisted medium-integrity processes from executing privileged daemon
  operations; it is not a boundary against malware already running as the
  same elevated administrator.
- Security review pass (historical note): no forbidden functions
  (`gets`, `strcpy`, `strcat`, `sprintf`, `system`, `popen`) in `src/`;
  randomness is libsodium `randombytes_buf`; the libFuzzer harnesses ran clean
  for 60 s each (IPC framing ~1.22M executions, JSON parser ~7.06M, no
  crashes); a Clang-only `-Werror` build break in the netlink reader was found
  and fixed by that run. The final product rename to SteadiPie followed; the only old-name references are the intentional cleanup guide and
  historical records. Every Windows-only path (WFP apply, SCM service
  lifecycle, live timezone setting, pipe DACL against real tokens) remains
  cross-compiled and Wine-tested only, not verified on a real Windows machine.

- Fingerprint consistency: the daemon derives a deterministic
  per-profile seed (profile name hash); the extension derives stable
  canvas/audio perturbation, screen properties, same-family UA version
  pinning, and a per-host `Accept-Language` header rule from it (installed
  only in extension/both modes). What
  this does not cover: HTTP `User-Agent` still carries the real version
  (JS pinning only); on Brave public sites the header is normalized
  back to `en-US,…` despite a correct rule (verified headlessly:
  public hostname vs local name; mechanism unresolved, tracked as a
  known issue in docs/BROWSER.md); and all of it is script-level —
  detectable by fingerprinting
  that looks for overrides. Stability, not stealth.

- Browser overrides: the extension fetches a per-host context
  from the daemon (`browser-context`: rule-matched or identity-matched
  profile, resolved timezone, locale, jittered city coordinates) through
  the native host and injects overrides into the page (geolocation,
  `Date`/`Intl` timezone defaults and explicit instants, `navigator.language(s)`,
  Intl locales). Empty fields mean no override. What this does not cover: the
  async round-trip can lose the race against fast page scripts, and on Firefox
  a locked-down page CSP can block the injection `<script>` (Chromium uses the
  declared MAIN-world script). Local `Date` getters and explicit instants are
  computed in the target zone, while `set*()` methods keep system-zone
  semantics and the subclassed `Date` remains fingerprint-detectable.
  `Accept-Language` is aligned separately by the per-host rule above (with
  the Brave public-host caveat); advanced fingerprinting can still detect
  script-level overrides, so this aligns common signals and does not promise
  invisibility.

- The native messaging host is the browser extension's only bridge
  to the daemon. It validates framing and JSON shape, accepts only the
  six browser commands the extension sends (`browser-context`,
  `site-visit`, `site-action`, `browser-status`, the read-only
  `site-mismatches` state poll, and the read-only `rules` list; anything
  else is refused host-side),
  forwards to the daemon byte for byte, and checks the reply
  id; the daemon re-validates everything and authenticates the peer uid
, so the host adds no privilege beyond the IPC any authorized
  local client already has. The poll returns only the same newest-mismatch
  fields the extension already receives from a blocked visit, plus how that
  mismatch was resolved, and cannot change state. `browser-status` also
  carries the read-only identity snapshot (current IP, approximate geo,
  matching profile/timezone/locale, version) that the extension popup shows;
  `rules` returns the configured rule list for its Sites tab. Neither adds a
  write path. Oversized frames exit
  the host (fail closed). What this does not cover: it is
  request/response only (no daemon push events forwarded yet). The browser
  extension is its only client, and the
  Tools -> Browser panel exposes extension activity, mode choice and
  hardened-launch controls.

## Update policy

Update this file whenever the architecture changes.
