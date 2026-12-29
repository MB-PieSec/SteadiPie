# Windows build

Status: **full Windows CUI application over the shared Linux UI pages,
WFP firewall backend with the backend-neutral firewall policy layer, local
DNS resolver over UDP/TCP with plain/DoT/DoH upstreams, per-interface DNS
takeover with a durable recovery journal, the Windows service daemon (IP
monitor, kill-switch state, DNS takeover, timezone, profiles/rules/apps,
history/site memory, browser context, geo/reputation, selftest and
diagnostics over multiplexed IPC), and the service runtime with named-pipe
IPC.**
`steadipie-win.exe` is the full framed CUI app (Dashboard, Profiles, Rules,
History, Apps, Browser, Leak test, Event log, Health, Settings);
`steadipie-win-fw.exe` drives the WFP backend, including app rules;
`steadipie-win-svc.exe` is the Windows service. Windows desktop lifecycle
(tray/single-instance/autostart), native messaging host, launcher/browser,
hotkey helper and installer/packaging are implemented; CI, release
packaging, docs and site are finalized for version 0.4.6. The Windows
release package remains unsigned and waits for
real-VM acceptance ([Windows VM checklist](WINDOWS_VM.md)). Related:
[Windows installation and first run](WINDOWS_INSTALL.md) ·
[threat model](THREAT_MODEL.md).

## HTTPS/TLS, geo and reputation

`src/common/http.c` uses libcurl on Windows for HTTPS GET/POST (IP check, DoH,
geo and reputation endpoints) with no proxy and no redirects. Without
`SSL_CERT_FILE`, libcurl loads the Windows system certificate store
(`CURLSSLOPT_NATIVE_CA`). When `SSL_CERT_FILE` is set, the bundle is opened
through the shared Win32 validation path (absolute path, regular non-reparse
file, trusted owner, safe DACL, non-empty), read into memory, and
passed as `CURLOPT_CAINFO_BLOB`; libcurl never re-resolves the path. Invalid
overrides and any `SSL_CERT_DIR` value fail closed. `src/net/geo.c`,
`src/net/geodb.c` (libmaxminddb), `src/net/reputation.c` and
`src/net/ipcheck.c` now build and run on Windows. The local endpoint test
creates a temporary CA and loopback HTTPS server with the host's Python 3 and
`openssl` CLI and verifies GET/POST, CA override/failure, geo/reputation
lookups, the offline MMDB fixture, and that invalid overrides make zero
network connections. Windows Settings/Health pages expose this layer through
the shared UI.

## Network monitoring and reconnect

`src/net/netmon_win32.c` enumerates adapters with `GetIfTable2` (friendly
alias/description, interface type, hardware flag, filter-interface skip),
classifies physical adapters from hardware/type metadata and tunnels from
`IF_TYPE_TUNNEL`/`IF_TYPE_PPP` plus Linux and Windows tunnel names
(WireGuard/Wintun/TAP/OpenVPN/NordLynx/Tailscale etc.), and finds the first
active preferred global IPv6 address with `GetAdaptersAddresses` (skipping
loopback, link-local, multicast and IPv4-mapped addresses). `mw_netmon_open`
registers `NotifyIpInterfaceChange`, `NotifyUnicastIpAddressChange` and
`NotifyRouteChange2`; `mw_netmon_event` returns the waitable event handle and
`mw_netmon_poll` drains the pending `MW_NET_EVENT_*` bits. `mw_netmon_fd`
returns -1 on Windows.

`src/net/gwmon_win32.c` resolves the default route with `GetBestRoute2` and
scans `GetIpForwardTable2` for policy-routed tunnel routes, excluding
loopback/link-local/multicast destinations and connected routes matching a
tunnel interface's own unicast prefix, filling the same `mw_gw_state`
consumed by the kill-switch pin gate. WireGuard peer endpoints
are Linux-only (generic netlink), so on Windows a gateway-less tunnel leaves
`peers.count == 0` and the pin gate fails closed.

`src/net/reconnect.c` keeps the argv validation and cooldown shared. On
Windows `mw_reconnect_run` builds a correctly quoted command line (spaces and
trailing backslashes included), converts it to UTF-16, starts the process
suspended with `CreateProcessW` (`CREATE_NO_WINDOW`, no shell) in a
kill-on-close Job Object, then resumes it. Timeout uses
`MW_RECONNECT_TIMEOUT_MS`; on expiry `TerminateJobObject` kills the process
and its children. Windows arguments allow backslashes for normal executable
paths; quotes remain rejected. The Windows regression test covers adapter
classification, live interface/IPv6/monitor queries, gateway lookup, quoted
argument round-trips, failure exits and the job-object timeout.

## Named-pipe IPC multiplexing and authorization

`src/daemon/ipc_win32.c` creates named-pipe instances with
`PIPE_UNLIMITED_INSTANCES` and replaces the listening instance as soon as a
client is accepted, so accepted connections stay active concurrently. The
server exposes `mw_ipc_server_event()` and connections expose
`mw_ipc_conn_read_event()`/`mw_ipc_conn_write_event()` for the Windows event
loop (`src/daemon/event_loop_win32.c`, `WaitForMultipleObjects`). Nonblocking
mode implements incremental overlapped receive into header/body state and a
single queued outbound frame with `MW_ERR_BUSY`/`MW_ERR_TIMEOUT`/`flush`
semantics matching Linux. Accepted server connections obtain the client
process id and preliminary token SID before reading (for the legacy
reject-before-read gate). After the first completed read it impersonates the
pipe client (`ImpersonateNamedPipeClient` + `OpenThreadToken`, which real
Windows only permits after reading client bytes) to refresh the authoritative
SID/trust verdict and fails closed on mismatch; the service rechecks after
reading before parsing a request. The pipe DACL grants interactive users exact
read/write/attribute/sync rights without `FILE_CREATE_PIPE_INSTANCE`, while
SYSTEM, Administrators and the daemon's own user can create instances; if
listener creation fails the next accept retries instead of permanently
disabling the server.

`include/mw/ipc_auth.h` / `src/common/ipc_auth.c` implement the authorization
policy:
per-user SID allowlist, public read-only queries plus `panic` for any
authenticated SID, restricted mutating commands for allowlisted SIDs, and a
per-SID token-bucket connection rate limit. The service/daemon consume these
helpers in the service daemon; the old interactive-token check remains
as the reject-before-read gate. Wire-level semantics
(framing, 64 KiB cap, 2 s timeout) are unchanged.

## Service runtime and helper workers

`steadipie-win-svc.exe install` creates or updates the service in place
(automatic start, delayed auto start, description, failure actions restarting
after 5/15/60 s including non-crash failures), prepares the private ProgramData
and logs directories, and `uninstall` stops/deletes the service and removes the
service event log/empty state directories with verified non-reparse private
directory handles. Runtime startup opens the event log under ProgramData,
runs the protection/state daemon with its multiplexed named-pipe event
loop, accepts stop/shutdown/power controls, serves the daemon command set after
the per-user SID allowlist check (public read-only queries plus panic allowed;
mutating commands require an allowlisted SID, with an Administrator fallback
only while `users.conf` is absent), and on a clean stop runs DNS restore,
timezone restore and WFP disarm in that order; partial failure is logged and
reported as a service-specific exit code, while fatal startup/IPC errors
restore DNS and timezone but leave firewall rules fail-closed. The DNS
recovery journal is restored before the daemon applies its configured forwarder
and takeover policy.

`mw_win_service_clean_stop()` and `mw_win_service_prepare_paths/cleanup_paths()`
live in `src/win/service_runtime.c`. `mw_win_proc_run()`
(`include/mw/win_proc.h`, `src/common/win_proc.c`) runs CreateProcessW helper
commands without a shell in a kill-on-close Job Object with UTF-16 command-line
quoting and timeout termination; Windows reconnect now uses this shared helper.
The Windows service VM acceptance for install/upgrade/uninstall, recovery
actions, ProgramData ACLs and WFP/TZ stop behavior still requires a real
elevated Windows machine.

## Firewall policy abstraction

`include/mw/fw_policy.h` defines the backend-neutral kill-switch policy
(`mw_fw_policy`: pins, exempt interfaces, LAN, DNS takeover, IPv6 tunnel
allowance), neutral cgroup user rules (`mw_fw_user_rules`) and parsed live
facts (`mw_fw_live`). `ksctl` no longer stores or renders nft text: it calls
`mw_fw_apply_policy()`/`mw_fw_read_live_facts()`, and each backend compiles
the policy into its native form. The nft backend renders byte-identical Linux
output through the existing golden-tested renderers and parses live text into
the neutral facts; the mock backend keeps its test-visible nft text fixture.
The WFP backend implements the same policy hooks below and its
existing text CLI path is compiled through the same filter planner.

## WFP firewall

The backend (`mw_win_fw`, `src/fw/fw_wfp.c`) owns one
[Windows Filtering Platform](https://learn.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page)
(WFP) provider, sublayer and deterministic filter key set. `include/mw/wfp_plan.h` / `src/fw/wfp_plan.c`
compile the neutral policy into typed filter entries (unit-tested on Linux and
Wine via `win_wfp_rules`): layers v4/v6 connect + accept, actions, weights and
persistence. Weight order mirrors the Linux first-match chain: loopback >
daemon self-exemption > exempt interfaces > pinned endpoints > DNS 53/853
drops > blocked override > app rules > tunnel/LAN permits > IPv6 drop >
blocked baseline > fail-closed base. Pinned endpoints stay above DNS drops;
DNS drops stay above LAN/tunnel permits; app rules sit below the kill-switch
invariants and above the armed tunnel/LAN permits, so app allows never pierce
a blocked state and app blocks still apply while armed.

Persistence is split deliberately:

- **Persistent fail-closed base**: the base block-all rules, loopback,
  pinned endpoints, DNS 53/853 drops, blanket IPv6 drop, optional LAN ranges
  and (only while blocked) the blocked-override block-all are marked
  persistent. BFE restores them at boot before the network is up; a crash or
  reboot leaves traffic fail-closed (only loopback/pins/explicit LAN remain).
- **Dynamic runtime permits**: the calling service executable's ALE app-id
  exemption (`steadipie-win-svc.exe` when run by the service), exempt
  interface LUID permits and detected tunnel LUID permits are non-persistent.
  Interface aliases are resolved to current LUIDs through `GetIfTable2`
  (tunnel classification mirrors `netmon_win32.c`), sorted deterministically,
  capped at 16 tunnel interfaces, and rebuilt by the next policy apply.
  Interface-alias and app-id permits therefore never become stale persistent
  LUIDs across reboot; a newly appeared tunnel waits for the next apply and
  stays blocked meanwhile (fail closed). Exempt aliases match
  case-insensitively; an alias absent from the current adapter table is
  skipped (that interface stays blocked, the policy still applies and live
  truth later reports the missing permit) rather than aborting the apply and
  risking a fail-open clear.
- Bridge/app rules are applied in the reserved app key range, separate from
  the policy key range. Applying a policy leaves app rules in place and
  applying app rules leaves the policy in place; a mixed text ruleset replaces
  both in one WFP transaction. `block-app` is persistent (safe if BFE
  restarts) and matches both IPv4/IPv6 outbound connects; `allow-app` is
  runtime-only and IPv4-only (parity with Linux cgroup `direct`), so reboot
  cannot keep an allow rule alive. `block`/`allow` app rules keep their order
  via descending weights. The backend accepts mixed kill-switch+app text and
  the standalone tool no longer rejects `--app-block`/`--allow-app`
  combinations; `--app-only` remains for app-only rules.

The Windows firewall backend connects `mw_fw_apply_policy()` to
executable-path app rules:
neutral user rules (stored with `/` separators) map to the reserved app-id
plan through `mw_wfp_plan_user_apps()`: `block` becomes a persistent IPv4+IPv6
connection block and `direct` a runtime-only IPv4 connection allow. One policy
apply replaces the policy range and app range in a single WFP transaction,
including clearing app rules when the list is empty or the kill switch blocks;
paths must exist (the app-id lookup fails the transaction otherwise) and more
than 32 app rules are rejected. Live truth (`mw_fw_read_live_facts`) queries
the installed product filters directly: metadata on key 0 identifies
armed/blocked and options, every required base filter, DNS drop, pin, exempt
LUID (reverse-resolved to its alias), tunnel LUID permit and blocked override
is validated with its action/layer/persistence, and the reserved app range is
reconstructed from app-filter descriptions and checked against fresh
`FwpmGetAppIdFromFileName0` blobs. Missing, malformed or inconsistent pieces
report unknown or mismatch rather than trusting cached state.

Policy/live/clear operations take a cross-session named mutex and one WFP
transaction, so a concurrent `disarm` and apply linearize instead of racing
half-deleted filters.

Text grammar extensions in `include/mw/wfp_rules.h` (all optional, old output
unchanged): `armed`, `dns-takeover`, `allow-ipv6-tunnel`, with `block` first
and app rules allowed after the kill-switch exceptions:

```
steadipie-win-fw.exe dry-run [--armed] [--allow-lan] [--dns-takeover]
    [--allow-ipv6-tunnel] [--pin IP:PORT]... [--allow-interface NAME]...
    [--app-block PATH]... [--app-allow PATH]... [--app-only]
steadipie-win-fw.exe apply [same options] --dev-revert-after=<seconds>
steadipie-win-fw.exe status
steadipie-win-fw.exe disarm
```

`apply` refuses to run without `--dev-revert-after`, spawns a detached reverter
that removes all product filters after N seconds unless the operator types
`keep`, and `disarm` removes them locally at any time (elevated, no daemon).
If the reverter cannot open the WFP backend or clear the rules, `apply`
reports `COULD NOT REMOVE rules` and exits nonzero. The reverter's `clear`
removes the persistent base too; if a snapshot/VM test leaves a blocking
ruleset, recovery is `steadipie-win-fw.exe disarm` in an elevated prompt.
`disarm` writes a private local-disarm marker under the product ProgramData
directory before clearing WFP rules; a running service daemon observes it on
its next loop pass or IPC request, clears any concurrently applied table and
disables the kill switch instead of re-locking the host, and removes the
marker once honored. A failed clear keeps the marker for retry; a stale marker
is discarded at daemon startup, which then applies its normal arm-at-startup
policy.

The WFP calls were cross-compiled with MinGW-w64; plan/ordering/persistence,
text render/parse and ruleset byte/limits tests run on Linux and under Wine
(`win_wfp_rules`). `steadipie-win-test-wfp-backend.exe` links the backend and
queries read-only state (`mw_fw_name`, `mw_fw_is_armed`,
`mw_fw_read_live_facts`); on a non-elevated/Wine host it asserts the
documented `MW_ERR_IO` and prints SKIP, while `MW_STRICT_SKIPS=1` requires
open, armed status and live-facts read to succeed. Live WFP/BFE behavior is
**not verified here** and requires the real elevated Windows VM matrix:

| Check | Command (elevated, snapshot recommended) | Expected |
| --- | --- | --- |
| Dry-run grammar | `steadipie-win-fw.exe dry-run --armed --dns-takeover --allow-ipv6-tunnel --allow-lan --pin 203.0.113.9:51820 --allow-interface "Ethernet"` | Prints the extended armed text; no WFP objects touched. |
| Blocked apply/revert | `steadipie-win-fw.exe apply --dns-takeover --pin <vpn-ip>:<port> --dev-revert-after=30` | Non-pin v4/v6 traffic and direct DNS 53/853 blocked; loopback/pin work; after 30 s command reports rules removed and `status` shows `armed: no`. |
| Armed apply/options | `steadipie-win-fw.exe apply --armed --dns-takeover --allow-ipv6-tunnel --allow-lan --pin <vpn-ip>:<port> --dev-revert-after=60` | Traffic through the tunnel works; direct UDP/TCP 53/853 is blocked except daemon-self/pins; LAN/IPv6-tunnel behavior as configured; `status` shows `armed: yes`. |
| Exempt interface | Add `--allow-interface "<alias>"` to an armed apply (also test different alias casing) | Traffic over that alias is permitted; a nonexistent alias is skipped (that interface stays blocked, policy still applies fail-closed; live truth/mismatch will flag it). |
| App layering | While armed, apply `--app-block C:\Apps\x.exe` (or `--app-only` separately), then reapply policy | App block still blocks x.exe; applying app-only does not remove kill-switch status; allow-app cannot pierce blocked apply (`--app-only --app-allow ...` then blocked `apply`); app path missing fails the transaction without replacing previous rules. |
| Persistent base vs dynamic | Armed apply with `--dev-revert-after=300`, snapshot/reboot or kill BFE/daemon equivalent, then inspect `status` plus outbound traffic before next apply | Persistent fail-closed base remains: block-all, loopback, pins, configured DNS drops, IPv6 drop and optional LAN ranges (no dynamic daemon/exempt/tunnel permits), so non-pin/non-LAN traffic stays blocked until next apply; `disarm` removes everything. |
| Disarm race | Start `apply --armed --dev-revert-after=20` in one elevated prompt and `disarm` near timer expiry in another; repeat | Operations serialize; final state is either cleanly disarmed (`status armed:no`) or a fully applied ruleset reclaimed by the revert timer; no failed-clear exit-0 or half-applied filter set. |
| Live truth/read-only smoke | `set MW_STRICT_SKIPS=1 && steadipie-win-test-wfp-backend.exe` with a policy installed | Backend open, armed status and `mw_fw_read_live_facts` return success; deleting a required filter/failing BFE reports unknown/mismatch through the later daemon status surface. |
| Failed revert/loud failure | Run `apply --dev-revert-after=5`, stop BFE before expiry (VM only) | Reverter exits nonzero; parent reports `COULD NOT REMOVE rules` with disarm hint; restore BFE and run `disarm`. |

## Per-app rules

Tier-2 app rules use `FWPM_CONDITION_ALE_APP_ID` with the app id from
`FwpmGetAppIdFromFileName0` on the outbound connect layers. They now coexist
with the kill-switch policy in separate deterministic key ranges and weight
bands: in blocked mode the blocked-override block sits above app rules, so an
`allow-app` can never pierce a triggered kill switch; in armed mode app rules
sit beneath the loopback/daemon/exempt/pin/DNS invariants and above tunnel/LAN
permits, so first-match ordering still works for `block-app`/`allow-app`.
`block-app` rules are persistent; `allow-app` rules are runtime-only and cover
IPv4 connects (matching Linux `direct`), so a reboot cannot preserve an allow
rule. The text grammar accepts app rules after kill-switch exceptions or alone
with `--app-only`; `--app-only` still replaces only the app range, leaving the
kill-switch policy installed. Paths must be absolute (drive letter or UNC);
the target file must exist when applied or the transaction aborts leaving the
previous ruleset intact. Up to 32 app rules per ruleset are supported.

```
steadipie-win-fw.exe dry-run --app-only --app-block C:\Apps\blocked.exe --app-allow C:\Apps\ok.exe
steadipie-win-fw.exe apply --app-only --app-block C:\Apps\blocked.exe --dev-revert-after=60
steadipie-win-fw.exe status   (kill-switch state only; app rules are not "armed")
```

As with the WFP policy above, live app-layer behavior needs the real Windows
VM matrix.

## Local DNS resolver

`src/net/dns.c` now builds on Windows (and keeps the Linux implementation
byte-for-byte compatible): Winsock sockets are abstracted by
`src/net/net_sock.h`, with deadline-bounded nonblocking connect/read/write/wait
helpers. `mw_dns_open()`/`_open_doh()`/`_open_dot()` bind **both UDP and TCP**
listeners on the same resolved address/port; a bind conflict returns the new
`MW_ERR_INUSE` ("address or port already in use") and permission failure
returns `MW_ERR_PERM`, rolling back any partial UDP/TCP bind. `mw_dns_fd` and
`mw_dns_tcp_fd` remain the POSIX poll fds; native `mw_dns_udp_handle()` /
`mw_dns_tcp_handle()` expose the SOCKET/fd for Windows daemon loops.
`mw_dns_handle()` serves UDP datagrams and `mw_dns_handle_tcp()` accepts one
length-prefixed TCP query per connection (backlog 8, 250 ms client-read and
500 ms write deadlines) so a silent local client cannot stall the single-
threaded daemon loop for the whole upstream budget; both share the same
policy/site-memory decision path. Plain UDP upstream
replies with the TC bit are retried over TCP to the same upstream (full answer
overrides; UDP clients keep the truncated reply only if fallback fails, TCP
clients get the error). DoT and DoH use the shared WFP/HTTP policy; on Windows
DoT trusts either the validated `SSL_CERT_FILE` bytes (never re-resolved by
path) or the Windows ROOT store via CryptoAPI, and drives OpenSSL with memory
BIOs so 64-bit SOCKET handles are never cast to int. Upstream bootstrap for
DoT hostnames uses `src/net/dnsquery_win32.c`: TCP A/AAAA queries against the
system adapter DNS servers (loopback/unspecified servers skipped) with a 2 s
deadline and the shared wire parser (`src/net/dns_wire.c`); the durable
per-interface Windows DNS takeover journal and restore backend are
  described below.

The local test `steadipie-win-test-dns.exe` (`win_dns`, runs under Wine) covers
argument validation, UDP/TCP listener handles, UDP/TCP client queries through
the forwarder, truncation→TCP upstream fallback, port conflicts (UDP/TCP pair,
TCP-only and UDP-only occupants), and the explicit-server bootstrap helper.
`win_http` additionally exercises the Windows forwarder with DoT and DoH
against the loopback TLS/HTTPS fixture. Native Windows behavior (real Windows
system DNS servers, CryptoAPI root store, port 53 binding) still needs the real
VM acceptance.

## System DNS takeover and recovery

`include/mw/win_dns.h` and `src/net/dns_takeover_win32.c` implement the Windows
system DNS takeover backend (requires the Windows 10 build 19041+
`GetInterfaceDnsSettings`/`SetInterfaceDnsSettings` APIs; older builds report
`MW_ERR_UNSUPPORTED`). Active non-loopback interfaces are enumerated with
`GetAdaptersAddresses`; both IPv4 and IPv6 static adapter and profile DNS
settings (`DNS_SETTING_NAMESERVER | DNS_SETTING_PROFILE_NAMESERVER`, with
`DNS_SETTING_IPV6` for the IPv6 family) are captured through the dynamic
`iphlpapi.dll` exports. `mw_win_dns_takeover_apply()` writes a bounded,
checksummed journal (`%ProgramData%\<slug>\dns-takeover.state`) atomically
with a private DACL **before** changing any interface, then sets the configured
family (an IPv4/IPv6 literal, normally `127.0.0.1`/`::1`, canonicalized) and
flushes the resolver cache through `DnsFlushResolverCache`. An existing journal
is restored first, so a crash-left takeover is never captured as the
"original". A failed apply flushes/restores every changed interface and removes
the journal; if rollback itself fails the journal is retained for recovery.
Apply, reapply and restore serialize through an exclusive delete-on-close
lock file inside the verified private data directory (`dns-takeover.lock`,
not squattable by an unprivileged user; stale crash files are reused and
removed); a live-interface capture that returns not-found is an error rather
than a silent skip.

`mw_win_dns_takeover_restore()` (and `mw_win_dns_takeover_recover()` for
startup/crash recovery) restores every recorded interface back to its original
static value (an empty original clears static DNS back to DHCP), treats
vanished interfaces as already removed, flushes the cache, and only then
deletes the journal. Partial restore/flush failures keep the journal intact
for retry. Reading and deleting the journal validate the parent directory,
owner/DACL and non-reparse file identity against the opened handle; corrupt or
truncated journals return `MW_ERR_PARSE` without touching DNS.
`mw_win_dns_takeover_reapply()` preserves original entries, captures and
journals newly appeared interfaces before changing them, re-sets live recorded
interfaces (for example after a DHCP lease reset), and flushes the cache.
`mw_win_dns_takeover_truth()` does not trust the journal alone: it compares
live static settings and effective adapter DNS servers against the journal's
takeover addresses, counting unmanaged or mismatching interfaces as leaks for
the leak self-test. Truth opens the private data/journal
with a read-only verified-directory handle (no write attributes required);
callers that can read the private ProgramData directory, such as the
service/daemon, run it, and expose the result over service IPC to the
non-elevated UI; `active` requires at least one live interface and no
leaks. System DLLs are
loaded with `LOAD_LIBRARY_SEARCH_SYSTEM32` so resolving `iphlpapi.dll`/
`dnsapi.dll` cannot plant code in an elevated service.

The service runtime (`steadipie-win-svc.exe`) restores a stale journal at
startup, re-applies the journal after network monitor events, and restores DNS
first during clean stop (before timezone and WFP disarm). The elevated recovery
command is `steadipie-win-svc.exe dns-restore` (optional explicit `DATA_DIR`
for a custom data layout); the default path refuses while the service is
running (stop it first), and `uninstall` also attempts the restore before
removing the private data directories. The local test
`steadipie-win-test-dns-takeover.exe` (`win_dns_takeover`, Wine) exercises the
journal, apply/reapply/restore/recover/truth paths, DHCP clearing, partial
failure retry, rollback, stale lock files, vanished interfaces, capture errors,
duplicate-GUID and corrupt-journal refusal through the injectable platform
backend;
`win_svc_dns_restore` runs the recovery CLI no-journal path under Wine and
`win_service` checks the service-state query. Native Windows behavior (real adapter changes, elevation,
network-event timing) still needs the elevated VM acceptance;
Wine cannot validate real `Get/SetInterfaceDnsSettings`.

## Daemon protection and state

`include/mw/win_daemon.h`, `src/win/daemon_win32.c` and
`src/win/daemon_ipc_win32.c` implement the service daemon on top of the
shared kill-switch state machine (`mw_ksctl`/`mw_killswitch`), the Windows WFP
policy backend and the DNS/takeover modules. Startup prepares the
private ProgramData/log paths, opens the configured DNS forwarder (plain
UDP/TCP, DoH or DoT), opens the firewall backend (`wfp` in production,
`mock` in tests), probes surviving product filters and adopts them fail-closed
when present, and initializes the kill switch when `arm_at_startup` is set
(or the config is unreadable/corrupt) or when surviving rules were adopted;
a live-enabled daemon with `arm_at_startup` off starts disarmed after a clean
restart. It reads `%ProgramData%\<slug>\settings.conf` (atomic save via
the shared config layer; an empty or corrupt file forces the kill switch
fail-closed) and the optional SID allowlist `users.conf`, restores a
crash-left DNS journal,
recovers a leftover applied timezone before capturing the current original,
and applies startup DNS takeover policy (startup takeover failure is reported
as degraded/partial and attempts rollback instead of leaving a half-configured
daemon).

IP monitoring uses a `CreateThread` worker so an HTTPS endpoint cannot block
status, pause, panic or IPC. The service loop drives a 100 ms tick, handles
network monitor events (scheduling a fresh check after 1 s and reapplying the
DNS takeover), and records public-IP changes in `mw_ip_state` with tunnel
state from adapter classification. Kill-switch observations update the tunnel
gateway (`mw_gwmon_lookup`) and feed `mw_ksctl_observe` /
`mw_ksctl_connection_lost`; state transitions are logged and a configured
reconnect argv command runs on a fresh block within its cooldown. Pause,
resume and panic go through `mw_ksctl_pause`/`resume`/`panic`; panic reverts
the timezone and latches blocked state until explicit resume. `set-kill-switch`
validates expected IP, pins, exemptions, LAN/IPv6/auto-resume/stop/startup
options into a WFP policy before applying, persists them, and clears the
firewall when disabled. Clean stop restores DNS, restores the timezone (when
`revert_on_exit` is on), then disarms WFP unless `block_on_stop` is enabled;
fatal startup/IPC failure restores DNS/timezone but leaves WFP fail-closed.

DNS `set-dns`/`dns-settings` drive the shared forwarder and Windows takeover
transactionally: the old takeover is restored before replacing a listener,
a new listener is opened, configured takeover is applied, and the kill-switch
DNS 53/853 flag is resynchronized through `mw_ksctl_set_config`; any failure
closes/reopens the old listener and restores the old takeover/firewall config
where possible, reporting the residual error. `status` includes requested vs
active DNS state and `dns_truth` (`ok`/`degraded`/`partial`/`rollback_failed`).
Timezone state persists Windows key names in `tz_original`/`tz_applied`, accepts
either a Windows key name or an IANA id via the CLDR mapping in
`include/mw/tz_map.h`/`src/net/tz_map.c` (for example `America/New_York` to
`Eastern Standard Time`), and keeps `tz-settings` (`revert_on_exit`,
`follow_profile`). A failed leftover restore locks timezone changes until
`tz-restore` succeeds.

IPC handlers: `hello`, `status`, `settings`/`set-settings`
(endpoints/interval), `kill-switch-settings`/`set-kill-switch`,
`reconnect-settings`/`set-reconnect`/`reconnect-run`, `tz-status`/`tz-set`/
`tz-restore`/`tz-settings`, `dns-settings`/`set-dns`, `subscribe`, `pause`,
`resume`, `panic` and `service-stop`. Commands are checked against the service SID
allowlist (`users.conf`; public read-only commands and panic are allowed
for any authenticated interactive SID, mutating commands require an
allowlisted SID, with an Administrator-group compatibility fallback only while
`users.conf` is absent); per-SID token-bucket rate limiting applies at accept.
The service loop multiplexes named-pipe connections with nonblocking
incremental receive/queued reply flush (`mw_event_loop`), keeps subscribers
for IP-changed events, and bounds client/reply lifetimes. A completed reply
keeps its connection open until the client closes it or a 1 s close grace
expires, so a Windows pipe server never drops unread reply data by closing
immediately after `WriteFile`. The Windows local-disarm marker/auto-reapply
coordination works as follows:
`steadipie-win-fw.exe disarm` writes the private marker; the daemon
honors/clears/disables and removes it.
`service-stop` replies
first, waits up to 500 ms for the reply to flush/close, then exits through the
clean-stop hooks. The local test `steadipie-win-test-daemon.exe`
(`win_daemon`, Wine) drives the state module through fake IP/DNS/timezone
operations and the mock firewall: mapping, auth/public/panic, settings
(including interval-only rescheduling, config-save failure rollback and
`config_dirty` retry), async IP check/events, kill-switch arm/pause/panic/
resume/mismatch/auto-resume and enable/disable backend-failure rollback,
Startup gating (`arm_at_startup=0` starts disarmed after a clean restart;
surviving rules are adopted), reconnect run, DNS transaction/rollback/disable,
failed reopen reporting inactive/`rollback_failed`, startup takeover retry
including a failed rollback, timezone mapping/restore and failed-apply/
failed-leftover/failed-restore marker retention, persisted leftover,
corrupt/empty/malformed settings fail-closed, malformed `users.conf` startup
refusal, armed-rule adoption, stale-IP/job success/failure guards, zero-length
IPC frame handling, subscriber limits, lowercase timezone canonicalization and
service-stop due/hooks. It also runs the shared `mw_win_service_loop_run` IPC
event loop over a real test named pipe (status, rate-limit rejection/refill,
idle-connection reaping, subscriber cap/release, broadcast IP-changed event
delivery, service-stop and stop-event clean exit). The SCM wrapper in
`svc_main` and real backends are not executed under Wine; those, plus real
WFP/BFE, networking and timezone registry changes, remain for the elevated VM
acceptance.

## Daemon data surfaces

The service IPC exposes `profiles`/`set-profiles`, `rules`/`set-rules`, `apps`/`set-apps`
and `appearance-settings`/`set-appearance` over the Windows service IPC.
Profiles, rules and apps persist atomically in `profiles.conf`, `rules.conf`
and `apps.conf` under the private ProgramData directory (a broken file is
logged and starts empty, never blocking the kill switch); appearance settings
persist in `settings.conf` with dark theme as the default. Mutating commands
require an allowlisted SID (or the no-`users.conf` Administrator fallback);
reads are public. Rules validate profile references before save, and profile
changes are rejected while a rule or app still references the old profile.
Site/domain rules are installed into the Windows DNS forwarder through
`mw_dns_set_rules()` (with daemon endpoint/DoH/DoT hosts exempted and the
current public IP updated on IP changes). Windows `cgroup` match rules are
validated as absolute executable paths (`C:/Program Files/App/app.exe` or a
UNC path; backslash input is normalized to `/`) and compiled into the shared
firewall user-rule set. They map to WFP app-id filters in the production
backend; Wine tests use the mock backend (whose text fixture accepts the same
Windows path shape) to verify the rule path and live truth.
The `win_daemon` tests cover profile/rule/app CRUD, validation and reference
protection, persistence across restart, appearance defaults/updates,
resolver-policy/endpoint-exemption sync on DNS enable/rule change, and status
truth fields.

The IPC also provides `events`, `events-export` (paged offset/chunk/next over the
service event log; export still requires an authorized SID) and
`unsafe-periods` (`start|end|cause`, with `cause` 1=paused, 2=not armed and
end=0 for an ongoing period). The daemon tracks transitions once per tick
using wall-clock seconds to match event-log timestamps. It also implements
local-disarm parity: `steadipie-win-fw.exe disarm` writes an empty private
marker file in the validated product data directory (warning but still
clearing if it cannot), and the daemon checks the verified marker on every
request and tick, clears WFP rules, disables the kill switch, and removes the
marker once honored; clear failures keep the marker and protection until a
later retry, while startup discards a stale marker and applies the normal arm-at-startup
policy. Tests cover events tail/export paging, unsafe transition periods,
marker success/clear-failure retention, firewall clear evidence through the
mock state file, and stale-marker startup discard.

Windows IPC also supports encrypted site history (`history-status`,
`create-history`, `unlock-history`, `lock-history` with hex passphrases,
`history-sites` paging, `forget-site`, `wipe-history`, `site-mismatches`,
`site-action`, `site-visit` and `set-browser-mode`). The history file
(`history.bin`) and its private key file (`history.bin.key`) live in the
private ProgramData directory. Startup auto-unlocks existing history with the
key or creates both; history stays locked only when the key is missing (legacy
passphrase-only file) or invalid. Lock now persists the UI list lock
(`history_locked` in settings.conf): the site list is hidden until unlocked
with the saved key or matching passphrase, while site checks keep running when
the key is available; a legacy keyless locked store still has checks off.
Unlocking/creating installs the site/domain resolver policy and history hook;
`unlock-history` also accepts `use_key:1` to unlock with the saved key, and
`history-sites`/`forget-site`/`wipe-history` refuse with `history locked` while
the list is hidden. Site visits use the
bundled PSL registrable domain, skip daemon endpoint/DoH/DoT hosts, support
allow-once/remember/block mismatch actions (block appends a persisted site
block rule), and reopen the unlocked resolver/history hooks on DNS swaps/IP
updates. It also provides `browser-context` (rule-matched/fallback profile, custom timezone
mapped to IANA for the browser, locale, stable per-profile/IP seed, browser
mode), `browser-status` (mode, extension counters/last-seen, current IP/family/
tunnel, profile/tz/locale snapshot), and site-visit/browser-context activity
counters. `set-browser-mode` persistence and browser-mode gating are covered by tests.

The daemon exposes `selftest` over the shared `mw_leakcheck` logic: it
gathers public IP/tunnel, Windows adapter IPv6, kill-switch/WFP armed state,
per-interface DNS takeover state, Windows timezone/profile expectation, browser
mode/counters and profile locale into paged checks, with an optional safe mock
backend drill. It also adds Windows installation diagnostics
(`src/common/diagnostics_win32.c` + shared formatting/redaction in
`diag_common.c`): service named-pipe reachability, SCM state, SID allow-list,
WFP backend reachability, Windows timezone registry, native-host registry
manifests/helper/extension id, and private config readability, with restricted
ProgramData ACLs reported as explained warnings. `launch-prep` is now a known
restricted command that returns an honest "launch preparation is not supported
on Windows" error (Windows Tier-2 launch avoids cgroups; `steadipie-win-run`
handles profiles/browsers below).
The full command surface except the Windows launcher/browser-specific behavior
is covered.

The IPC also provides `geo-settings`/`set-geo` (off, online https `{ip}` template, or
offline MaxMind MMDB opened before swapping and reopened at startup) and
`reputation-settings`/`set-reputation`/`reputation-run` over the existing
portable `geo.c`/`geodb.c`/`reputation.c`/HTTP layer. Geo and reputation
fetches run on worker threads so status/IPC stay responsive; injectable ops
let Wine tests exercise fake lookups instead of the network. Settings persist
in `settings.conf`, geo/reputation service hosts join the resolver exempt set
and site-visit exemptions, IP or endpoint changes clear stale geo/reputation
state and start fresh lookups, and `status`/`browser-context`/`browser-status`
carry country/region/city/timezone/coordinates (with deterministic per-profile
jitter in browser-context) and the aggregate reputation verdict/detail. Failed
lookups clear stale geo data honestly; failed persistence rolls settings back.

## Named-pipe IPC, timezone and service

The server also checks the client process token before the service reads a
request (`mw_ipc_win_token_trusted` / `mw_ipc_conn_peer_trusted`):
trusted tokens are SYSTEM, an enabled Administrators group, or an enabled
INTERACTIVE group SID (S-1-5-4); disabled/deny-only entries and query failures
are rejected (connection closed before `recv`).

The IPC library (`mw_ipc_*`, `src/daemon/ipc_win32.c`) keeps the same 6-byte
version+length framing and 64 KiB body cap as the Unix-socket version. The
default endpoint is `\\.\pipe\<slug>-daemon`. The pipe is created first-instance
only, with a protected DACL: System and Administrators get full control,
interactive local users get read/write, and remote clients are rejected
(`PIPE_REJECT_REMOTE_CLIENTS`). Reads and writes must finish a whole frame
within one 2-second deadline, so a client trickling bytes cannot stall service
shutdown and timezone restore. The server reads the client process id
(`GetNamedPipeClientProcessId`); there are no uid/gid on Windows, so those
fields stay -1.

The timezone backend (`mw_tz_backend_win32`, `src/net/tz_win32.c`) uses
Windows time-zone key names (for example `Central Standard Time`), **not**
IANA ids. It reads the active zone with `GetDynamicTimeZoneInformation`,
validates an id by opening its key under
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones`, and sets a
zone from that key's `TZI`/`Std`/`Dlt` values via
`SetDynamicTimeZoneInformation` (with `SeTimeZonePrivilege` enabled for the
call). Only the reported zone changes — the clock and NTP are never touched.
The shared state logic (`src/core/tz.c`) is unchanged: the original zone is
captured before the first change and restored explicitly or when the service
stops.

The service (`steadipie-win-svc.exe`, `src/win/svc_main.c`) owns the pipe and
runs the daemon (see below) with clean-stop hooks. From an elevated
prompt:

```
steadipie-win-svc.exe install
steadipie-win-svc.exe start | stop | status
steadipie-win-svc.exe uninstall
```

It registers as an auto-start service running as LocalSystem named with the
product slug and serves the daemon command set over the pipe (`hello`,
`status`, `settings`/`set-settings`, `kill-switch-settings`/
`set-kill-switch`, `reconnect-settings`/`set-reconnect`/`reconnect-run`,
`tz-status`/`tz-set`/`tz-restore`/`tz-settings`, `dns-settings`/`set-dns`,
`subscribe`, `pause`, `resume`, `panic` and `service-stop`), restoring DNS
and the original timezone and disarming WFP on clean stop unless
`block_on_stop` is set. Launched directly it prints that it must be started
by the service manager. The
Windows app (`steadipie-win.exe`) now serves the full shared CUI shell over
the named pipe and shows the unreachable state in red when the service is not
running.

Verified here: the pipe round-trip and timezone validation run under Wine
(`steadipie-win-test-svc.exe`, exit 0), and the full app's demo screens render
headlessly under Wine. When the privileged timezone apply/restore is unavailable
the test prints an explicit SKIP reason; setting `MW_STRICT_SKIPS=1` requires
`MW_OK` and matching zone readback before and after restore. The SCM
install/start/stop path and a real `SetDynamicTimeZoneInformation` were
**not** executed on a Windows machine — verify them elevated on real Windows
with `MW_STRICT_SKIPS=1`.

## Full Windows CUI application

`steadipie-win.exe` builds the same shared UI modules as Linux
(`src/ui/main.c`, shell, all ten pages, strings, daemon client, refresh, demo,
palette and brand assets). OS-specific pieces are guarded with `_WIN32` or
replaced by `src/ui/win32_desktop.c`:

- **Off-frame actions** run as Win32 worker threads instead of forked
  processes; each thread has its own TLS daemon-client cycle/error state,
  copies back the reply error code/message, and reports completion through a
  manual-reset event polled by the UI frame loop. Multiple actions can
  overlap (Panic stays responsive) and all copies are wiped on release.
- **Exports** (`export_events`, `export_sites`) accumulate bounded output in
  memory and write via a unique temp file + `MoveFileExW(REPLACE_EXISTING |
  WRITE_THROUGH)` using UTF-8 → UTF-16 paths; the Health diagnostics bundle
  uses a unique `%TEMP%` export and reads it with the shared file API.
- **Service start** resolves the sibling `steadipie-win-svc.exe` (or installed
  path), invokes `runas` via `ShellExecuteExW` with fixed `start` arguments
  and checks the exit code; the UI process stays unprivileged. Sibling helper
  resolution uses `GetModuleFileNameW` and `.exe` naming.
- **Apps/Browser launch** use `CreateProcessW` with an argv-to-Windows command
  line builder; process polling/termination uses process handles. The sibling
 `steadipie-win-run.exe` launcher and hardened browser logic are included,
 along with the global panic hotkey helper (`steadipie-win-hotkey.exe`).
- **Health** runs `diagnostics_win32` in an action thread and builds the
  shared redacted bundle; all page strings that referenced Linux command names
  have Windows wording (`steadipie-win-svc.exe`, `steadipie-win-fw.exe`,
  `%ProgramData%\<slug>\users.conf`).
- Desktop lifecycle integration is described below.

Tests: `steadipie-win-test-ui.exe` (`win_ui`) covers thread actions, Win32
process start/poll/terminate, sibling resolution, temp paths and site export;
`tests/test_win_ui.py` (`win_ui_screens`, when host Python is available) runs
the full app headlessly under Wine for every page using demo states and checks
the produced PNGs.

## Windows desktop lifecycle

`src/ui/win32_desktop.c` provides the Win32 desktop integration for the full
app:

- **Single instance/activation:** `ui_instance_acquire` creates the
  per-session named mutex/config event `Local\<slug>-ui-*`; a second launch
  sets the primary instance's activation event and exits, and the primary's
  frame/tray loop polls it and brings the window to the front.
- **Tray icon:** `ui_tray_create` registers a hidden top-level window and adds
  a `NOTIFYICONDATAW` icon (resource ID 101, loaded from `app.ico`, fallback
  system icon). Left click/double click opens the app; right click builds the
  localized Open / Settings / Event log / Quit menu. `TaskbarCreated` is
  handled to recreate the icon after Explorer restarts. `ui_tray_poll` pumps
  the window/menu messages. `--minimized` starts hidden when the tray exists.
- **Start at login:** HKCU `Software\Microsoft\Windows\CurrentVersion\Run`
  value named `<slug>` quotes the current executable and adds `--minimized`;
  enabling writes `REG_SZ`, disabling deletes the value. Availability and
  read/write failures are reported to the Settings screen.
- **Window activation:** `ui_window_bring_to_front` restores minimized CUI
  windows and calls `ShowWindow`/`SetForegroundWindow`/`SetWindowPos` on the
  native `HWND`.
- **Identity/resources:** `ui_desktop_init` sets AppUserModelID
  `MB-PieSec.<slug>`. `packaging/desktop/app.ico` (16/32/48/128 PNG entries)
  and `packaging/windows/app.rc.in` compile icon resource 101 plus version
  metadata (product/file version from the CMake project version). The installer
  adds the same icon/version resources to every production Windows executable plus
  Start Menu shortcuts and Add/Remove Programs metadata through the installer.

Tests in `win_ui` cover single-instance/activation polling, tray create/poll/
destroy, and HKCU Run enable/disable with original value restore.

## Windows native messaging host and browser registration

`src/native_host/main.c` builds as `steadipie-win-native-host.exe` with
binary stdio framing (`_setmode` + `_read`/`_write`), the same validation
allow-list (six browser commands), timeout/error replies and byte-for-byte
IPC relay as Linux. Windows-specific `src/native_host/win_register.c` adds:

- `steadipie-win-native-host.exe --register` writes per-user manifests under
  `%LOCALAPPDATA%\<slug>\native-messaging\<slug>_native_host.{chromium,firefox}.json`
  and registers them under HKCU for Chrome, Chromium, Edge, Brave and Firefox
  (`...\NativeMessagingHosts\<slug>_native_host` default value). It also
  stages the sibling `extension\chromium` and `extension\firefox` bundle into
  `%LOCALAPPDATA%\<slug>\extension` with private DACLs. `--unregister` removes
  the registry entries and manifests; `--copy-extension DEST` performs only
  the extension copy. The runtime manifest JSON path is the actual host exe
  path escaped for JSON; the extension IDs come from the same CMake variables
  as Linux.
- CMake generates the Windows extension bundle in the build and source tree
  and inspection manifests `<slug>-win-native-host.{chromium,firefox}.json`
  (using `packaging/native-messaging/windows-*.json.in`).
- Tests: `win_native_host` exercises registration/unregistration with an
  isolated test root and registry prefix, manifest contents, extension copy,
  and a framed stdio relay over a fake named-pipe daemon; Node extension tests
  (`win_extension_context/popup/webrtc/interstitial`) run when host Node is
  available.

On a Windows browser install, load unpacked `extension\chromium` or
`extension\firefox` from the installed bundle (or `%LOCALAPPDATA%\...` after
`--register`), then use the extension popup/interstitial against the service.

## Windows launcher, hardened browser and WFP app rules

`steadipie-win-run.exe` is the Windows Tier-2 launcher and hardened-browser
starter:

```
steadipie-win-run.exe [--socket PATH] [--cgroup-root PATH] [--netns]
    [--browser firefox|chromium] [--browser-root PATH]
    <profile> -- <command> [args...]
```

- It asks the Windows service over the named pipe for profiles and, for
  `follow-ip`, status timezone. `TZ` is set from the profile's custom timezone
  (Windows registry key mapped to IANA via the CLDR table, or an accepted IANA
  id) or the daemon's geo timezone; `system` and unusable ids warn and unset
  `TZ`. A non-empty profile locale sets `LANG` and `LC_ALL`; an empty locale
  leaves inherited values untouched. The environment block is UTF-16, sorted
  case-insensitively and passed with `CREATE_UNICODE_ENVIRONMENT`.
- The child starts with `CreateProcessW`: arguments are quoted with the
  Windows backslash/quote rules, the application path has `/` normalized to
  `\`, and the child is assigned to a kill-on-close Job Object before
  resuming. There is no shell. The launcher waits for the child and returns its
  exit code. `--netns` is Linux-only and exits 125 before connecting to the
  service; `--cgroup-root` is accepted for CLI compatibility and ignored
  because Windows uses WFP app-id rules, not cgroups.
- Hardened browser launch discovers Firefox or Chromium/Chrome/Edge/Brave under
  `LOCALAPPDATA`, `ProgramFiles`, `ProgramFiles(x86)`, then `PATH` (missing
  browser exits 127). Per-profile data lives under
  `%LOCALAPPDATA%\<slug>\browsers\<profile>\<kind>` (override:
  `--browser-root`): the root, profile and kind directories are created with
  private product ACLs, existing ancestors are validated as real directories
  without being re-tightened, reparse points are refused, and relative or UNC
  browser roots are refused. Firefox gets `-profile <dir>` and a rewritten
  `user.js` (`intl.accept_languages`, tracking protection, ICE host hiding);
  Chromium gets `--user-data-dir=<dir>` and `--lang=<locale>`. Extra args after
  `--` pass through unchanged; offline/profile directory failures refuse the
  launch (exit 1) rather than leaving hardened mode.
- UI: the shared Apps and Rules pages use Windows wording (`Executable path`,
  absolute executable path/pattern hint, Windows WFP enforcement text).
  Windows apps require an absolute executable path (drive or UNC); typed
  backslashes are normalized to `/` on format/compile. The Apps
  `Isolate network` switch is disabled with an unsupported hint, and Launch
  refuses stored `netns=1` rows instead of silently ignoring isolation. The
  Browser page explains the LocalAppData hardened profile; Apps and Browser
  launch the sibling `steadipie-win-run.exe` through `ui_process_start`.

Tests: `win_launcher` drives the real launcher under Wine against a fake
named-pipe daemon and the test executable copied as fake `firefox.exe` /
`chrome.exe` children, covering usage/netns/browser-root errors, unknown
profile, profile TZ mapping, follow-ip/system env, argv quoting, exit-code
propagation, private browser dirs/prefs, and Firefox/Chromium arguments.
`win_core` covers Windows executable-path parsing/validation and normalization
for rules/apps; `win_daemon` verifies a Windows-path rule applies through the
mock backend and `app_rules_truth=match`; `win_wfp_rules` covers
`mw_wfp_plan_user_apps()` block/direct mapping and rejects malformed paths.
Full Windows CTest passes 23/23 under Wine, including `win_launcher` and
`win_hotkey`.

Real Windows VM acceptance still needed: actual WFP app-id filters and live
truth extraction, real browser discovery/launch and ACL inspection, and
Job Object behavior on the target OS. Wine covers all launcher logic and fake
browser paths only; actual Windows zone mapping for every locale and real
browser profile writing are first-run checks.

## Windows global panic hotkey helper

`src/hotkey/win_main.c` builds as `steadipie-win-hotkey.exe` and implements
the Windows Global panic shortcut (default **Ctrl+Alt+P**; Settings shows and
starts it):

- `--combo TEXT` parses one or more modifiers (`Ctrl`/`Control`, `Alt`,
  `Shift`, `Win`/`Windows`/`Super`) plus a key (`A`-`Z`, `0`-`9`,
  `F1`-`F24`, Escape, Space, Tab, Enter, Backspace, Delete, Insert, Home, End,
  PageUp/PageDown, arrows, Pause, PrintScreen, CapsLock, and common
  punctuation names). Modifier-only/unknown combos exit 2; at least one
  modifier is required. `--help` exits 0.
- `RegisterHotKey(NULL, ID, mods | MOD_NOREPEAT, vk)` registers on a
  thread message queue; `MOD_NOREPEAT` suppresses key-repeat spam. A combo
  already owned by another program reports `already taken` and exits 1.
- The `GetMessageW` loop handles `WM_HOTKEY` by sending the daemon/service
  `panic` command (id 38) over the named pipe and printing sent/refused/
  unreachable; Ctrl+C/Ctrl+Break posts `WM_QUIT`, unregisters and exits 0.
- Settings starts/stops the sibling `steadipie-win-hotkey.exe` through
  `ui_process_start`/`ui_process_terminate`; `ui_process_start` now uses
  `CREATE_NO_WINDOW` so the helper (and launcher helpers) do not open a
  console window when started from the GUI.

Tests: `win_hotkey` includes the helper source for parser tests and drives the
real helper executable under Wine against a fake named-pipe service: CLI
errors, registration, a second helper on the same combo failing conflict,
`PostThreadMessageW(WM_HOTKEY)` causing one panic request, and `WM_QUIT`
graceful exit. The host-Python `win_packaging` package test is also included (24/24).

Real Windows interactive hotkey delivery, cross-process conflict reporting
and Settings Start/Stop UI behavior still need a real-VM interactive desktop
check; Wine covers logic, message loop and fake-pipe panic only. The helper
is not autostarted; the user starts it from Settings or manually.

## Windows packaging, installer and VM checklist

- **Resources:** all six production executables (`steadipie-win.exe`,
  `-win-svc.exe`, `-win-fw.exe`, `-win-run.exe`, `-win-hotkey.exe`,
  `-win-native-host.exe`) compile `packaging/windows/app.rc.in` with icon
  resources 1/101 and per-binary `FileDescription`/`OriginalFilename`/version
  metadata from CMake (`mw_win_add_resources`). The UI keeps the GUI subsystem;
  the helper tools are console binaries started with `CREATE_NO_WINDOW` from
  the GUI/installer paths.
- **Package builder:** `packaging/windows/build_package.py --build-dir DIR
  --output-dir dist/windows` collects the six executables, resolves the
  MinGW/MSYS2 runtime DLL closure with `objdump` (19 DLLs for the current
  libcurl/OpenSSL/libsodium/libmaxminddb build), adds the generated Chromium/
  Firefox extension bundles, CUI and MSYS2 license files, docs, rendered
  PowerShell scripts and a SHA-256 manifest, then writes
  `SteadiPie-<version>-windows-x64.zip` plus a `.sha256` sidecar.
  `packaging/windows/build_setup.py --zip <zip> --output-dir DIR` wraps that
  exact ZIP payload in an unsigned NSIS setup executable
  (`SteadiPie-<version>-windows-x64-setup.exe` plus `.sha256`) using
  `packaging/windows/installer.nsi.in`; `makensis` (Ubuntu `nsis`) is required.
  The native MSYS2 `win_packaging` CTest skips the setup wrapper when
  `makensis` is absent; Linux cross-Wine CI and the release workflow install
  NSIS and build/test it. The real cross-compiled Release artifacts are
  written to `dist/windows/` (gitignored).
- **Install layout:** `%ProgramFiles%\SteadiPie\` holds all six binaries,
  runtime DLLs, `extension\chromium|firefox`, docs/licenses and
  `uninstall.ps1`; `%ProgramData%\steadipie\` is the private service state
  directory (SYSTEM/Administrators-owned with a protected SYSTEM/
  Administrators-only DACL, `users.conf` writable only by SYSTEM/
  Administrators); `%LOCALAPPDATA%\steadipie\` holds per-user
  native-host/extension staging and hardened browser profiles. Start Menu
  shortcuts and an `HKLM\...\Uninstall\steadipie` entry are created; both
  uninstall entry points request elevation (the installer script itself
  requires an elevated prompt).
- **Installer choice:** the ZIP ships the elevated PowerShell script installer
  (`install.ps1`/`install.cmd`) as the single install implementation, and an
  unsigned NSIS wrapper (`SteadiPie-<version>-windows-x64-setup.exe`) embeds
  the same ZIP payload, requests elevation via its `requireAdministrator`
  manifest, extracts to a temporary directory and runs `install.ps1` with
  default options. The wrapper keeps the `<slug>-win*.exe` binary names used
  by the Windows binaries, and `makensis` is a packaging dependency. Fixed
  per-machine paths are used (`%ProgramFiles%\SteadiPie`,
  `%ProgramData%\steadipie`); custom `-InstallDir`/`-DataDir` are not options.
- **Install/upgrade (`install.ps1` / `install.cmd`, elevated):** verifies
  every packaged file against `SHA256SUMS.txt` before any machine change;
  stages the payload next to Program Files, locks its ACL and re-hashes the
  staged copies; stops and disarms an existing service, stops all product
  processes and swaps directories; runs `steadipie-win-svc.exe install`;
  replaces the ProgramData tree DACL with SYSTEM/Administrators full control
  and takes Administrators ownership; adds the installing user's SID to
  `users.conf` (preserving existing SIDs); starts the service; registers the
  per-user browser native host (`--register`); creates Start Menu shortcuts
  and the Add/Remove Programs entry. Options: `-UserSid`, `-NoServiceStart`,
  `-NoNativeHost`. On failure the previous binaries/service/users.conf are
  restored where possible (firewall rules remain disarmed and need manual
  re-arming).
- **Uninstall (`uninstall.ps1` / `uninstall.cmd`, elevated):** preflights the
  WFP/service tools and rejects reparse-point trees; unregisters the current
  user's native host, stops the service, runs `steadipie-win-fw.exe disarm`
  (aborting before removing binaries if the tool is missing or WFP cannot be
  cleared), removes the disarm marker, runs `steadipie-win-svc.exe uninstall`
  (DNS restore + service removal), removes shortcuts/registry entry and
  Program Files payload. ProgramData state is kept unless `-Purge` is passed
  (which also removes the current user's LocalAppData product directory);
  recursive deletion refuses reparse points in the target trees.
- **Signing hook:** `packaging/windows/sign.ps1.in` is rendered into
  `tools/sign.ps1` in the package; it signs every `<slug>-win*.exe` with
  `Set-AuthenticodeSignature` (SHA-256 + RFC 3161 timestamp, thumbprint or PFX)
  before packaging so `SHA256SUMS.txt` covers signed binaries. The current
  artifact is unsigned; public releases should sign before upload.
- **VM scripts/checklist:** `docs/WINDOWS_INSTALL.md` is the package
  `README-Windows.md`; `docs/WINDOWS_VM.md` is the full elevated VM acceptance
  checklist (install/verify, WFP `--dev-revert-after` drills, service crash/
  stop/DNS/timezone, UI/tray/autostart, launcher/browser/hotkey, upgrade,
  uninstall/purge, signing); `tools/vm-check.ps1` performs a read-only
  installation smoke check (payload/version resources, extension, service
  state/status, WFP status read, native-host keys, `users.conf`/SID).

Tests: `win_packaging` (`tests/test_windows_package.py`, host Python) builds a
real ZIP in a temp directory and checks template branding placeholders,
embedded PE `.rsrc`/version resources, the six executables and extension
bundles, runtime DLL closure, license/doc/tool payload, SHA256SUMS coverage/
hashes, deterministic `.sha256` sidecar, and required installer/uninstaller/
signing/VM-check script actions. Full Windows CTest now passes 24/24 under
Wine/host Python (including `win_packaging`).

Real Windows VM acceptance still needed: run `install.ps1`/`uninstall.ps1`
elevated, execute WFP/DNS/timezone/service crash/stop/recovery checks under
the VM checklist, verify PowerShell ACL/ownership and Start Menu/registry
behavior, test real browser/hotkey UI flows, and sign with a real certificate
for release. These scripts are statically tested and packaged here, not run on
a real Windows host.

## CI, release, docs and site

The project version is **0.4.6**. Windows x64 workflow coverage is in
`.github/workflows/ci.yml`:

- `windows-msys2` runs a native Windows MSYS2 MinGW-w64 Release configure,
  build and `ctest` (including `win_packaging`).
- `windows-cross-wine` installs `gcc-mingw-w64-x86-64`, `wine`, `xvfb` and `nsis`,
  fetches the MSYS2 libraries with `scripts/fetch_windows_cross_deps.py`,
  cross-builds Debug, warms the Wine prefix headlessly and runs the Wine CTest
  suite under Xvfb.

`.github/workflows/release-windows.yml` (manual dispatch or `v*` tag) builds
the Release ZIP with `packaging/windows/build_package.py`, builds the setup
`.exe` wrapper with `packaging/windows/build_setup.py`, verifies all `.sha256`
sidecars and uploads the ZIP, setup `.exe` and sidecars as a workflow artifact.
It does **not** create or upload a GitHub Release; release publishing remains a
manual, explicit step after Authenticode signing and the VM checklist.

Tracked release metadata lives in `packaging/windows/release.sha256` (current
`SteadiPie-0.4.6-windows-x64.zip` hash); `scripts/build_site.py` renders it on
the landing page as an honest dev-preview artifact. The 0.4.6 GitHub Release
publishes the unsigned Windows ZIP, the unsigned setup `.exe` wrapper, the
Linux DEB/RPM/Arch packages and their SHA-256 sidecars/`SHA256SUMS`; landing
page, README and docs link to those assets and to the install/VM guides. To
publish a future signed release, sign the binaries with `tools/sign.ps1`,
rebuild the ZIP and setup wrapper, verify `sha256sum -c`, then:

```
gh release create vX.Y.Z --title "SteadiPie X.Y.Z" --notes-file CHANGELOG.md
gh release upload vX.Y.Z SteadiPie-X.Y.Z-windows-x64.zip \
  SteadiPie-X.Y.Z-windows-x64.zip.sha256 \
  SteadiPie-X.Y.Z-windows-x64-setup.exe \
  SteadiPie-X.Y.Z-windows-x64-setup.exe.sha256
```

(Include the Linux DEB/RPM/Arch artifacts and aggregate `SHA256SUMS` too.)
Real elevated Windows VM acceptance remains pending; Wine/CI does not
substitute for WFP/DNS/installer/desktop checks on a clean Windows VM.

## Cross-build from Linux (MinGW-w64)

Windows 10 and Windows 11 x64 are the target floor (`_WIN32_WINNT=0x0A00`).
Install the toolchain and Wine (Wine runs the Windows tests):

```
sudo apt install gcc-mingw-w64-x86-64 wine python3 zstd nsis
```

The Windows build requires libcurl, OpenSSL, libsodium and libmaxminddb
(discovered into the `mw_win_deps` interface and linked through
`mw_win_common`). Get those Windows build libraries from MSYS2 packages or a
cross-built prefix. The needed MSYS2 packages in a MinGW-w64 shell are:

```
pacman -S --needed mingw-w64-x86_64-curl mingw-w64-x86_64-openssl \
  mingw-w64-x86_64-libsodium mingw-w64-x86_64-libmaxminddb
```

For a Linux cross-build, fetch those MSYS2 packages into a `mingw64` prefix
(this is what CI uses; it needs Python 3, `tar` and `zstd`) or install/extract
them manually, then point the toolchain at the prefix with
`MW_MINGW_PREFIX`:

```
python3 scripts/fetch_windows_cross_deps.py --prefix "$HOME/msys2/mingw64"
MW_MINGW_PREFIX="$HOME/msys2/mingw64" \
cmake -S . -B build-win \
  -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-x86_64.toolchain.cmake
cmake --build build-win
ctest --test-dir build-win --output-on-failure
```

`ctest` runs the Windows tests under Wine (`win_wfp_rules`,
`win_wfp_backend`, `win_daemon`, `win_svc`, `win_runtime`, `win_core`,
`win_diagnostics`, `win_ui`, `win_native_host`, `win_launcher`, `win_hotkey`,
`win_net`, `win_ipc`, `win_service`, `win_dns`, `win_dns_takeover`,
`win_http`, `win_svc_dns_restore`; plus `win_packaging` when host Python is
available and `win_ui_screens` when host Python + Wine and `win_extension_*`
when host Node are available). On the
Linux cross-build, `win_http` additionally needs host `python3` and `openssl`
(used to generate the temporary CA/cert and run the loopback HTTPS server);
if either is missing it falls back to running the executable's portable checks
without the live server. `win_wfp_backend` reports a documented SKIP on
non-elevated/Wine runs; use `MW_STRICT_SKIPS=1` only on a real elevated
Windows VM where a real WFP open must succeed.

This produces `build-win/steadipie-win.exe` (a GUI subsystem binary; no
console window), `build-win/steadipie-win-fw.exe` (console firewall tool),
`build-win/steadipie-win-svc.exe` (service host/manager),
`build-win/steadipie-win-native-host.exe` (browser native messaging host;
`--register`/`--unregister`), `build-win/steadipie-win-run.exe` (Tier-2
launcher and hardened browser), `build-win/steadipie-win-hotkey.exe` (global
panic shortcut helper),
`build-win/steadipie-win-test-wfp-rules.exe` (text-only render/parse),
`build-win/steadipie-win-test-wfp-backend.exe` (WFP backend link/read-only smoke),
and the portable/runtime Windows tests (`steadipie-win-test-svc.exe`,
`steadipie-win-test-runtime.exe`, `steadipie-win-test-core.exe`,
`steadipie-win-test-diagnostics.exe`, `steadipie-win-test-ui.exe`,
`steadipie-win-test-native-host.exe`,
`steadipie-win-test-launcher.exe`, `steadipie-win-test-hotkey.exe`,
`steadipie-win-test-http.exe`,
`steadipie-win-test-net.exe`,
`steadipie-win-test-ipc.exe`, `steadipie-win-test-service.exe`,
`steadipie-win-test-dns.exe`, `steadipie-win-test-dns-takeover.exe`,
`steadipie-win-test-daemon.exe`), all linkable and runnable under Wine. On
Linux the same tree configures and builds exactly as before — the Windows
guards in `CMakeLists.txt` only skip the Linux-only targets (daemon, CLI,
launcher, hotkey helper, tests) when the target system is Windows.

To run it without a Windows machine, Wine works:

```
CUI_SCREENSHOT=win-hello.png CUI_SCREENSHOT_FRAMES=180 wine build-win/steadipie-win.exe
```

## Native Windows build

Use the MSYS2 MinGW-w64 shell. Install the toolchain, CMake, Git and the four
dependency packages once:

```
pacman -S --needed mingw-w64-x86_64-gcc mingw-w64-x86_64-cmake \
  mingw-w64-x86_64-ninja mingw-w64-x86_64-python \
  mingw-w64-x86_64-git mingw-w64-x86_64-curl mingw-w64-x86_64-openssl \
  mingw-w64-x86_64-libsodium mingw-w64-x86_64-libmaxminddb
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-win
ctest --test-dir build-win --output-on-failure
```

The `-win` targets are created whenever `WIN32` is true. MSVC/Visual Studio
is not wired or tested yet; the full native app targets are built by the same
commands above.

## What is deliberately not there yet

- The Windows daemon covers protection/state IPC (IP monitor, kill switch, DNS
  takeover, timezone, reconnect, pause/resume/panic, service stop), profiles,
  rules, apps, appearance, event log/export, unsafe periods, local-disarm
  marker parity, site history/site memory, browser context/status, geo
  derivation, IP reputation, leak self-test and Windows diagnostics. The full
  framed UI is implemented. The standalone `steadipie-win-fw.exe` tool is still
  available for local WFP dry-run/recovery.
- Windows desktop lifecycle (tray, named-mutex single instance, autostart,
  resources/AppUserModelID), native messaging host/registration,
  launcher/hardened browser and WFP app-id rule mapping, global panic hotkey
  helper, and packaging/installer scripts, resources, signing hook and VM
  checklist are implemented as described above. CI, release package workflow,
  docs and site are finalized.
- The Windows package produced by the cross-build is **unsigned** unless
  signed with the packaging signing hook. Real elevated Windows install/upgrade/
  uninstall and the full VM acceptance checklist still need a clean Windows
  VM run; Wine/CI covers the binaries/tests and packaging contents/hashes only.
- WFP translation and WFP app-id live truth are compile-checked and portable
  plan-verified only; run them under `--dev-revert-after` on real Windows
  before relying on them.
- MSVC/Visual Studio is still not supported. The Linux build is the primary
  tested platform; the cross-build was verified locally with MinGW-w64 GCC 13
  under Wine, while the new native MSYS2 CI job has not been run in this
  environment (it runs on GitHub Actions).
