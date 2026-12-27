# Windows build (M12.1-M12.4)

Status: **CUI window, WFP firewall backend (kill switch and per-app rules)
with the backend-neutral firewall policy layer, the local DNS resolver over
UDP/TCP with plain/DoT/DoH upstreams, per-interface DNS takeover with a durable
recovery journal, the service runtime with named-pipe IPC and the timezone
backend, the portable HTTP/TLS/geo/reputation layer, Windows network
monitoring plus reconnect, multiplexed named-pipe IPC with SID authorization
helpers, and service clean-stop/helper-worker infrastructure.**
`steadipie-win.exe` shows the service state and the timezone controls;
`steadipie-win-fw.exe` drives the WFP backend (M12.2, app rules M12.4);
`steadipie-win-svc.exe` is the Windows service (M12.3). The full Linux
application (IP monitor, profiles, full daemon) is not ported yet.

## HTTPS/TLS, geo and reputation (WP4)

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
network connections. No Windows UI exposes this layer yet (WP11b/WP12).

## Network monitoring and reconnect (WP5)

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

## Named-pipe IPC multiplexing and authorization (WP7)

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

`include/mw/ipc_auth.h` / `src/common/ipc_auth.c` implement the D-W4 policy:
per-user SID allowlist, public read-only queries plus `panic` for any
authenticated SID, restricted mutating commands for allowlisted SIDs, and a
per-SID token-bucket connection rate limit. The service/daemon consume these
helpers in WP8/WP11a/WP12; the old interactive-token check remains as the
reject-before-read gate for the current minimal service. Wire-level semantics
(framing, 64 KiB cap, 2 s timeout) are unchanged.

## Service runtime and helper workers (WP8)

`steadipie-win-svc.exe install` creates or updates the service in place
(automatic start, delayed auto start, description, failure actions restarting
after 5/15/60 s including non-crash failures), prepares the private ProgramData
and logs directories, and `uninstall` stops/deletes the service and removes the
service event log/empty state directories with verified non-reparse private
directory handles. Runtime startup opens the event log under ProgramData,
accepts stop/shutdown/power controls, serves `service-stop` (admin-only in the
minimal service: reply first, bounded wait for client close, then clean exit),
and on a clean stop runs DNS restore, timezone restore and WFP disarm in that
order; partial failure is logged and reported as a service-specific exit code,
while fatal startup/IPC errors restore DNS and timezone but leave firewall
rules fail-closed. `tz-set`, `tz-restore` and `service-stop` require a SYSTEM or
elevated-Administrators peer token until the per-user SID allowlist is wired
in; full allowlisting remains WP11a/WP12/WP17. The clean-stop DNS hook is now
wired to the WP10b per-interface restore/recovery module, and startup restores
a crash-left journal; the minimal service still has no forwarder, so the full
daemon applies takeover in WP11a.

`mw_win_service_clean_stop()` and `mw_win_service_prepare_paths/cleanup_paths()`
live in `src/win/service_runtime.c`. `mw_win_proc_run()`
(`include/mw/win_proc.h`, `src/common/win_proc.c`) runs CreateProcessW helper
commands without a shell in a kill-on-close Job Object with UTF-16 command-line
quoting and timeout termination; Windows reconnect now uses this shared helper.
The Windows service VM acceptance for install/upgrade/uninstall, recovery
actions, ProgramData ACLs and WFP/TZ stop behavior still requires a real
elevated Windows machine.

## Firewall policy abstraction (WP9a)

`include/mw/fw_policy.h` defines the backend-neutral kill-switch policy
(`mw_fw_policy`: pins, exempt interfaces, LAN, DNS takeover, IPv6 tunnel
allowance), neutral cgroup user rules (`mw_fw_user_rules`) and parsed live
facts (`mw_fw_live`). `ksctl` no longer stores or renders nft text: it calls
`mw_fw_apply_policy()`/`mw_fw_read_live_facts()`, and each backend compiles
the policy into its native form. The nft backend renders byte-identical Linux
output through the existing golden-tested renderers and parses live text into
the neutral facts; the mock backend keeps its test-visible nft text fixture.
The WFP backend implements the same policy hooks in WP9b (below) and its
existing text CLI path is compiled through the same filter planner.

## WFP firewall (M12.2, WP9b parity)

The backend (`mw_win_fw`, `src/fw/fw_wfp.c`) owns one WFP provider, sublayer
and deterministic filter key set. `include/mw/wfp_plan.h` / `src/fw/wfp_plan.c`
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

`mw_fw_apply_policy()` returns `MW_ERR_UNSUPPORTED` for non-empty neutral
cgroup user rules until Windows app-path mapping lands in WP15; the CLI and
future service policy path keep app rules layered as above. Policy/live/clear
operations take a cross-session named mutex and one WFP transaction, so a
concurrent `disarm` and apply linearize instead of racing half-deleted
filters. Live truth (`mw_fw_read_live_facts`) queries the installed product
filters directly: metadata on key 0 identifies armed/blocked and options, and
every required base filter, DNS drop, pin, exempt LUID (reverse-resolved to
its alias), tunnel LUID permit and blocked override is validated with its
action/layer/persistence; missing or inconsistent pieces report unknown or
mismatch rather than trusting cached state.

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

## Per-app rules (M12.4, layered WP9b)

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

## Local DNS resolver (WP10a)

`src/net/dns.c` now builds on Windows (and keeps the Linux implementation
byte-for-byte compatible): Winsock sockets are abstracted by
`src/net/net_sock.h`, with deadline-bounded nonblocking connect/read/write/wait
helpers. `mw_dns_open()`/`_open_doh()`/`_open_dot()` bind **both UDP and TCP**
listeners on the same resolved address/port; a bind conflict returns the new
`MW_ERR_INUSE` ("address or port already in use") and permission failure
returns `MW_ERR_PERM`, rolling back any partial UDP/TCP bind. `mw_dns_fd` and
`mw_dns_tcp_fd` remain the POSIX poll fds; native `mw_dns_udp_handle()` /
`mw_dns_tcp_handle()` expose the SOCKET/fd for Windows/WP11a event loops.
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
per-interface Windows DNS takeover journal and restore backend are in WP10b
(below).

The local test `steadipie-win-test-dns.exe` (`win_dns`, runs under Wine) covers
argument validation, UDP/TCP listener handles, UDP/TCP client queries through
the forwarder, truncation→TCP upstream fallback, port conflicts (UDP/TCP pair,
TCP-only and UDP-only occupants), and the explicit-server bootstrap helper.
`win_http` additionally exercises the Windows forwarder with DoT and DoH
against the loopback TLS/HTTPS fixture. Native Windows behavior (real Windows
system DNS servers, CryptoAPI root store, port 53 binding) still needs the real
VM acceptance in WP11b/WP17.

## System DNS takeover and recovery (WP10b)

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
the leak self-test (UI in WP11b/WP12). Truth opens the private data/journal
with a read-only verified-directory handle (no write attributes required);
callers that can read the private ProgramData directory, such as the
service/daemon, run it, and WP11b/WP12 surface the result over service IPC to
the non-elevated UI; `active` requires at least one live interface and no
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
network-event timing) still needs the elevated VM acceptance in WP11b/WP17;
Wine cannot validate real `Get/SetInterfaceDnsSettings`.

## Named-pipe IPC, timezone and service (M12.3)

The server also checks the client process token before the service reads a
request (`mw_ipc_win_token_trusted` / `mw_ipc_conn_peer_trusted`, BUG-108):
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

The service (`steadipie-win-svc.exe`, `src/win/svc_main.c`) owns the pipe
and the in-memory timezone state. From an elevated prompt:

```
steadipie-win-svc.exe install
steadipie-win-svc.exe start | stop | status
steadipie-win-svc.exe uninstall
```

It registers as an auto-start service running as LocalSystem named with the
product slug, serves `status`, `tz-status`, `tz-set` and `tz-restore` over
the pipe, and restores the original timezone on stop/shutdown. Launched
directly it prints that it must be started by the service manager. The
Windows window (`steadipie-win.exe`) shows the unreachable state in red
when the service is not running, and otherwise the original/current/applied
zone with Set zone / Restore original / Refresh controls.

Verified here: the pipe round-trip and timezone validation run under Wine
(`steadipie-win-test-svc.exe`, exit 0), and the window's unreachable state
renders under Wine. When the privileged timezone apply/restore is unavailable
the test prints an explicit SKIP reason; setting `MW_STRICT_SKIPS=1` requires
`MW_OK` and matching zone readback before and after restore. The SCM
install/start/stop path and a real `SetDynamicTimeZoneInformation` were
**not** executed on a Windows machine — verify them elevated on real Windows
with `MW_STRICT_SKIPS=1` (see the owner steps in the M12.3 report).

## Cross-build from Linux (MinGW-w64)

Windows 10 and Windows 11 x64 are the target floor (`_WIN32_WINNT=0x0A00`).
Install the toolchain and Wine (Wine runs the Windows tests):

```
sudo apt install gcc-mingw-w64-x86-64 wine
```

The Windows build requires libcurl, OpenSSL, libsodium and libmaxminddb
(discovered into the `mw_win_deps` interface and linked through
`mw_win_common`). Get those Windows build libraries from MSYS2 packages or a
cross-built prefix. The needed MSYS2 packages in a MinGW-w64 shell are:

```
pacman -S --needed mingw-w64-x86_64-curl mingw-w64-x86_64-openssl \
  mingw-w64-x86_64-libsodium mingw-w64-x86_64-libmaxminddb
```

For a Linux cross-build, extract or install that `mingw64` prefix and point
the toolchain at it with `MW_MINGW_PREFIX`:

```
MW_MINGW_PREFIX=/path/to/mingw64 \
cmake -S . -B build-win \
  -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-x86_64.toolchain.cmake
cmake --build build-win
ctest --test-dir build-win --output-on-failure
```

`ctest` runs the twelve Windows tests under Wine (`win_wfp_rules`,
`win_wfp_backend`, `win_svc`, `win_runtime`, `win_core`, `win_net`,
`win_ipc`, `win_service`, `win_dns`, `win_dns_takeover`, `win_http`,
`win_svc_dns_restore`). On the
Linux cross-build, `win_http` additionally needs host `python3` and `openssl`
(used to generate the temporary CA/cert and run the loopback HTTPS server);
if either is missing it falls back to running the executable's portable checks
without the live server. `win_wfp_backend` reports a documented SKIP on
non-elevated/Wine runs; use `MW_STRICT_SKIPS=1` only on a real elevated
Windows VM where a real WFP open must succeed.

This produces `build-win/steadipie-win.exe` (a GUI subsystem binary; no
console window), `build-win/steadipie-win-fw.exe` (console firewall tool),
`build-win/steadipie-win-svc.exe` (service host/manager),
`build-win/steadipie-win-test-wfp-rules.exe` (text-only render/parse),
`build-win/steadipie-win-test-wfp-backend.exe` (WFP backend link/read-only smoke),
and the portable/runtime Windows tests (`steadipie-win-test-svc.exe`,
`steadipie-win-test-runtime.exe`, `steadipie-win-test-core.exe`,
`steadipie-win-test-http.exe`, `steadipie-win-test-net.exe`,
`steadipie-win-test-ipc.exe`, `steadipie-win-test-service.exe`,
`steadipie-win-test-dns.exe`, `steadipie-win-test-dns-takeover.exe`), all
linkable and runnable under Wine. On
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
  mingw-w64-x86_64-git mingw-w64-x86_64-curl mingw-w64-x86_64-openssl \
  mingw-w64-x86_64-libsodium mingw-w64-x86_64-libmaxminddb
cmake -S . -B build-win -G "MinGW Makefiles"
cmake --build build-win
ctest --test-dir build-win --output-on-failure
```

The `-win` targets are created whenever `WIN32` is true. MSVC/Visual Studio
is not wired or tested yet; see the Windows port task sequence for the full
native app build.

## What is deliberately not there yet

- No full daemon port: the service currently serves only `status` and the
  timezone commands. IP monitoring, profiles, history and the rest of the
  Linux daemon surface have no Windows milestone task yet; the kill switch
  and the app rules on Windows are still driven by the standalone
  `steadipie-win-fw.exe` tool (M12.2/M12.4), with no UI screen for them yet.
- No Windows UI beyond the service/timezone window; the full framed UI
  stays Linux-only until the daemon port above exists.
- WFP translation is compile-checked only on this Linux host; run it under
  `--dev-revert-after` on real Windows before relying on it.
- The Linux build is unchanged and remains the only fully tested one;
  the cross-build was verified with MinGW-w64 GCC 13 under Wine, not on
  a native Windows machine or MSVC.
