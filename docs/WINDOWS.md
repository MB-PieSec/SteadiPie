# Windows build (M12.1-M12.4)

Status: **CUI window, WFP firewall backend (kill switch and per-app rules)
with the backend-neutral firewall policy layer, the service runtime with
named-pipe IPC and the timezone backend, the portable HTTP/TLS/geo/reputation
layer, Windows network monitoring plus reconnect, multiplexed named-pipe IPC
with SID authorization helpers, and service clean-stop/helper-worker
infrastructure.**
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
while fatal startup/IPC errors restore timezone but leave firewall rules
fail-closed. `tz-set`, `tz-restore` and `service-stop` require a SYSTEM or
elevated-Administrators peer token until the per-user SID allowlist is wired
in; full allowlisting remains WP11a/WP12/WP17. A missing DNS hook will be
supplied by WP10b; the current minimal service has no DNS takeover yet.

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
WFP policy compilation, live truth and full WFP parity remain WP9b, so the WFP
policy/live-fact hooks return `MW_ERR_UNSUPPORTED` while its existing text CLI
path is unchanged.

## WFP firewall (M12.2)

The backend (`mw_win_fw`, `src/fw/fw_wfp.c`) owns one persistent WFP provider,
sublayer and deterministic filter set. A ruleset is parsed from the same
line-based text grammar as `include/mw/wfp_rules.h`: `block` (required), then
`allow loopback`, optional `allow lan`, `allow IP:PORT`, `allow-if ALIAS`.
One transaction replaces the previous filters. Every object is persistent, so
BFE restores the last applied ruleset at boot before the network is up.

Because there is no Windows daemon yet, the safety controls mirror
`steadipiectl fw` in a standalone elevated console tool:

```
steadipie-win-fw.exe dry-run [--allow-lan] [--pin IP:PORT] [--allow-interface NAME]
steadipie-win-fw.exe dry-run --app-only --app-block PATH [--app-allow PATH]...
steadipie-win-fw.exe apply [same] --dev-revert-after=<seconds>
steadipie-win-fw.exe status
steadipie-win-fw.exe disarm
```

`apply` refuses to run without `--dev-revert-after`, spawns a detached reverter
that removes the rules after N seconds unless the operator types `keep`, and
`disarm` removes them locally at any time (elevated, no daemon). If the
reverter cannot open the WFP backend or clear the rules, `apply` reports
`COULD NOT REMOVE rules` and exits nonzero instead of claiming success;
recovery from a persistent ruleset is `steadipie-win-fw.exe disarm` in an
elevated prompt.

The WFP calls were cross-compiled with MinGW-w64; the ruleset render/parse
logic is unit-tested and also run under Wine. `steadipie-win-test-wfp-backend.exe`
links and calls the backend (`mw_fw_open("wfp")`) and queries read-only state
(`mw_fw_name`, `mw_fw_is_armed`) before closing; it never applies or clears
rules. On a non-elevated or Wine host it asserts the documented `MW_ERR_IO`
open failure and prints a SKIP reason; with `MW_STRICT_SKIPS=1` it requires
open plus read-only status to succeed. A live kill-switch `apply` still needs
a real elevated Windows machine with `--dev-revert-after`.

## Per-app rules (M12.4)

Tier-2 app rules use `FWPM_CONDITION_ALE_APP_ID` with the app id from
`FwpmGetAppIdFromFileName0`, on the same connect/accept layers as the kill
switch. They are a **separate ruleset form** — `block-app PATH` /
`allow-app PATH` lines with no `block` — because applying one ruleset
replaces the other: an `allow-app` must never be able to pierce a triggered
kill switch, so the renderer and parser reject any mix of the two forms,
including hand-written text. App paths must be absolute (drive letter or
UNC); the target file must exist when the rules are applied, or the whole
apply fails and the previous ruleset stays. Rules keep their given order
(first match wins, via descending filter weights), up to 32 per ruleset.

```
steadipie-win-fw.exe dry-run --app-only --app-block C:\Apps\blocked.exe --app-allow C:\Apps\ok.exe
steadipie-win-fw.exe apply --app-only --app-block C:\Apps\blocked.exe --dev-revert-after=60
steadipie-win-fw.exe status   (kill-switch state only; app rules are not "armed")
```

Note that an app-only `apply` replaces a previously applied kill-switch
ruleset (and vice versa) — the backend owns one filter set. Re-apply the
kill-switch ruleset (`apply --dev-revert-after=...`) afterwards if you need
both behaviours over time; they never coexist in one ruleset. The 32-rule
maximum at the longest valid path lengths is covered by the portable
render/parse test. As in M12.2, a live apply still needs a real Windows
machine with `--dev-revert-after`.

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

`ctest` runs the nine Windows tests under Wine (`win_wfp_rules`,
`win_wfp_backend`, `win_svc`, `win_runtime`, `win_core`, `win_net`,
`win_ipc`, `win_service`, `win_http`). On the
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
`steadipie-win-test-ipc.exe`, `steadipie-win-test-service.exe`), all linkable
and runnable under Wine. On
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
