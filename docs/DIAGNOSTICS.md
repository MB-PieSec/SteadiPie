# Diagnostics

`steadipiectl doctor` and the UI **Health** page run the same installation
checks from `src/common/diagnostics.c`. Both first ask the authenticated
daemon for a report using the `diagnostics` IPC command, so the checks run
with the daemon's root/CAP_NET_ADMIN privileges and the UI stays unprivileged;
if the daemon is unreachable they fall back to running the checks locally:

1. Service active (daemon socket accepts a connection)
2. Socket permissions (socket is a socket at mode 0666; runtime dir stays 0755)
3. Allow-list (`users.conf` exists, is safe, lists the current uid or root;
   parsed with the same grammar as the daemon, including trailing comments,
   CRLF, duplicate rejection, 128-byte line cap and 256-uid cap)
4. `nft` present on `PATH`
5. `nft` tables (`nft list tables` read-only; warns when the product table is absent while other tables remain, with stale-VPN-table recovery guidance; the daemon report has the privileges needed for this read; a local fallback needs root for this check)
6. `resolv.conf` mode (scans every `nameserver` line; passes only when all are
   loopback/local, warns and names a non-local fallback otherwise)
7. NetworkManager or systemd-resolved detected
8. Timezone backend (D-Bus system bus / timedated available)
9. Native-messaging manifests present and pointing at an existing helper
   (Chrome/Chromium and Firefox's canonical `/usr/lib/mozilla/...` or
   `/usr/lib64/mozilla/...` path; Debian multiarch directories are ignored)
10. Extension id set in a manifest
11. Config/data files readable (fresh installs with no files are a WARN; a
   root-only state directory that denies the current user an unprivileged stat
   is an explained WARN, never a false FAIL or "no config files yet")

Every check reports PASS/WARN/FAIL with a plain-language detail and a fix for
non-PASS results. `steadipiectl doctor` exits non-zero when any check FAILs.
The daemon report is returned as `count` plus a tab/newline-separated `entries`
text field and parsed back into the same report structure. When the daemon
reports the kill switch is disabled, an absent product nftables table is a
normal PASS (other tables such as an active VPN's `inet sing-box` are listed
in the detail without stale-VPN recovery guidance); the warning applies only
when the kill switch is enabled or the report is a local fallback.

## Windows checks

On Windows (`src/common/diagnostics_win32.c`) the same PASS/WARN/FAIL report
and redacted bundle format expose:

1. Service active over the named pipe (client connects only if the pipe DACL
   admits this user)
2. Windows service installed/running through the Service Control Manager
3. Allow-list (`users.conf` SID lines, current user SID listed; missing or
   restricted private ProgramData files are explained warnings)
4. WFP backend reachable and armed-state readable (requires elevation; runs
   as an explained warning from a normal prompt)
5. Windows time zone registry availability
6. Native messaging registry registrations for Chrome/Chromium/Edge/Brave/
   Firefox pointing at an existing helper manifest
7. Extension id configured in a registered native messaging manifest
8. Config/data files in `%ProgramData%\<slug>` readable (or warning that the
   private ACL requires elevation)

The bundle formatter and IP redaction are shared with Linux.

## Copy diagnostics (Health page)

The Health page has an **Include IP addresses in diagnostics** switch (off by
default) and a **Copy diagnostics** button. The bundle contains only:
versions, a short state summary, interface list, ruleset/truth summary, and
the last 200 event-log lines fetched over IPC. It never reads history files or
secrets; site-history/site-check log lines are dropped from the copied tail.
Unless the user opts in, IPv4/IPv6 addresses are removed from state,
interfaces, ruleset summary and log text and replaced with `<redacted-ip>`.
