# Diagnostics (D9)

`steadipiectl doctor` and the UI **Health** page run the same installation
checks from `src/common/diagnostics.c`:

1. Service active (daemon socket accepts a connection)
2. Socket permissions (socket is a socket at mode 0666 per BUG-109; runtime dir stays 0755)
3. Allow-list (`users.conf` exists, is safe, lists the current uid or root)
4. `nft` present on `PATH`
5. `nft` tables (`nft list tables` read-only; warns when the product table is absent while other tables remain, with stale-VPN-table recovery guidance; run doctor as root for this read)
6. `resolv.conf` mode (points at local forwarder or warns)
7. NetworkManager or systemd-resolved detected
8. Timezone backend (D-Bus system bus / timedated available)
9. Native-messaging manifests present and pointing at an existing helper
10. Extension id set in a manifest
11. Config/data files readable

Every check reports PASS/WARN/FAIL with a plain-language detail and a fix for
non-PASS results. `steadipiectl doctor` exits non-zero when any check FAILs.

## Copy diagnostics (Health page)

The Health page has an **Include IP addresses in diagnostics** switch (off by
default) and a **Copy diagnostics** button. The bundle contains only:
versions, a short state summary, interface list, ruleset/truth summary, and
the last 200 event-log lines fetched over IPC. It never reads history files or
secrets; site-history/site-check log lines are dropped from the copied tail.
Unless the user opts in, IPv4/IPv6 addresses are removed from state,
interfaces, ruleset summary and log text and replaced with `<redacted-ip>`.
