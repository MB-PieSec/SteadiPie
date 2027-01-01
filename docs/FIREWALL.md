# Firewall (nftables)

Status: the backend, the manual commands, the daemon's kill switch, and a
systemd unit ordered before the network exist. The package installs the unit
(and the native-messaging manifests and hotkey binary), then its post-install
hook (Debian `postinst`, RPM `%post`, Arch `post_install`) enables and starts
the service. The daemon starts **disarmed** by default; the
persisted Settings -> Kill switch -> "Arm the kill switch at startup"
setting arms it at boot when you choose.

## What it touches

One dedicated [nftables](https://wiki.nftables.org/wiki-nftables/index.php/Main_Page)
table only: `inet <product slug>` (today `inet steadipie`). Every
apply writes the complete ruleset to a private temp file (`0600`, removed right
after) and hands it to `nft -f`, which applies it as one transaction. Tables we
did not create are never flushed, edited, or deleted. The public API refuses an
empty ruleset, so a bug cannot silently unblock everything.

`disarm` is the same mechanism with the smallest ruleset that removes our
table, so it is safe to run when nothing is applied.

## The ruleset

`steadipiectl fw dry-run` prints the blocked ruleset without running anything
(the daemon also installs a separate persistent armed baseline described below):

```
# steadipie: generated kill-switch ruleset; replaced as a whole, do not edit
table inet steadipie { }
delete table inet steadipie
table inet steadipie {
    chain output {
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        ip daddr 127.0.0.0/8 accept
        ip6 daddr ::1 accept
        meta mark 0x4d570001 accept
        meta nfproto ipv4 udp sport 68 udp dport 67 accept
        ip6 daddr { fe80::/10, ff02::/16 } udp sport 546 udp dport 547 accept
        ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
        ip daddr 203.0.113.9 tcp dport 51820 accept
        ip daddr 203.0.113.9 udp dport 51820 accept
        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept
        ip6 daddr { fc00::/7, fe80::/10 } accept
    }
}
```

- Only **output** is filtered. Egress is where identity leaks happen; inbound
  filtering is not part of this ruleset.
- Loopback is always allowed: `oifname "lo"` plus destination `ip daddr
  127.0.0.0/8` / `ip6 daddr ::1`. The destination rules cover local
  transparent-proxy/redirect setups whose nft `redirect` rewrites output to a
  loopback local port before this chain runs; they cannot admit
  external egress.
- `meta mark 0x4d570001` is the daemon's own traffic: its HTTPS sockets and its
  DNS lookups carry `SO_MARK` with that value. Without it the daemon could
  never check the IP again, and the machine would stay blocked forever. A mark
  is per-socket and unguessable for other programs; they cannot opt in.
- DHCPv4/DHCPv6 client packets and link-local ICMPv6 router/neighbor discovery
  are always allowed so a new boot can renew a lease and keep IPv6 on-link
  discovery working. DHCPv4 is limited to IPv4 source port 68 and destination
  port 67; DHCPv6 and discovery are limited to the DHCP client/server ports and
  `fe80::/10`/`ff02::/16` destinations, never ordinary LAN or internet traffic.
- While blocked, UDP/TCP port 53 to the current IPv4 default-route gateway is
  allowed as a marked bootstrapping exception (`steadipie-dns-bootstrap`) so a
  VPN client that resolves its server by hostname can reconnect; the rule is
  emitted only in the blocked ruleset, never in the `ARMED_OK` baseline, and
  is removed when the gateway disappears. DNS-takeover drops still come before
  it, so active DNS takeover continues to block direct LAN DNS. Other LAN
  traffic remains blocked unless `--allow-lan` is set.
- `--pin IP:PORT` allows tcp and udp to that literal address and port (covers
  WireGuard and OpenVPN). Hostnames are rejected: resolving DNS to find the
  kill-switch exception would defeat it.
- `--allow-lan` allows the usual private IPv4 ranges and IPv6 ULA/link-local.
- Interface exemptions add one line such as
  `oifname { "wg0", "eth0.100" } accept`. An interface is only exempt when the
  user explicitly names it; a newly created adapter stays protected. Names are
  validated (`[A-Za-z0-9_.:-]`, shorter than IFNAMSIZ) before they reach nft
  text.
- The first three lines replace our table as a whole: create-if-missing, delete,
  recreate. Repeating an apply cannot stack rules.

## Commands

`fw dry-run` needs neither root nor nft. `fw status` needs root because it asks
nft. `apply` and `disarm` need root.

```
steadipiectl fw dry-run [--pin IP:PORT]... [--allow-lan]
steadipiectl fw apply --dev-revert-after=SEC [--pin IP:PORT]... [--allow-lan]
steadipiectl fw status
steadipiectl disarm
```

`fw apply` **requires** `--dev-revert-after` (1..3600 seconds). The revert is a
detached child, so it still fires if the CLI is killed or its terminal closes.
On a terminal you may type `keep` to cancel the revert and retain the rules;
remove them later with `disarm`. Ctrl-C kills only the CLI; the timer still
removes the rules. If the timer cannot remove the rules, the CLI prints a
`COULD NOT REMOVE rules` error with the `disarm` recovery hint and exits
nonzero.

`steadipiectl disarm` runs locally and needs no IPC, so it works when the
daemon is dead or was never started. Before clearing the table it writes a
root-owned marker (`/run/<slug>/local-disarm`, inside the same validated
`0755` runtime directory as `daemon.lock`). A running daemon sees the marker
before its next state change or settings sync, clears any concurrently-applied
table, and disables the kill switch instead of re-locking the host;
the marker is removed once honored. If no daemon is running, the marker is
stale and is discarded on the next daemon startup, which applies its normal
arming policy. If the marker cannot be written (for example a read-only
runtime directory), `disarm` still clears the table but warns; stop the daemon
if it later re-applies rules. It is the emergency recovery command.

## Kill switch in the daemon

The daemon always opens the firewall backend so the UI can arm/disarm live.
At startup it is armed only when `ks_arm_at_startup=1` (persisted "Arm the
kill switch at startup", default off) or when the explicit CLI startup-arm
override is given; a fresh service with no config runs disarmed. With
`--kill-switch` the daemon uses the explicit CLI path and requires an
`--expect-ip` (nothing is adopted silently); with the nft backend it needs
root:

```
steadipie-daemon --expect-ip 203.0.113.9 \
    --pin 203.0.113.9:51820 [--allow-lan] [--auto-resume SEC] \
    [--fw-backend nft|mock] ...
```

(`--kill-switch` is still accepted for an explicit CLI startup arm and is
required by the CLI kill-switch value flags; the packaged service does not
pass it.)

- **Startup is fail-closed.** The blocking ruleset is installed before the first
  check, with the current pins, so a restart while a block was left behind
  cannot forget them. A check that sees a different address or fails keeps the
  block (network down, VPN still connecting). Until the controller has reached
  `armed-ok` once after startup, the first check that observes the expected IP
  and verifies the pins installs the persistent armed baseline automatically,
  even with `--auto-resume 0`; waiting for the VPN at boot is not a runtime IP
  change. A panic latch still blocks that automatic first arm. After the first
  `armed-ok`, a later mismatch only re-arms through `--auto-resume` or an
  explicit resume. A wrong expected IP keeps the machine offline until the
  expected IP appears, you resume, you fix the expected IP in settings, or you
  disarm.
- `ARMED_OK` always installs a persistent default-deny armed baseline
  (`mw_nft_ruleset_armed()`), even when no user cgroup rules exist. It is not
  policy-accept and not unfiltered. Output policy is `drop`; first-match order
  is loopback accept; daemon mark accept; DHCPv4/DHCPv6 and link-local ICMPv6
  discovery accepts; configured exempt interfaces accept;
  pinned endpoints accept (tcp and udp); DNS-takeover udp/tcp 53 and 853 drops
  when enabled; compiled user cgroup block/direct statements; IPv4
  tunnel-interface accept over kernel link kinds `tun`, `wireguard`, `vti`,
  `gre`, `sit`, `ip6tnl`, `ipip` (covering custom-named TUN/WireGuard/tunnel
  devices such as xray/sing-box `throne-tun`) and the recognized name patterns
  (`tun*`, `wg*`, `ppp*`, `tap*`, `ipsec*`, `vti*`, `gre*`, `sit*`,
  `nordlynx*`, `tailscale*`, `utun*`, `zt*`); IPv6 tunnel-interface accept
  only when
  `--allow-ipv6-tunnel` is enabled; optional LAN ranges; and a final IPv6 drop.
- DNS-takeover drops precede user cgroup rules, so a `direct` cgroup accept
  cannot bypass them.
- A later mismatch replaces the baseline with the blocked ruleset in one
  transaction. When the expected IP returns within `--auto-resume` seconds, or
  after a resume or pause expiry, the table is replaced with the previous armed
  baseline or blocked rules.
- `PAUSED_BY_USER` and disabled states are the only states that clear the
  product table. Resume and pause expiry restore the previous armed baseline or
  blocked rules.
- A failed IP check is logged and feeds `MW_KS_EV_CONNECTION_LOST`, because an
  endpoint outage cannot be told apart from a broken tunnel: `ARMED_OK`
  transitions to `BLOCKED_NO_CONNECTION` and the blocking ruleset is applied
  (fail-closed). User controls are available in the UI whenever the
  daemon is running; the backend is always open and the UI can arm/disarm
  without restarting the service. An explicit local `disarm` marker disables
  the kill switch instead of letting the next failed check re-lock the host.
- Checks keep working while blocked: the daemon resolves its endpoint hostnames
  through its own marked DNS client (the system nameservers over TCP, preferring
  systemd-resolved's upstream list) and its HTTPS sockets carry the same mark. A
  normal `getaddrinfo()` would open an unmarked socket and be dropped, which
  would make a hostname endpoint unrecoverable. The client is deliberately tiny
  (no cache, no search domains, no `/etc/hosts`) and remains the daemon's own
  endpoint resolver; the configurable local forwarder is separate.
- A clean stop (SIGTERM/SIGINT, including `systemctl stop`) removes the
  firewall table by default so the machine is not left offline; set
  `ks_block_on_stop` / `--block-on-stop` (Settings -> Kill switch -> Block
  traffic after a clean stop) to keep the rules instead. A crash (`kill -9`)
  or a systemd `restart` job leaves the installed ruleset in place (fail
  closed / no gap). `steadipiectl disarm` is the local recovery command.
- `steadipiectl status` reports the state (`init`, `armed-ok`,
  `blocked-ip-changed`, ...) and the expected IP.
- `--fw-backend mock` runs the same logic without touching the host. It is for
  development and the tests only.

## Dashboard controls

With the daemon running, the UI can request actions over IPC (arming is
available even when the service started disarmed):

- **Pause for 5 minutes** requires confirmation. The daemon temporarily removes
  the product table, logs the pause, and restores the previous armed baseline
  or blocked rules when its monotonic timer expires. The timer also runs
  without an IP endpoint configured.
- **Resume protection** requires confirmation and only works while blocked or
  paused. A network change noticed during a pause keeps the firewall blocked.
- **Panic** immediately applies the blocking rules and latches them against
  auto-resume until the user explicitly resumes. The daemon logs the action.

The UI does not alter the firewall itself; the daemon validates every command.
A pause intentionally allows traffic without the kill switch, so avoid pausing
when you need continuous protection.

## Boot ordering

`packaging/systemd/service.in` becomes `<slug>.service` in the build directory
and is installed as `/usr/lib/systemd/system/<slug>.service` by the package.
The post-install hook enables and starts it; the daemon starts **disarmed** unless
`ks_arm_at_startup` is on (default off). The unit starts before the
network:

- `DefaultDependencies=no`, `Before=network-pre.target`,
  `Wants=network-pre.target dbus.socket`, `After=local-fs.target dbus.socket`
  and `Conflicts=shutdown.target`; the D-Bus socket ordering keeps early-boot
  timezone restore from racing timedated.
- `Type=notify`: the daemon sends `READY=1` after the blocking ruleset is
  installed when armed, or immediately when disarmed, so `network-pre.target`
  waits for filtering whenever protection is armed. It also sends periodic
  `WATCHDOG=1` keepalives (`WatchdogSec=60`); a hung daemon is restarted
  (`Restart=on-failure`) while installed rules persist. No libsystemd is
  linked.
- Restart/directory defaults: `RuntimeDirectory`=0755 with
  `RuntimeDirectoryPreserve=yes` (so `/run/<slug>` crash-recovery state
  survives restarts and stops until `dns-restore` restores it or reboot clears
  tmpfs), `StateDirectory`=0700, `ConfigurationDirectory`=0755,
  `LogsDirectory`=0750.
  `ExecStartPre` creates
  `/sys/fs/cgroup/<slug>-run` with full privileges before the daemon's reduced
  capability set (the cgroupfs root is 0555 here); per-app grouping stays off
  with a warning if creation fails. The optional root-owned
  `/etc/<slug>/daemon.conf` can still supply `MW_DAEMON_ARGS` for extra flags
  (for example `--endpoint ...`); it is not required for a fresh start.
  Expected IP, pins and "Arm at startup" live in the persisted settings
  (Settings -> Kill switch or `settings.conf`).
- Hardening keeps nft, `resolv.conf`/NetworkManager drop-in writes and
  timezone changes working: `ProtectSystem=yes` (/usr read-only, /etc
  writable; `full` also makes /etc read-only and breaks DNS takeover),
  `ProtectHome=yes`, `PrivateTmp=yes` (atomic nft temp file uses
  the private `/tmp`), `NoNewPrivileges=yes`, `ProtectKernelTunables=yes`,
  `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `ProtectClock=yes`,
  `RestrictRealtime=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`,
  `SystemCallArchitectures=native`, `RestrictAddressFamilies=AF_UNIX AF_INET
  AF_INET6 AF_NETLINK`, and `CapabilityBoundingSet=CAP_NET_ADMIN
  CAP_NET_BIND_SERVICE CAP_CHOWN`. Deliberately skipped: `ProtectSystem=strict`
  (blocks `/etc` DNS-takeover writes), `ProtectControlGroups=yes` (daemon
  creates cgroup directories), `PrivateNetwork=yes` (nft/netlink/DNS need the
  network), and `DynamicUser`/`User`/`Group` (root-owned `/etc` writes and
  root/Polkit helpers). See `docs/INSTALL_TEST.md` for the per-directive
  compatibility table. The daemon also applies its own capability drop and
  `PR_SET_NO_NEW_PRIVS` at startup; see `docs/PRIVILEGES.md`.

Enabling "Arm at startup" is a deliberate decision: with no VPN integration
the machine stays offline until a check actually sees the expected IP (or you
run `steadipiectl disarm`). A wrong expected IP keeps the machine offline after
reboot until you stop the service, disarm and fix the configuration. That
failure mode is the point of a kill switch, but it is sharp; do not turn it on
for a machine you cannot get a console on. DHCP/NDP bootstrap is always
allowed, and while blocked the current IPv4 default-route gateway is allowed on UDP/TCP port 53 so a VPN client that
connects by hostname can resolve its server. Other LAN traffic still needs
"Allow LAN traffic"; active DNS takeover still drops direct 53/853 first.

## Testing policy

Never test firewall changes on the host without the revert timer. Prefer a
throwaway network namespace:

```
unshare -rmn bash
ip link set lo up
# ... run apply/disarm here; nothing outside the namespace changes
```

The backend executes the system `nft` binary found through `PATH`. systemd's
default service `PATH` includes `/usr/sbin`, so the unit needs no override.

`tests/integration/killswitch.sh` is that test, made repeatable. It is gated by
`MW_ALLOW_INTEGRATION=1` (AGENTS.md §12), so a plain `ctest` reports it as
skipped:

```
MW_ALLOW_INTEGRATION=1 ctest --test-dir build -R integration --output-on-failure
```

It puts everything in its own network and mount namespace: its own nft table,
its own `/etc/resolv.conf` and test CA, a veth pair, and a local DNS server plus
HTTPS endpoint whose answer is a file. Scenarios: boot with no network at all,
mismatch with unmarked DNS and HTTPS proven dropped, auto-resume through the
marked lookup, rules surviving the daemon being killed, `READY=1` arriving only
after `policy drop` exists, and the systemd-resolved resolver shape. It prints
PASS/FAIL per check and exits 0 only if all pass; missing `nft` permission or
tooling exits 77 (skipped). The host is never touched.

## Per-app (cgroup) rules

A rule `cgroup|<path>|block|` (or `direct`) compiles to
`socket cgroupv2 level <n> "<path>" drop` or `meta nfproto ipv4 socket
cgroupv2 level <n> "<path>" accept` in the output chain (direct accepts are
IPv4-only so IPv6 stays dropped outside the tunnel). While `ARMED_OK` these
statements are embedded in the persistent armed baseline (after the
DNS-takeover drops); an empty update re-renders and re-applies the baseline
without user statements rather than clearing the table. nft
refuses to load the ruleset while `<path>` does not exist under the cgroup
root, so before applying rules the daemon creates any referenced path under
its own subtree (`steadipie-run/...`, see LAUNCHER.md); paths outside the
subtree must already exist. The match keys on the cgroup of the process that
created the socket, which is exactly the group `steadipie-run` puts the
child in. No live drop through a real cgroup has been observed yet: the dev
host's cgroup tree is not writable even in a user namespace, so this is
grammar- and compiler-tested only (plus one load check in a network
namespace against an existing path).

## Known limits

- On a fresh install the service is enabled and started disarmed: nothing
  loads the firewall table at boot until you turn on "Arm the kill switch at
  startup" (or pass `--kill-switch` explicitly in `daemon.conf`).
- The marked DNS client is intentionally minimal: no cache, no `/etc/hosts`, no
  NSS, TCP only, and it ignores search domains. With systemd-resolved it uses
  `/run/systemd/resolve/resolv.conf` because the 127.0.0.53 stub forwards over
  unmarked sockets. A local forwarder reached only through `/etc/resolv.conf`
  (dnsmasq, NetworkManager's own stub) has the same problem and is not handled
  yet; the configurable daemon forwarder does not replace this endpoint client.
  The parser has unit tests but no fuzz target yet.
- `fw status` reads `nft list table inet <slug>`; when that fails it captures
  and parses `nft list tables`, reporting armed/unarmed only from whether
  `table inet <slug>` is actually listed. nft/permission failures, output
  overflow and malformed listing lines are reported as errors, never as
  unarmed. The daemon leak self-test likewise warns that firewall state could
  not be read instead of claiming no rules are installed.
- Pins are limited to four, and the protocol is not selectable (tcp and udp are
  both allowed on the pinned port).
- Pin verification: with a main-table tunnel default route, each configured
  pin must match the resolved tunnel gateway or, for a gateway-less tunnel,
  the kernel WireGuard peer endpoint(s). For a
  policy-routed tunnel (routes in non-main/non-local tables via a recognized
  tunnel interface, with the main default route left on a physical
  interface), `gwmon` reports `policy_routed` and the configured pins are
  accepted as the explicit user endpoint allowlist; expected public-IP
  observation still gates `ARMED_OK`, and a wrong pin cuts the VPN transport
  so fail-closed blocking follows. Known gateway mismatches remain blocked.
- A failed IP check transitions `ARMED_OK` to `BLOCKED_NO_CONNECTION` and
  installs the blocking ruleset, so a dead tunnel/endpoint fails
  closed instead of being treated as a transient warning.
- The panic latch is in memory only. A crash (`kill -9`) or a systemd
  `restart` leaves the firewall rules on daemon exit; a clean stop removes
  them unless "block on stop" is enabled (see `docs/SHUTDOWN.md` for the full
  event table). A restart reinitializes state and, once the expected IP is
  checked, replaces a blocked ruleset with the armed baseline (never an
  unfiltered table). During a user-requested pause the rules are intentionally
  removed; if a manually launched daemon crashes during that pause, its timer
  cannot restore protection until the daemon is started again.
- A local `disarm` while the daemon runs is honored on the next main-loop
  wakeup or firewall sync: the daemon clears the product table, disables the
  kill switch, and logs `kill switch: local disarm detected`; an explicit UI
  re-arm or restart is required to enable it again. Marker probe failures or
  a failed clear never disable protection silently and leave the marker for
  retry.
- Traffic behaviour and the boot path are covered by the namespace test above,
  not by a run on a host; the boot unit has never been enabled on a real
  machine.
- `ProtectHome=yes` in the unit means a geo database under `/home` will not load
  when the daemon runs as a service. Put it elsewhere; the option is free form.
