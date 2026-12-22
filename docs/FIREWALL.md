# Firewall (nftables)

Status: the backend, the manual commands, the daemon's kill switch, and a
systemd unit ordered before the network exist. The package installs the
generated unit (and the native-messaging manifests and hotkey binary) but
does not enable it; nothing is loaded at boot until you create
`/etc/steadipie/daemon.conf` and enable the service.

## What it touches

One dedicated table only: `inet <product slug>` (today `inet steadipie`). Every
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
        meta mark 0x4d570001 accept
        ip daddr 203.0.113.9 tcp dport 51820 accept
        ip daddr 203.0.113.9 udp dport 51820 accept
        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept
        ip6 daddr { fc00::/7, fe80::/10 } accept
    }
}
```

- Only **output** is filtered. Egress is where identity leaks happen; inbound
  filtering is not part of this ruleset.
- Loopback is always allowed.
- `meta mark 0x4d570001` is the daemon's own traffic: its HTTPS sockets and its
  DNS lookups carry `SO_MARK` with that value. Without it the daemon could
  never check the IP again, and the machine would stay blocked forever. A mark
  is per-socket and unguessable for other programs; they cannot opt in.
- `--pin IP:PORT` allows tcp and udp to that literal address and port (covers
  WireGuard and OpenVPN). Hostnames are rejected: resolving DNS to find the
  kill-switch exception would defeat it.
- `--allow-lan` allows the usual private IPv4 ranges and IPv6 ULA/link-local.
- Interface exemptions (M5.6) add one line such as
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

`steadipiectl disarm` never talks to the daemon, so it works when the daemon is
dead or was never started. It is the emergency recovery command.

## Kill switch in the daemon (M3.4, fail-closed in M3.5)

With `--kill-switch` the daemon owns the table. It needs an explicit
`--expect-ip` (nothing is adopted silently) and, with the nft backend, root:

```
steadipie-daemon --kill-switch --expect-ip 203.0.113.9 \
    --pin 203.0.113.9:51820 [--allow-lan] [--auto-resume SEC] \
    [--fw-backend nft|mock] ...
```

- **Startup is fail-closed.** The blocking ruleset is installed before the first
  check, with the current pins, so a restart while a block was left behind
  cannot forget them. The first successful check either keeps the block (the
  address differs) or installs the persistent armed baseline (`armed-ok`). If
  that check cannot run yet (network down, VPN still connecting), the machine
  stays offline, as intended.
- `ARMED_OK` always installs a persistent default-deny armed baseline
  (`mw_nft_ruleset_armed()`), even when no user cgroup rules exist. It is not
  policy-accept and not unfiltered. Output policy is `drop`; first-match order
  is loopback accept; daemon mark accept; configured exempt interfaces accept;
  pinned endpoints accept (tcp and udp); DNS-takeover udp/tcp 53 and 853 drops
  when enabled; compiled user cgroup block/direct statements; IPv4
  tunnel-interface accept over the recognized patterns (`tun*`, `wg*`, `ppp*`,
  `tap*`, `ipsec*`, `vti*`, `gre*`, `sit*`, `nordlynx*`, `tailscale*`,
  `utun*`, `zt*`); IPv6 tunnel-interface accept only when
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
- A failed IP check is logged but does **not** block: it cannot be told apart
  from a broken endpoint. User controls are available in the UI when the daemon
  started with `--kill-switch`.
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

## Dashboard controls (M5.2)

When the daemon starts with `--kill-switch`, the UI can request actions over IPC:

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

## Boot ordering (M3.5)

`packaging/systemd/service.in` becomes `<slug>.service` in the build directory
and is installed as `/usr/lib/systemd/system/<slug>.service` by the package.
It is **installed but not enabled**. When enabled it starts before the network:

- `DefaultDependencies=no`, `Before=network-pre.target`, `Wants=network-pre.target`
  and `Conflicts=shutdown.target`.
- `Type=notify`: the daemon sends `READY=1` only after the blocking ruleset is
  installed, so `network-pre.target` waits for filtering instead of racing it.
  The datagram is sent directly; libsystemd is not linked.
- Create a root-owned `/etc/<slug>/daemon.conf` before enabling; it supplies
  `MW_DAEMON_ARGS` (`--endpoint ... --expect-ip ... --pin ...`). The unit's
  `ExecStart` always passes `--kill-switch`. Without the file the daemon exits
  and systemd retries (see the README Install section for the file contents).
- Hardening: `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
  CAP_CHOWN`, `ProtectSystem=full` (/usr read-only; /etc stays writable
  because DNS takeover edits `resolv.conf` and the NetworkManager drop-in,
  BUG-074), `ProtectHome=yes`, `PrivateTmp=yes` (the atomic nft ruleset file
  goes to the private `/tmp`), `NoNewPrivileges=yes`. The daemon also
  applies its own capability drop and `PR_SET_NO_NEW_PRIVS` at startup; see
  `docs/PRIVILEGES.md` for the capability ledger and helper proposals.

Enabling it today is a deliberate decision: with no VPN integration the first
check can only succeed if the expected IP is already the real one. If it is not,
the machine is offline until you run `steadipiectl disarm`. A reboot only
leaves the table unloaded when the unit is disabled; an enabled service starts
before `network-pre.target` and re-installs the blocking ruleset, so a wrong
expected IP keeps the machine offline after reboot until you stop/disable the
service, disarm and fix the configuration. That failure mode is the point of a
kill switch, but it is sharp; do not enable it on a machine you cannot get a
console on.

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

## Per-app (cgroup) rules (M9.2)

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

- The package installs the systemd unit but does not enable it: until you
  create `/etc/steadipie/daemon.conf` and enable the service, nothing loads the
  table at boot and a reboot clears it.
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
- A failed IP check does not block. `BLOCKED_NO_CONNECTION` exists in the state
  machine but is not wired to a reliable link-down signal.
- The panic latch is in memory only. A crash (`kill -9`) or a systemd
  `restart` leaves the firewall rules on daemon exit; a clean stop removes
  them unless "block on stop" is enabled (see `docs/SHUTDOWN.md` for the full
  event table). A restart reinitializes state and, once the expected IP is
  checked, replaces a blocked ruleset with the armed baseline (never an
  unfiltered table). During a user-requested pause the rules are intentionally
  removed; if a manually launched daemon crashes during that pause, its timer
  cannot restore protection until the daemon is started again.
- After a local `disarm` while blocked, the daemon keeps reporting blocked until
  the next state change.
- Traffic behaviour and the boot path are covered by the namespace test above,
  not by a run on a host; the boot unit has never been enabled on a real
  machine.
- `ProtectHome=yes` in the unit means a geo database under `/home` will not load
  when the daemon runs as a service. Put it elsewhere (M2.4b's option is free
  form).
