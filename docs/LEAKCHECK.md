# Leak self-test (F13, M11.1)

`steadipiectl selftest` asks the daemon to compare what the machine claims to
be with what it actually is (see the [firewall](FIREWALL.md), [DNS](DNS.md) and
[browser](BROWSER.md) docs for the checks). Each check prints **PASS**, **FAIL**, **WARN** or
**SKIP**, a plain explanation, and a fix step. Nothing is changed by a run
except the event log, which gets one summary line.

```
steadipiectl selftest          # the checks
steadipiectl selftest --drill  # also prove a simulated drop blocks
```

The command exits `0` when no check failed (warnings do not fail) and `1` when
a check failed or the daemon is unreachable, so scripts can use it.

The package installs and starts the systemd service disarmed by default (D7).
For a throwaway check that never touches your real firewall, run the daemon from the build
directory on a private socket with the mock firewall backend -- safe to
copy-paste:

```
d=/tmp/mw-selftest && rm -rf $d && mkdir -p $d
./build/steadipie-daemon --socket $d/daemon.sock --log $d/events.log \
  --profiles $d/profiles.conf --rules $d/rules.conf --apps $d/apps.conf \
  --history $d/history.bin --config $d/settings.conf \
  --kill-switch --expect-ip 198.51.100.7 --fw-backend mock & dp=$!
sleep 1
./build/steadipiectl --socket $d/daemon.sock selftest --drill; echo "exit=$?"
kill $dp
```

To check a daemon you started yourself, pass its socket:
`steadipiectl --socket /path/to/daemon.sock selftest`.

## Checks

| Check | What it compares |
|---|---|
| `public-ip` | The public IP the daemon last saw, and the IP the kill switch expects. A mismatch fails with both addresses. |
| `ipv6` | A usable global-scope IPv6 address outside loopback (read from `/proc/net/if_inet6`); tentative, optimistic, DADFAILED and deprecated addresses are skipped. Tunnel addresses pass; a physical one passes while the armed baseline or blocked rules are installed and warns when protection is off, paused, or rules are missing. |
| `dns` | The local resolver is up and the system is pointed at it. A requested takeover that did not take effect fails; a resolver that is on while the system still uses its own servers warns. |
| `timezone` | The system zone against what the matching profile expects (custom, follow-IP, or restored original). Manual zones with no profile expectation pass. |
| `kill-switch` | Whether the kill switch is enabled, its state, and whether the firewall backend reports the rules a blocking state needs. Off and paused warn; a firewall probe error warns that rules cannot be verified instead of claiming none are installed. |
| `webrtc` | Browser protection mode and the extension's last contact. Off or a missing/stale extension warns. **The daemon cannot see ICE candidates**, and no browser-side probe exists yet, so both the screen and the CLI report this as SKIP rather than guessing. |
| `locale` | The matching profile's locale. The daemon cannot see the browser's `Accept-Language`; that header is not measured yet, so the check reports the profile side and SKIPs the rest. |
| `drill` | Only with `--drill`; see below. |

SKIP is not a pass. It means this side of the app cannot observe the fact, and
the detail says where it is checked instead.

## The drill

The drill proves the kill switch would block when the expected IP changes,
**without touching the real firewall**. A lost interface uses the same
blocking path; this is the safe simulation of it:

1. It opens a throwaway `mock` backend and copies the current kill-switch
   settings and expected IP into a private state machine. Because a throwaway
   controller has no kernel route, configured pinned endpoints are modeled as
   the policy-routed allowlist; the drill checks the IP transition and armed
   baseline, not whether pins match a live tunnel gateway.
2. It feeds a synthetic address of the same family (the last byte flipped).
   The state must become `blocked-ip-changed` and the mock must report the
   blocking ruleset installed.
3. It feeds the real expected IP back and resumes, then checks the mock state
   is `armed-ok` with the persistent armed baseline installed.

Nothing leaves the daemon process, so the drill is safe on a laptop with a live
VPN. It proves the wiring and the generated ruleset, not that the host kernel
accepted a real table; the daemon's normal startup already applies the real
rules, and the `kill-switch` check looks at what the real backend reports.

`steadipiectl selftest` asks for one check per request (`index=N`) because the
IPC JSON is flat and has a member cap; the command pages through them.

## Windows notes

The Windows daemon exposes the same paged `selftest` contract. IPv6 comes from
`GetAdaptersAddresses`, DNS state from the per-interface Windows takeover
journal/truth, the timezone is compared in Windows zone-key space (profile
custom/follow-IP values are mapped), and the kill-switch check reads the WFP
backend. The mock-backend drill is identical and never touches real WFP
filters. Messages point at the Windows service log, `steadipie-win-svc.exe
dns-restore` and `steadipie-win-fw.exe disarm` instead of Linux commands.

## The screen

Tools -> Leak test (M11.2) runs the same checks when the page is opened, shows
each one as a card with its badge, explanation and fix step, and has a switch
that adds the drill to the next run. A run that cannot reach the daemon shows
an explicit unreachable state instead of old results.

## Limits

- The self-test does not send test packets. It compares state and files the
  daemon already owns, plus `/proc/net/if_inet6`.
- The IPv6 finding is about addresses present on interfaces, not routes. If
  IPv6 is routed through your tunnel, say so in your own policy; disable IPv6
  when the tunnel does not carry it.
- Browser facts (WebRTC candidates, `Accept-Language`) are reported as SKIP.
  Measuring them from inside the browser is not implemented yet; the screen
  and the CLI both say so instead of guessing.
