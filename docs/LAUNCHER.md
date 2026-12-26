# Per-app launcher (Tier 2, M9.1)

```
steadipie-run [--socket PATH] [--cgroup-root PATH] [--netns] <profile> -- <command> [args...]
```

`steadipie-run` starts one command under a named profile. It asks the daemon
for the profile list (the daemon is the authority), then:

- **Timezone:** sets `TZ` from the profile — its custom IANA id, or the
  geo-derived timezone for `follow-ip`. `system` unsets `TZ`, so the command
  truly inherits the machine zone even if your shell exported one. An
  unusable id (not under `/usr/share/zoneinfo`, or no geo timezone known yet)
  warns and inherits instead of failing.
- **Locale:** when the profile has a locale, sets `LANG` and `LC_ALL` to it.
- **Cgroup:** before forking, the launcher asks the daemon (`launch-prep`)
  to prepare `/sys/fs/cgroup/steadipie-run/<profile>/`. The root daemon
  verifies the caller PID belongs to the peer UID and migrates the launcher
  process into that group; the forked child inherits cgroup v2 membership.
  Daemon-side migration is required because cgroup v2 containment rejects an
  unprivileged process moving itself from the user slice into the root-owned
  product subtree. Per-app firewall rules (`cgroup|steadipie-run/<profile>|block|`)
  match that group with nftables' `socket cgroupv2` expression. An `app|...`
  match rule is not supported: the daemon rejects it at save time because it
  would not be enforced; use a cgroup rule instead. If preparation or
  migration fails (including a failed write to `cgroup.procs`), the launcher
  warns and runs with only the environment. Grouping stays best effort. The
  daemon's `--cgroup-root` selects the cgroup tree; the launcher's
  `--cgroup-root` is accepted for CLI compatibility only.

The exit status is the command's (128+signal when killed); if the launcher
cannot collect the status from `waitpid`, it warns and exits 1. The command is run
with `execvp` and an argument array — never through a shell — so arguments
can contain spaces and metacharacters safely.

## Network namespace mode (M9.3)

`--netns` puts the child in a private user+network namespace (created
unprivileged; the child maps only its own uid/gid inside) with loopback up
and no other interface: the command can reach nothing on any network. That
is deliberate isolation, not connectivity — apps that need the network must
not use it. If the namespace cannot be created the launcher exits 125
instead of launching connected. Named namespaces owned by root are out of
scope.

## Apps screen (M9.4)

The Apps screen (Tools section) stores up to eight launchable apps in the
daemon (`--apps`, default `/var/lib/<slug>/apps.conf`, one
`name|command|args|profile|netns` line per app; the daemon refuses an app
whose profile does not exist). Args are split on spaces with no quoting.
Each card has a **Launch** button: the UI execs this launcher with an
argument array (never a shell), passing `--netns` when the card's switch is
on. While the launcher child is alive the card shows a "Running as <profile>"
badge (the profile snapshotted at launch) and Launch/Delete are disabled;
editing a card while it runs does not change what is already running.

Honest limits: Tier 2 applies **only** to commands launched this way. Apps
started any other way get Tier 1 (network) protection only. `TZ`/`LANG` are
honoured by most, not all, programs. Running tracking lives in the UI
process's memory only: restarting the UI loses the badges (the apps keep
running untracked), and apps started from the command line never show as
running here. Deleting a card removes its stored entry; a still-running
child is not killed (Delete is disabled while running, so this only matters
after a UI restart).

## Hardened browser launch (M10.5)

`steadipie-run --browser firefox|chromium <profile> -- [args...]` launches
that browser kind with a dedicated per-profile browser directory and preset
prefs/flags, everything else (env, cgroup, netns) unchanged. See
[docs/BROWSER.md](BROWSER.md).
