# Per-app launcher (Tier 2, M9.1)

```
steadipie-run [--socket PATH] [--cgroup-root PATH] [--netns] <profile> -- <command> [args...]
```

`steadipie-run` starts one command under a named profile. It asks the daemon
for the profile list (the daemon is the authority; see the
[settings matrix](SETTINGS_MATRIX.md)), then:

- **Timezone:** sets `TZ` from the profile — its custom IANA id, or the
  geo-derived timezone for `follow-ip`. `system` unsets `TZ`, so the command
  truly inherits the machine zone even if your shell exported one. An
  unusable id (not under `/usr/share/zoneinfo`, or no geo timezone known yet)
  warns and inherits instead of failing.
- **Locale:** when the profile has a locale, sets `LANG` and `LC_ALL` to it.
- **Cgroup:** before forking, the launcher asks the daemon (`launch-prep`)
  to prepare `/sys/fs/cgroup/steadipie-run/<profile>/` in
  [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html). The root daemon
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

`--netns` puts the child in a private user+[network namespace](https://man7.org/linux/man-pages/man7/network_namespaces.7.html)
(created unprivileged; the child maps only its own uid/gid inside) with loopback up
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
[Browser modes](BROWSER.md).


## Windows launcher (`steadipie-win-run.exe`, WP15)

The Windows build ships `steadipie-win-run.exe` with the same option shape:

```
steadipie-win-run.exe [--socket PATH] [--cgroup-root PATH] [--netns]
    [--browser firefox|chromium] [--browser-root PATH]
    <profile> -- <command> [args...]
```

It reads profiles (and status for `follow-ip`) from the service named pipe,
builds a UTF-16 Unicode environment block (`TZ` mapped from Windows zone keys
to IANA when possible, plus `LANG`/`LC_ALL` from a non-empty profile locale),
starts the child with `CreateProcessW` in a kill-on-close Job Object and
returns its exit code. Arguments are quoted with the Windows command-line
rules; no shell is used. `system` unsets `TZ`; an empty locale leaves inherited
`LANG`/`LC_ALL` alone.

Windows has no cgroup or network-namespace launcher path: `--cgroup-root` is
ignored for compatibility, `--netns` exits 125 before contacting the service,
and the Apps screen disables the isolation switch and refuses stored netns
rows with a clear notice. Per-app firewall rules use Windows executable paths
(`cgroup|C:/Program Files/App/app.exe|block|` / `direct`) enforced as WFP
app-id rules while the kill switch is armed; see `docs/WINDOWS.md` (WP15).
Windows app entries require an absolute executable path (drive or UNC;
backslashes typed in the UI are normalized to `/`). The Apps/Rules screens
show Windows path labels and hints. Browser launch details are in
`docs/BROWSER.md`.
