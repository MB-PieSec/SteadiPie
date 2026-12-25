# UI connection lifecycle (D2)

The UI is a thin client of the daemon. Every IPC call opens one connection,
sends one request and closes it; there is no long-lived connection state in
the UI.

## States shown to the user

`ui_link_state` (see `src/ui/state.h`) maps to an honest sidebar badge and,
when disconnected, the dashboard hero:

| State | When | Sidebar badge | Dashboard |
|---|---|---|---|
| `UI_LINK_CHECKING` / `CONNECTING` | before the first answer | `Connecting…` | loading skeleton |
| `UI_LINK_CONNECTED` | hello + status succeeded | `Connected` | live kill-switch state |
| `UI_LINK_NOT_RUNNING` | socket missing / `ECONNREFUSED` | `Daemon not running` | `DAEMON NOT RUNNING` with exact `systemctl start <slug>.service` command and copy button |
| `UI_LINK_PERMISSION_DENIED` | socket `EACCES`/`EPERM` | `Permission denied` | `PERMISSION DENIED` |
| `UI_LINK_UNRESPONSIVE` | connect or reply timed out | `Daemon not responding` | `DAEMON NOT RESPONDING` |
| `UI_LINK_VERSION_MISMATCH` | hello protocol/product differs | `Version mismatch` | `VERSIONS DIFFER` |
| `UI_LINK_CONNECTION_FAILED` | daemon closed/malformed before reply (including uid/rate-limit rejection) | `Connection failed` | `CONNECTION FAILED` |

The sidebar also says `Retrying automatically` while disconnected.

## Timeouts, backoff and recovery

- Refresh cycles use a 250 ms per-stage timeout (`MW_UI_IPC_TIMEOUT_MS`) and a
  400 ms whole-cycle budget (`MW_UI_REFRESH_BUDGET_MS`). The cycle stops after
  the first transport failure or when its budget runs out, so neither a hung
  daemon nor a slow-but-answering chain of calls stalls the frame loop.
- UI actions run in forked worker processes off the frame loop, so slow valid
  work (Argon2id history unlock/create, config fsync, nft apply, paged selftest
  or event export) and a hung daemon never freeze interaction. Actions keep
  the normal 6 s timeout (reconnect run 16 s, history passphrase unlock/create
  10 s); the UI
  polls for completion and applies the result on the UI thread. Up to eight
  actions may overlap (so Panic is not dropped behind a long history action);
  a full queue reports the existing unavailable/failed notice instead of
  silently dropping the click. Worker-mutated results return through a shared
  mapping; the child wipes its private argument copy (including passphrases)
  before exiting.
- A save callback only clears the dirty flag/reloads the form when the live
  form still equals the snapshot the worker saved; edits made while an action
  was in flight remain dirty and are not overwritten by the reload.
- `ui_action_submit` failures (queue full or worker spawn failure) set the
  relevant unavailable / action-failed notice; the leak page marks the run
  failed instead of silently dropping it, and the wipe confirmation stays open
  until the action is actually queued. The wipe dialog closes once queued;
  site-mismatch and pause/resume dialogs close when their action completes.
- A selftest run is not started twice concurrently; the Run button is disabled
  while one is in flight and a drill toggle changed during the run is kept.
- Multi-call page work (the paged leak selftest, event export) and all write
  actions run as off-frame actions, outside the refresh budget.
- A refresh only sets `connected`/`last_updated` when every invoked reader
  succeeds; a daemon `ok:0` or validation failure is a failed refresh, not
  fresh data. If an already-connected refresh hits the 250/400 ms UI timeout
  while the daemon is busy in configured work, the last complete data and
  `ok` flags are kept (failed readers never clear strings/counters in place),
  retries continue at 1 Hz, and the sidebar age badge plus dashboard warning
  banner mark the data stale from 3 s. Persistent timeout (>65 s, covering the
  60 s service watchdog) still reports `UI_LINK_UNRESPONSIVE` and clears it.
  IP, geo and reputation fetches run in an exec'd worker so they do not block
  status/control IPC; a mid-transfer timeout likewise preserves the previous
  site list.
- Failures schedule an exponential backoff: 1 s, 2 s, 4 s, 8 s, then 8 s
  (`MW_UI_BACKOFF_MIN_MS` / `MW_UI_BACKOFF_MAX_MS`). The UI never needs a
  restart; the next due refresh probes again and recovers on its own.
- Permission denied is the OS socket error `EACCES`/`EPERM`. A daemon that
  accepts and immediately closes (uid allow-list, rate limit, pending limit or
  a crash/restart mid-handshake) is `Connection failed`; its explanation names
  the uid allow-list file `/etc/<slug>/users.conf` (or `--users`) as the thing
  to check if access is expected.
- On a failure, or when the status reply's daemon PID changes (a restart while
  the UI stayed connected), all daemon-sourced page state is discarded. Local
  UI/launcher bookkeeping is preserved. The next successful refresh re-reads
  everything from the new daemon instance.
- After the first successful refresh, the sidebar shows a `Last updated ...`
  line. It becomes a warning badge when data is at least 3 s old
  (`MW_UI_STALE_AFTER_SEC`).

## Background service card

The Dashboard always shows a **Background service** card:

- **Running** (`connected`): the daemon answered; shows **Stop service**. The
  button opens a confirmation dialog explaining that traffic protection ends
  and that a clean stop disarms unless **Block traffic after a clean stop** is
  on. Confirming sends `service-stop` in an off-frame worker.
- **Stopping**: after `service-stop` returns ok the UI marks itself
  disconnected locally, shows **Stopping…** with no action, and waits for the
  reconnect poll to see the socket gone. The normal refresh clears daemon data
  and the card settles on **Stopped**.
- **Stopped** (`UI_LINK_NOT_RUNNING`): shows **Start service**. The click runs
  an off-frame worker that execs
  `/usr/bin/pkexec --disable-internal-agent /usr/bin/systemctl start <slug>.service`
  with a fixed argv (no shell). A successful start refreshes immediately; a
  failure shows the manual fallback
  `sudo systemctl start <slug>.service` in the card and as a danger toast.
  `pkexec`/`systemctl` must be executable; otherwise the fallback appears
  without forking.
- **Unavailable** (permission denied, unresponsive, version mismatch,
  connection failure): the card reports that the service may still be running
  but cannot be confirmed and offers no Stop/Start action.

The tray menu item is **Quit desktop app**; quitting leaves the daemon running
so the kill switch does not depend on the UI. Settings → Appearance explains
this, and the Dashboard card is the explicit place to stop or start the service.

## First-run screen (D7)

Until at least one IP-check endpoint is configured, the Dashboard tab shows a
first-run screen explaining that nothing is contacted yet and providing a
direct **Open Settings -> Network** action. The Screen is not modal and never
blocks the sidebar: every other tab stays reachable, and the screen disappears
as soon as a saved endpoint exists.

## Event push versus polling (TD7)

The existing one-second refresh was kept; no protocol change was made. The
measured cost against a loopback fake daemon in `tests/test_ui_connection.c`
is:

- Dashboard: 7 IPC requests per refresh (~3–4 ms in the sanitizer Debug test;
  the extra non-form `settings` read feeds the first-run endpoint check).
- Settings open: 13 IPC requests per refresh (~2–3 ms).
- At 1 Hz that is 6–13 small request/response round trips per second, each on
  a fresh local Unix socket connection, with response sizes bounded by the IPC
  contract.

This is cheap compared with a push design, which would need subscriber
management, event framing/versioning and stale-event handling in the daemon
and UI. Recommendation: keep polling unless a future measurement shows real
CPU/IPC cost; changing to push needs owner approval under TD7.
