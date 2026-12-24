# Live SteadiPie UI captures (2026-12-24)

Real-app screenshots collected for the UI redesign, separate from the 200
demo-state renders already in `FinalScreenshots/` (50 states x dark/light x
1280x800/900x600).

## Capture setup

- UI: `build/steadipie` (0.2.0 debug build, real CUI window on nested Xephyr).
- Live daemon states (`dashboard-*`, `settings-*`, `health-before.png`,
  `leak-test-*`, `event-log-*`, dialogs): connected to the real installed
  daemon on `/run/steadipie/daemon.sock`.
- Populated/first-run/history states (`*-populated*`, `*-add-unsaved*`,
  `dashboard-first-run.png`, `history-*`, `dialog-site-mismatch.png`,
  `dialog-wipe-history-confirm.png`): connected to an isolated temporary
  daemon with `--fw-backend mock --tz-backend mock` in a private mount
  namespace, so host profiles/rules/apps/history were not modified.
- Sizes/themes: 1280x800 dark primary set; `light-*` at 1280x800 light;
  `min-*` at 900x600 dark (the application minimum).
- Live arming test was performed on the real daemon: armed (`armed-ok`),
  paused (`paused-by-user`), resumed, panic-triggered (`blocked-no-connection`,
  recovered via Resume), and disarmed (`enabled=0`). Host left active,
  disarmed, dark theme, original endpoints/reputation/pin saved, empty
  profiles/rules/apps, no site-history file.

## What is covered

### Dashboard and protection states
- `dashboard-unarmed.png` — inactive/unarmed, history-locked banner.
- `dashboard-armed.png`, `dashboard-armed-resumed.png` — Protected hero,
  firewall verified, expected IP, Resume toast/banner on the resumed state.
- `dashboard-paused.png` — Paused hero with countdown and action buttons.
- `dashboard-panic-blocked.png` — Blocked hero after Panic (actual
  `blocked-no-connection`) with panic-latched notice.
- `dashboard-first-run.png` — first-run "Set up IP checks" state (no endpoints).
- `min-dashboard.png` — minimum-size dashboard layout.

### Profiles, Rules, Apps, Browser (populated and unsaved)
- `profiles-empty.png`, `profiles-populated.png`,
  `profiles-populated-bottom.png`, `profiles-add-unsaved-top.png`,
  `profiles-add-unsaved-bottom.png`, `min-profiles*.png`.
- `rules-empty.png`, `rules-populated-top.png`,
  `rules-populated-bottom.png`, `rules-add-unsaved-top.png`,
  `rules-add-unsaved-bottom.png`, `min-rules*.png`.
- `apps-empty.png`, `apps-populated.png`, `apps-populated-bottom.png`,
  `apps-add-unsaved-top.png`, `apps-add-unsaved-bottom.png`,
  `min-apps*.png`.
- `browser.png` (no profiles), `browser-with-profiles.png` (mode selector,
  hardened launch card), `light-browser.png`, `min-browser.png`.

### Site history (locked, unlocked, list, errors, dialogs)
- `site-history-locked.png` / `min-history-locked.png` — no file, create form.
- `history-unlocked.png` — unlocked with 5 remembered sites.
- `history-locked-existing-file.png` — existing file, unlock form.
- `history-unlock-error.png` — wrong-passphrase inline error and fix text.
- `dialog-wipe-history-confirm.png` — destructive confirmation dialog.
- `dialog-site-mismatch.png` — real mismatch interstitial dialog (github.com
  remembered with an old IP) with Close / Allow once / Remember / Block.

### Settings tabs (dark, light, and minimum size)
- Kill switch: `settings-killswitch-unarmed.png`,
  `settings-killswitch-bottom.png`, `settings-killswitch-arm-unsaved.png`,
  `settings-killswitch-armed-applied.png`, `settings-killswitch-armed-top.png`,
  `settings-killswitch-disarm-unsaved.png`,
  `settings-killswitch-disarmed-applied.png`.
- DNS: `settings-dns-top.png`, `settings-dns-expanded-unsaved.png`,
  `light-settings-dns.png`.
- Network: `settings-network-top.png`, `settings-network-middle.png`,
  `settings-network-bottom.png` (endpoints, geo source, reputation, interface
  classification).
- Appearance: `settings-appearance.png`,
  `settings-appearance-light-unsaved.png`, `settings-appearance-light.png`.
- Timezone: `settings-timezone-top.png`.
- Reconnect: `settings-reconnect.png`.
- Light variants: `light-settings-*.png` for all six tabs.
- Minimum-size variants: `min-settings-*.png` for all six tabs (kill switch
  and network also include scrolled bottoms).

### Leak test, Health, Event log
- `leak-test-before.png`, `leak-test-results-bottom.png` — unarmed auto-run
  result with checks and fixes.
- `leak-test-armed-before-rerun.png` — armed result (Kill switch PASS).
- `leak-test-drill-selected.png`, `leak-test-armed-drill-top.png`,
  `leak-test-armed-drill-bottom.png` — safe drill selected and actual drill
  result (currently FAIL; see BUG-188).
- `health-before.png`, `health-results-bottom.png`, `light-health.png`,
  `min-health.png` — Health panel results including PASS/WARN cards and fixes.
- `event-log.png`, `event-log-after-arm-test.png` — log viewer with filters,
  search, Follow, copy, export.
- `event-log-unsafe-moments.png`, `event-log-unsafe-after-arm-test.png` —
  Unsafe moments timeline before/after arming test.

### Dialogs and transient states
- `dialog-pause-confirm.png`, `dialog-resume-confirm.png`
- `dialog-wipe-history-confirm.png`, `dialog-site-mismatch.png`
- Toasts captured in `settings-killswitch-armed-applied.png`,
  `settings-killswitch-disarmed-applied.png`, and Dashboard resume banner in
  `dashboard-armed-resumed.png`.
- Dialog overlays show the page dimmed behind them.

### Minimum size (900x600)
- `min-dashboard.png`, `min-profiles.png`, `min-profiles-bottom.png`,
  `min-rules.png`, `min-rules-bottom.png`, `min-history-locked.png`,
  `min-apps.png`, `min-apps-bottom.png`, `min-browser.png`,
  `min-leak-test.png`, `min-event-log.png`, `min-health.png`, and all
  `min-settings-*.png` tabs.

## Known finding while testing

- **BUG-188 (open, S2):** Running the leak self-test with **Include the kill
  switch drill** while armed and at least one pinned VPN endpoint is configured
  reports `FAIL Kill switch drill` ("The blocking rules installed, but the
  simulated restore did not return to armed (blocked-ip-changed)"). Cause:
  `mw_leakcheck_drill` creates a mock controller with no tunnel gateway, so
  `gate_armed_ok_on_pin` rejects the simulated restore whenever
  `pin_count > 0`. Unit test only covers `pin_count == 0`. Not fixed in this
  screenshot task.

## Not captured live
- Loading skeletons, daemon-unreachable states, permission-denied, connection
  failed, version mismatch, and simulated blocked-IP states remain covered by
  the 200 demo-state renders in `FinalScreenshots/` (not duplicated here).
