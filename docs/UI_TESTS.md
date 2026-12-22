# UI tests (C7)

C7 verifies the UI headlessly with the software renderer, against fake IPC
daemons and a real namespace-lab UI run (C9), plus the full screenshot matrix.

## Click-through and lifecycle coverage

- **Every page/control click-through** (headless CUI software renderer):
  `profiles_ui`, `killswitch_ui`, `apps_ui`, `browser_ui`, `rules_ui`,
  `dashboard_ui`, `settings_ui`, `dns_ui`, `eventlog_ui`, `history_ui`,
  `leak_ui`, `shell_ui` and `ui_readers`. Each drives the real page drawing
  code with synthetic mouse/keyboard input and checks the resulting state,
  notices and rendered frame.
- **Daemon behavior seen from the UI** (`ui_connection`):
  - not running at launch, connecting/backoff, stale-data clearing;
  - daemon started later, daemon restarted while open (changed pid re-reads);
  - hung daemon (no reply) returns in under 0.9 s and reports unresponsive;
  - slow 500 ms replies are bounded, reported unresponsive and recover after
    backoff when a fast daemon returns;
  - daemon killed mid-request is a bounded connection failure and recovers;
  - permission denied, unauthorized-connection rejection, version mismatch
    and automatic recovery;
  - two independent UI clients connected to the same daemon at once;
  - off-frame async actions do not block the UI and discarded results do not
    overwrite newer/empty state; polling cost and 400 ms-cycle bound measured.
- **Stress/edge cases** (`shell_ui` new C7 block, plus page tests):
  - 200-profile input is rejected cleanly at the product cap (16 profiles);
    the full 16-profile set renders;
  - 1000 history rows render (maximum store is 1024);
  - long event lines, non-ASCII UTF-8 typed input (history passphrase),
    900x600 minimum viewport and resize back to 1100x720, reduced-motion on
    and off, all pages non-empty.
  - Existing keyboard-only focus walk: Tab/Shift+Tab/Enter/Space across
    sidebar/pages; focus always lands on a visible rect.
- **Button spamming** (`leak_ui`): 10 rapid Run-again clicks keep one coherent
  result and never produce a bad state.
- **Software renderer**: every headless test creates `cui_sw_create()` and
  draws through the software renderer. Three representative screenshot states
  (`dashboard-protected`, `settings`, `history-list` at 900x600) were also
  captured with `CUI_RENDERER=software` and verified 900x600 RGBA PNGs.

## Screenshot regression

`scripts/ui_shots.sh build` rendered all 50 demo states in dark/light at
1280x800 and 900x600 (200 PNGs) in 13m38s on the host display through nested
Xephyr. Comparing the regenerated images with the committed A4 baseline:
all 200 differed. The diff inventory showed sidebar layout/position changes
and later confirmed page/feature additions (R4-R9, D2/D4/D6/D9, D7 first-run
etc.) that the A4 baseline predates; no page failed to render (script exited
0, every PNG non-empty). The refreshed 200 images and `SHA256SUMS` are the
C7 baseline. `test_screenshots.py` (CTest `screenshots`) parses the 50-state
list from `scripts/ui_shots.sh`, requires all 200 state PNGs plus the three
static images, and verifies every SHA-256 hash.

## Commands and results

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure -j2
ctest --test-dir build -R '^(ui_connection|shell_ui|leak_ui|screenshots)$' \
  --output-on-failure
```

Result (2026-12-22): full Debug CTest **85/85 passed** (2 root-only
integration tests skipped); Release builds of `test_ui_connection`,
`test_shell_ui` and `test_leak_ui` pass; `screenshots` hash check passes;
software-renderer captures pass. The screenshot run took 13m38s on the
shared host display.

## Limits

- 200 profiles cannot be loaded because the daemon/UI schema caps profiles at
  16; the 200-line payload is instead verified to be rejected cleanly and the
  maximum 16 profiles are rendered.
- Screenshot baseline refreshes were generated on the Xephyr 1600x1000 display
  on this host; pixel output can differ on another font/GL stack.
- The visual diff against A4 was inventoried by changed region and spot-checked
  against the current confirmed UI; no exhaustive human review of every one of
  200 images was performed.
- Windows native UI was not run; headless tests link the CUI software renderer
  on Linux.
- Root-only network namespace integration tests remain skipped in normal CTest.
