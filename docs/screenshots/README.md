# UI screenshots

Ten curated documentation captures, generated from real CUI states and never
hand-edited:

    scripts/ui_shots.sh

Five are dark and five are light, all at 1280×800, with one view for every
top-level page:

| File | Page | State |
|---|---|---|
| `dashboard-protected-dark.png` | Dashboard | Protected, tunnel present, kill switch armed, background service running |
| `leak-light.png` | Leak test | All six checks pass |
| `rules-dark.png` | Rules | Two rules (profile requirement and cgroup block) |
| `profiles-light.png` | Profiles | Two identity profiles |
| `settings-network-dark.png` | Settings | Network endpoints and polling |
| `apps-light.png` | Apps | Two launched-app profiles |
| `eventlog-dark.png` | Event log | Recent daemon events |
| `browser-light.png` | Browser | Extension and hardened-launch controls |
| `history-mismatch-dark.png` | Site history | Site blocked after an IP change |
| `health-light.png` | Health | Diagnostics with a failure and warning |

Each image renders one fixed state from `src/ui/demo.c` selected by
`MW_UI_DEMO_STATE`; `CUI_THEME=dark|light` selects the demo theme and CUI writes
the PNG with `CUI_SCREENSHOT`. In that mode the UI opens no daemon socket, so
the pictures do not need a running daemon. The data is invented: every address
comes from the documentation ranges (RFC 5737/3849).

`tests/test_screenshots.py` (CTest `screenshots`) parses the `shots` list from
`scripts/ui_shots.sh`, requires those ten 1280×800 PNGs with no extra images,
and verifies `SHA256SUMS`.

To regenerate, build a Debug tree (demo states are compiled out of Release):

    cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
    cmake --build build -j
    scripts/ui_shots.sh build
    (cd docs/screenshots && sha256sum *.png | LC_ALL=C sort -k2) > docs/screenshots/SHA256SUMS

On a display smaller than 1280×800 the script starts a nested Xephyr
(1600×1000) when available. Re-run the script after any UI change, inspect the
images, and update `SHA256SUMS`. The full set of demo states remains available
in `src/ui/demo.c` for targeted local renders with `MW_UI_DEMO_STATE`.
