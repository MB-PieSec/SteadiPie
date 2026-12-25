#!/usr/bin/env bash
# Renders every page and state into docs/screenshots/ using MW_UI_DEMO_STATE.
#
#   scripts/ui_shots.sh [build-dir]      (default: <repo>/build)
#
# Each state is captured four times (DESIGN.md §9.3): at 1280x800 and at the
# 900x600 window minimum, in the dark and the light theme. File names:
#   <state>.png           1280x800 dark
#   <state>-light.png     1280x800 light
#   <state>-min.png       900x600 dark
#   <state>-min-light.png 900x600 light
#
# It needs an X display (CUI opens a real window for one frame count). When
# the current display is smaller than 1280x800 and Xephyr is installed, a
# nested 1600x1000 display is started for the run (MW_UI_SHOTS_NESTED=0 turns
# that off). The states are the ones demo.c knows; add a new one in both
# places. 180 frames lets the sidebar's gliding highlight settle; a shorter
# run caught it mid-glide in the unreachable state.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
build=${1:-$root/build}
slug=$(awk -F'"' '/^set\(MW_PRODUCT_SLUG /{print $2; exit}' "$root/CMakeLists.txt")
if [ -z "$slug" ]; then
    echo "cannot read MW_PRODUCT_SLUG from CMakeLists.txt" >&2
    exit 1
fi
bin=$build/$slug
out=$root/docs/screenshots
nested_pid=

if [ ! -x "$bin" ]; then
    echo "missing $bin, build first: cmake --build $build -j" >&2
    exit 1
fi
if [ -z "${DISPLAY:-}" ]; then
    echo "DISPLAY is not set; CUI needs an X display to render" >&2
    exit 1
fi

mkdir -p "$out"

cleanup() {
    if [ -n "$nested_pid" ]; then
        kill "$nested_pid" 2>/dev/null || true
        wait "$nested_pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT

# One screen for every requested size: use the current display when it fits,
# otherwise a nested one (Xephyr draws it inside the current display).
if command -v xdpyinfo >/dev/null 2>&1; then
    # awk exits after the first match, which can SIGPIPE xdpyinfo; with
    # pipefail that would abort the script, so the failure is swallowed.
    dims=$(xdpyinfo 2>/dev/null | awk '/dimensions:/ {print $2; exit}' || true)
    have_w=${dims%x*}
    have_h=${dims#*x}
    if [ -n "${dims:-}" ] && [ "${MW_UI_SHOTS_NESTED:-1}" != 0 ] &&
       { [ "$have_w" -lt 1280 ] || [ "$have_h" -lt 800 ]; } &&
       command -v Xephyr >/dev/null 2>&1; then
        for d in 99 98 97 96; do
            if ! DISPLAY=:$d xdpyinfo >/dev/null 2>&1; then
                Xephyr :$d -screen 1600x1000 -noreset >/dev/null 2>&1 &
                nested_pid=$!
                for _ in $(seq 1 30); do
                    DISPLAY=:$d xdpyinfo >/dev/null 2>&1 && break
                    sleep 0.1
                done
                if DISPLAY=:$d xdpyinfo >/dev/null 2>&1; then
                    export DISPLAY=:$d
                    echo "using nested display :$d (1600x1000)"
                fi
                break
            fi
        done
    fi
fi

states=(
    dashboard-unreachable
    dashboard-loading
    dashboard-inactive
    dashboard-protected
    dashboard-reduced-motion
    dashboard-paused
    dashboard-blocked-ip
    dashboard-blocked-no-connection
    dashboard-reputation-flagged
    eventlog
    eventlog-empty
    eventlog-loading
    eventlog-unsafe
    eventlog-unsafe-empty
    settings
    settings-dns
    settings-loading
    settings-unsaved
    settings-network
    settings-network-unsaved
    settings-appearance
    settings-timezone
    settings-reconnect
    settings-unreachable
    profiles
    profiles-empty
    profiles-loading
    profiles-unsaved
    rules
    rules-empty
    rules-loading
    rules-unsaved
    apps
    apps-empty
    apps-loading
    apps-unsaved
    browser
    browser-empty
    browser-loading
    browser-unsaved
    leak
    leak-pass
    leak-empty
    leak-loading
    history
    history-empty
    history-loading
    history-unlocked
    history-unreachable
    history-list
    history-mismatch
    health
    health-pass
    health-empty
    health-loading
)

sizes=("1280x800" "900x600")
themes=(dark light)

for state in "${states[@]}"; do
    for size in "${sizes[@]}"; do
        for theme in "${themes[@]}"; do
            name=$state
            if [ "$size" = "900x600" ]; then
                name=$name-min
            fi
            if [ "$theme" = "light" ]; then
                name=$name-light
            fi
            MW_UI_DEMO_STATE=$state \
                MW_UI_WINDOW_SIZE=$size \
                CUI_THEME=$theme \
                CUI_SCREENSHOT=$out/$name.png \
                CUI_SCREENSHOT_FRAMES=180 \
                "$bin"
            if [ ! -s "$out/$name.png" ]; then
                echo "no screenshot produced for $name" >&2
                exit 1
            fi
            echo "docs/screenshots/$name.png"
        done
    done
done
