#!/usr/bin/env bash
# Renders the curated documentation screenshots into docs/screenshots/ using
# MW_UI_DEMO_STATE: ten 1280x800 captures, five dark and five light, covering
# every top-level page once.
#
#   scripts/ui_shots.sh [build-dir]      (default: <repo>/build)
#
# Each entry is "<demo state>:<theme>:<output name>". The demo theme comes from
# CUI_THEME, which only affects demo/screenshot runs. It needs an X display
# (CUI opens a real window for one frame count). When the current display is
# smaller than 1280x800 and Xephyr is installed, a nested 1600x1000 display is
# started for the run (MW_UI_SHOTS_NESTED=0 turns that off). The states are the
# ones demo.c knows; add a new one in both places. 180 frames lets the
# sidebar's gliding highlight settle.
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

shots=(
    "dashboard-protected:dark:dashboard-protected-dark"
    "rules:dark:rules-dark"
    "settings-network:dark:settings-network-dark"
    "eventlog:dark:eventlog-dark"
    "history-mismatch:dark:history-mismatch-dark"
    "leak-pass:light:leak-light"
    "health:light:health-light"
    "profiles:light:profiles-light"
    "apps:light:apps-light"
    "browser:light:browser-light"
)

for shot in "${shots[@]}"; do
    IFS=: read -r state theme name <<<"$shot"
    MW_UI_DEMO_STATE=$state \
        MW_UI_WINDOW_SIZE=1280x800 \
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
