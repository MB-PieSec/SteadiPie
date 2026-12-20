#!/usr/bin/env bash
# Valgrind run of the C tests (TestPhase.md §2.1/§2.2).
# Usage: scripts/audit/valgrind.sh [memcheck|helgrind]   (default: memcheck)
set -euo pipefail
# shellcheck source=common.sh
. "$(dirname "$0")/common.sh"

tool=${1:-memcheck}
case $tool in
    memcheck) opts="--leak-check=full --errors-for-leak-kinds=definite,indirect --error-exitcode=1" ;;
    helgrind) opts="--tool=helgrind --suppressions=$root/scripts/audit/helgrind.supp --error-exitcode=1" ;;
    *) echo "usage: $0 [memcheck|helgrind]" >&2; exit 2 ;;
esac

command -v valgrind >/dev/null || { echo "valgrind not installed" >&2; exit 1; }
dir=$builds/valgrind
# Valgrind cannot run ASan-instrumented binaries, so use a clean Debug build.
audit_configure valgrind -DCMAKE_BUILD_TYPE=Debug -DMW_SANITIZER=none
audit_build "$dir"
# The shell and node tests exercise no C code under valgrind, and the
# integration test is opt-in in a network namespace.
skip='integration_killswitch|integration_firewall_order|daemon_startup_cleanup|extension_'
log=$dir/$tool.log
rc=0
ctest --test-dir "$dir" -T memcheck \
    --overwrite "MemoryCheckCommand=$(command -v valgrind)" \
    --overwrite "MemoryCheckCommandOptions=$opts" \
    -E "$skip" >"$log" 2>&1 || rc=$?
clean=$(grep -c " Passed " "$log" || true)
failed=$(grep -cE "(Failed|Exception|Timeout) *[0-9.]+ sec" "$log" || true)
echo "summary (valgrind $tool): $clean tests clean, $failed with errors, log $log"
[ "$rc" -eq 0 ] && [ "$failed" -eq 0 ]
