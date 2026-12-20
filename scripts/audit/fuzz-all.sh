#!/usr/bin/env bash
# Build and run every libFuzzer harness for MW_FUZZ_SECONDS (default 60) each.
set -euo pipefail
# shellcheck source=common.sh
. "$(dirname "$0")/common.sh"

dir=$builds/fuzz
audit_configure fuzz -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_COMPILER=clang \
    -DMW_BUILD_FUZZER=ON
audit_build "$dir"
secs=${MW_FUZZ_SECONDS:-60}
for pair in fuzz_ipc_recv:ipc fuzz_json:json fuzz_dns_wire:dns fuzz_profiles:profiles fuzz_rules:rules fuzz_apps:apps fuzz_config:config fuzz_history:history fuzz_native_host:native fuzz_responses:responses fuzz_http_response:http; do
    bin=${pair%%:*}
    corpus=${pair##*:}
    mkdir -p "$dir/corpus-$corpus"
    echo "== $bin (${secs}s)"
    rc=0
    "$dir/tests/$bin" "$dir/corpus-$corpus" "$root/tests/fuzz/corpus/$corpus" \
        -max_total_time="$secs" >"$dir/$bin.log" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        tail -20 "$dir/$bin.log"
        exit "$rc"
    fi
    grep -E "Done .* runs|ERROR:|SUMMARY:" "$dir/$bin.log" | tail -2
done
