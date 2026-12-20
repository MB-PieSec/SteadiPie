#!/bin/sh
# Fuzz the C2 parser/reader harnesses. Needs clang: sudo apt install -y clang
set -eu
cd "$(dirname "$0")/.."

cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_COMPILER=clang -DMW_BUILD_FUZZER=ON
cmake --build build-fuzz -j
# First dir is where libFuzzer writes new units; keep the tree clean.
for pair in fuzz_ipc_recv:ipc fuzz_json:json fuzz_dns_wire:dns \
    fuzz_profiles:profiles fuzz_rules:rules fuzz_apps:apps \
    fuzz_config:config fuzz_history:history fuzz_native_host:native \
    fuzz_responses:responses fuzz_http_response:http; do
    bin=${pair%%:*}
    corpus=${pair##*:}
    mkdir -p "build-fuzz/corpus-$corpus"
    "./build-fuzz/tests/$bin" "build-fuzz/corpus-$corpus" \
        "tests/fuzz/corpus/$corpus" "$@"
done
