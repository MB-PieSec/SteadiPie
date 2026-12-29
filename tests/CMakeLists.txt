add_executable(test_config test_config.c)
target_link_libraries(test_config PRIVATE mw_common mw_hardening)
# Fault injection for the fsync-failure fd-leak regression (BUG-009).
target_link_options(test_config PRIVATE -Wl,--wrap=fsync)
target_compile_definitions(test_config PRIVATE
    MW_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME config COMMAND test_config)

add_executable(test_atomic test_atomic.c)
target_link_libraries(test_atomic PRIVATE mw_common mw_hardening)
# Fault injection for file/directory fsync failures and fd-leak checks.
target_link_options(test_atomic PRIVATE -Wl,--wrap=fsync -Wl,--wrap=openat -Wl,--wrap=unlinkat -Wl,--wrap=renameat)
target_compile_definitions(test_atomic PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME atomic COMMAND test_atomic)

add_executable(test_durability test_durability.c)
target_link_libraries(test_durability PRIVATE mw_common mw_hardening)
target_link_options(test_durability PRIVATE -Wl,--wrap=write -Wl,--wrap=fsync -Wl,--wrap=renameat)
target_compile_definitions(test_durability PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME durability COMMAND test_durability)

add_library(mw_test_durability_preload SHARED durability_preload.c)
set_target_properties(mw_test_durability_preload PROPERTIES
    PREFIX "" OUTPUT_NAME "mw_test_durability_preload")
target_compile_options(mw_test_durability_preload PRIVATE
    -Wall -Wextra -Wpedantic -Werror
    -Wformat=2 -Wno-format-nonliteral -Wundef -Wstrict-prototypes
    -fPIC -fstack-protector-strong ${MW_FORTIFY_SOURCE_FLAG})
target_link_options(mw_test_durability_preload PRIVATE -Wl,-z,relro -Wl,-z,now)
target_link_libraries(mw_test_durability_preload PRIVATE ${CMAKE_DL_LIBS})

add_executable(test_daemon_durability test_daemon_durability.c)
target_link_libraries(test_daemon_durability PRIVATE mw_common mw_hardening)
target_compile_definitions(test_daemon_durability PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_DURABILITY_PRELOAD_SO="$<TARGET_FILE:mw_test_durability_preload>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_daemon_durability ${MW_PRODUCT_SLUG}-daemon
    mw_test_durability_preload)
add_test(NAME daemon_durability COMMAND test_daemon_durability)

add_executable(test_mem test_mem.c)
target_link_libraries(test_mem PRIVATE mw_common mw_hardening)
add_test(NAME mem COMMAND test_mem)

add_executable(test_priv test_priv.c)
target_link_libraries(test_priv PRIVATE mw_common mw_hardening)
add_test(NAME priv COMMAND test_priv)

add_executable(test_ipc test_ipc.c)
target_link_libraries(test_ipc PRIVATE mw_common mw_hardening)
# Fault injection for the post-bind fchmod/listen failure cleanup (BUG-023).
target_link_options(test_ipc PRIVATE -Wl,--wrap=fchmod -Wl,--wrap=listen
    -Wl,--wrap=syscall)
target_compile_definitions(test_ipc PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME ipc COMMAND test_ipc)

add_executable(test_ipc_frames test_ipc_frames.c)
target_link_libraries(test_ipc_frames PRIVATE mw_common mw_hardening)
target_compile_definitions(test_ipc_frames PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME ipc_frames COMMAND test_ipc_frames)

add_executable(test_json test_json.c)
target_link_libraries(test_json PRIVATE mw_common mw_hardening)
add_test(NAME json COMMAND test_json)

add_executable(test_daemon_core test_daemon_core.c)
target_link_libraries(test_daemon_core PRIVATE mw_common mw_hardening)
add_test(NAME daemon_core COMMAND test_daemon_core)

add_executable(test_netmon test_netmon.c)
target_link_libraries(test_netmon PRIVATE mw_common mw_hardening)
add_test(NAME netmon COMMAND test_netmon)

add_executable(test_gwmon test_gwmon.c)
target_link_libraries(test_gwmon PRIVATE mw_common mw_hardening)
add_test(NAME gwmon COMMAND test_gwmon)

add_executable(test_ipcheck test_ipcheck.c)
target_link_libraries(test_ipcheck PRIVATE mw_common mw_hardening)
add_test(NAME ipcheck COMMAND test_ipcheck)

add_executable(test_exec test_exec.c)
target_link_libraries(test_exec PRIVATE mw_common mw_hardening)
add_test(NAME exec COMMAND test_exec)

add_executable(test_ipmon test_ipmon.c)
target_link_libraries(test_ipmon PRIVATE mw_common mw_hardening)
add_test(NAME ipmon COMMAND test_ipmon)

add_executable(test_leakcheck test_leakcheck.c)
target_link_libraries(test_leakcheck PRIVATE mw_common mw_hardening)
add_test(NAME leakcheck COMMAND test_leakcheck)

add_executable(test_eventlog test_eventlog.c)
target_link_libraries(test_eventlog PRIVATE mw_common mw_hardening)
# Fault injection for EINTR/short pread retry coverage (BUG-128).
target_link_options(test_eventlog PRIVATE -Wl,--wrap=pread)
target_compile_definitions(test_eventlog PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME eventlog COMMAND test_eventlog)

find_program(MW_PYTHON3_EXECUTABLE NAMES python3)
find_program(MW_OPENSSL_EXECUTABLE NAMES openssl)
find_program(MW_STRACE_EXECUTABLE NAMES strace)
if(NOT MW_PYTHON3_EXECUTABLE)
    set(MW_PYTHON3_EXECUTABLE "")
endif()
if(NOT MW_OPENSSL_EXECUTABLE)
    set(MW_OPENSSL_EXECUTABLE "")
endif()
if(NOT MW_STRACE_EXECUTABLE)
    set(MW_STRACE_EXECUTABLE "")
endif()
set(MW_STRACE_SYSCALLS "open,openat,openat2,stat,lstat,newfstatat,statx")
add_executable(test_http test_http.c)
target_link_libraries(test_http PRIVATE mw_common mw_hardening)
target_compile_definitions(test_http PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}"
    MW_TEST_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
    MW_PYTHON3_EXECUTABLE="${MW_PYTHON3_EXECUTABLE}"
    MW_OPENSSL_EXECUTABLE="${MW_OPENSSL_EXECUTABLE}"
    MW_STRACE_EXECUTABLE="${MW_STRACE_EXECUTABLE}"
    MW_STRACE_SYSCALLS="${MW_STRACE_SYSCALLS}")
add_test(NAME http COMMAND test_http)

add_executable(test_geo test_geo.c)
target_link_libraries(test_geo PRIVATE mw_common mw_hardening)
add_test(NAME geo COMMAND test_geo)

add_executable(test_geodb test_geodb.c)
target_link_libraries(test_geodb PRIVATE mw_common mw_hardening)
target_compile_definitions(test_geodb PRIVATE
    MW_TEST_GEO_DB="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/GeoLite2-City-Test.mmdb"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME geodb COMMAND test_geodb)

add_executable(test_fw test_fw.c)
target_link_libraries(test_fw PRIVATE mw_common mw_hardening)
add_test(NAME fw COMMAND test_fw)

add_executable(test_nft_rules test_nft_rules.c)
target_link_libraries(test_nft_rules PRIVATE mw_common mw_hardening)
add_test(NAME nft_rules COMMAND test_nft_rules)

add_executable(test_wfp_rules test_wfp_rules.c)
target_link_libraries(test_wfp_rules PRIVATE mw_common mw_hardening)
add_test(NAME wfp_rules COMMAND test_wfp_rules)

add_executable(test_fuzz_regression test_fuzz_regression.c
    fuzz_ipc_recv.c
    fuzz_json.c
    fuzz_dns_wire.c
    fuzz_profiles.c
    fuzz_rules.c
    fuzz_apps.c
    fuzz_config.c
    fuzz_history.c
    fuzz_native_host.c
    fuzz_responses.c
    fuzz_http_response.c)
target_link_libraries(test_fuzz_regression PRIVATE mw_common mw_hardening)
target_compile_definitions(test_fuzz_regression PRIVATE
    MW_FUZZ_NO_ENTRY
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}"
    MW_FUZZ_CORPUS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus")
add_test(NAME fuzz_regression COMMAND test_fuzz_regression)

add_executable(test_fw_nft test_fw_nft.c)
target_link_libraries(test_fw_nft PRIVATE mw_common mw_hardening)
target_compile_definitions(test_fw_nft PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME fw_nft COMMAND test_fw_nft)

add_executable(test_ks test_ks.c)
target_link_libraries(test_ks PRIVATE mw_common mw_hardening)
add_test(NAME ks COMMAND test_ks)

add_executable(test_ksctl test_ksctl.c)
target_link_libraries(test_ksctl PRIVATE mw_common mw_hardening)
add_test(NAME ksctl COMMAND test_ksctl)

add_executable(test_dnsquery test_dnsquery.c)
target_link_libraries(test_dnsquery PRIVATE mw_common mw_hardening)
target_compile_definitions(test_dnsquery PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME dnsquery COMMAND test_dnsquery)

add_executable(test_dns test_dns.c)
target_link_libraries(test_dns PRIVATE mw_common mw_hardening)
target_compile_definitions(test_dns PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME dns COMMAND test_dns)
add_test(NAME daemon_startup_cleanup
    COMMAND bash ${CMAKE_SOURCE_DIR}/tests/test_daemon_startup.sh
            $<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>)

add_test(NAME cli_fw
    COMMAND bash ${CMAKE_SOURCE_DIR}/tests/test_cli_fw.sh
            $<TARGET_FILE:${MW_PRODUCT_SLUG}ctl>)
set_tests_properties(cli_fw PROPERTIES SKIP_RETURN_CODE 77)

add_library(mw_test_fail_dir_fsync SHARED fail_dir_fsync_preload.c)
set_target_properties(mw_test_fail_dir_fsync PROPERTIES
    PREFIX "" OUTPUT_NAME "mw_test_fail_dir_fsync")
target_compile_options(mw_test_fail_dir_fsync PRIVATE
    -Wall -Wextra -Wpedantic -Werror
    -Wformat=2 -Wno-format-nonliteral -Wundef -Wstrict-prototypes
    -fPIC -fstack-protector-strong ${MW_FORTIFY_SOURCE_FLAG})
target_link_options(mw_test_fail_dir_fsync PRIVATE -Wl,-z,relro -Wl,-z,now)
target_link_libraries(mw_test_fail_dir_fsync PRIVATE ${CMAKE_DL_LIBS})

add_executable(test_ipc_contract test_ipc_contract.c)
target_link_libraries(test_ipc_contract PRIVATE mw_common mw_hardening)
target_compile_definitions(test_ipc_contract PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_ipc_contract ${MW_PRODUCT_SLUG}-daemon)
add_test(NAME ipc_contract COMMAND test_ipc_contract)

add_executable(test_daemon_install_defaults test_daemon_install_defaults.c)
target_link_libraries(test_daemon_install_defaults PRIVATE mw_common mw_hardening)
target_compile_definitions(test_daemon_install_defaults PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_daemon_install_defaults ${MW_PRODUCT_SLUG}-daemon)
add_test(NAME daemon_install_defaults
    COMMAND test_daemon_install_defaults)

add_executable(test_daemon_watchdog test_daemon_watchdog.c)
target_link_libraries(test_daemon_watchdog PRIVATE mw_common mw_hardening)
target_compile_definitions(test_daemon_watchdog PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_daemon_watchdog ${MW_PRODUCT_SLUG}-daemon)
add_test(NAME daemon_watchdog COMMAND test_daemon_watchdog)

add_executable(test_daemon_controls test_daemon_controls.c)
target_link_libraries(test_daemon_controls PRIVATE mw_common mw_hardening)
target_compile_definitions(test_daemon_controls PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_CTL_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}ctl>"
    MW_TEST_FAIL_FSYNC_SO="$<TARGET_FILE:mw_test_fail_dir_fsync>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}"
    MW_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
add_dependencies(test_daemon_controls ${MW_PRODUCT_SLUG}-daemon
    ${MW_PRODUCT_SLUG}ctl mw_test_fail_dir_fsync)
add_test(NAME daemon_controls COMMAND test_daemon_controls)

add_executable(test_settings_matrix test_settings_matrix.c)
target_link_libraries(test_settings_matrix PRIVATE mw_common mw_hardening)
target_compile_definitions(test_settings_matrix PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_settings_matrix ${MW_PRODUCT_SLUG}-daemon)
add_test(NAME settings_matrix COMMAND test_settings_matrix)
set_tests_properties(settings_matrix PROPERTIES RESOURCE_LOCK dns_port_53)

add_executable(test_ui_connection test_ui_connection.c
    ${CMAKE_SOURCE_DIR}/src/ui/refresh.c
    ${CMAKE_SOURCE_DIR}/src/ui/daemon_client.c
    ${CMAKE_SOURCE_DIR}/src/ui/page_leak.c
    ${CMAKE_SOURCE_DIR}/src/ui/strings.c)
target_include_directories(test_ui_connection PRIVATE
    ${CMAKE_SOURCE_DIR}/src/ui ${cui_SOURCE_DIR}/include)
target_link_libraries(test_ui_connection PRIVATE mw_common mw_hardening cui::cui)
target_compile_definitions(test_ui_connection PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME ui_connection COMMAND test_ui_connection)

add_executable(test_daemon_dns_runtime test_daemon_dns_runtime.c)
target_link_libraries(test_daemon_dns_runtime PRIVATE mw_common mw_hardening)
target_compile_definitions(test_daemon_dns_runtime PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_daemon_dns_runtime ${MW_PRODUCT_SLUG}-daemon)
add_test(NAME daemon_dns_runtime COMMAND test_daemon_dns_runtime)
# BUG-149 rework: this test execs a real daemon that binds the real loopback
# port 53 (--dns-listen 127.0.0.1:53), a process-wide shared resource. Under
# parallel ctest -j it can race test_daemon_dns_partial's own real bind on
# the same port, producing non-deterministic wait_listen/bind failures that
# are test-harness contention, not a product rollback bug. RESOURCE_LOCK
# serializes the two against each other without affecting any other test.
set_tests_properties(daemon_dns_runtime PROPERTIES RESOURCE_LOCK dns_port_53)

add_executable(test_daemon_dns_partial test_daemon_dns_partial.c)
target_link_libraries(test_daemon_dns_partial PRIVATE mw_common mw_hardening)
target_compile_definitions(test_daemon_dns_partial PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_daemon_dns_partial ${MW_PRODUCT_SLUG}-daemon)
add_test(NAME daemon_dns_partial COMMAND test_daemon_dns_partial)
# See RESOURCE_LOCK note above on daemon_dns_runtime: same real port-53 bind.
set_tests_properties(daemon_dns_partial PROPERTIES RESOURCE_LOCK dns_port_53)

add_executable(test_daemon_broadcast test_daemon_broadcast.c)
target_link_libraries(test_daemon_broadcast PRIVATE mw_common mw_hardening)
target_compile_definitions(test_daemon_broadcast PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_daemon_broadcast ${MW_PRODUCT_SLUG}-daemon)
add_test(NAME daemon_broadcast COMMAND test_daemon_broadcast)

add_executable(test_ipc_abuse test_ipc_abuse.c)
target_link_libraries(test_ipc_abuse PRIVATE mw_common mw_hardening)
target_compile_definitions(test_ipc_abuse PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_ipc_abuse ${MW_PRODUCT_SLUG}-daemon)
add_test(NAME ipc_abuse COMMAND test_ipc_abuse)

add_executable(test_daemon_killswitch test_daemon_killswitch.c)
target_link_libraries(test_daemon_killswitch PRIVATE mw_common mw_hardening)
target_compile_definitions(test_daemon_killswitch PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_OPENSSL_EXECUTABLE="${MW_OPENSSL_EXECUTABLE}"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_daemon_killswitch ${MW_PRODUCT_SLUG}-daemon)
add_test(NAME daemon_killswitch COMMAND test_daemon_killswitch)

add_executable(test_shutdown_semantics test_shutdown_semantics.c)
target_link_libraries(test_shutdown_semantics PRIVATE mw_common mw_hardening)
target_compile_definitions(test_shutdown_semantics PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_shutdown_semantics ${MW_PRODUCT_SLUG}-daemon)
add_test(NAME shutdown_semantics COMMAND test_shutdown_semantics)

add_executable(test_daemon_sites test_daemon_sites.c)
target_link_libraries(test_daemon_sites PRIVATE mw_common mw_hardening)
target_compile_definitions(test_daemon_sites PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_OPENSSL_EXECUTABLE="${MW_OPENSSL_EXECUTABLE}"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_daemon_sites ${MW_PRODUCT_SLUG}-daemon)
add_test(NAME daemon_sites COMMAND test_daemon_sites)
set_tests_properties(daemon_sites PROPERTIES SKIP_RETURN_CODE 77)

add_executable(test_launcher test_launcher.c)
target_link_libraries(test_launcher PRIVATE mw_common mw_hardening)
target_compile_definitions(test_launcher PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_RUN_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-run>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_launcher ${MW_PRODUCT_SLUG}-daemon ${MW_PRODUCT_SLUG}-run)
add_test(NAME launcher COMMAND test_launcher)

add_executable(test_native_host test_native_host.c)
target_link_libraries(test_native_host PRIVATE mw_common mw_hardening)
target_compile_definitions(test_native_host PRIVATE
    MW_DAEMON_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-daemon>"
    MW_NATIVE_HOST_PATH="$<TARGET_FILE:${MW_PRODUCT_SLUG}-native-host>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_native_host ${MW_PRODUCT_SLUG}-daemon ${MW_PRODUCT_SLUG}-native-host)
add_test(NAME native_host COMMAND test_native_host)

# Extension background script (M10.2): logic-tested under Node with stubbed
# browser APIs (no browser exists in the test environment).
find_program(MW_NODE_EXECUTABLE NAMES node)
if(MW_NODE_EXECUTABLE)
    add_test(NAME extension_webrtc
        COMMAND ${MW_NODE_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_extension_webrtc.js)
    add_test(NAME extension_context
        COMMAND ${MW_NODE_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_extension_context.js)
    add_test(NAME extension_interstitial
        COMMAND ${MW_NODE_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_extension_interstitial.js)
    add_test(NAME extension_popup
        COMMAND ${MW_NODE_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_extension_popup.js)
else()
    message(STATUS "node not found: extension tests skipped")
endif()

# Packaging generation (Batch B): generated unit text, DEB metadata and
# the maintainer script, checked against the build tree.
if(MW_PYTHON3_EXECUTABLE)
    add_test(NAME soak_analyze
        COMMAND ${MW_PYTHON3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/lab/soak_analyze.py --self-check)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_test(NAME perf_selfcheck
            COMMAND ${MW_PYTHON3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/lab/perf_run.py --self-check)
    endif()
    add_test(NAME packaging
        COMMAND ${MW_PYTHON3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/test_packaging.py
                ${CMAKE_BINARY_DIR})
    add_test(NAME packaging_scripts
        COMMAND ${MW_PYTHON3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/test_maintainer_scripts.py
                ${CMAKE_BINARY_DIR})
    add_test(NAME site
        COMMAND ${MW_PYTHON3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/test_site.py)
    add_test(NAME error_catalog
        COMMAND ${MW_PYTHON3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/test_error_catalog.py)
    add_test(NAME screenshots
        COMMAND ${MW_PYTHON3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/test_screenshots.py)
else()
    message(STATUS "python3 not found: packaging test skipped")
endif()

add_executable(test_diagnostics test_diagnostics.c)
target_link_libraries(test_diagnostics PRIVATE mw_common mw_hardening)
target_compile_definitions(test_diagnostics PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME diagnostics COMMAND test_diagnostics)

add_executable(test_resolvconf test_resolvconf.c)
target_link_libraries(test_resolvconf PRIVATE mw_common mw_hardening)
# Fault injection for backup unlink and fsync cleanup failures.
target_link_options(test_resolvconf PRIVATE -Wl,--wrap=unlinkat -Wl,--wrap=fsync -Wl,--wrap=renameat)
add_test(NAME resolvconf COMMAND test_resolvconf)

add_executable(test_resolved test_resolved.c)
target_link_libraries(test_resolved PRIVATE mw_common mw_hardening)
target_compile_definitions(test_resolved PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME resolved COMMAND test_resolved)

add_executable(test_nm test_nm.c)
target_link_libraries(test_nm PRIVATE mw_common mw_hardening)
add_test(NAME nm COMMAND test_nm)

add_executable(test_profile test_profile.c)
target_link_libraries(test_profile PRIVATE mw_common mw_hardening)
target_compile_definitions(test_profile PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME profile COMMAND test_profile)

add_executable(test_apps test_apps.c)
target_link_libraries(test_apps PRIVATE mw_common mw_hardening)
target_compile_definitions(test_apps PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME apps COMMAND test_apps)

add_executable(test_psl test_psl.c)
target_link_libraries(test_psl PRIVATE mw_common mw_hardening)
target_compile_definitions(test_psl PRIVATE
    MW_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data")
add_test(NAME psl COMMAND test_psl)

add_executable(test_rules test_rules.c)
target_link_libraries(test_rules PRIVATE mw_common mw_hardening)
target_compile_definitions(test_rules PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME rules COMMAND test_rules)

add_executable(test_rules_truth test_rules_truth.c)
target_link_libraries(test_rules_truth PRIVATE mw_common mw_hardening)
# Fault injection for the root-unreadable OS-error branch (an EACCES-class
# failure): chmod cannot safely reproduce this here, since stat() only
# needs search permission on cgroup_root's parent, not on cgroup_root
# itself, and chmod'ing a shared parent under the build tree is unsafe.
target_link_options(test_rules_truth PRIVATE -Wl,--wrap=stat)
target_compile_definitions(test_rules_truth PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME rules_truth COMMAND test_rules_truth)

add_executable(test_history test_history.c)
target_link_libraries(test_history PRIVATE mw_common mw_hardening)
target_compile_definitions(test_history PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME history COMMAND test_history)

add_executable(test_tz test_tz.c)
target_link_libraries(test_tz PRIVATE mw_common mw_hardening)
target_compile_definitions(test_tz PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME tz COMMAND test_tz)

add_executable(test_history_ui test_history_ui.c)
target_link_libraries(test_history_ui PRIVATE mw_common mw_hardening cui::cui)
target_compile_definitions(test_history_ui PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME history_ui COMMAND test_history_ui)

add_executable(test_demo test_demo.c)
target_link_libraries(test_demo PRIVATE mw_common mw_hardening cui::cui)
add_test(NAME demo COMMAND test_demo)

add_executable(test_ui_readers test_ui_readers.c)
target_link_libraries(test_ui_readers PRIVATE mw_common mw_hardening cui::cui)
target_compile_definitions(test_ui_readers PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME ui_readers COMMAND test_ui_readers)

add_executable(test_profiles_ui test_profiles_ui.c)
target_link_libraries(test_profiles_ui PRIVATE mw_common mw_hardening cui::cui)
target_compile_definitions(test_profiles_ui PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME profiles_ui COMMAND test_profiles_ui)

add_executable(test_fake_run fake_run.c)
add_executable(test_apps_ui test_apps_ui.c)
target_link_libraries(test_apps_ui PRIVATE mw_common mw_hardening cui::cui)
target_compile_definitions(test_apps_ui PRIVATE
    MW_RUN_BINARY="$<TARGET_FILE:test_fake_run>")
add_dependencies(test_apps_ui test_fake_run)
add_test(NAME apps_ui COMMAND test_apps_ui)

add_executable(test_browser_ui test_browser_ui.c)
target_link_libraries(test_browser_ui PRIVATE mw_common mw_hardening cui::cui)
target_compile_definitions(test_browser_ui PRIVATE
    MW_RUN_BINARY="$<TARGET_FILE:test_fake_run>")
add_dependencies(test_browser_ui test_fake_run)
add_test(NAME browser_ui COMMAND test_browser_ui)

add_executable(test_rules_ui test_rules_ui.c)
target_link_libraries(test_rules_ui PRIVATE mw_common mw_hardening cui::cui)
add_test(NAME rules_ui COMMAND test_rules_ui)

add_executable(test_dashboard_ui test_dashboard_ui.c
    ${CMAKE_SOURCE_DIR}/src/ui/helper.c
    ${CMAKE_SOURCE_DIR}/src/ui/palette.c)
target_link_libraries(test_dashboard_ui PRIVATE mw_common mw_hardening cui::cui)
target_compile_definitions(test_dashboard_ui PRIVATE
    MW_UI_PKEXEC_PATH="/bin/true"
    MW_UI_SYSTEMCTL_PATH="/bin/true"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME dashboard_ui COMMAND test_dashboard_ui)

add_executable(test_settings_ui test_settings_ui.c
    ${CMAKE_SOURCE_DIR}/src/ui/palette.c
    ${CMAKE_SOURCE_DIR}/src/ui/desktop.c)
target_link_libraries(test_settings_ui PRIVATE mw_common mw_hardening cui::cui)
target_compile_definitions(test_settings_ui PRIVATE
    MW_HOTKEY_BINARY="$<TARGET_FILE:test_fake_run>"
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_dependencies(test_settings_ui test_fake_run)
add_test(NAME settings_ui COMMAND test_settings_ui)

add_executable(test_dns_ui test_dns_ui.c)
target_link_libraries(test_dns_ui PRIVATE mw_common mw_hardening cui::cui)
add_test(NAME dns_ui COMMAND test_dns_ui)

add_executable(test_client_limits test_client_limits.c)
target_link_libraries(test_client_limits PRIVATE mw_common mw_hardening cui::cui)
target_compile_definitions(test_client_limits PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME client_limits COMMAND test_client_limits)

add_executable(test_eventlog_ui test_eventlog_ui.c)
target_link_libraries(test_eventlog_ui PRIVATE mw_common mw_hardening cui::cui)
add_test(NAME eventlog_ui COMMAND test_eventlog_ui)

add_executable(test_shell_ui test_shell_ui.c
    ${CMAKE_SOURCE_DIR}/src/ui/helper.c
    ${CMAKE_SOURCE_DIR}/src/ui/palette.c
    ${CMAKE_SOURCE_DIR}/src/ui/brand_assets.c
    ${CMAKE_SOURCE_DIR}/src/ui/desktop.c)
target_link_libraries(test_shell_ui PRIVATE mw_common mw_hardening cui::cui)
target_compile_definitions(test_shell_ui PRIVATE
    MW_UI_PKEXEC_PATH="/bin/true"
    MW_UI_SYSTEMCTL_PATH="/bin/true")
add_test(NAME shell_ui COMMAND test_shell_ui)

add_executable(test_palette_ui test_palette_ui.c
    ${CMAKE_SOURCE_DIR}/src/ui/palette.c)
target_link_libraries(test_palette_ui PRIVATE mw_hardening cui::cui)
add_test(NAME palette_ui COMMAND test_palette_ui)

add_executable(test_killswitch_ui test_killswitch_ui.c
    ${CMAKE_SOURCE_DIR}/src/ui/helper.c
    ${CMAKE_SOURCE_DIR}/src/ui/palette.c
    ${CMAKE_SOURCE_DIR}/src/ui/desktop.c)
target_link_libraries(test_killswitch_ui PRIVATE mw_common mw_hardening cui::cui)
add_test(NAME killswitch_ui COMMAND test_killswitch_ui)

add_executable(test_desktop test_desktop.c
    ${CMAKE_SOURCE_DIR}/src/ui/desktop.c)
target_link_libraries(test_desktop PRIVATE mw_common mw_hardening)
target_compile_definitions(test_desktop PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME desktop COMMAND test_desktop)

add_executable(test_instance test_instance.c
    ${CMAKE_SOURCE_DIR}/src/ui/instance.c)
target_link_libraries(test_instance PRIVATE mw_common mw_hardening)
target_compile_definitions(test_instance PRIVATE
    MW_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}")
add_test(NAME instance COMMAND test_instance)

# Integration tests change real firewall state, so they only run inside their
# own network namespace and only with MW_ALLOW_INTEGRATION=1 (AGENTS.md §12).
# Without the opt-in the script exits 77, which CTest reports as skipped.
add_test(NAME integration_killswitch
    COMMAND bash ${CMAKE_SOURCE_DIR}/tests/integration/killswitch.sh)
set_tests_properties(integration_killswitch PROPERTIES
    SKIP_RETURN_CODE 77
    ENVIRONMENT "MW_BIN_DIR=${CMAKE_BINARY_DIR}")

add_test(NAME integration_firewall_order
    COMMAND bash ${CMAKE_SOURCE_DIR}/tests/integration/firewall_order.sh
            $<TARGET_FILE:${MW_PRODUCT_SLUG}ctl>)
set_tests_properties(integration_firewall_order PROPERTIES
    SKIP_RETURN_CODE 77)

# libFuzzer harnesses (M1.3/M1.4). Clang-only and opt-in, so plain gcc builds
# and the normal ctest run stay clean.
option(MW_BUILD_FUZZER "Build the libFuzzer IPC targets (requires Clang)" OFF)
if(MW_BUILD_FUZZER)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "MW_BUILD_FUZZER=ON requires Clang for libFuzzer")
    endif()

    add_executable(fuzz_ipc_recv fuzz_ipc_recv.c
        ${CMAKE_SOURCE_DIR}/src/daemon/ipc_linux.c
        ${CMAKE_SOURCE_DIR}/src/common/mem.c
        ${CMAKE_SOURCE_DIR}/src/common/mono.c)
    target_include_directories(fuzz_ipc_recv PRIVATE
        ${CMAKE_BINARY_DIR}/include
        ${CMAKE_SOURCE_DIR}/include)
    target_link_libraries(fuzz_ipc_recv PRIVATE mw_hardening)
    # Compile the parser with coverage, not just the harness; the fuzzer runtime
    # comes in at link time only.
    target_compile_options(fuzz_ipc_recv PRIVATE -fsanitize=fuzzer-no-link)
    target_link_options(fuzz_ipc_recv PRIVATE -fsanitize=fuzzer)

    add_executable(fuzz_json fuzz_json.c
        ${CMAKE_SOURCE_DIR}/src/common/json.c)
    target_include_directories(fuzz_json PRIVATE
        ${CMAKE_BINARY_DIR}/include
        ${CMAKE_SOURCE_DIR}/include)
    target_link_libraries(fuzz_json PRIVATE mw_hardening)
    target_compile_options(fuzz_json PRIVATE -fsanitize=fuzzer-no-link)
    target_link_options(fuzz_json PRIVATE -fsanitize=fuzzer)

    # Extended C2 harnesses: parser/reader entry points beyond IPC/JSON.
    # mw_common supplies transitive dependencies; listing the instrumented
    # parser source(s) first gives libFuzzer coverage edges inside the parser.
    function(mw_add_fuzz_target name)
        add_executable(fuzz_${name} fuzz_${name}.c ${ARGN})
        target_include_directories(fuzz_${name} PRIVATE
            ${CMAKE_BINARY_DIR}/include
            ${CMAKE_SOURCE_DIR}/include)
        target_link_libraries(fuzz_${name} PRIVATE mw_common mw_hardening)
        target_compile_options(fuzz_${name} PRIVATE -fsanitize=fuzzer-no-link)
        target_link_options(fuzz_${name} PRIVATE -fsanitize=fuzzer)
    endfunction()

    mw_add_fuzz_target(profiles
        ${CMAKE_SOURCE_DIR}/src/core/profile.c
        ${CMAKE_SOURCE_DIR}/src/net/ipcheck.c)
    mw_add_fuzz_target(rules ${CMAKE_SOURCE_DIR}/src/core/rules.c)
    mw_add_fuzz_target(apps ${CMAKE_SOURCE_DIR}/src/core/apps.c)
    mw_add_fuzz_target(config ${CMAKE_SOURCE_DIR}/src/common/config.c)
    mw_add_fuzz_target(history ${CMAKE_SOURCE_DIR}/src/core/history.c)
    mw_add_fuzz_target(native_host)
    mw_add_fuzz_target(responses
        ${CMAKE_SOURCE_DIR}/src/net/geo.c
        ${CMAKE_SOURCE_DIR}/src/net/reputation.c
        ${CMAKE_SOURCE_DIR}/src/net/ipcheck.c)
    mw_add_fuzz_target(http_response)
    mw_add_fuzz_target(dns_wire ${CMAKE_SOURCE_DIR}/src/net/dnsquery.c)
endif()

add_executable(test_leak_ui test_leak_ui.c)
target_link_libraries(test_leak_ui PRIVATE mw_common mw_hardening cui::cui)
add_test(NAME leak_ui COMMAND test_leak_ui)

add_executable(test_health_ui test_health_ui.c)
target_link_libraries(test_health_ui PRIVATE mw_common mw_hardening cui::cui)
add_test(NAME health_ui COMMAND test_health_ui)

add_executable(test_reconnect test_reconnect.c)
target_link_libraries(test_reconnect PRIVATE mw_common mw_hardening)
add_test(NAME reconnect COMMAND test_reconnect)

add_executable(test_reputation test_reputation.c)
target_link_libraries(test_reputation PRIVATE mw_common mw_hardening)
add_test(NAME reputation COMMAND test_reputation)

add_executable(test_hotkey test_hotkey.c)
target_link_libraries(test_hotkey PRIVATE mw_common mw_hardening ${MW_X11_LIBRARY})
add_test(NAME hotkey COMMAND test_hotkey)
