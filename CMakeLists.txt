cmake_minimum_required(VERSION 3.14)

# Product identity is defined here and nowhere else (AGENTS.md §14).
# branding.h is generated from these values, so the temporary name never
# appears as a literal in source, paths, or UI strings.
set(MW_PRODUCT_NAME "SteadiPie")
set(MW_PRODUCT_SLUG "steadipie")

project(${MW_PRODUCT_NAME} VERSION 0.4.8 LANGUAGES C)

# Browser extension identity (shared by Linux and Windows manifests/tests).
# The Chromium key fixes the unpacked extension id (BUG-076); recompute the
# id if the key changes (tests verify the pair).
set(MW_FIREFOX_EXTENSION_ID "${MW_PRODUCT_SLUG}@example.invalid")
set(MW_CHROMIUM_EXTENSION_ID "jfbgmpoggldmpjceelikdnagcblcinhj")
set(MW_CHROMIUM_EXTENSION_KEY "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApmFFpqyyPf/zIAoct/3UlTyjgtlViSEkGKPrLFMrm4Mky3aCNb1xIeZSqL+mP8P84QiLnHeLPiNQSSYICFdE8pJj+p3Lvu4ZDonF/6B4/l/IMBPZge9n7A22WFZhAHyfhAT4ywNfihgvX8Loz+UitYUEFbMtMTNJOXMvPSyaVrrlBvDC7Py0h2fMUPmOLG2vHWFp9l9yEJuYSMWl+nNtH5l2cH9TD5D+HvaMgItZQofrgs9kkgwi5sa3tkFkr7B48iqkxnY2qGLqFose6CRyYObjZwbAV6YI0sZ/7mkBUE1Zaph98iS+Ik7YnWpXR5jN6y9QbwG51BYjKIrUOlUI/wIDAQAB")

if(WIN32)
    enable_language(RC)
    if(MINGW)
        # The JSON DOM is ~0.5 MB on stack in large handlers; Windows default
        # 1 MB thread stacks overflow in Release builds. Match Linux's 8 MB.
        add_link_options(-Wl,--stack,8388608)
    endif()
endif()

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# HTTPS for user-configured endpoints (libcurl, curl license, MIT-like) and raw
# DNS-over-TLS framing (OpenSSL 3, Apache-2.0). Both are owner-approved.
find_package(CURL REQUIRED)
find_package(OpenSSL 3.0 REQUIRED COMPONENTS SSL)
find_package(Threads REQUIRED)

# Offline geo reads a MaxMind DB file the user supplies. libmaxminddb
# (Apache-2.0) only mmaps and queries it; no database is shipped.
find_path(MW_MAXMINDDB_INCLUDE maxminddb.h)
find_library(MW_MAXMINDDB_LIBRARY maxminddb)
if(NOT MW_MAXMINDDB_INCLUDE OR NOT MW_MAXMINDDB_LIBRARY)
    if(WIN32)
        message(FATAL_ERROR
            "libmaxminddb not found; install mingw-w64-x86_64-libmaxminddb "
            "(MSYS2) or add its prefix to MW_MINGW_PREFIX")
    else()
        message(FATAL_ERROR
            "libmaxminddb not found; install libmaxminddb-dev (Ubuntu/Debian)")
    endif()
endif()

# X11 for the global panic hotkey helper (F21, M11.5) and bringing the UI
# window forward for a site-mismatch warning: system library, no download.
if(NOT WIN32)
    find_library(MW_X11_LIBRARY X11)
    if(NOT MW_X11_LIBRARY)
        message(FATAL_ERROR "libX11 not found; install libx11-dev (Ubuntu/Debian)")
    endif()
endif()

# Encrypts the site history (F6/M7.1). libsodium, owner-approved in AGENTS.md §3.
find_path(MW_SODIUM_INCLUDE sodium.h)
find_library(MW_SODIUM_LIBRARY sodium)
if(NOT MW_SODIUM_INCLUDE OR NOT MW_SODIUM_LIBRARY)
    if(WIN32)
        message(FATAL_ERROR
            "libsodium not found; install mingw-w64-x86_64-libsodium (MSYS2) "
            "or add its prefix to MW_MINGW_PREFIX")
    else()
        message(FATAL_ERROR
            "libsodium not found; install libsodium-dev (Ubuntu/Debian)")
    endif()
endif()

# Sanitizer for Debug builds (TestPhase.md §2.2). Debug defaults to
# ASan+UBSan; TSan and the valgrind/coverage builds need a clean one instead.
set(MW_SANITIZER "address" CACHE STRING
    "Debug sanitizer: address (ASan+UBSan), thread (TSan) or none")
set_property(CACHE MW_SANITIZER PROPERTY STRINGS address thread none)

# AGENTS.md §8 hardening. An INTERFACE target keeps these on our code only:
# third-party code (CUI) must not inherit -Werror or -Wpedantic.
# E3 evaluated -Wshadow (87 hits, many pre-existing/UI) and -Wconversion
# (widespread including sign-conversion) as not yet practical; the listed
# extra warnings are clean across our targets and tests.
include(CheckCSourceCompiles)
set(_mw_saved_required_flags "${CMAKE_REQUIRED_FLAGS}")
set(CMAKE_REQUIRED_FLAGS
    "${CMAKE_REQUIRED_FLAGS} -O2 -Werror -D_FORTIFY_SOURCE=2")
check_c_source_compiles("int main(void) { return 0; }"
                        MW_FORTIFY_SOURCE_2_COMPILES)
set(CMAKE_REQUIRED_FLAGS "${_mw_saved_required_flags}")
if(MW_FORTIFY_SOURCE_2_COMPILES)
    set(MW_FORTIFY_SOURCE_FLAG "-D_FORTIFY_SOURCE=2")
else()
    # The toolchain/build flags already define _FORTIFY_SOURCE (Arch GCC
    # with -Wp,-D_FORTIFY_SOURCE=3); do not downgrade or redefine it.
    set(MW_FORTIFY_SOURCE_FLAG "")
endif()

add_library(mw_hardening INTERFACE)
target_compile_options(mw_hardening INTERFACE
    -Wall -Wextra -Wpedantic -Werror
    -Wformat=2 -Wno-format-nonliteral -Wundef -Wstrict-prototypes
    -fstack-protector-strong
    ${MW_FORTIFY_SOURCE_FLAG}
    -fPIE
)
target_link_options(mw_hardening INTERFACE -pie -Wl,-z,relro -Wl,-z,now)
if(MW_SANITIZER STREQUAL "address")
    target_compile_options(mw_hardening INTERFACE
        $<$<CONFIG:Debug>:-fsanitize=address,undefined -fno-omit-frame-pointer>)
    target_link_options(mw_hardening INTERFACE
        $<$<CONFIG:Debug>:-fsanitize=address,undefined>)
elseif(MW_SANITIZER STREQUAL "thread")
    target_compile_options(mw_hardening INTERFACE
        $<$<CONFIG:Debug>:-fsanitize=thread -fno-omit-frame-pointer>)
    target_link_options(mw_hardening INTERFACE
        $<$<CONFIG:Debug>:-fsanitize=thread>)
elseif(NOT MW_SANITIZER STREQUAL "none")
    message(FATAL_ERROR "MW_SANITIZER must be address, thread or none")
endif()

if(WIN32)
    # MinGW GCC hardening for Windows targets. PE binaries use ASLR/NX/high
    # entropy VA link flags instead of ELF RELRO/PIE options.
    add_library(mw_win_hardening INTERFACE)
    target_compile_options(mw_win_hardening INTERFACE
        -Wall -Wextra -Wpedantic -Werror
        -Wformat=2 -Wno-format-nonliteral -Wundef -Wstrict-prototypes
        -fstack-protector-strong
        ${MW_FORTIFY_SOURCE_FLAG})
    target_link_options(mw_win_hardening INTERFACE
        -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va)
endif()

configure_file(
    include/mw/branding.h.in
    ${CMAKE_BINARY_DIR}/include/mw/branding.h
)

if(NOT WIN32)
add_library(mw_common STATIC
    src/common/version.c
    src/common/mono.c
    src/common/diagnostics.c
    src/common/diag_common.c
    src/common/err.c
    src/common/log.c
    src/common/mem.c
    src/common/text.c
    src/common/atomic_file.c
    src/common/priv_linux.c
    src/common/config.c
    src/common/file_io.c
    src/common/json.c
    src/common/eventlog.c
    src/common/http.c
    src/common/heartbeat.c
    src/common/exec.c
    src/common/tls.c
    src/daemon/ipc_linux.c
    src/daemon/core.c
    src/daemon/event_loop_linux.c
    src/daemon/net_job.c
    src/net/netmon_linux.c
    src/net/gwmon.c
    src/net/ipcheck.c
    src/net/ip_parse.c
    src/net/dnsquery.c
    src/net/dns_wire.c
    src/net/dns.c
    src/net/resolvconf.c
    src/net/reconnect.c
    src/net/reputation.c
    src/net/resolved.c
    src/net/nm.c
    src/net/ipmon.c
    src/net/geo.c
    src/net/geodb.c
    src/net/tz_linux.c
    src/net/tz_mock.c
    src/core/killswitch.c
    src/core/ksctl.c
    src/core/leakcheck.c
    src/core/profile.c
    src/core/rules.c
    src/core/rules_truth.c
    src/core/apps.c
    src/core/psl.c
    src/core/history.c
    src/core/tz.c
    src/fw/fw.c
    src/fw/fw_policy.c
    src/fw/fw_mock.c
    src/fw/fw_nft.c
    src/fw/nft_rules.c
    src/fw/wfp_rules.c
    src/fw/wfp_plan.c
)
target_include_directories(mw_common
    PUBLIC
        ${CMAKE_BINARY_DIR}/include
        ${CMAKE_SOURCE_DIR}/include
    PRIVATE
        ${MW_MAXMINDDB_INCLUDE}
        ${MW_SODIUM_INCLUDE}
)
target_link_libraries(mw_common PRIVATE mw_hardening Threads::Threads
    CURL::libcurl OpenSSL::SSL OpenSSL::Crypto ${MW_MAXMINDDB_LIBRARY}
    ${MW_SODIUM_LIBRARY})

endif()

include(CTest)
if(BUILD_TESTING AND NOT WIN32)
    add_subdirectory(tests)
endif()

# CUI pinned to a release tag (AGENTS.md §3, D2 = latest = v1.5.0).
# It uses POSIX APIs, so it keeps GNU extensions instead of strict C99.
include(FetchContent)
set(CUI_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(CUI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(cui
    GIT_REPOSITORY https://github.com/yappologistic/CUI.git
    GIT_TAG f9597a30d3bba4f7ef3e0f918e31c28bdcd4d2a3 # v1.5.0
)
FetchContent_MakeAvailable(cui)
set_target_properties(cui PROPERTIES C_EXTENSIONS ON
                                      POSITION_INDEPENDENT_CODE ON)

# Windows (M12.1-M12.4, Windows 10/11 x64 floor): the CUI window, the WFP
# firewall backend plus its safety tool, and the service with named-pipe IPC
# and the timezone backend. The full application is still Linux-only until
# the remaining port tasks land.
if(WIN32)
    if(CMAKE_CROSSCOMPILING)
        find_program(MW_WINE_EXECUTABLE NAMES wine wine64)
        if(BUILD_TESTING AND NOT MW_WINE_EXECUTABLE)
            message(FATAL_ERROR
                "wine is required to run Windows tests when cross-compiling; "
                "install wine or configure with -DBUILD_TESTING=OFF")
        endif()
        if(MW_WINE_EXECUTABLE)
            set(CMAKE_CROSSCOMPILING_EMULATOR "${MW_WINE_EXECUTABLE}")
        endif()
    endif()

    add_library(mw_win_deps INTERFACE)
    target_include_directories(mw_win_deps INTERFACE
        ${MW_MAXMINDDB_INCLUDE}
        ${MW_SODIUM_INCLUDE})
    target_link_libraries(mw_win_deps INTERFACE
        CURL::libcurl OpenSSL::SSL OpenSSL::Crypto Threads::Threads
        ${MW_MAXMINDDB_LIBRARY} ${MW_SODIUM_LIBRARY})

    add_library(mw_win_common STATIC
        src/common/err.c
        src/common/version.c
        src/common/mem.c
        src/common/log.c
        src/common/text.c
        src/common/json.c
        src/common/diag_common.c
        src/common/diagnostics_win32.c
        src/common/config.c
        src/common/file_io_win32.c
        src/common/mono.c
        src/common/heartbeat.c
        src/common/atomic_file_win32.c
        src/common/eventlog.c
        src/common/random_win32.c
        src/common/win32_internal.c
        src/common/win_path.c
        src/common/http.c
        src/common/tls.c
        src/common/win_proc.c
        src/common/ipc_auth.c
        src/win/service_runtime.c
        src/win/service_loop.c
        src/win/daemon_win32.c
        src/win/daemon_ipc_win32.c
        src/win/selftest_win32.c
        src/fw/fw_policy.c
        src/core/killswitch.c
        src/core/ksctl.c
        src/core/profile.c
        src/core/rules.c
        src/core/apps.c
        src/core/psl.c
        src/core/history.c
        src/core/tz.c
        src/core/leakcheck.c
        src/daemon/ipc_win32.c
        src/daemon/event_loop_win32.c
        src/daemon/core.c
        src/daemon/net_job.c
        src/net/ip_parse.c
        src/net/ipmon.c
        src/net/tz_map.c
        src/net/dns.c
        src/net/dns_wire.c
        src/net/dnsquery_win32.c
        src/net/dns_takeover_win32.c
        src/net/netmon_win32.c
        src/net/gwmon_win32.c
        src/net/reconnect.c
        src/net/ipcheck.c
        src/net/geo.c
        src/net/geodb.c
        src/net/reputation.c
        src/net/tz_win32.c
    )
    target_include_directories(mw_win_common PUBLIC
        ${CMAKE_BINARY_DIR}/include
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_definitions(mw_win_common PUBLIC
        _WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN)
    target_link_libraries(mw_win_common PUBLIC advapi32 iphlpapi mw_win_deps
        bcrypt shell32 ole32 uuid ws2_32 crypt32 PRIVATE mw_win_hardening)
    add_library(mw_win_fw STATIC
        src/common/err.c
        src/fw/fw.c
        src/fw/fw_policy.c
        src/fw/fw_mock.c
        src/fw/fw_wfp.c
        src/fw/nft_rules.c
        src/fw/wfp_rules.c
        src/fw/wfp_plan.c
    )
    target_include_directories(mw_win_fw PUBLIC
        ${CMAKE_BINARY_DIR}/include
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_definitions(mw_win_fw PUBLIC
        _WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN)
    target_link_libraries(mw_win_fw PUBLIC fwpuclnt iphlpapi ws2_32 advapi32
        PRIVATE mw_win_hardening)

    set(MW_APP_ICON_PATH "${CMAKE_SOURCE_DIR}/packaging/desktop/app.ico")
    function(mw_win_add_resources target original_filename description)
        set(MW_WIN_ORIGINAL_FILENAME "${original_filename}")
        set(MW_WIN_FILE_DESCRIPTION "${description}")
        configure_file(
            "${CMAKE_SOURCE_DIR}/packaging/windows/app.rc.in"
            "${CMAKE_BINARY_DIR}/${target}.rc" @ONLY)
        target_sources(${target} PRIVATE "${CMAKE_BINARY_DIR}/${target}.rc")
    endfunction()

    add_executable(${MW_PRODUCT_SLUG}-win-fw src/win/fw_main.c)
    target_link_libraries(${MW_PRODUCT_SLUG}-win-fw PRIVATE mw_win_common
        mw_win_fw mw_win_hardening)
    mw_win_add_resources(${MW_PRODUCT_SLUG}-win-fw
        "${MW_PRODUCT_SLUG}-win-fw.exe"
        "${MW_PRODUCT_NAME} Windows firewall command-line tool")

    add_executable(${MW_PRODUCT_SLUG}-win-svc src/win/svc_main.c)
    target_link_libraries(${MW_PRODUCT_SLUG}-win-svc PRIVATE mw_win_common
        mw_win_fw mw_win_hardening)
    mw_win_add_resources(${MW_PRODUCT_SLUG}-win-svc
        "${MW_PRODUCT_SLUG}-win-svc.exe"
        "${MW_PRODUCT_NAME} Windows service")

    add_executable(${MW_PRODUCT_SLUG}-win-native-host
        src/native_host/main.c
        src/native_host/win_register.c)
    target_include_directories(${MW_PRODUCT_SLUG}-win-native-host PRIVATE
        ${CMAKE_BINARY_DIR}/include
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_definitions(${MW_PRODUCT_SLUG}-win-native-host PRIVATE
        _WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN
        MW_CHROMIUM_EXTENSION_ID="${MW_CHROMIUM_EXTENSION_ID}"
        MW_FIREFOX_EXTENSION_ID="${MW_FIREFOX_EXTENSION_ID}")
    target_link_libraries(${MW_PRODUCT_SLUG}-win-native-host PRIVATE
        mw_win_common mw_win_hardening)
    mw_win_add_resources(${MW_PRODUCT_SLUG}-win-native-host
        "${MW_PRODUCT_SLUG}-win-native-host.exe"
        "${MW_PRODUCT_NAME} browser native messaging host")

    # Windows per-app/hardened-browser launcher (WP15). No cgroups: the child
    # gets the profile environment and optional private browser profile dir.
    add_executable(${MW_PRODUCT_SLUG}-win-run src/launcher/win_main.c)
    target_include_directories(${MW_PRODUCT_SLUG}-win-run PRIVATE
        ${CMAKE_BINARY_DIR}/include
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_definitions(${MW_PRODUCT_SLUG}-win-run PRIVATE
        _WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN)
    target_link_libraries(${MW_PRODUCT_SLUG}-win-run PRIVATE
        mw_win_common mw_win_hardening)
    mw_win_add_resources(${MW_PRODUCT_SLUG}-win-run
        "${MW_PRODUCT_SLUG}-win-run.exe"
        "${MW_PRODUCT_NAME} Windows launcher")

    # Windows global panic hotkey helper (WP16): RegisterHotKey + message loop.
    add_executable(${MW_PRODUCT_SLUG}-win-hotkey src/hotkey/win_main.c)
    target_include_directories(${MW_PRODUCT_SLUG}-win-hotkey PRIVATE
        ${CMAKE_BINARY_DIR}/include
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_definitions(${MW_PRODUCT_SLUG}-win-hotkey PRIVATE
        _WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN)
    target_link_libraries(${MW_PRODUCT_SLUG}-win-hotkey PRIVATE
        mw_win_common mw_win_hardening user32)
    mw_win_add_resources(${MW_PRODUCT_SLUG}-win-hotkey
        "${MW_PRODUCT_SLUG}-win-hotkey.exe"
        "${MW_PRODUCT_NAME} global panic hotkey helper")

    # Windows browser extension bundle and native-host manifests.
    foreach(_ext_dir ${CMAKE_BINARY_DIR} ${CMAKE_SOURCE_DIR})
        foreach(_browser chromium firefox)
            file(MAKE_DIRECTORY ${_ext_dir}/extension/${_browser}/icons)
        endforeach()
        configure_file(
            extension/manifest.chromium.json.in
            ${_ext_dir}/extension/chromium/manifest.json @ONLY)
        configure_file(
            extension/manifest.firefox.json.in
            ${_ext_dir}/extension/firefox/manifest.json @ONLY)
        configure_file(
            extension/background.js.in
            ${_ext_dir}/extension/chromium/background.js @ONLY)
        configure_file(
            extension/background.js.in
            ${_ext_dir}/extension/firefox/background.js @ONLY)
        configure_file(
            extension/content.js.in
            ${_ext_dir}/extension/chromium/content.js @ONLY)
        configure_file(
            extension/content.js.in
            ${_ext_dir}/extension/firefox/content.js @ONLY)
        configure_file(
            extension/overrides.js
            ${_ext_dir}/extension/chromium/overrides.js COPYONLY)
        configure_file(
            extension/overrides.js
            ${_ext_dir}/extension/firefox/overrides.js COPYONLY)
        configure_file(
            extension/interstitial.html.in
            ${_ext_dir}/extension/chromium/interstitial.html @ONLY)
        configure_file(
            extension/interstitial.html.in
            ${_ext_dir}/extension/firefox/interstitial.html @ONLY)
        configure_file(
            extension/interstitial.js
            ${_ext_dir}/extension/chromium/interstitial.js COPYONLY)
        configure_file(
            extension/interstitial.js
            ${_ext_dir}/extension/firefox/interstitial.js COPYONLY)
        foreach(_browser chromium firefox)
            configure_file(
                extension/popup.html.in
                ${_ext_dir}/extension/${_browser}/popup.html @ONLY)
            configure_file(
                extension/popup.css
                ${_ext_dir}/extension/${_browser}/popup.css COPYONLY)
            configure_file(
                extension/popup.js
                ${_ext_dir}/extension/${_browser}/popup.js COPYONLY)
            foreach(_size 16 32 48 128)
                configure_file(
                    extension/icons/icon${_size}.png
                    ${_ext_dir}/extension/${_browser}/icons/icon${_size}.png
                    COPYONLY)
            endforeach()
        endforeach()
        foreach(_mark logo-mark-dark logo-mark-light)
            configure_file(
                packaging/desktop/${_mark}.svg.in
                ${_ext_dir}/extension/chromium/${_mark}.svg @ONLY)
            configure_file(
                packaging/desktop/${_mark}.svg.in
                ${_ext_dir}/extension/firefox/${_mark}.svg @ONLY)
        endforeach()
    endforeach()
    configure_file(
        extension/README.md
        ${CMAKE_BINARY_DIR}/extension/README.md COPYONLY)
    if(CMAKE_CROSSCOMPILING)
        string(REPLACE "/" "\\" _mw_win_bin_path "${CMAKE_BINARY_DIR}")
        set(MW_WIN_NATIVE_HOST_PATH
            "Z:${_mw_win_bin_path}\\${MW_PRODUCT_SLUG}-win-native-host.exe")
    else()
        file(TO_NATIVE_PATH
            "${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}-win-native-host.exe"
            MW_WIN_NATIVE_HOST_PATH)
    endif()
    string(REPLACE "\\" "\\\\" MW_WIN_NATIVE_HOST_JSON_PATH
        "${MW_WIN_NATIVE_HOST_PATH}")
    configure_file(
        packaging/native-messaging/windows-chromium.json.in
        ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}-win-native-host.chromium.json
        @ONLY)
    configure_file(
        packaging/native-messaging/windows-firefox.json.in
        ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}-win-native-host.firefox.json
        @ONLY)

    add_executable(${MW_PRODUCT_SLUG}-win
        src/ui/main.c
        src/ui/strings.c
        src/ui/daemon_client.c
        src/ui/refresh.c
        src/ui/page_dashboard.c
        src/ui/page_eventlog.c
        src/ui/page_settings.c
        src/ui/page_profiles.c
        src/ui/page_rules.c
        src/ui/page_history.c
        src/ui/page_apps.c
        src/ui/page_browser.c
        src/ui/page_leak.c
        src/ui/page_health.c
        src/ui/demo.c
        src/ui/palette.c
        src/ui/brand_assets.c
        src/ui/shell.c
        src/ui/win32_desktop.c)
    cui_app_target(${MW_PRODUCT_SLUG}-win)
    target_include_directories(${MW_PRODUCT_SLUG}-win PRIVATE
        ${CMAKE_BINARY_DIR}/include
        ${CMAKE_SOURCE_DIR}/include)
    target_link_libraries(${MW_PRODUCT_SLUG}-win PRIVATE mw_win_common
        mw_win_fw mw_win_hardening cui::cui)
    mw_win_add_resources(${MW_PRODUCT_SLUG}-win
        "${MW_PRODUCT_SLUG}-win.exe"
        "${MW_PRODUCT_NAME} desktop application")
    add_dependencies(${MW_PRODUCT_SLUG}-win ${MW_PRODUCT_SLUG}-win-run
        ${MW_PRODUCT_SLUG}-win-hotkey)

    if(BUILD_TESTING)
        add_executable(${MW_PRODUCT_SLUG}-win-test-wfp-rules
            tests/test_wfp_rules.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-wfp-rules
            PRIVATE ${CMAKE_SOURCE_DIR}/tests)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-wfp-rules PRIVATE
            mw_win_fw mw_win_hardening)

        add_executable(${MW_PRODUCT_SLUG}-win-test-wfp-backend
            tests/test_win_wfp_backend.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-wfp-backend
            PRIVATE ${CMAKE_SOURCE_DIR}/tests)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-wfp-backend PRIVATE
            mw_win_fw mw_win_hardening)

        add_executable(${MW_PRODUCT_SLUG}-win-test-daemon
            tests/test_win_daemon.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-daemon PRIVATE
            ${CMAKE_SOURCE_DIR}/tests ${CMAKE_SOURCE_DIR}/src/win)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-daemon PRIVATE
            mw_win_common mw_win_fw mw_win_hardening)

        add_executable(${MW_PRODUCT_SLUG}-win-test-svc tests/test_win_svc.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-svc PRIVATE
            ${CMAKE_SOURCE_DIR}/tests)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-svc PRIVATE
            mw_win_common mw_win_hardening)

        add_executable(${MW_PRODUCT_SLUG}-win-test-runtime
            tests/test_win_runtime.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-runtime PRIVATE
            ${CMAKE_SOURCE_DIR}/tests)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-runtime PRIVATE
            mw_win_common mw_win_hardening)

        add_executable(${MW_PRODUCT_SLUG}-win-test-core
            tests/test_win_core.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-core PRIVATE
            ${CMAKE_SOURCE_DIR}/tests)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-core PRIVATE
            mw_win_common mw_win_hardening)

        add_executable(${MW_PRODUCT_SLUG}-win-test-diagnostics
            tests/test_win_diagnostics.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-diagnostics
            PRIVATE ${CMAKE_SOURCE_DIR}/tests)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-diagnostics PRIVATE
            mw_win_common mw_win_fw mw_win_hardening)

        add_executable(${MW_PRODUCT_SLUG}-win-test-ui
            tests/test_win_ui.c
            src/ui/daemon_client.c
            src/ui/strings.c
            src/ui/win32_desktop.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-ui PRIVATE
            ${CMAKE_SOURCE_DIR}/tests ${CMAKE_SOURCE_DIR}/src/ui)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-ui PRIVATE
            mw_win_common mw_win_fw mw_win_hardening cui::cui)

        add_executable(${MW_PRODUCT_SLUG}-win-native-host-test
            src/native_host/main.c
            src/native_host/win_register.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-native-host-test
            PRIVATE
            ${CMAKE_BINARY_DIR}/include
            ${CMAKE_SOURCE_DIR}/include)
        target_compile_definitions(${MW_PRODUCT_SLUG}-win-native-host-test
            PRIVATE
            _WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN
            MW_NATIVE_HOST_TESTING
            MW_CHROMIUM_EXTENSION_ID="${MW_CHROMIUM_EXTENSION_ID}"
            MW_FIREFOX_EXTENSION_ID="${MW_FIREFOX_EXTENSION_ID}")
        target_link_libraries(${MW_PRODUCT_SLUG}-win-native-host-test PRIVATE
            mw_win_common mw_win_hardening)

        add_executable(${MW_PRODUCT_SLUG}-win-test-native-host
            tests/test_win_native_host.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-native-host
            PRIVATE ${CMAKE_SOURCE_DIR}/tests)
        target_compile_definitions(${MW_PRODUCT_SLUG}-win-test-native-host
            PRIVATE
            MW_CHROMIUM_EXTENSION_ID="${MW_CHROMIUM_EXTENSION_ID}"
            MW_FIREFOX_EXTENSION_ID="${MW_FIREFOX_EXTENSION_ID}")
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-native-host PRIVATE
            mw_win_common mw_win_hardening)
        add_dependencies(${MW_PRODUCT_SLUG}-win-test-native-host
            ${MW_PRODUCT_SLUG}-win-native-host-test)

        add_executable(${MW_PRODUCT_SLUG}-win-test-http
            tests/test_win_http.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-http PRIVATE
            ${CMAKE_SOURCE_DIR}/tests)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-http PRIVATE
            mw_win_common mw_win_hardening)

        add_executable(${MW_PRODUCT_SLUG}-win-test-net
            tests/test_win_net.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-net PRIVATE
            ${CMAKE_SOURCE_DIR}/tests)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-net PRIVATE
            mw_win_common mw_win_hardening)

        add_executable(${MW_PRODUCT_SLUG}-win-test-ipc
            tests/test_win_ipc.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-ipc PRIVATE
            ${CMAKE_SOURCE_DIR}/tests)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-ipc PRIVATE
            mw_win_common mw_win_hardening)

        add_executable(${MW_PRODUCT_SLUG}-win-test-service
            tests/test_win_service.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-service PRIVATE
            ${CMAKE_SOURCE_DIR}/tests)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-service PRIVATE
            mw_win_common mw_win_hardening)

        add_executable(${MW_PRODUCT_SLUG}-win-test-dns
            tests/test_win_dns.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-dns PRIVATE
            ${CMAKE_SOURCE_DIR}/tests ${CMAKE_SOURCE_DIR}/src/net)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-dns PRIVATE
            mw_win_common mw_win_hardening)

        add_executable(${MW_PRODUCT_SLUG}-win-test-dns-takeover
            tests/test_win_dns_takeover.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-dns-takeover
            PRIVATE ${CMAKE_SOURCE_DIR}/tests ${CMAKE_SOURCE_DIR}/src/net)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-dns-takeover PRIVATE
            mw_win_common mw_win_hardening)

        configure_file(
            ${CMAKE_SOURCE_DIR}/tests/fixtures/GeoLite2-City-Test.mmdb
            ${CMAKE_BINARY_DIR}/GeoLite2-City-Test.mmdb COPYONLY)

        add_test(NAME win_wfp_rules
            COMMAND ${MW_PRODUCT_SLUG}-win-test-wfp-rules)
        add_test(NAME win_wfp_backend
            COMMAND ${MW_PRODUCT_SLUG}-win-test-wfp-backend)
        add_test(NAME win_daemon
            COMMAND ${MW_PRODUCT_SLUG}-win-test-daemon)
        add_test(NAME win_svc
            COMMAND ${MW_PRODUCT_SLUG}-win-test-svc)
        add_test(NAME win_runtime
            COMMAND ${MW_PRODUCT_SLUG}-win-test-runtime)
        add_test(NAME win_core
            COMMAND ${MW_PRODUCT_SLUG}-win-test-core)
        add_test(NAME win_diagnostics
            COMMAND ${MW_PRODUCT_SLUG}-win-test-diagnostics)
        add_test(NAME win_ui
            COMMAND ${MW_PRODUCT_SLUG}-win-test-ui)
        add_test(NAME win_native_host
            COMMAND ${MW_PRODUCT_SLUG}-win-test-native-host)

        add_executable(${MW_PRODUCT_SLUG}-win-test-launcher
            tests/test_win_launcher.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-launcher
            PRIVATE ${CMAKE_SOURCE_DIR}/tests)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-launcher PRIVATE
            mw_win_common mw_win_hardening)
        add_dependencies(${MW_PRODUCT_SLUG}-win-test-launcher
            ${MW_PRODUCT_SLUG}-win-run)
        add_test(NAME win_launcher
            COMMAND ${MW_PRODUCT_SLUG}-win-test-launcher)

        add_executable(${MW_PRODUCT_SLUG}-win-test-hotkey
            tests/test_win_hotkey.c)
        target_include_directories(${MW_PRODUCT_SLUG}-win-test-hotkey
            PRIVATE ${CMAKE_SOURCE_DIR}/tests)
        target_compile_definitions(${MW_PRODUCT_SLUG}-win-test-hotkey PRIVATE
            _WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN)
        target_link_libraries(${MW_PRODUCT_SLUG}-win-test-hotkey PRIVATE
            mw_win_common mw_win_hardening user32)
        add_dependencies(${MW_PRODUCT_SLUG}-win-test-hotkey
            ${MW_PRODUCT_SLUG}-win-hotkey)
        add_test(NAME win_hotkey
            COMMAND ${MW_PRODUCT_SLUG}-win-test-hotkey)
        add_test(NAME win_net
            COMMAND ${MW_PRODUCT_SLUG}-win-test-net)
        add_test(NAME win_ipc
            COMMAND ${MW_PRODUCT_SLUG}-win-test-ipc)
        add_test(NAME win_service
            COMMAND ${MW_PRODUCT_SLUG}-win-test-service)
        add_test(NAME win_dns
            COMMAND ${MW_PRODUCT_SLUG}-win-test-dns)
        add_test(NAME win_dns_takeover
            COMMAND ${MW_PRODUCT_SLUG}-win-test-dns-takeover)
        add_test(NAME win_svc_dns_restore
            COMMAND ${MW_PRODUCT_SLUG}-win-svc dns-restore
                mw-dns-restore-test-missing)
        find_program(MW_HOST_PYTHON3 NAMES python3 python)
        if(MW_HOST_PYTHON3)
            add_test(NAME win_packaging
                COMMAND ${MW_HOST_PYTHON3}
                    ${CMAKE_SOURCE_DIR}/tests/test_windows_package.py
                    --build-dir ${CMAKE_BINARY_DIR})
        endif()
        if(CMAKE_CROSSCOMPILING)
            find_program(MW_HOST_OPENSSL NAMES openssl)
            if(MW_HOST_PYTHON3 AND MW_HOST_OPENSSL)
                add_test(NAME win_http
                    COMMAND ${MW_HOST_PYTHON3}
                        ${CMAKE_SOURCE_DIR}/tests/test_win_http.py
                        --wine ${MW_WINE_EXECUTABLE}
                        --exe $<TARGET_FILE:${MW_PRODUCT_SLUG}-win-test-http>
                        --server ${CMAKE_SOURCE_DIR}/tests/test_http_server.py
                        --openssl ${MW_HOST_OPENSSL})
            else()
                add_test(NAME win_http
                    COMMAND ${MW_PRODUCT_SLUG}-win-test-http)
            endif()
            if(MW_HOST_PYTHON3)
                add_test(NAME win_ui_screens
                    COMMAND ${MW_HOST_PYTHON3}
                        ${CMAKE_SOURCE_DIR}/tests/test_win_ui.py
                        --wine ${MW_WINE_EXECUTABLE}
                        --exe $<TARGET_FILE:${MW_PRODUCT_SLUG}-win>)
            endif()
            find_program(MW_HOST_NODE NAMES node nodejs)
            if(MW_HOST_NODE)
                foreach(_js context popup webrtc interstitial)
                    add_test(NAME win_extension_${_js}
                        COMMAND ${MW_HOST_NODE}
                            ${CMAKE_SOURCE_DIR}/tests/test_extension_${_js}.js)
                endforeach()
            endif()
        else()
            add_test(NAME win_http
                COMMAND ${MW_PRODUCT_SLUG}-win-test-http)
        endif()
        if(CMAKE_CROSSCOMPILING)
            set(_mw_win_test_env
                "WINEDEBUG=-all;WINEDLLOVERRIDES=mscoree,mshtml=")
            if(MW_MINGW_PREFIX)
                set(_mw_win_dll_path "Z:${MW_MINGW_PREFIX}/bin")
                string(REPLACE "/" "\\" _mw_win_dll_path "${_mw_win_dll_path}")
                list(APPEND _mw_win_test_env "WINEPATH=${_mw_win_dll_path}")
            endif()
            set(_mw_win_wine_tests
                win_wfp_rules win_wfp_backend win_daemon win_svc win_runtime
                win_core win_diagnostics win_ui win_native_host win_http
                win_net win_ipc win_service win_dns win_dns_takeover
                win_svc_dns_restore win_launcher win_hotkey)
            if(TEST win_ui_screens)
                list(APPEND _mw_win_wine_tests win_ui_screens)
            endif()
            set_tests_properties(${_mw_win_wine_tests}
                PROPERTIES ENVIRONMENT "${_mw_win_test_env}"
                RESOURCE_LOCK wine)
        endif()
    endif()
else()

add_executable(${MW_PRODUCT_SLUG}
    src/ui/main.c
    src/ui/helper.c
    src/ui/strings.c
    src/ui/daemon_client.c
    src/ui/refresh.c
    src/ui/page_dashboard.c
    src/ui/page_eventlog.c
    src/ui/page_settings.c
    src/ui/page_profiles.c
    src/ui/page_rules.c
    src/ui/page_history.c
    src/ui/page_apps.c
    src/ui/page_browser.c
    src/ui/page_leak.c
    src/ui/page_health.c
    src/ui/demo.c
    src/ui/palette.c
    src/ui/brand_assets.c
    src/ui/shell.c
    src/ui/window.c
    src/ui/desktop.c
    src/ui/instance.c
    src/ui/tray.c)
cui_app_target(${MW_PRODUCT_SLUG})
target_link_libraries(${MW_PRODUCT_SLUG} PRIVATE mw_common mw_hardening
    cui::cui ${MW_X11_LIBRARY} ${CMAKE_DL_LIBS})

add_executable(${MW_PRODUCT_SLUG}-daemon src/daemon/main.c)
target_link_libraries(${MW_PRODUCT_SLUG}-daemon PRIVATE mw_common mw_hardening)

add_executable(${MW_PRODUCT_SLUG}ctl
    src/cli/main.c
    src/ui/daemon_client.c
    src/ui/strings.c)
target_link_libraries(${MW_PRODUCT_SLUG}ctl PRIVATE mw_common mw_hardening)
# The CLI reuses the UI's daemon client for the event-log export; it needs
# CUI's headers (for the shared state/strings structs) but no CUI code.
target_include_directories(${MW_PRODUCT_SLUG}ctl PRIVATE ${cui_SOURCE_DIR}/include)

# Per-app launcher (Tier 2, M9.1): a small standalone client, no UI code.
add_executable(${MW_PRODUCT_SLUG}-run src/launcher/main.c)
target_link_libraries(${MW_PRODUCT_SLUG}-run PRIVATE mw_common mw_hardening)
# The Apps/Browser screens launch the sibling launcher resolved at runtime.
add_dependencies(${MW_PRODUCT_SLUG} ${MW_PRODUCT_SLUG}-run)

# Global panic hotkey helper (F21, M11.5): a tiny X11 grabber that sends the
# daemon a panic request. Linux/X11 only for now (Wayland has no grab).
add_executable(${MW_PRODUCT_SLUG}-hotkey src/hotkey/main.c)
target_link_libraries(${MW_PRODUCT_SLUG}-hotkey PRIVATE mw_common mw_hardening
    ${MW_X11_LIBRARY})
add_dependencies(${MW_PRODUCT_SLUG} ${MW_PRODUCT_SLUG}-hotkey)

# Native messaging host (Tier 3, M10.1): the browser extension's only path
# to the daemon. A small standalone relay, like the launcher.
add_executable(${MW_PRODUCT_SLUG}-native-host src/native_host/main.c)
target_link_libraries(${MW_PRODUCT_SLUG}-native-host PRIVATE mw_common mw_hardening)

# Generated for reference; not installed or enabled yet (see M3.5 / M13.2).
include(GNUInstallDirs)
configure_file(
    packaging/systemd/service.in
    ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}.service
    @ONLY
)

configure_file(
    packaging/native-messaging/chromium.json.in
    ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}-native-host.chromium.json
    @ONLY)
configure_file(
    packaging/native-messaging/firefox.json.in
    ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}-native-host.firefox.json
    @ONLY)
configure_file(
    packaging/systemd/users.conf.example.in
    ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}-users.conf.example
    @ONLY)
configure_file(
    packaging/debian/postinst.in
    ${CMAKE_BINARY_DIR}/postinst
    @ONLY)
configure_file(
    packaging/debian/prerm.in
    ${CMAKE_BINARY_DIR}/prerm
    @ONLY)
configure_file(
    packaging/debian/postrm.in
    ${CMAKE_BINARY_DIR}/postrm
    @ONLY)
configure_file(
    packaging/debian/conffiles.in
    ${CMAKE_BINARY_DIR}/conffiles
    @ONLY)
configure_file(
    packaging/debian/copyright.in
    ${CMAKE_BINARY_DIR}/copyright
    @ONLY)
configure_file(
    packaging/debian/changelog.in
    ${CMAKE_BINARY_DIR}/changelog.Debian
    @ONLY)
configure_file(
    packaging/debian/lintian-overrides.in
    ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}.lintian-overrides
    @ONLY)
execute_process(COMMAND chmod 0644 ${CMAKE_BINARY_DIR}/conffiles
                RESULT_VARIABLE MW_CONFFILES_CHMOD)
if(NOT MW_CONFFILES_CHMOD EQUAL 0)
    message(FATAL_ERROR "cannot chmod generated conffiles")
endif()
find_program(MW_GZIP_EXECUTABLE gzip)
if(MW_GZIP_EXECUTABLE)
    execute_process(
        COMMAND ${MW_GZIP_EXECUTABLE} -9 -n -c ${CMAKE_SOURCE_DIR}/CHANGELOG.md
        OUTPUT_FILE ${CMAKE_BINARY_DIR}/changelog.gz
        RESULT_VARIABLE MW_CHANGELOG_GZIP_RC)
    execute_process(
        COMMAND ${MW_GZIP_EXECUTABLE} -9 -n -c
                ${CMAKE_BINARY_DIR}/changelog.Debian
        OUTPUT_FILE ${CMAKE_BINARY_DIR}/changelog.Debian.gz
        RESULT_VARIABLE MW_DEB_CHANGELOG_GZIP_RC)
    if(NOT MW_CHANGELOG_GZIP_RC EQUAL 0 OR
       NOT MW_DEB_CHANGELOG_GZIP_RC EQUAL 0)
        message(FATAL_ERROR "cannot compress changelog with gzip")
    endif()
endif()
configure_file(
    packaging/desktop/application.desktop.in
    ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}.desktop
    @ONLY)
configure_file(
    packaging/logrotate/events.logrotate.in
    ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}.logrotate
    @ONLY)
# Maintainer scripts must be executable in the control archive.
foreach(_mw_script postinst prerm postrm)
    execute_process(COMMAND chmod 0755 ${CMAKE_BINARY_DIR}/${_mw_script}
                    RESULT_VARIABLE MW_POSTINST_CHMOD)
    if(NOT MW_POSTINST_CHMOD EQUAL 0)
        message(FATAL_ERROR "cannot chmod generated ${_mw_script}")
    endif()
endforeach()

# Browser extension (Tier 3, M10+): templates are configured with @ONLY so
# branding placeholders and JS template literals survive into per-browser
# folders the user can load unpacked; product name/slug come from the
# variables above, never literals in the templates.
configure_file(
    extension/manifest.chromium.json.in
    ${CMAKE_BINARY_DIR}/extension/chromium/manifest.json
    @ONLY)
configure_file(
    extension/manifest.firefox.json.in
    ${CMAKE_BINARY_DIR}/extension/firefox/manifest.json
    @ONLY)
configure_file(
    extension/background.js.in
    ${CMAKE_BINARY_DIR}/extension/chromium/background.js
    @ONLY)
configure_file(
    extension/background.js.in
    ${CMAKE_BINARY_DIR}/extension/firefox/background.js
    @ONLY)
configure_file(
    extension/content.js.in
    ${CMAKE_BINARY_DIR}/extension/chromium/content.js
    @ONLY)
configure_file(
    extension/content.js.in
    ${CMAKE_BINARY_DIR}/extension/firefox/content.js
    @ONLY)
configure_file(
    extension/overrides.js
    ${CMAKE_BINARY_DIR}/extension/chromium/overrides.js COPYONLY)
configure_file(
    extension/overrides.js
    ${CMAKE_BINARY_DIR}/extension/firefox/overrides.js COPYONLY)

# Also generate into the source tree (gitignored) so the extension folders
# are loadable unpacked straight from extension/{chromium,firefox} without
# hunting through the build dir. The build-dir copies above stay canonical.
configure_file(
    extension/manifest.chromium.json.in
    ${CMAKE_SOURCE_DIR}/extension/chromium/manifest.json
    @ONLY)
configure_file(
    extension/manifest.firefox.json.in
    ${CMAKE_SOURCE_DIR}/extension/firefox/manifest.json
    @ONLY)
configure_file(
    extension/background.js.in
    ${CMAKE_SOURCE_DIR}/extension/chromium/background.js
    @ONLY)
configure_file(
    extension/background.js.in
    ${CMAKE_SOURCE_DIR}/extension/firefox/background.js
    @ONLY)
configure_file(
    extension/content.js.in
    ${CMAKE_SOURCE_DIR}/extension/chromium/content.js
    @ONLY)
configure_file(
    extension/content.js.in
    ${CMAKE_SOURCE_DIR}/extension/firefox/content.js
    @ONLY)
configure_file(
    extension/overrides.js
    ${CMAKE_SOURCE_DIR}/extension/chromium/overrides.js COPYONLY)
configure_file(
    extension/overrides.js
    ${CMAKE_SOURCE_DIR}/extension/firefox/overrides.js COPYONLY)
configure_file(
    extension/interstitial.html.in
    ${CMAKE_BINARY_DIR}/extension/chromium/interstitial.html
    @ONLY)
configure_file(
    extension/interstitial.html.in
    ${CMAKE_BINARY_DIR}/extension/firefox/interstitial.html
    @ONLY)
configure_file(
    extension/interstitial.html.in
    ${CMAKE_SOURCE_DIR}/extension/chromium/interstitial.html
    @ONLY)
configure_file(
    extension/interstitial.html.in
    ${CMAKE_SOURCE_DIR}/extension/firefox/interstitial.html
    @ONLY)
configure_file(
    extension/interstitial.js
    ${CMAKE_BINARY_DIR}/extension/chromium/interstitial.js COPYONLY)
configure_file(
    extension/interstitial.js
    ${CMAKE_BINARY_DIR}/extension/firefox/interstitial.js COPYONLY)
configure_file(
    extension/interstitial.js
    ${CMAKE_SOURCE_DIR}/extension/chromium/interstitial.js COPYONLY)
configure_file(
    extension/interstitial.js
    ${CMAKE_SOURCE_DIR}/extension/firefox/interstitial.js COPYONLY)

# Toolbar popup and icons (both browsers): generated like the rest so the
# product name in the popup title/brand comes from the branding variables.
foreach(_ext_dir ${CMAKE_BINARY_DIR} ${CMAKE_SOURCE_DIR})
    foreach(_browser chromium firefox)
        file(MAKE_DIRECTORY
            ${_ext_dir}/extension/${_browser}/icons)
        configure_file(
            extension/popup.html.in
            ${_ext_dir}/extension/${_browser}/popup.html @ONLY)
        configure_file(
            extension/popup.css
            ${_ext_dir}/extension/${_browser}/popup.css COPYONLY)
        configure_file(
            extension/popup.js
            ${_ext_dir}/extension/${_browser}/popup.js COPYONLY)
        foreach(_size 16 32 48 128)
            configure_file(
                extension/icons/icon${_size}.png
                ${_ext_dir}/extension/${_browser}/icons/icon${_size}.png
                COPYONLY)
        endforeach()
    endforeach()
endforeach()

# Minimal brand marks for the browser interstitial and popup (the dark-tone
# mark is for light backgrounds, the light-tone mark for dark backgrounds).
# The page sets the brand name as text beside the mark so the wordmark stays
# readable.
foreach(_mark logo-mark-dark logo-mark-light)
    configure_file(
        packaging/desktop/${_mark}.svg.in
        ${CMAKE_BINARY_DIR}/extension/chromium/${_mark}.svg @ONLY)
    configure_file(
        packaging/desktop/${_mark}.svg.in
        ${CMAKE_BINARY_DIR}/extension/firefox/${_mark}.svg @ONLY)
    configure_file(
        packaging/desktop/${_mark}.svg.in
        ${CMAKE_SOURCE_DIR}/extension/chromium/${_mark}.svg @ONLY)
    configure_file(
        packaging/desktop/${_mark}.svg.in
        ${CMAKE_SOURCE_DIR}/extension/firefox/${_mark}.svg @ONLY)
endforeach()

# Install layout (M13.2). The generated systemd unit and native-messaging
# manifests embed CMAKE_INSTALL_FULL_* paths, so packaging builds must
# configure with -DCMAKE_INSTALL_PREFIX=/usr. Everything below is in the
# Runtime component; CPack packs only that component, which also keeps
# CUI's own (unconditional) lib/header install rules out of the package.
# Make directory modes independent of the packager's umask (a 002 umask
# otherwise stages /etc/<slug> as 0775 instead of the documented 0755).
set(CMAKE_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS
    OWNER_READ OWNER_WRITE OWNER_EXECUTE
    GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
set(CMAKE_INSTALL_DEFAULT_COMPONENT_NAME Runtime)
install(TARGETS ${MW_PRODUCT_SLUG} ${MW_PRODUCT_SLUG}-daemon
        ${MW_PRODUCT_SLUG}ctl ${MW_PRODUCT_SLUG}-run ${MW_PRODUCT_SLUG}-hotkey
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS ${MW_PRODUCT_SLUG}-native-host
        RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR})
install(FILES ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}.service
        DESTINATION lib/systemd/system)
install(FILES ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}-users.conf.example
        DESTINATION /etc/${MW_PRODUCT_SLUG}
        RENAME users.conf.example)
# Firefox searches its own libdir (/usr/lib or /usr/lib64), not Debian's
# multiarch libdir (/usr/lib/<triplet>), so strip a multiarch suffix there.
if(CMAKE_INSTALL_LIBDIR MATCHES "^lib/[^/]+-linux-gnu$")
    set(MW_FIREFOX_NATIVE_HOST_DIR "lib/mozilla/native-messaging-hosts")
else()
    set(MW_FIREFOX_NATIVE_HOST_DIR
        "${CMAKE_INSTALL_LIBDIR}/mozilla/native-messaging-hosts")
endif()
install(FILES ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}-native-host.firefox.json
        DESTINATION ${MW_FIREFOX_NATIVE_HOST_DIR}
        RENAME ${MW_PRODUCT_SLUG}_native_host.json)
install(FILES ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}-native-host.chromium.json
        DESTINATION /etc/opt/chrome/native-messaging-hosts
        RENAME ${MW_PRODUCT_SLUG}_native_host.json)
install(FILES ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}-native-host.chromium.json
        DESTINATION /etc/chromium/native-messaging-hosts
        RENAME ${MW_PRODUCT_SLUG}_native_host.json)
install(FILES ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}.desktop
        DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES packaging/desktop/icon.svg
        DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps
        RENAME ${MW_PRODUCT_SLUG}.svg)
install(FILES ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}.logrotate
        DESTINATION /etc/logrotate.d
        RENAME ${MW_PRODUCT_SLUG})
# Install only the generated extension files we expect, never stale files
# left in a reused build directory by an older revision.
set(_mw_ext_files
    manifest.json
    background.js
    content.js
    overrides.js
    interstitial.html
    interstitial.js
    popup.html
    popup.css
    popup.js
    logo-mark-dark.svg
    logo-mark-light.svg
)
set(_mw_ext_icons
    icons/icon16.png
    icons/icon32.png
    icons/icon48.png
    icons/icon128.png
)
foreach(_browser chromium firefox)
    foreach(_file IN LISTS _mw_ext_files)
        install(FILES ${CMAKE_BINARY_DIR}/extension/${_browser}/${_file}
                DESTINATION ${CMAKE_INSTALL_DATADIR}/${MW_PRODUCT_SLUG}/extension/${_browser})
    endforeach()
    foreach(_file IN LISTS _mw_ext_icons)
        install(FILES ${CMAKE_BINARY_DIR}/extension/${_browser}/${_file}
                DESTINATION ${CMAKE_INSTALL_DATADIR}/${MW_PRODUCT_SLUG}/extension/${_browser}/icons)
    endforeach()
endforeach()
file(GLOB _mw_doc_md RELATIVE ${CMAKE_SOURCE_DIR} ${CMAKE_SOURCE_DIR}/docs/*.md)
install(FILES README.md CHANGELOG.md LICENSE SECURITY.md ${_mw_doc_md}
        DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/${MW_PRODUCT_SLUG})
install(FILES ${CMAKE_BINARY_DIR}/copyright
        DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/${MW_PRODUCT_SLUG})
if(EXISTS ${CMAKE_BINARY_DIR}/changelog.gz)
    install(FILES ${CMAKE_BINARY_DIR}/changelog.gz
            DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/${MW_PRODUCT_SLUG})
endif()
if(EXISTS ${CMAKE_BINARY_DIR}/changelog.Debian.gz)
    install(FILES ${CMAKE_BINARY_DIR}/changelog.Debian.gz
            DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/${MW_PRODUCT_SLUG})
endif()
install(FILES ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}.lintian-overrides
        DESTINATION ${CMAKE_INSTALL_DATADIR}/lintian/overrides
        RENAME ${MW_PRODUCT_SLUG})
install(DIRECTORY docs/
        DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/${MW_PRODUCT_SLUG}/docs
        FILES_MATCHING PATTERN "*.md" PATTERN "*.png" PATTERN "SHA256SUMS")
install(FILES extension/README.md
        DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/${MW_PRODUCT_SLUG}/extension)
# CUI is statically linked and embeds fonts/icons/Unicode tables; ship its
# MIT notice and the bundled third-party licenses with binary packages.
if(DEFINED cui_SOURCE_DIR AND EXISTS "${cui_SOURCE_DIR}/LICENSE")
    install(FILES
        ${cui_SOURCE_DIR}/LICENSE
        ${cui_SOURCE_DIR}/THIRD_PARTY.md
        ${cui_SOURCE_DIR}/assets/fonts/LICENSE-Inter.txt
        ${cui_SOURCE_DIR}/assets/fonts/LICENSE-Geist.txt
        ${cui_SOURCE_DIR}/assets/fonts/LICENSE-Lucide.txt
        ${cui_SOURCE_DIR}/third_party/LICENSE-Unicode.txt
        DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/${MW_PRODUCT_SLUG}/third-party/cui)
endif()

# CPack: `cpack -G DEB` (Debian installer) from a build configured with
# -DCMAKE_INSTALL_PREFIX=/usr. Runtime-component only (see above); a plain
# tarball can be made from a DESTDIR-staged install if needed.
set(CPACK_PACKAGE_NAME ${MW_PRODUCT_SLUG})
set(CPACK_PACKAGE_VENDOR "${MW_PRODUCT_NAME} contributors")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
    "Keeps network identity consistent and leak-free around the current public IP")
set(CPACK_DEBIAN_PACKAGE_DESCRIPTION
    "${MW_PRODUCT_NAME} keeps DNS, IPv6, timezone, locale, geolocation and browser\nfingerprint settings aligned with the current public IP.\n.\nIt runs a fail-closed kill switch backed by nftables, a local DNS\nforwarder, per-site encrypted memory and profile-driven rules.")
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "${MW_PRODUCT_NAME} contributors <MB-PieSec@gmail.com>")
set(CPACK_COMPONENTS_ALL Runtime)
# Keep package file locations consistent with the configure prefix; the
# documented packaging build uses -DCMAKE_INSTALL_PREFIX=/usr (so paths are
# /usr/bin, /usr/libexec and /etc as usual).
set(CPACK_PACKAGING_INSTALL_PREFIX "${CMAKE_INSTALL_PREFIX}")
set(CPACK_DEB_COMPONENT_INSTALL ON)
set(CPACK_DEBIAN_RUNTIME_PACKAGE_NAME ${MW_PRODUCT_SLUG})
set(CPACK_DEBIAN_RUNTIME_PACKAGE_MAINTAINER "${MW_PRODUCT_NAME} contributors <MB-PieSec@gmail.com>")

# Runtime Depends are derived from the libraries CMake actually found for the
# linked targets, plus the OS tools the packaged service invokes (nftables,
# systemd). No packaging-time tool dependency; extend this mapping when a new
# linked library is added.
function(_mw_deb_pkg_for_lib lib out)
    if(NOT lib)
        return()
    endif()
    get_filename_component(_name "${lib}" NAME)
    if(_name MATCHES "^libcurl")
        set(_pkg "libcurl4")
    elseif(_name MATCHES "^libssl" OR _name MATCHES "^libcrypto")
        set(_pkg "libssl3")
    elseif(_name MATCHES "^libsodium")
        set(_pkg "libsodium23")
    elseif(_name MATCHES "^libmaxminddb")
        set(_pkg "libmaxminddb0")
    elseif(_name MATCHES "^libX11")
        set(_pkg "libx11-6")
    else()
        message(FATAL_ERROR
            "no Debian package mapping for linked library ${_name}; "
            "update _mw_deb_pkg_for_lib in CMakeLists.txt")
    endif()
    set(${out} "${_pkg}" PARENT_SCOPE)
endfunction()

function(_mw_target_lib_location target out)
    foreach(_prop IMPORTED_LOCATION IMPORTED_LOCATION_RELEASE
                  IMPORTED_LOCATION_NOCONFIG IMPORTED_LOCATION_DEBUG)
        get_target_property(_loc ${target} ${_prop})
        if(_loc AND NOT _loc MATCHES "-NOTFOUND$")
            set(${out} "${_loc}" PARENT_SCOPE)
            return()
        endif()
    endforeach()
    set(${out} "" PARENT_SCOPE)
endfunction()

_mw_target_lib_location(CURL::libcurl MW_DEB_CURL_LIB)
if(NOT MW_DEB_CURL_LIB AND CURL_LIBRARIES)
    set(MW_DEB_CURL_LIB "${CURL_LIBRARIES}")
endif()
_mw_target_lib_location(OpenSSL::SSL MW_DEB_SSL_LIB)
_mw_target_lib_location(OpenSSL::Crypto MW_DEB_CRYPTO_LIB)
if(NOT MW_DEB_SSL_LIB AND OPENSSL_SSL_LIBRARY)
    set(MW_DEB_SSL_LIB "${OPENSSL_SSL_LIBRARY}")
endif()
if(NOT MW_DEB_CRYPTO_LIB AND OPENSSL_CRYPTO_LIBRARY)
    set(MW_DEB_CRYPTO_LIB "${OPENSSL_CRYPTO_LIBRARY}")
endif()

set(MW_DEB_LINKED_LIBS
    "${MW_DEB_CURL_LIB}"
    "${MW_DEB_SSL_LIB}"
    "${MW_DEB_CRYPTO_LIB}"
    "${MW_SODIUM_LIBRARY}"
    "${MW_MAXMINDDB_LIBRARY}"
    "${MW_X11_LIBRARY}")
# Target distributions are Debian 12, Ubuntu 24.04 and ZorinOS (TD1). The
# Debian 12 build baseline uses glibc 2.36; require that floor explicitly.
set(MW_DEB_TARGET_GLIBC "2.36" CACHE STRING
    "Minimum glibc version for .deb libc6 dependency")
set(MW_DEB_RUNTIME_PACKAGES "libc6 (>= ${MW_DEB_TARGET_GLIBC})")
foreach(_lib IN LISTS MW_DEB_LINKED_LIBS)
    if(_lib)
        # CURL_LIBRARIES may carry a list; map every path-like entry.
        set(_entries "${_lib}")
        foreach(_entry IN LISTS _entries)
            if(_entry MATCHES "^-" OR _entry MATCHES "^(optimized|debug|general|RELEASE|DEBUG)$")
                continue()
            endif()
            _mw_deb_pkg_for_lib("${_entry}" _pkg)
            list(APPEND MW_DEB_RUNTIME_PACKAGES "${_pkg}")
        endforeach()
    endif()
endforeach()
list(REMOVE_DUPLICATES MW_DEB_RUNTIME_PACKAGES)
list(APPEND MW_DEB_RUNTIME_PACKAGES nftables systemd "mawk | gawk")
list(SORT MW_DEB_RUNTIME_PACKAGES)
string(REPLACE ";" ", " MW_DEB_DEPENDS "${MW_DEB_RUNTIME_PACKAGES}")
set(CPACK_DEBIAN_PACKAGE_DEPENDS "${MW_DEB_DEPENDS}")
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS
    "ca-certificates, logrotate, pkexec, systemd-resolved | network-manager")
set(CPACK_DEBIAN_PACKAGE_SECTION "net")
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${CMAKE_BINARY_DIR}/postinst;${CMAKE_BINARY_DIR}/prerm;${CMAKE_BINARY_DIR}/postrm;${CMAKE_BINARY_DIR}/conffiles")
set(CPACK_DEBIAN_FILE_NAME "DEB-DEFAULT")
set(CPACK_GENERATOR "DEB")
# E5: the installed package must contain stripped release binaries.
set(CPACK_STRIP_FILES TRUE)

# Project license (SPDX identifier), used by RPM and Arch metadata.
set(MW_PACKAGE_LICENSE "GPL-3.0-or-later" CACHE STRING
    "Package metadata license (SPDX identifier, default GPL-3.0-or-later)")

# RPM runtime Requires default to Fedora/RHEL package names. Other RPM
# distros (openSUSE) use different names, so both lists are cache variables
# that a packager can override without editing this file. The library names
# are derived from the same linked library locations used for the DEB mapping.
function(_mw_rpm_pkg_for_lib lib out)
    if(NOT lib)
        return()
    endif()
    get_filename_component(_name "${lib}" NAME)
    if(_name MATCHES "^libcurl")
        set(_pkg "libcurl")
    elseif(_name MATCHES "^libssl" OR _name MATCHES "^libcrypto")
        set(_pkg "openssl-libs")
    elseif(_name MATCHES "^libsodium")
        set(_pkg "libsodium")
    elseif(_name MATCHES "^libmaxminddb")
        set(_pkg "libmaxminddb")
    elseif(_name MATCHES "^libX11")
        set(_pkg "libX11")
    else()
        message(FATAL_ERROR
            "no RPM package mapping for linked library ${_name}; "
            "update _mw_rpm_pkg_for_lib in CMakeLists.txt")
    endif()
    set(${out} "${_pkg}" PARENT_SCOPE)
endfunction()

set(MW_RPM_RUNTIME_REQUIRES "")
foreach(_lib IN LISTS MW_DEB_LINKED_LIBS)
    if(_lib)
        set(_entries "${_lib}")
        foreach(_entry IN LISTS _entries)
            if(_entry MATCHES "^-" OR _entry MATCHES "^(optimized|debug|general|RELEASE|DEBUG)$")
                continue()
            endif()
            _mw_rpm_pkg_for_lib("${_entry}" _pkg)
            list(APPEND MW_RPM_RUNTIME_REQUIRES "${_pkg}")
        endforeach()
    endif()
endforeach()
list(REMOVE_DUPLICATES MW_RPM_RUNTIME_REQUIRES)
# gawk: postinstall parses/appends users.conf with awk.
# coreutils: postinstall and the systemd unit invoke stat/id/mktemp/mkdir/etc.
list(APPEND MW_RPM_RUNTIME_REQUIRES coreutils gawk nftables systemd)
list(SORT MW_RPM_RUNTIME_REQUIRES)
string(REPLACE ";" ", " MW_RPM_REQUIRES_DEFAULT "${MW_RPM_RUNTIME_REQUIRES}")

set(MW_RPM_PACKAGE_REQUIRES "${MW_RPM_REQUIRES_DEFAULT}" CACHE STRING
    "RPM Requires (comma-separated Fedora/RHEL capability names; override for other RPM distros)")
set(MW_RPM_PACKAGE_RECOMMENDS
    "ca-certificates, logrotate, (systemd-resolved or NetworkManager), polkit"
    CACHE STRING
    "RPM Recommends (comma-separated RPM capability expressions; override for other RPM distros)")

# CPack RPM: `cpack -G RPM` from the same -DCMAKE_INSTALL_PREFIX=/usr build
# (needs rpmbuild on the target distro). Variables below are the exact
# CPackRPM names read by CMake's CPackRPM module. Runtime component only, like
# DEB, so CUI's own install rules stay out of the package. The config files
# are marked %config(noreplace) and the scriptlets match the maintainer-script
# safety intent (safe users.conf update, removal keeps /var/lib, /etc, logs).
set(CPACK_RPM_COMPONENT_INSTALL ON)
set(CPACK_RPM_MAIN_COMPONENT Runtime)
set(CPACK_RPM_PACKAGE_NAME "${MW_PRODUCT_SLUG}")
set(CPACK_RPM_PACKAGE_VENDOR "${CPACK_PACKAGE_VENDOR}")
set(CPACK_RPM_PACKAGE_SUMMARY "${CPACK_PACKAGE_DESCRIPTION_SUMMARY}")
set(CPACK_RPM_PACKAGE_DESCRIPTION
    "${MW_PRODUCT_NAME} keeps network identity consistent and leak-free around the current public IP.")
set(CPACK_RPM_PACKAGE_URL "https://github.com/MB-PieSec/${MW_PRODUCT_NAME}")
set(CPACK_RPM_PACKAGE_GROUP "Applications/System")
set(CPACK_RPM_PACKAGE_LICENSE "${MW_PACKAGE_LICENSE}")
set(CPACK_RPM_PACKAGE_REQUIRES "${MW_RPM_PACKAGE_REQUIRES}")
set(CPACK_RPM_PACKAGE_RECOMMENDS "${MW_RPM_PACKAGE_RECOMMENDS}")
# CMake < 4.1 ignores CPACK_RPM_PACKAGE_RECOMMENDS; emit the tag via the
# generic spec hook so Fedora 42's CMake 3.31 still carries Recommends.
if(CMAKE_VERSION VERSION_LESS 4.1)
    set(CPACK_RPM_SPEC_MORE_DEFINE
        "Recommends: ${CPACK_RPM_PACKAGE_RECOMMENDS}")
endif()
set(CPACK_RPM_FILE_NAME "RPM-DEFAULT")
set(CPACK_PACKAGE_RELOCATABLE OFF)
set(CPACK_RPM_PACKAGE_RELOCATABLE OFF)
set(CPACK_RPM_POST_INSTALL_SCRIPT_FILE "${CMAKE_BINARY_DIR}/postinstall")
set(CPACK_RPM_PRE_UNINSTALL_SCRIPT_FILE "${CMAKE_BINARY_DIR}/preuninstall")
set(CPACK_RPM_POST_UNINSTALL_SCRIPT_FILE "${CMAKE_BINARY_DIR}/postuninstall")
set(MW_RPM_CONFIG_FILELIST
    "%config(noreplace) /etc/${MW_PRODUCT_SLUG}/users.conf.example"
    "%config(noreplace) /etc/logrotate.d/${MW_PRODUCT_SLUG}"
    "%config(noreplace) /etc/opt/chrome/native-messaging-hosts/${MW_PRODUCT_SLUG}_native_host.json"
    "%config(noreplace) /etc/chromium/native-messaging-hosts/${MW_PRODUCT_SLUG}_native_host.json")
set(CPACK_RPM_USER_FILELIST "${MW_RPM_CONFIG_FILELIST}")
set(CPACK_RPM_RUNTIME_USER_FILELIST "${MW_RPM_CONFIG_FILELIST}")

configure_file(
    packaging/rpm/postinstall.in
    ${CMAKE_BINARY_DIR}/postinstall
    @ONLY)
configure_file(
    packaging/rpm/preuninstall.in
    ${CMAKE_BINARY_DIR}/preuninstall
    @ONLY)
configure_file(
    packaging/rpm/postuninstall.in
    ${CMAKE_BINARY_DIR}/postuninstall
    @ONLY)
foreach(_mw_script postinstall preuninstall postuninstall)
    execute_process(COMMAND chmod 0755 ${CMAKE_BINARY_DIR}/${_mw_script}
                    RESULT_VARIABLE MW_RPM_SCRIPT_CHMOD)
    if(NOT MW_RPM_SCRIPT_CHMOD EQUAL 0)
        message(FATAL_ERROR "cannot chmod generated ${_mw_script}")
    endif()
endforeach()

# Arch Linux packaging: generated PKGBUILD + .install template pair in the
# build directory only (docs/INSTALL_TEST.md documents the tarball + makepkg
# flow). Product name/slug/version/license come from the CMake variables above.
# Release/local package builders must supply the SHA-256 of the source tarball.
set(MW_ARCH_SOURCE_SHA256 "" CACHE STRING
    "SHA-256 of the Arch source tarball (empty requires supplying a hash)")
configure_file(
    packaging/arch/PKGBUILD.in
    ${CMAKE_BINARY_DIR}/PKGBUILD
    @ONLY)
configure_file(
    packaging/arch/install.in
    ${CMAKE_BINARY_DIR}/${MW_PRODUCT_SLUG}.install
    @ONLY)

include(CPack)
endif()
