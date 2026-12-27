# MinGW-w64 cross toolchain (M12.1, Windows 10/11 x64 floor): build the
# Windows targets from Linux with
# `cmake -S . -B build-win -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-x86_64.toolchain.cmake`
# and `cmake --build build-win`. Needs gcc-mingw-w64-x86-64 (Debian/Ubuntu)
# plus Windows libcurl/OpenSSL/libsodium/libmaxminddb build libraries (MSYS2
# mingw-w64-x86_64-{curl,openssl,libsodium,libmaxminddb}); for an extracted
# or cross-built prefix, set MW_MINGW_PREFIX to its mingw64 directory.
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)

if(NOT CMAKE_C_COMPILER)
    set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc)
endif()
if(NOT CMAKE_CXX_COMPILER)
    set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++)
endif()
if(NOT CMAKE_RC_COMPILER)
    set(CMAKE_RC_COMPILER x86_64-w64-mingw32-windres)
endif()

if(NOT CMAKE_FIND_ROOT_PATH)
    set(CMAKE_FIND_ROOT_PATH /usr/x86_64-w64-mingw32)
endif()
if(DEFINED ENV{MW_MINGW_PREFIX} AND NOT "$ENV{MW_MINGW_PREFIX}" STREQUAL "")
    set(MW_MINGW_PREFIX "$ENV{MW_MINGW_PREFIX}" CACHE PATH
        "MinGW dependency prefix (MSYS2 mingw64 or cross-built libraries)")
endif()
if(MW_MINGW_PREFIX)
    list(APPEND CMAKE_FIND_ROOT_PATH "${MW_MINGW_PREFIX}")
endif()
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
