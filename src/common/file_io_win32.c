#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "win32_internal.h"
#include <mw/file_io.h>
#include <mw/mem.h>
#include <mw/win_path.h>
#include <fcntl.h>
#include <io.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <windows.h>

static mw_err open_verified_handle(const char *path, HANDLE *out)
{
    wchar_t *wide = NULL;
    HANDLE h;
    DWORD err;
    mw_err rc = mw_win_wide_alloc(path, &wide);

    *out = INVALID_HANDLE_VALUE;
    if (rc != MW_OK)
        return rc;
    h = CreateFileW(wide, GENERIC_READ | READ_CONTROL,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    err = GetLastError();
    free(wide);
    if (h == INVALID_HANDLE_VALUE) {
        return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
                   ? MW_ERR_NOTFOUND
                   : MW_ERR_IO;
    }
    rc = mw_win_handle_not_reparse(h);
    if (rc == MW_OK)
        rc = mw_win_handle_owner_trusted(h);
    if (rc == MW_OK)
        rc = mw_win_handle_dacl_safe(h);
    if (rc != MW_OK) {
        CloseHandle(h);
        return MW_ERR_IO;
    }
    *out = h;
    return MW_OK;
}

mw_err mw_file_open_read(const char *path, FILE **out)
{
    HANDLE h;
    int fd;
    FILE *f;
    mw_err rc;

    if (!path || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    rc = open_verified_handle(path, &h);
    if (rc != MW_OK)
        return rc;
    fd = _open_osfhandle((intptr_t)h, _O_RDONLY | _O_BINARY);
    if (fd < 0) {
        CloseHandle(h);
        return MW_ERR_IO;
    }
    f = _fdopen(fd, "rb");
    if (!f) {
        (void)_close(fd);
        return MW_ERR_IO;
    }
    *out = f;
    return MW_OK;
}

mw_err mw_file_read_all(const char *path, unsigned char **out, size_t *out_len,
                        size_t max_len)
{
    HANDLE h;
    DWORD err;
    size_t cap;
    size_t len = 0;
    unsigned char *buf;
    int failed = 0;
    mw_err rc;

    if (!path || !out || !out_len)
        return MW_ERR_INVALID;
    *out = NULL;
    *out_len = 0;
    if (max_len == SIZE_MAX)
        return MW_ERR_RANGE;
    rc = open_verified_handle(path, &h);
    if (rc != MW_OK)
        return rc;
    cap = max_len + 1;
    buf = mw_calloc(cap, 1);
    if (!buf) {
        CloseHandle(h);
        return MW_ERR_NOMEM;
    }
    while (len < cap) {
        DWORD want = cap - len > 0x40000000u ? 0x40000000u
                                             : (DWORD)(cap - len);
        DWORD got = 0;

        if (!ReadFile(h, buf + len, want, &got, NULL)) {
            err = GetLastError();
            if (err != ERROR_HANDLE_EOF)
                failed = 1;
            break;
        }
        if (got == 0)
            break;
        len += got;
    }
    CloseHandle(h);
    if (failed) {
        mw_memzero(buf, cap);
        free(buf);
        return MW_ERR_IO;
    }
    if (len > max_len) {
        mw_memzero(buf, cap);
        free(buf);
        return MW_ERR_RANGE;
    }
    buf[len] = '\0';
    *out = buf;
    *out_len = len;
    return MW_OK;
}

int mw_file_exists(const char *path)
{
    wchar_t *wide = NULL;
    DWORD attrs;
    int found;

    if (!path || mw_win_wide_alloc(path, &wide) != MW_OK)
        return 0;
    attrs = GetFileAttributesW(wide);
    found = attrs != INVALID_FILE_ATTRIBUTES;
    free(wide);
    return found;
}
