/* Validated SSL_CERT_FILE override shared by HTTPS and DNS-over-TLS. */

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "win32_internal.h"
#include <mw/tls.h>
#include <mw/win_path.h>
#include <ctype.h>
#include <fcntl.h>
#include <io.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static int absolute_windows_path(const char *path)
{
    size_t len = strlen(path);

    if (len >= 3 && isalpha((unsigned char)path[0]) && path[1] == ':' &&
        (path[2] == '\\' || path[2] == '/') && path[3] != '\0')
        return 1;
    if (len >= 3 && (path[0] == '\\' || path[0] == '/') &&
        (path[1] == '\\' || path[1] == '/'))
        return 1;
    return 0;
}

mw_err mw_tls_ca_override_open(int *fd, char *proc_path, size_t cap)
{
    const char *path = getenv("SSL_CERT_FILE");
    wchar_t *wide = NULL;
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    LARGE_INTEGER size;
    mw_err rc;
    int out_fd;

    if (!fd || !proc_path || cap == 0)
        return MW_ERR_INVALID;
    *fd = -1;
    proc_path[0] = '\0';
    if (getenv("SSL_CERT_DIR") != NULL)
        return MW_ERR_INVALID;
    if (!path)
        return MW_OK;
    if (!absolute_windows_path(path))
        return MW_ERR_INVALID;
    if (strlen(path) >= cap)
        return MW_ERR_RANGE;
    rc = mw_win_wide_alloc(path, &wide);
    if (rc != MW_OK)
        return rc;
    h = CreateFileW(wide, GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, NULL,
                    OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    free(wide);
    if (h == INVALID_HANDLE_VALUE)
        return MW_ERR_IO;
    rc = mw_win_handle_not_reparse(h);
    if (rc == MW_OK)
        rc = mw_win_handle_owner_trusted(h);
    if (rc == MW_OK)
        rc = mw_win_handle_dacl_safe(h);
    if (rc == MW_OK) {
        if (!GetFileInformationByHandle(h, &info) ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
            !GetFileSizeEx(h, &size) || size.QuadPart <= 0)
            rc = MW_ERR_IO;
    }
    if (rc != MW_OK) {
        CloseHandle(h);
        return MW_ERR_IO;
    }
    out_fd = _open_osfhandle((intptr_t)h, _O_RDONLY | _O_BINARY);
    if (out_fd < 0) {
        CloseHandle(h);
        return MW_ERR_IO;
    }
    (void)snprintf(proc_path, cap, "%s", path);
    *fd = out_fd;
    return MW_OK;
}

void mw_tls_ca_override_close(int fd)
{
    if (fd >= 0)
        (void)_close(fd);
}

#else

#define _DEFAULT_SOURCE

#include <mw/tls.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

mw_err mw_tls_ca_override_open(int *fd, char *proc_path, size_t cap)
{
    const char *path = getenv("SSL_CERT_FILE");
    struct stat st;
    int out_fd;
    int n;

    if (!fd || !proc_path || cap == 0)
        return MW_ERR_INVALID;
    *fd = -1;
    proc_path[0] = '\0';
    /* SSL_CERT_DIR would make libcurl/OpenSSL consult unvalidated directory
     * trust anchors; the product supports only the file override explicitly. */
    if (getenv("SSL_CERT_DIR") != NULL)
        return MW_ERR_INVALID;
    if (!path)
        return MW_OK;
    if (path[0] != '/')
        return MW_ERR_INVALID;
    out_fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (out_fd < 0)
        return MW_ERR_IO;
    if (fstat(out_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (st.st_uid != 0 && st.st_uid != geteuid()) ||
        (st.st_mode & 0022) != 0) {
        (void)close(out_fd);
        return MW_ERR_IO;
    }
    n = snprintf(proc_path, cap, "/proc/self/fd/%d", out_fd);
    if (n < 0 || (size_t)n >= cap) {
        (void)close(out_fd);
        return MW_ERR_RANGE;
    }
    *fd = out_fd;
    return MW_OK;
}

void mw_tls_ca_override_close(int fd)
{
    if (fd >= 0)
        (void)close(fd);
}

#endif
