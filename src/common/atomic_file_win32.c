#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "win32_internal.h"
#include <mw/atomic_file.h>
#include <mw/mem.h>
#include <mw/random.h>
#include <mw/win_path.h>
#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

/* MinGW's FILE_INFO_BY_HANDLE_CLASS guard compares _WIN32_WINNT with an
 * NTDDI-shaped value, hiding FileRenameInfoEx; Windows SDK value is 22. */
#ifdef __MINGW32__
#define MW_FILE_RENAME_INFO_EX ((FILE_INFO_BY_HANDLE_CLASS)22)
#else
#define MW_FILE_RENAME_INFO_EX FileRenameInfoEx
#endif

mw_err mw_write_all_fd(int fd, const void *buf, size_t len)
{
    const unsigned char *p = (const unsigned char *)buf;

    if (!p && len > 0)
        return MW_ERR_INVALID;
    while (len > 0) {
        unsigned int chunk = len > (size_t)INT_MAX ? (unsigned int)INT_MAX
                                                   : (unsigned int)len;
        int n = _write(fd, p, chunk);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return MW_ERR_IO;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return MW_OK;
}

struct data_ctx {
    const void *data;
    size_t len;
};

static mw_err fill_data(int fd, void *ctx)
{
    const struct data_ctx *d = (const struct data_ctx *)ctx;

    return mw_write_all_fd(fd, d->data, d->len);
}

static void mark_delete_open(HANDLE h)
{
    FILE_DISPOSITION_INFO di;

    di.DeleteFile = TRUE;
    (void)SetFileInformationByHandle(h, FileDispositionInfo, &di,
                                     (DWORD)sizeof di);
}

static mw_err split_path(const char *path, char **parent_out,
                         char **base_out)
{
    const char *sep = NULL;
    const char *base_ptr;
    const char *p;
    char *parent;
    char *base;
    size_t plen;
    mw_err rc = MW_OK;

    *parent_out = NULL;
    *base_out = NULL;
    if (!path || path[0] == '\0')
        return MW_ERR_INVALID;
    for (p = path; *p; p++) {
        if (*p == '\\' || *p == '/')
            sep = p;
    }
    base_ptr = sep ? sep + 1 : path;
    if (!mw_win_path_component_valid(base_ptr))
        return MW_ERR_INVALID;
    if (!sep) {
        parent = mw_strdup(".");
        base = mw_strdup(path);
        if (!parent || !base)
            rc = MW_ERR_NOMEM;
        goto done;
    }
    base = mw_strdup(base_ptr);
    if (!base)
        return MW_ERR_NOMEM;
    if (sep == path) {
        parent = mw_strdup("\\");
    } else if (sep == path + 2 && path[1] == ':') {
        parent = mw_calloc(4, 1);
        if (parent) {
            parent[0] = path[0];
            parent[1] = path[1];
            parent[2] = '\\';
        }
    } else {
        plen = (size_t)(sep - path);
        if (plen > 0 && (path[plen - 1] == '\\' || path[plen - 1] == '/')) {
            free(base);
            return MW_ERR_IO;
        }
        parent = mw_calloc(plen + 1, 1);
        if (parent)
            memcpy(parent, path, plen);
    }
    if (!parent)
        rc = MW_ERR_NOMEM;

done:
    if (rc != MW_OK) {
        free(parent);
        free(base);
        return rc;
    }
    *parent_out = parent;
    *base_out = base;
    return MW_OK;
}

static mw_err rename_open_file(HANDLE hFile, HANDLE hDir,
                               const wchar_t *dir_final, const char *leaf)
{
    wchar_t *base_w = NULL;
    wchar_t *target_w = NULL;
    FILE_RENAME_INFO *ri;
    size_t need;
    size_t base_len;
    DWORD err;
    mw_err rc = mw_win_wide_alloc(leaf, &base_w);

    if (rc != MW_OK)
        return rc;
    base_len = wcslen(base_w);
    need = offsetof(FILE_RENAME_INFO, FileName) +
           (base_len + 1) * sizeof(WCHAR);
    ri = mw_calloc(1, need);
    if (!ri) {
        free(base_w);
        return MW_ERR_NOMEM;
    }
#ifdef FILE_RENAME_FLAG_REPLACE_IF_EXISTS
    ri->Flags = FILE_RENAME_FLAG_REPLACE_IF_EXISTS |
                FILE_RENAME_FLAG_POSIX_SEMANTICS;
#else
    ri->ReplaceIfExists = TRUE;
#endif
    ri->RootDirectory = hDir;
    ri->FileNameLength = (DWORD)(base_len * sizeof(WCHAR));
    memcpy(ri->FileName, base_w, base_len * sizeof(WCHAR));
    if (SetFileInformationByHandle(hFile, MW_FILE_RENAME_INFO_EX, ri,
                                   (DWORD)need)) {
        free(ri);
        free(base_w);
        return MW_OK;
    }
    err = GetLastError();
    free(ri);
    free(base_w);
    if (err != ERROR_INVALID_PARAMETER && err != ERROR_NOT_SUPPORTED &&
        err != ERROR_CALL_NOT_IMPLEMENTED)
        return MW_ERR_IO;

    /* Wine lacks RootDirectory renames; Windows 10 normally takes the
     * handle-relative path above. Fall back to the same rename operation
     * using the canonical directory path derived from the validated handle. */
    rc = mw_win_join_wide_leaf(dir_final, leaf, &target_w);
    if (rc != MW_OK)
        return rc;
    {
        size_t target_len = wcslen(target_w);

        need = offsetof(FILE_RENAME_INFO, FileName) +
               (target_len + 1) * sizeof(WCHAR);
        ri = mw_calloc(1, need);
        if (!ri) {
            free(target_w);
            return MW_ERR_NOMEM;
        }
#ifdef FILE_RENAME_FLAG_REPLACE_IF_EXISTS
        ri->Flags = FILE_RENAME_FLAG_REPLACE_IF_EXISTS |
                    FILE_RENAME_FLAG_POSIX_SEMANTICS;
#else
        ri->ReplaceIfExists = TRUE;
#endif
        ri->RootDirectory = NULL;
        ri->FileNameLength = (DWORD)(target_len * sizeof(WCHAR));
        memcpy(ri->FileName, target_w, target_len * sizeof(WCHAR));
        if (!SetFileInformationByHandle(hFile, MW_FILE_RENAME_INFO_EX, ri,
                                        (DWORD)need)) {
            free(ri);
            free(target_w);
            return MW_ERR_IO;
        }
        free(ri);
    }
    free(target_w);
    return MW_OK;
}

mw_err mw_atomic_save(const char *path, mw_atomic_fill_fn fill, void *ctx)
{
    char *parent = NULL;
    char *base = NULL;
    HANDLE hDir = INVALID_HANDLE_VALUE;
    HANDLE hFile = INVALID_HANDLE_VALUE;
    wchar_t *dir_final = NULL;
    wchar_t *temp_w = NULL;
    SECURITY_DESCRIPTOR *sd = NULL;
    SECURITY_ATTRIBUTES sa;
    int fd = -1;
    int created = 0;
    int renamed = 0;
    int i;
    mw_err rc;
    mw_err result = MW_ERR_IO;

    if (!path || !fill)
        return MW_ERR_INVALID;
    rc = split_path(path, &parent, &base);
    if (rc != MW_OK)
        return rc;
    rc = mw_win_make_private_sd(&sd, 0);
    if (rc != MW_OK)
        goto done;
    sa.nLength = (DWORD)sizeof sa;
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    rc = mw_win_open_verified_dir(parent, &hDir);
    if (rc != MW_OK)
        goto done;
    rc = mw_win_final_path(hDir, &dir_final);
    if (rc != MW_OK)
        goto done;

    for (i = 0; i < 128; i++) {
        uint64_t nonce = 0;
        char leaf[1024];
        int n;

        rc = mw_random_bytes(&nonce, sizeof nonce);
        if (rc != MW_OK)
            goto done;
        n = snprintf(leaf, sizeof leaf, "%s.tmp.%016llx", base,
                     (unsigned long long)nonce);
        if (n < 0 || (size_t)n >= sizeof leaf) {
            rc = MW_ERR_RANGE;
            goto done;
        }
        free(temp_w);
        temp_w = NULL;
        rc = mw_win_join_wide_leaf(dir_final, leaf, &temp_w);
        if (rc != MW_OK)
            goto done;
        hFile = CreateFileW(temp_w,
                            GENERIC_READ | GENERIC_WRITE | DELETE |
                                READ_CONTROL,
                            0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile != INVALID_HANDLE_VALUE)
            break;
        {
            DWORD err = GetLastError();

            if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) {
                hFile = INVALID_HANDLE_VALUE;
                goto done;
            }
        }
        hFile = INVALID_HANDLE_VALUE;
    }
    if (hFile == INVALID_HANDLE_VALUE)
        goto done;
    created = 1;
    rc = mw_win_handle_not_reparse(hFile);
    if (rc != MW_OK)
        goto done;
    fd = _open_osfhandle((intptr_t)hFile, _O_RDWR | _O_BINARY);
    if (fd < 0)
        goto done;
    /* fd now owns hFile; use the same underlying handle for flush/rename. */
    hFile = INVALID_HANDLE_VALUE;
    rc = fill(fd, ctx);
    if (rc != MW_OK)
        goto done;
    if (!FlushFileBuffers((HANDLE)_get_osfhandle(fd)))
        goto done;
    rc = rename_open_file((HANDLE)_get_osfhandle(fd), hDir, dir_final, base);
    if (rc != MW_OK)
        goto done;
    renamed = 1;
    if (_close(fd) != 0) {
        fd = -1;
        result = MW_ERR_DURABILITY;
        goto done;
    }
    fd = -1;
    if (!FlushFileBuffers(hDir))
        result = MW_ERR_DURABILITY;
    else
        result = MW_OK;

done:
    if (fd >= 0) {
        HANDLE h = (HANDLE)_get_osfhandle(fd);

        if (created && !renamed && h != INVALID_HANDLE_VALUE)
            mark_delete_open(h);
        (void)_close(fd);
        fd = -1;
    } else if (hFile != INVALID_HANDLE_VALUE) {
        if (created && !renamed)
            mark_delete_open(hFile);
        CloseHandle(hFile);
    }
    if (hDir != INVALID_HANDLE_VALUE)
        CloseHandle(hDir);
    free(sd);
    free(temp_w);
    free(dir_final);
    free(base);
    free(parent);
    (void)renamed;
    return result;
}

mw_err mw_atomic_write(const char *path, const void *data, size_t len)
{
    struct data_ctx ctx;

    if (!data && len > 0)
        return MW_ERR_INVALID;
    ctx.data = data;
    ctx.len = len;
    return mw_atomic_save(path, fill_data, &ctx);
}
