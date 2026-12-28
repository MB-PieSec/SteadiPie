#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "win32_internal.h"
#include <mw/branding.h>
#include <mw/mem.h>
#include <mw/win_path.h>
#include <limits.h>
#include <objbase.h>
#include <shlobj.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

mw_err mw_win_utf8_to_wide(const char *src, wchar_t *dst, size_t cap)
{
    int n;

    if (!src || !dst || cap == 0)
        return MW_ERR_INVALID;
    if (src[0] == '\0') {
        dst[0] = L'\0';
        return MW_OK;
    }
    if (cap > (size_t)INT_MAX)
        return MW_ERR_RANGE;
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, src, -1, NULL, 0);
    if (n <= 0)
        return MW_ERR_INVALID;
    if ((size_t)n > cap)
        return MW_ERR_RANGE;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, src, -1, dst,
                            (int)cap) <= 0)
        return MW_ERR_INVALID;
    return MW_OK;
}

mw_err mw_win_wide_to_utf8(const wchar_t *src, char *dst, size_t cap)
{
    int n;

    if (!src || !dst || cap == 0)
        return MW_ERR_INVALID;
    if (src[0] == L'\0') {
        dst[0] = '\0';
        return MW_OK;
    }
    if (cap > (size_t)INT_MAX)
        return MW_ERR_RANGE;
    n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, src, -1, NULL, 0,
                            NULL, NULL);
    if (n <= 0)
        return MW_ERR_INVALID;
    if ((size_t)n > cap)
        return MW_ERR_RANGE;
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, src, -1, dst,
                            (int)cap, NULL, NULL) <= 0)
        return MW_ERR_INVALID;
    return MW_OK;
}

mw_err mw_win_path_join(const char *base, const char *leaf, char *out,
                        size_t cap)
{
    size_t blen, llen, need;
    int add_sep;

    if (!base || !leaf || !out || cap == 0)
        return MW_ERR_INVALID;
    blen = strlen(base);
    llen = strlen(leaf);
    if (blen == 0 || !mw_win_path_component_valid(leaf))
        return MW_ERR_INVALID;
    add_sep = base[blen - 1] != '\\' && base[blen - 1] != '/';
    need = blen + (add_sep ? 1 : 0) + llen + 1;
    if (need < blen || need > cap)
        return MW_ERR_RANGE;
    memcpy(out, base, blen);
    if (add_sep)
        out[blen++] = '\\';
    memcpy(out + blen, leaf, llen + 1);
    return MW_OK;
}

mw_err mw_win_path_check_not_reparse(const char *path)
{
    wchar_t *wide = NULL;
    HANDLE h;
    mw_err rc = mw_win_wide_alloc(path, &wide);

    if (rc != MW_OK)
        return rc;
    h = CreateFileW(wide, FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();

        free(wide);
        return (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND)
                   ? MW_ERR_NOTFOUND
                   : MW_ERR_IO;
    }
    free(wide);
    rc = mw_win_handle_not_reparse(h);
    CloseHandle(h);
    return rc;
}

mw_err mw_win_path_mkdir_private(const char *path)
{
    wchar_t *wide = NULL;
    SECURITY_DESCRIPTOR *sd = NULL;
    SECURITY_ATTRIBUTES sa;
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    int created = 0;
    mw_err rc = mw_win_wide_alloc(path, &wide);

    if (rc != MW_OK)
        return rc;
    rc = mw_win_make_private_sd(&sd, 1);
    if (rc != MW_OK) {
        free(wide);
        return rc;
    }
    sa.nLength = (DWORD)sizeof sa;
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    if (!CreateDirectoryW(wide, &sa)) {
        DWORD e = GetLastError();

        if (e != ERROR_ALREADY_EXISTS) {
            free(sd);
            free(wide);
            return MW_ERR_IO;
        }
    } else {
        created = 1;
    }
    free(sd);
    h = CreateFileW(wide, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES |
                           FILE_WRITE_ATTRIBUTES | FILE_ADD_FILE |
                           FILE_TRAVERSE | READ_CONTROL | WRITE_DAC | DELETE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    NULL);
    if (h == INVALID_HANDLE_VALUE) {
        if (created)
            (void)RemoveDirectoryW(wide);
        free(wide);
        return MW_ERR_IO;
    }
    free(wide);
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        if (created) {
            FILE_DISPOSITION_INFO di;

            di.DeleteFile = TRUE;
            (void)SetFileInformationByHandle(h, FileDispositionInfo, &di,
                                             (DWORD)sizeof di);
        }
        CloseHandle(h);
        return MW_ERR_IO;
    }
    rc = mw_win_handle_owner_trusted(h);
    /* Never widen the ACL of an existing directory (for example the
     * SYSTEM/Administrators-only ProgramData tree) just because an admin
     * invoked a tool against it. Only newly created directories get the
     * private creator ACL. */
    if (rc == MW_OK && created)
        rc = mw_win_set_private_dacl(h, 1);
    if (rc == MW_OK)
        rc = mw_win_handle_dacl_safe(h);
    if (rc != MW_OK && created) {
        FILE_DISPOSITION_INFO di;

        di.DeleteFile = TRUE;
        (void)SetFileInformationByHandle(h, FileDispositionInfo, &di,
                                         (DWORD)sizeof di);
    }
    CloseHandle(h);
    return rc;
}

static mw_err known_folder_utf8(REFKNOWNFOLDERID id, char *out, size_t cap)
{
    PWSTR wide = NULL;
    HRESULT init = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HRESULT hr;
    int uninit = 0;
    mw_err rc;

    if (init == S_OK || init == S_FALSE)
        uninit = 1;
    else if (init != RPC_E_CHANGED_MODE)
        return MW_ERR_IO;
    hr = SHGetKnownFolderPath(id, 0, NULL, &wide);
    if (FAILED(hr) || !wide) {
        if (wide)
            CoTaskMemFree(wide);
        if (uninit)
            CoUninitialize();
        return MW_ERR_IO;
    }
    rc = mw_win_wide_to_utf8(wide, out, cap);
    CoTaskMemFree(wide);
    if (uninit)
        CoUninitialize();
    return rc;
}

mw_err mw_win_paths_machine_data(char *out, size_t cap)
{
    char root[1024];
    mw_err rc;

    if (!out || cap == 0)
        return MW_ERR_INVALID;
    rc = known_folder_utf8(&FOLDERID_ProgramData, root, sizeof root);
    if (rc != MW_OK)
        return rc;
    return mw_win_path_join(root, MW_PRODUCT_SLUG, out, cap);
}

mw_err mw_win_paths_user_data(char *out, size_t cap)
{
    char root[1024];
    mw_err rc;

    if (!out || cap == 0)
        return MW_ERR_INVALID;
    rc = known_folder_utf8(&FOLDERID_LocalAppData, root, sizeof root);
    if (rc != MW_OK)
        return rc;
    return mw_win_path_join(root, MW_PRODUCT_SLUG, out, cap);
}

mw_err mw_win_paths_logs(char *out, size_t cap)
{
    char base[1024];
    mw_err rc = mw_win_paths_machine_data(base, sizeof base);

    if (!out || cap == 0)
        return MW_ERR_INVALID;
    if (rc != MW_OK)
        return rc;
    return mw_win_path_join(base, "logs", out, cap);
}

mw_err mw_win_paths_temp(char *out, size_t cap)
{
    DWORD size = 512;
    wchar_t *wide = NULL;
    mw_err rc;

    if (!out || cap == 0)
        return MW_ERR_INVALID;
    for (;;) {
        DWORD n;

        wide = mw_calloc((size_t)size, sizeof *wide);
        if (!wide)
            return MW_ERR_NOMEM;
        n = GetTempPathW(size, wide);
        if (n == 0) {
            free(wide);
            return MW_ERR_IO;
        }
        if (n < size)
            break;
        free(wide);
        wide = NULL;
        if (n > 32767)
            return MW_ERR_RANGE;
        size = n + 1;
    }
    {
        size_t len = wcslen(wide);

        while (len > 0 && (wide[len - 1] == L'\\' || wide[len - 1] == L'/')) {
            if (len == 1 ||
                (len == 3 && wide[1] == L':'))
                break;
            wide[--len] = L'\0';
        }
    }
    rc = mw_win_wide_to_utf8(wide, out, cap);
    free(wide);
    return rc;
}
