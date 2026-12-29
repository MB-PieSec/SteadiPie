/* Windows per-user native messaging registration: writes manifests for the
 * extension host, registers them under HKCU for Chrome/Chromium/Edge/Brave/
 * Firefox, and stages the sibling extension bundle under %LOCALAPPDATA%. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "win_register.h"
#include <mw/atomic_file.h>
#include <mw/branding.h>
#include <mw/file_io.h>
#include <mw/win_path.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef MW_CHROMIUM_EXTENSION_ID
#error MW_CHROMIUM_EXTENSION_ID must be defined by CMake
#endif
#ifndef MW_FIREFOX_EXTENSION_ID
#error MW_FIREFOX_EXTENSION_ID must be defined by CMake
#endif

#define MW_NH_HOST MW_PRODUCT_SLUG "_native_host"

static int join_path(const char *base, const char *leaf, char *out, size_t cap)
{
    return mw_win_path_join(base, leaf, out, cap) == MW_OK;
}

static int exe_path(char *out, size_t cap)
{
    wchar_t wide[4096];
    DWORD n = GetModuleFileNameW(NULL, wide,
                                 (DWORD)(sizeof wide / sizeof wide[0]));

    if (n == 0 || n >= sizeof wide / sizeof wide[0])
        return 0;
    return mw_win_wide_to_utf8(wide, out, cap) == MW_OK;
}

static void exe_dir(const char *exe, char *dir, size_t cap)
{
    const char *slash = strrchr(exe, '\\');
    const char *fwd = strrchr(exe, '/');
    size_t n;

    if (!slash || (fwd && fwd > slash))
        slash = fwd;
    if (!slash) {
        dir[0] = '\0';
        return;
    }
    n = (size_t)(slash - exe);
    if (n >= cap)
        n = cap - 1;
    memcpy(dir, exe, n);
    dir[n] = '\0';
}

static int json_escape(const char *in, char *out, size_t cap)
{
    size_t i, o = 0;

    for (i = 0; in[i]; i++) {
        unsigned char c = (unsigned char)in[i];

        if (c < 0x20 || c == 0x7f)
            return 0;
        if (c == '\\' || c == '"') {
            if (o + 2 >= cap)
                return 0;
            out[o++] = '\\';
            out[o++] = (char)c;
        } else {
            if (o + 1 >= cap)
                return 0;
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
    return 1;
}

static int write_manifest(const char *path, const char *exe, int firefox)
{
    char esc[2048], json[4096];
    int n;

    if (!json_escape(exe, esc, sizeof esc))
        return 0;
    if (firefox)
        n = snprintf(json, sizeof json,
                     "{\n"
                     "  \"name\": \"%s\",\n"
                     "  \"description\": \"%s browser extension bridge to the"
                     " daemon\",\n"
                     "  \"path\": \"%s\",\n"
                     "  \"type\": \"stdio\",\n"
                     "  \"allowed_extensions\": [\n"
                     "    \"%s\"\n"
                     "  ]\n"
                     "}\n",
                     MW_NH_HOST, MW_PRODUCT_NAME, esc,
                     MW_FIREFOX_EXTENSION_ID);
    else
        n = snprintf(json, sizeof json,
                     "{\n"
                     "  \"name\": \"%s\",\n"
                     "  \"description\": \"%s browser extension bridge to the"
                     " daemon\",\n"
                     "  \"path\": \"%s\",\n"
                     "  \"type\": \"stdio\",\n"
                     "  \"allowed_origins\": [\n"
                     "    \"chrome-extension://%s/\"\n"
                     "  ]\n"
                     "}\n",
                     MW_NH_HOST, MW_PRODUCT_NAME, esc,
                     MW_CHROMIUM_EXTENSION_ID);
    if (n <= 0 || (size_t)n >= sizeof json)
        return 0;
    return mw_atomic_write(path, json, (size_t)n) == MW_OK;
}

static int wide_utf8(const char *path, wchar_t *wide, size_t cap)
{
    return mw_win_utf8_to_wide(path, wide, cap) == MW_OK;
}

static int delete_utf8_file(const char *path)
{
    wchar_t wide[1400];
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    FILE_DISPOSITION_INFO di;
    int ok;

    if (!wide_utf8(path, wide, sizeof wide / sizeof wide[0]))
        return 0;
    h = CreateFileW(wide, DELETE | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();

        return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND;
    }
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        CloseHandle(h);
        return 0;
    }
    di.DeleteFile = TRUE;
    ok = SetFileInformationByHandle(h, FileDispositionInfo, &di,
                                    (DWORD)sizeof di) != 0;
    CloseHandle(h);
    return ok;
}

/* Open a directory with FILE_FLAG_OPEN_REPARSE_POINT and no DELETE sharing.
 * While this handle is open no other process can rename or delete the
 * directory or replace it with a junction, so subsequent path-based child
 * operations cannot be redirected through a newly swapped reparse point.
 * DELETE access is requested only when the open handle itself will mark the
 * directory for deletion; holding it earlier would conflict with the
 * path-based enumeration handle's delete share on Wine. */
static HANDLE open_locked_dir_wide(const wchar_t *path, int create,
                                   int for_delete)
{
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    DWORD flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    DWORD access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL;

    if (for_delete)
        access |= DELETE;
    if (create && !CreateDirectoryW(path, NULL)) {
        DWORD e = GetLastError();

        if (e != ERROR_ALREADY_EXISTS)
            return INVALID_HANDLE_VALUE;
    }
    h = CreateFileW(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_EXISTING, flags, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return INVALID_HANDLE_VALUE;
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        CloseHandle(h);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

static int wide_dir_safe(const wchar_t *path)
{
    char utf8[1400];

    if (mw_win_wide_to_utf8(path, utf8, sizeof utf8) != MW_OK)
        return 0;
    return mw_win_path_mkdir_private(utf8) == MW_OK;
}

static int delete_file_wide(const wchar_t *path)
{
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    FILE_DISPOSITION_INFO di;
    int ok;

    h = CreateFileW(path, DELETE | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();

        return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND;
    }
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        CloseHandle(h);
        return 0;
    }
    di.DeleteFile = TRUE;
    ok = SetFileInformationByHandle(h, FileDispositionInfo, &di,
                                    (DWORD)sizeof di) != 0;
    CloseHandle(h);
    return ok;
}

static int same_dir_identity(const BY_HANDLE_FILE_INFORMATION *a,
                             const BY_HANDLE_FILE_INFORMATION *b)
{
    return a->dwVolumeSerialNumber == b->dwVolumeSerialNumber &&
           a->nFileIndexHigh == b->nFileIndexHigh &&
           a->nFileIndexLow == b->nFileIndexLow;
}

static int delete_tree_under(const wchar_t *path)
{
    wchar_t pattern[4096];
    WIN32_FIND_DATAW fd;
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE dir, h;
    int ok = 1;

    dir = open_locked_dir_wide(path, 0, 0);
    if (dir == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();

        return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND;
    }
    if (!GetFileInformationByHandle(dir, &info)) {
        CloseHandle(dir);
        return 0;
    }
    if (swprintf(pattern, sizeof pattern / sizeof pattern[0], L"%ls\\*",
                 path) < 0) {
        CloseHandle(dir);
        return 0;
    }
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();

        if (e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND)
            ok = 0;
    } else {
        do {
            wchar_t child[4096];

            if (wcscmp(fd.cFileName, L".") == 0 ||
                wcscmp(fd.cFileName, L"..") == 0)
                continue;
            if (swprintf(child, sizeof child / sizeof child[0], L"%ls\\%ls",
                         path, fd.cFileName) < 0) {
                ok = 0;
                break;
            }
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                ok = 0;
                break;
            }
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!delete_tree_under(child)) {
                    ok = 0;
                    break;
                }
            } else if (!delete_file_wide(child)) {
                ok = 0;
                break;
            }
        } while (FindNextFileW(h, &fd));
        if (ok && GetLastError() != ERROR_NO_MORE_FILES)
            ok = 0;
        FindClose(h);
    }
    CloseHandle(dir);
    if (ok) {
        FILE_DISPOSITION_INFO di;
        BY_HANDLE_FILE_INFORMATION after;

        /* Reopen with DELETE only after enumeration, and verify the directory
         * is still the same object before marking it for deletion. */
        dir = open_locked_dir_wide(path, 0, 1);
        if (dir == INVALID_HANDLE_VALUE) {
            ok = 0;
        } else {
            di.DeleteFile = TRUE;
            if (!GetFileInformationByHandle(dir, &after) ||
                !same_dir_identity(&info, &after) ||
                !SetFileInformationByHandle(dir, FileDispositionInfo, &di,
                                            (DWORD)sizeof di))
                ok = 0;
            CloseHandle(dir);
        }
    }
    return ok;
}

static int delete_tree_wide(const wchar_t *path)
{
    return delete_tree_under(path);
}

static int delete_tree_utf8(const char *path)
{
    wchar_t wide[1400];

    if (!wide_utf8(path, wide, sizeof wide / sizeof wide[0]))
        return 0;
    return delete_tree_wide(wide);
}

static int copy_file_locked(const wchar_t *src_path, const wchar_t *dst_path)
{
    HANDLE src = INVALID_HANDLE_VALUE, dst = INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION info;
    wchar_t tmp[4096];
    unsigned char buf[16384];
    DWORD seed = GetCurrentProcessId() ^ GetTickCount();
    int attempt, ok = 1;

    src = CreateFileW(src_path, GENERIC_READ | FILE_READ_ATTRIBUTES,
                      FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                      FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (src == INVALID_HANDLE_VALUE)
        return 0;
    if (!GetFileInformationByHandle(src, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        CloseHandle(src);
        return 0;
    }
    for (attempt = 0; attempt < 16 && dst == INVALID_HANDLE_VALUE; attempt++) {
        if (swprintf(tmp, sizeof tmp / sizeof tmp[0],
                     L"%ls.tmp.%lu.%d", dst_path, (unsigned long)seed,
                     attempt) < 0)
            break;
        dst = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                          FILE_ATTRIBUTE_NORMAL, NULL);
        if (dst == INVALID_HANDLE_VALUE &&
            GetLastError() != ERROR_FILE_EXISTS)
            break;
    }
    if (dst == INVALID_HANDLE_VALUE) {
        CloseHandle(src);
        return 0;
    }
    for (;;) {
        DWORD got = 0, wrote = 0;

        if (!ReadFile(src, buf, (DWORD)sizeof buf, &got, NULL)) {
            ok = 0;
            break;
        }
        if (got == 0)
            break;
        while (wrote < got) {
            DWORD n = 0;

            if (!WriteFile(dst, buf + wrote, got - wrote, &n, NULL) ||
                n == 0) {
                ok = 0;
                break;
            }
            wrote += n;
        }
        if (!ok)
            break;
    }
    CloseHandle(src);
    if (!CloseHandle(dst))
        ok = 0;
    if (!ok) {
        (void)DeleteFileW(tmp);
        return 0;
    }
    if (GetFileAttributesW(dst_path) != INVALID_FILE_ATTRIBUTES &&
        !delete_file_wide(dst_path)) {
        (void)DeleteFileW(tmp);
        return 0;
    }
    if (!MoveFileExW(tmp, dst_path, MOVEFILE_REPLACE_EXISTING)) {
        (void)DeleteFileW(tmp);
        return 0;
    }
    return 1;
}

static int copy_dir_contents(const wchar_t *src, const wchar_t *dst,
                             HANDLE src_h, HANDLE dst_h, int depth,
                             unsigned *files)
{
    wchar_t pattern[4096];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    int ok = 1;

    (void)src_h;
    (void)dst_h;
    if (swprintf(pattern, sizeof pattern / sizeof pattern[0], L"%ls\\*",
                 src) < 0)
        return 0;
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    do {
        wchar_t spath[4096], dpath[4096];

        if (wcscmp(fd.cFileName, L".") == 0 ||
            wcscmp(fd.cFileName, L"..") == 0)
            continue;
        if ((*files)++ > 2048u) {
            ok = 0;
            break;
        }
        if (swprintf(spath, sizeof spath / sizeof spath[0], L"%ls\\%ls",
                     src, fd.cFileName) < 0 ||
            swprintf(dpath, sizeof dpath / sizeof dpath[0], L"%ls\\%ls",
                     dst, fd.cFileName) < 0) {
            ok = 0;
            break;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            ok = 0;
            break;
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            HANDLE sh, dh;

            if (depth >= 8 || !wide_dir_safe(dpath)) {
                ok = 0;
                break;
            }
            sh = open_locked_dir_wide(spath, 0, 0);
            dh = open_locked_dir_wide(dpath, 1, 0);
            if (sh == INVALID_HANDLE_VALUE || dh == INVALID_HANDLE_VALUE) {
                if (sh != INVALID_HANDLE_VALUE)
                    CloseHandle(sh);
                if (dh != INVALID_HANDLE_VALUE)
                    CloseHandle(dh);
                ok = 0;
                break;
            }
            if (!copy_dir_contents(spath, dpath, sh, dh, depth + 1, files))
                ok = 0;
            CloseHandle(dh);
            CloseHandle(sh);
            if (!ok)
                break;
        } else if (!copy_file_locked(spath, dpath)) {
            ok = 0;
            break;
        }
    } while (FindNextFileW(h, &fd));
    if (ok && GetLastError() != ERROR_NO_MORE_FILES)
        ok = 0;
    FindClose(h);
    return ok;
}

static int copy_tree(const wchar_t *src, const wchar_t *dst, int depth,
                     unsigned *files)
{
    size_t slen = wcslen(src), dlen = wcslen(dst);
    HANDLE sh, dh;
    int ok;

    if (depth > 8 || slen + 3 >= 4096 || dlen + 3 >= 4096)
        return 0;
    if (!wide_dir_safe(dst))
        return 0;
    sh = open_locked_dir_wide(src, 0, 0);
    dh = open_locked_dir_wide(dst, 1, 0);
    if (sh == INVALID_HANDLE_VALUE || dh == INVALID_HANDLE_VALUE) {
        if (sh != INVALID_HANDLE_VALUE)
            CloseHandle(sh);
        if (dh != INVALID_HANDLE_VALUE)
            CloseHandle(dh);
        return 0;
    }
    ok = copy_dir_contents(src, dst, sh, dh, depth, files);
    CloseHandle(dh);
    CloseHandle(sh);
    return ok;
}

static int copy_extension_to(const char *dest_root)
{
    char exe[1200], edir[1200], src_root[1400];
    wchar_t wsrc[1400], wsrc_b[1400], wdst_b[1400];
    unsigned files = 0;
    static const char *const browsers[2] = { "chromium", "firefox" };
    size_t i;
    int copied = 0;

    if (!dest_root || !dest_root[0] || strlen(dest_root) >= 1300)
        return 0;
    if (!exe_path(exe, sizeof exe))
        return 0;
    exe_dir(exe, edir, sizeof edir);
    if (!edir[0] || strlen(edir) >= 1000 ||
        !join_path(edir, "extension", src_root, sizeof src_root))
        return 0;
    if (!wide_utf8(src_root, wsrc, sizeof wsrc / sizeof wsrc[0]))
        return 0;
    {
        DWORD attrs = GetFileAttributesW(wsrc);

        if (attrs == INVALID_FILE_ATTRIBUTES ||
            (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            return 0;
    }
    if (mw_win_path_mkdir_private(dest_root) != MW_OK)
        return 0;
    for (i = 0; i < 2; i++) {
        char src_b[1400], dst_b[1400];
        DWORD attrs;

        if (!join_path(src_root, browsers[i], src_b, sizeof src_b) ||
            !join_path(dest_root, browsers[i], dst_b, sizeof dst_b) ||
            !wide_utf8(src_b, wsrc_b, sizeof wsrc_b / sizeof wsrc_b[0]) ||
            !wide_utf8(dst_b, wdst_b, sizeof wdst_b / sizeof wdst_b[0]))
            return 0;
        attrs = GetFileAttributesW(wsrc_b);
        if (attrs == INVALID_FILE_ATTRIBUTES ||
            (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            return 0;
        if (!copy_tree(wsrc_b, wdst_b, 0, &files))
            return 0;
        copied++;
    }
    return copied == 2;
}

int mw_native_host_win_copy_extension(const char *dest_root)
{
    return copy_extension_to(dest_root) ? 0 : 1;
}

struct reg_entry {
    const char *subkey;
    const char *manifest_path;
};

struct manifest_snapshot {
    char *data;
    size_t len;
    int existed;
};

static int snapshot_manifest(const char *path, struct manifest_snapshot *s)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    mw_err rc;

    memset(s, 0, sizeof *s);
    rc = mw_file_read_all(path, &buf, &len, 256u * 1024u);
    if (rc == MW_ERR_NOTFOUND)
        return 1;
    if (rc != MW_OK)
        return 0;
    s->data = (char *)buf;
    s->len = len;
    s->existed = 1;
    return 1;
}

static void free_snapshot(struct manifest_snapshot *s)
{
    free(s->data);
    s->data = NULL;
    s->len = 0;
    s->existed = 0;
}

static int restore_manifest(const char *path, const struct manifest_snapshot *s)
{
    if (!s->existed)
        return delete_utf8_file(path);
    return mw_atomic_write(path, s->data, s->len) == MW_OK;
}

static int snapshot_registry_one(const char *subkey, wchar_t *prev,
                                 size_t prev_cap, int *key_existed,
                                 int *had_prev, DWORD *prev_type)
{
    wchar_t wkey[768];
    HKEY k = NULL;
    LONG rc;
    DWORD type = 0, size;
    wchar_t tmp[1400];

    *key_existed = 0;
    *had_prev = 0;
    *prev_type = REG_SZ;
    prev[0] = L'\0';
    if (!wide_utf8(subkey, wkey, sizeof wkey / sizeof wkey[0]))
        return 0;
    rc = RegOpenKeyExW(HKEY_CURRENT_USER, wkey, 0, KEY_QUERY_VALUE, &k);
    if (rc == ERROR_FILE_NOT_FOUND)
        return 1;
    if (rc != ERROR_SUCCESS)
        return 0;
    *key_existed = 1;
    size = (DWORD)sizeof tmp;
    rc = RegQueryValueExW(k, NULL, NULL, &type, (BYTE *)tmp, &size);
    RegCloseKey(k);
    if (rc == ERROR_FILE_NOT_FOUND)
        return 1;
    if (rc == ERROR_MORE_DATA || rc != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) ||
        size < sizeof(wchar_t) || size > sizeof tmp)
        return 0;
    tmp[sizeof tmp / sizeof tmp[0] - 1] = L'\0';
    if (wcslen(tmp) + 1 > prev_cap)
        return 0;
    memcpy(prev, tmp, (wcslen(tmp) + 1) * sizeof(wchar_t));
    *had_prev = 1;
    *prev_type = type;
    return 1;
}

static int register_one(const char *subkey, const char *manifest)
{
    wchar_t wkey[768], wpath[1400];
    HKEY k = NULL;
    LONG rc;
    DWORD bytes;

    if (!wide_utf8(subkey, wkey, sizeof wkey / sizeof wkey[0]) ||
        !wide_utf8(manifest, wpath, sizeof wpath / sizeof wpath[0]))
        return 0;
    rc = RegCreateKeyExW(HKEY_CURRENT_USER, wkey, 0, NULL, 0,
                         KEY_SET_VALUE | KEY_QUERY_VALUE, NULL, &k, NULL);
    if (rc != ERROR_SUCCESS)
        return 0;
    bytes = (DWORD)((wcslen(wpath) + 1) * sizeof(wchar_t));
    rc = RegSetValueExW(k, NULL, 0, REG_SZ, (const BYTE *)wpath, bytes);
    RegCloseKey(k);
    return rc == ERROR_SUCCESS;
}

static int restore_registry_one(const char *subkey, const wchar_t *prev,
                                int key_existed, int had_prev,
                                DWORD prev_type)
{
    wchar_t wkey[768];
    HKEY k = NULL;
    LONG rc;

    if (!wide_utf8(subkey, wkey, sizeof wkey / sizeof wkey[0]))
        return 0;
    if (!key_existed) {
        rc = RegDeleteTreeW(HKEY_CURRENT_USER, wkey);
        return rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND;
    }
    if (!had_prev) {
        /* The key existed before with no default value (possibly with other
         * values/subkeys): remove only the default value we added. */
        rc = RegOpenKeyExW(HKEY_CURRENT_USER, wkey, 0, KEY_SET_VALUE, &k);
        if (rc == ERROR_FILE_NOT_FOUND)
            return 1;
        if (rc != ERROR_SUCCESS)
            return 0;
        rc = RegDeleteValueW(k, NULL);
        RegCloseKey(k);
        return rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND;
    }
    rc = RegCreateKeyExW(HKEY_CURRENT_USER, wkey, 0, NULL, 0, KEY_SET_VALUE,
                         NULL, &k, NULL);
    if (rc != ERROR_SUCCESS)
        return 0;
    rc = RegSetValueExW(k, NULL, 0, prev_type, (const BYTE *)prev,
                        (DWORD)((wcslen(prev) + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    return rc == ERROR_SUCCESS;
}

static int unregister_one(const char *subkey)
{
    wchar_t wkey[768];
    LONG rc;

    if (!wide_utf8(subkey, wkey, sizeof wkey / sizeof wkey[0]))
        return 0;
    rc = RegDeleteTreeW(HKEY_CURRENT_USER, wkey);
    return rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND;
}

static int rollback_registration(const char *keys[5],
                                 wchar_t prev[5][1400],
                                 const int key_existed[5],
                                 const int had[5],
                                 const DWORD prev_type[5],
                                 const char *chromium, const char *firefox,
                                 const struct manifest_snapshot ms[2],
                                 const char *staging, const char *live,
                                 const char *backup, int moved_old,
                                 int moved_new)
{
    size_t i;
    int ok = 1;

    if (moved_new) {
        wchar_t w_live[1400], w_stage[1400];

        if (wide_utf8(live, w_live, sizeof w_live / sizeof w_live[0]) &&
            wide_utf8(staging, w_stage,
                      sizeof w_stage / sizeof w_stage[0]) &&
            MoveFileExW(w_live, w_stage, 0)) {
            moved_new = 0;
        } else {
            ok = 0;
        }
    }
    if (moved_old) {
        wchar_t w_live[1400], w_bak[1400];

        if (wide_utf8(live, w_live, sizeof w_live / sizeof w_live[0]) &&
            wide_utf8(backup, w_bak, sizeof w_bak / sizeof w_bak[0]) &&
            MoveFileExW(w_bak, w_live, 0)) {
            moved_old = 0;
        } else {
            ok = 0;
        }
    }
    if (staging && staging[0])
        (void)delete_tree_utf8(staging);
    for (i = 0; i < 5; i++)
        if (!restore_registry_one(keys[i], prev[i], key_existed[i], had[i],
                                  prev_type[i]))
            ok = 0;
    if (!restore_manifest(chromium, &ms[0]))
        ok = 0;
    if (!restore_manifest(firefox, &ms[1]))
        ok = 0;
    return ok;
}

int mw_native_host_win_register(int unregister)
{
    static const char *const suffixes[] = {
        "\\Google\\Chrome\\NativeMessagingHosts\\" MW_NH_HOST,
        "\\Chromium\\NativeMessagingHosts\\" MW_NH_HOST,
        "\\Microsoft\\Edge\\NativeMessagingHosts\\" MW_NH_HOST,
        "\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\" MW_NH_HOST,
        "\\Mozilla\\NativeMessagingHosts\\" MW_NH_HOST,
    };
#ifdef MW_NATIVE_HOST_TESTING
    const char *test_root = getenv("MW_NATIVE_HOST_TEST_ROOT");
#else
    const char *test_root = NULL;
#endif
    char prefix[256] = "Software";
    char keys[5][512];
    const char *key_ptrs[5];
    char exe[1200], base[1400], dir[1400], live[1400], staging[1400];
    char backup[1400], chromium[1400], firefox[1400];
    wchar_t prev[5][1400];
    int key_existed[5];
    int had[5];
    DWORD prev_type[5];
    struct manifest_snapshot ms[2];
    size_t i;
    int ok = 1, moved_old = 0, moved_new = 0;
    DWORD seed = GetCurrentProcessId() ^ GetTickCount();

    memset(prev, 0, sizeof prev);
    memset(key_existed, 0, sizeof key_existed);
    memset(had, 0, sizeof had);
    memset(prev_type, 0, sizeof prev_type);
    memset(ms, 0, sizeof ms);
    if (!exe_path(exe, sizeof exe))
        return 1;
    if (test_root && test_root[0]) {
        if (strlen(test_root) >= sizeof base)
            return 1;
        (void)snprintf(base, sizeof base, "%s", test_root);
        (void)snprintf(prefix, sizeof prefix, "Software\\%sNativeHostTest",
                       MW_PRODUCT_SLUG);
    } else if (mw_win_paths_user_data(base, sizeof base) != MW_OK) {
        return 1;
    }
    if (!join_path(base, "native-messaging", dir, sizeof dir) ||
        !join_path(dir, MW_NH_HOST ".chromium.json", chromium,
                   sizeof chromium) ||
        !join_path(dir, MW_NH_HOST ".firefox.json", firefox,
                   sizeof firefox) ||
        !join_path(base, "extension", live, sizeof live) ||
        snprintf(staging, sizeof staging, "%s.staging.%lu", live,
                 (unsigned long)seed) >= (int)sizeof staging ||
        snprintf(backup, sizeof backup, "%s.old.%lu", live,
                 (unsigned long)seed) >= (int)sizeof backup)
        return 1;
    for (i = 0; i < 5; i++) {
        int n = snprintf(keys[i], sizeof keys[i], "%s%s", prefix,
                         suffixes[i]);

        if (n <= 0 || (size_t)n >= sizeof keys[i])
            return 1;
        key_ptrs[i] = keys[i];
    }
    if (unregister) {
        wchar_t wbase[1400], wdir[1400];
        HANDLE base_h = INVALID_HANDLE_VALUE, dir_h = INVALID_HANDLE_VALUE;

        if (wide_utf8(base, wbase, sizeof wbase / sizeof wbase[0])) {
            base_h = open_locked_dir_wide(wbase, 0, 0);
            if (base_h != INVALID_HANDLE_VALUE &&
                wide_utf8(dir, wdir, sizeof wdir / sizeof wdir[0]))
                dir_h = open_locked_dir_wide(wdir, 0, 0);
        }
        for (i = 0; i < 5; i++)
            if (!unregister_one(keys[i]))
                ok = 0;
        if (ok) {
            if (!delete_utf8_file(chromium) && dir_h != INVALID_HANDLE_VALUE)
                ok = 0;
            if (!delete_utf8_file(firefox) && dir_h != INVALID_HANDLE_VALUE)
                ok = 0;
        }
        if (dir_h != INVALID_HANDLE_VALUE)
            CloseHandle(dir_h);
        if (base_h != INVALID_HANDLE_VALUE)
            CloseHandle(base_h);
        return ok ? 0 : 1;
    }
    if (mw_win_path_mkdir_private(base) != MW_OK ||
        mw_win_path_mkdir_private(dir) != MW_OK)
        return 1;
    {
        wchar_t wbase[1400], wdir[1400];
        HANDLE base_h, dir_h;

        if (!wide_utf8(base, wbase, sizeof wbase / sizeof wbase[0]) ||
            !wide_utf8(dir, wdir, sizeof wdir / sizeof wdir[0]))
            return 1;
        base_h = open_locked_dir_wide(wbase, 1, 0);
        dir_h = open_locked_dir_wide(wdir, 1, 0);
        if (base_h == INVALID_HANDLE_VALUE ||
            dir_h == INVALID_HANDLE_VALUE) {
            if (base_h != INVALID_HANDLE_VALUE)
                CloseHandle(base_h);
            if (dir_h != INVALID_HANDLE_VALUE)
                CloseHandle(dir_h);
            return 1;
        }
        for (i = 0; i < 5; i++) {
            if (!snapshot_registry_one(keys[i], prev[i],
                                       sizeof prev[i] / sizeof prev[i][0],
                                       &key_existed[i], &had[i],
                                       &prev_type[i])) {
                CloseHandle(dir_h);
                CloseHandle(base_h);
                return 1;
            }
        }
        if (!snapshot_manifest(chromium, &ms[0]) ||
            !snapshot_manifest(firefox, &ms[1])) {
            free_snapshot(&ms[0]);
            free_snapshot(&ms[1]);
            CloseHandle(dir_h);
            CloseHandle(base_h);
            return 1;
        }
        if (copy_extension_to(staging) != 1) {
            fprintf(stderr,
                    "%s-native-host: extension bundle staging failed\n",
                    MW_PRODUCT_SLUG);
            (void)delete_tree_utf8(staging);
            free_snapshot(&ms[0]);
            free_snapshot(&ms[1]);
            CloseHandle(dir_h);
            CloseHandle(base_h);
            return 1;
        }
        if (!write_manifest(chromium, exe, 0) ||
            !write_manifest(firefox, exe, 1)) {
            ok = 0;
            goto rollback_locked;
        }
        /* keep directory locks held through registry and rename steps */
        for (i = 0; i < 5; i++) {
            const char *manifest = i == 4 ? firefox : chromium;

            if (!register_one(keys[i], manifest)) {
                ok = 0;
                break;
            }
        }
        if (!ok)
            goto rollback_locked;
        {
            wchar_t w_live[1400], w_stage[1400], w_backup[1400];
            HANDLE check;

            if (!wide_utf8(live, w_live, sizeof w_live / sizeof w_live[0]) ||
                !wide_utf8(staging, w_stage,
                           sizeof w_stage / sizeof w_stage[0]) ||
                !wide_utf8(backup, w_backup,
                           sizeof w_backup / sizeof w_backup[0])) {
                ok = 0;
                goto rollback_locked;
            }
            check = open_locked_dir_wide(w_live, 0, 0);
            if (check != INVALID_HANDLE_VALUE) {
                CloseHandle(check);
                if (!MoveFileExW(w_live, w_backup, 0)) {
                    ok = 0;
                    goto rollback_locked;
                }
                moved_old = 1;
            }
            if (!MoveFileExW(w_stage, w_live, 0)) {
                ok = 0;
                goto rollback_locked;
            }
            moved_new = 1;
            /* Verify the published directory is still a plain directory,
             * not a junction swapped in during the rename. */
            check = open_locked_dir_wide(w_live, 0, 0);
            if (check == INVALID_HANDLE_VALUE) {
                ok = 0;
                goto rollback_locked;
            }
            CloseHandle(check);
            if (moved_old) {
                (void)delete_tree_utf8(backup);
                moved_old = 0;
            }
        }
        CloseHandle(dir_h);
        CloseHandle(base_h);
        free_snapshot(&ms[0]);
        free_snapshot(&ms[1]);
        fprintf(stderr,
                "%s-native-host: registered for Chrome/Chromium/Edge/Brave/Firefox"
                " (%s); extension bundle at %s\n",
                MW_PRODUCT_SLUG, dir, live);
        return 0;

rollback_locked:
        CloseHandle(dir_h);
        CloseHandle(base_h);
    }

    if (!rollback_registration(key_ptrs, prev, key_existed, had, prev_type,
                               chromium, firefox, ms, staging, live, backup,
                               moved_old, moved_new))
        fprintf(stderr, "%s-native-host: registration rollback incomplete\n",
                MW_PRODUCT_SLUG);
    free_snapshot(&ms[0]);
    free_snapshot(&ms[1]);
    return 1;
}


int mw_native_host_win_purge_user_data(void)
{
    char base[1400];
    wchar_t wbase[1400];

    if (mw_win_paths_user_data(base, sizeof base) != MW_OK ||
        !wide_utf8(base, wbase, sizeof wbase / sizeof wbase[0]))
        return 1;
    return delete_tree_wide(wbase) ? 0 : 1;
}
