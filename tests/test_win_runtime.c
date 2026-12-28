#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mw_test.h"
#include <mw/atomic_file.h>
#include <mw/eventlog.h>
#include <mw/heartbeat.h>
#include <mw/mono.h>
#include <mw/random.h>
#include <mw/win_path.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <aclapi.h>

static int to_wide(const char *path, wchar_t *wide, size_t cap)
{
    return mw_win_utf8_to_wide(path, wide, cap) == MW_OK;
}

static int exists(const char *path)
{
    wchar_t wide[1024];
    DWORD attrs;

    if (!to_wide(path, wide, 1024))
        return 0;
    attrs = GetFileAttributesW(wide);
    return attrs != INVALID_FILE_ATTRIBUTES;
}

static void delete_path(const char *path)
{
    wchar_t wide[1024];

    if (to_wide(path, wide, 1024))
        (void)DeleteFileW(wide);
}

static int write_text(const char *path, const char *text)
{
    wchar_t wide[1024];
    HANDLE h;
    DWORD wrote = 0;
    size_t len = strlen(text);

    if (!to_wide(path, wide, 1024))
        return 0;
    h = CreateFileW(wide, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!WriteFile(h, text, (DWORD)len, &wrote, NULL) || wrote != len) {
        CloseHandle(h);
        return 0;
    }
    CloseHandle(h);
    return 1;
}

static int make_broad_dacl(const char *path)
{
    wchar_t wide[1024];
    HANDLE h;
    BYTE world_buf[SECURITY_MAX_SID_SIZE];
    DWORD world_len = (DWORD)sizeof world_buf;
    EXPLICIT_ACCESS_W ea;
    PACL acl = NULL;
    DWORD rc;

    if (!to_wide(path, wide, 1024))
        return 0;
    h = CreateFileW(wide, READ_CONTROL | WRITE_DAC,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!CreateWellKnownSid(WinWorldSid, NULL, (PSID)world_buf,
                            &world_len)) {
        CloseHandle(h);
        return 0;
    }
    memset(&ea, 0, sizeof ea);
    BuildTrusteeWithSidW(&ea.Trustee, (PSID)world_buf);
    ea.grfAccessPermissions = GENERIC_ALL;
    ea.grfAccessMode = SET_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    rc = SetEntriesInAclW(1, &ea, NULL, &acl);
    if (rc != ERROR_SUCCESS) {
        CloseHandle(h);
        return 0;
    }
    rc = SetSecurityInfo(h, SE_FILE_OBJECT,
                         DACL_SECURITY_INFORMATION |
                             PROTECTED_DACL_SECURITY_INFORMATION,
                         NULL, NULL, acl, NULL);
    LocalFree(acl);
    CloseHandle(h);
    return rc == ERROR_SUCCESS;
}

static int read_text(const char *path, char *buf, size_t cap)
{
    wchar_t wide[1024];
    HANDLE h;
    DWORD got = 0;
    int ok;

    if (!to_wide(path, wide, 1024) || cap == 0)
        return 0;
    h = CreateFileW(wide, GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    ok = ReadFile(h, buf, (DWORD)(cap - 1), &got, NULL) ? 1 : 0;
    CloseHandle(h);
    if (!ok)
        return 0;
    buf[got] = '\0';
    return 1;
}

static int no_temp_files(const char *dir)
{
    char pattern[1200];
    wchar_t wide[1200];
    WIN32_FIND_DATAW data;
    HANDLE h;

    if (snprintf(pattern, sizeof pattern, "%s\\*.tmp.*", dir) >=
        (int)sizeof pattern)
        return 0;
    if (!to_wide(pattern, wide, 1200))
        return 0;
    h = FindFirstFileW(wide, &data);
    if (h == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_FILE_NOT_FOUND;
    FindClose(h);
    return 0;
}

static mw_err fill_outer(int fd, void *ctx)
{
    const char *path = (const char *)ctx;

    if (mw_atomic_write(path, "inner\n", 6) != MW_OK)
        return MW_ERR_IO;
    return mw_write_all_fd(fd, "outer\n", 6);
}

static mw_err fill_fail(int fd, void *ctx)
{
    (void)ctx;
    if (mw_write_all_fd(fd, "partial", 7) != MW_OK)
        return MW_ERR_IO;
    return MW_ERR_IO;
}

static void test_clock_heartbeat(void)
{
    uint64_t a, b;
    int rem = 0;
    int64_t age;

    a = mw_mono_ms();
    MW_CHECK(a > 0);
    Sleep(100);
    b = mw_mono_ms();
    MW_CHECK(b > a);
    MW_CHECK(b - a < 5000);
    MW_CHECK(mw_mono_remaining_ms(a + 500, &rem) == 1);
    MW_CHECK(rem > 0 && rem <= 500);
    MW_CHECK(mw_mono_remaining_ms(a, &rem) == 0);
    MW_CHECK(mw_mono_remaining_ms(a + 100, NULL) == 0);

    MW_CHECK(mw_hb_age_ms() == -1);
    mw_hb_tick();
    age = mw_hb_age_ms();
    MW_CHECK(age >= 0 && age < 1000);
    Sleep(100);
    MW_CHECK(mw_hb_age_ms() >= 20);
    mw_hb_tick();
    MW_CHECK(mw_hb_age_ms() < 1000);
}

static void test_random(void)
{
    unsigned char a[32], b[32];
    size_t i;
    int differ = 0, nonzero = 0;

    MW_CHECK(mw_random_bytes(NULL, 0) == MW_OK);
    MW_CHECK(mw_random_bytes(NULL, 1) == MW_ERR_INVALID);
    MW_CHECK(mw_random_bytes(a, sizeof a) == MW_OK);
    MW_CHECK(mw_random_bytes(b, sizeof b) == MW_OK);
    for (i = 0; i < sizeof a; i++) {
        if (a[i] != b[i])
            differ = 1;
        if (a[i] != 0 || b[i] != 0)
            nonzero = 1;
    }
    MW_CHECK(differ);
    MW_CHECK(nonzero);
}

static void test_win_paths(void)
{
    wchar_t wide[256];
    char utf8[512];
    char md[1024], ud[1024], logs[1024], tmp[1024];
    char joined[1200];
    const char *sample = "C:\\t\xC3\xAB" "st-\xE8\xB7\xAF\xE5\xBE\x84";
    const char invalid[] = { (char)0xC3, (char)0x28, 0 };

    MW_CHECK(mw_win_utf8_to_wide(NULL, wide, 256) == MW_ERR_INVALID);
    MW_CHECK(mw_win_utf8_to_wide(sample, NULL, 256) == MW_ERR_INVALID);
    MW_CHECK(mw_win_utf8_to_wide(sample, wide, 0) == MW_ERR_INVALID);
    MW_CHECK(mw_win_utf8_to_wide(invalid, wide, 256) == MW_ERR_INVALID);
    MW_CHECK(mw_win_utf8_to_wide(sample, wide, 256) == MW_OK);
    MW_CHECK(mw_win_utf8_to_wide(sample, wide, 4) == MW_ERR_RANGE);
    MW_CHECK(mw_win_wide_to_utf8(wide, utf8, sizeof utf8) == MW_OK);
    MW_CHECK_STR(utf8, sample);
    MW_CHECK(mw_win_wide_to_utf8(NULL, utf8, sizeof utf8) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_win_wide_to_utf8(wide, utf8, 2) == MW_ERR_RANGE);
    MW_CHECK(mw_win_wide_to_utf8(L"", utf8, sizeof utf8) == MW_OK);
    MW_CHECK_STR(utf8, "");

    MW_CHECK(mw_win_path_join("C:\\base", "leaf", joined,
                              sizeof joined) == MW_OK);
    MW_CHECK_STR(joined, "C:\\base\\leaf");
    MW_CHECK(mw_win_path_join("C:\\base\\", "leaf", joined,
                              sizeof joined) == MW_OK);
    MW_CHECK_STR(joined, "C:\\base\\leaf");
    MW_CHECK(mw_win_path_join("C:\\base", "..", joined,
                              sizeof joined) == MW_ERR_INVALID);
    MW_CHECK(mw_win_path_join("C:\\base", "a\\b", joined,
                              sizeof joined) == MW_ERR_INVALID);
    MW_CHECK(mw_win_path_join("C:\\base", "\\abs", joined,
                              sizeof joined) == MW_ERR_INVALID);
    MW_CHECK(mw_win_path_join("C:\\base", "C:x", joined,
                              sizeof joined) == MW_ERR_INVALID);
    MW_CHECK(mw_win_path_join("C:\\base", "foo:bar", joined,
                              sizeof joined) == MW_ERR_INVALID);
    MW_CHECK(mw_win_path_join("C:\\base", ".. ", joined,
                              sizeof joined) == MW_ERR_INVALID);
    MW_CHECK(mw_win_path_join("C:\\base", ".temp", joined,
                              sizeof joined) == MW_OK);
    MW_CHECK_STR(joined, "C:\\base\\.temp");
    MW_CHECK(mw_win_path_join("C:\\base", "CON", joined,
                              sizeof joined) == MW_ERR_INVALID);
    MW_CHECK(mw_win_path_join("C:\\base", "com1.txt", joined,
                              sizeof joined) == MW_ERR_INVALID);
    MW_CHECK(mw_win_path_join("C:\\base", "COM1 .txt", joined,
                              sizeof joined) == MW_ERR_INVALID);
    MW_CHECK(mw_win_path_join("C:\\base", "CONIN$", joined,
                              sizeof joined) == MW_ERR_INVALID);
    MW_CHECK(mw_win_path_join("C:\\base", "COM\xC2\xB9", joined,
                              sizeof joined) == MW_ERR_INVALID);
    MW_CHECK(mw_win_path_join("C:\\base", "leaf", joined, 5) ==
             MW_ERR_RANGE);

    MW_CHECK(mw_win_paths_machine_data(md, sizeof md) == MW_OK);
    MW_CHECK(mw_win_paths_user_data(ud, sizeof ud) == MW_OK);
    MW_CHECK(mw_win_paths_logs(logs, sizeof logs) == MW_OK);
    MW_CHECK(mw_win_paths_temp(tmp, sizeof tmp) == MW_OK);
    MW_CHECK(strstr(md, "steadipie") != NULL);
    MW_CHECK(strstr(ud, "steadipie") != NULL);
    MW_CHECK(strncmp(logs, md, strlen(md)) == 0);
    MW_CHECK(strstr(logs, "logs") != NULL);
    MW_CHECK(tmp[0] != '\0' && md[0] != '\0' && ud[0] != '\0');
    MW_CHECK(mw_win_paths_machine_data(NULL, 10) == MW_ERR_INVALID);
    MW_CHECK(mw_win_paths_logs(logs, 3) == MW_ERR_RANGE);
}

static int path_handle_is_reparse(const wchar_t *wpath)
{
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    int reparse = 0;

    h = CreateFileW(wpath, FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (GetFileInformationByHandle(h, &info))
        reparse = (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    CloseHandle(h);
    return reparse;
}

int main(void)
{
    char tmp[1024], leaf[128], root[1200];
    uint64_t nonce = 0;
    char path[1200], unicode[1200], symlink_dir[1200], real_dir[1200];
    char broad_dir[1200], logpath[1200], partial[1200];
    char buf[2048], tailbuf[256], page[256];
    mw_eventlog *log = NULL;
    size_t used = 0;
    uint64_t next = 0;
    wchar_t wroot[1024], wlink[1200], wtarget[1200];

    test_clock_heartbeat();
    test_random();
    test_win_paths();

    MW_CHECK(mw_win_paths_temp(tmp, sizeof tmp) == MW_OK);
    MW_CHECK(mw_random_bytes(&nonce, sizeof nonce) == MW_OK);
    if (snprintf(leaf, sizeof leaf, "steadipie-wp2-%lu-%016llx",
                 (unsigned long)GetCurrentProcessId(),
                 (unsigned long long)nonce) >= (int)sizeof leaf)
        return 1;
    MW_CHECK(mw_win_path_join(tmp, leaf, root, sizeof root) == MW_OK);
    MW_CHECK(mw_win_path_mkdir_private(root) == MW_OK);
    MW_CHECK(mw_win_path_mkdir_private(root) == MW_OK);
    MW_CHECK(mw_win_path_check_not_reparse(root) == MW_OK);
    MW_CHECK(to_wide(root, wroot, 1024));

    if (snprintf(path, sizeof path, "%s\\atomic.txt", root) >=
            (int)sizeof path ||
        snprintf(unicode, sizeof unicode,
                 "%s\\t\xC3\xAB" "st-\xE8\xB7\xAF\xE5\xBE\x84" ".txt",
                 root) >= (int)sizeof unicode ||
        snprintf(symlink_dir, sizeof symlink_dir, "%s\\linkdir", root) >=
            (int)sizeof symlink_dir ||
        snprintf(real_dir, sizeof real_dir, "%s\\realdir", root) >=
            (int)sizeof real_dir ||
        snprintf(broad_dir, sizeof broad_dir, "%s\\broaddir", root) >=
            (int)sizeof broad_dir ||
        snprintf(logpath, sizeof logpath, "%s\\events.log", root) >=
            (int)sizeof logpath ||
        snprintf(partial, sizeof partial, "%s\\partial.log", root) >=
            (int)sizeof partial)
        return 1;

    delete_path(path);
    MW_CHECK(!exists(path));
    MW_CHECK(mw_win_path_check_not_reparse(path) == MW_ERR_NOTFOUND);
    MW_CHECK(mw_atomic_write(path, "hello", 5) == MW_OK);
    MW_CHECK(read_text(path, buf, sizeof buf) && strcmp(buf, "hello") == 0);
    MW_CHECK(no_temp_files(root));
    MW_CHECK(mw_atomic_write(path, "new", 3) == MW_OK);
    MW_CHECK(read_text(path, buf, sizeof buf) && strcmp(buf, "new") == 0);

    MW_CHECK(mw_atomic_save(path, fill_outer, path) == MW_OK);
    MW_CHECK(read_text(path, buf, sizeof buf) &&
             strcmp(buf, "outer\n") == 0);
    MW_CHECK(no_temp_files(root));

    MW_CHECK(mw_atomic_save(path, fill_fail, NULL) == MW_ERR_IO);
    MW_CHECK(read_text(path, buf, sizeof buf) && strcmp(buf, "outer\n") == 0);
    MW_CHECK(no_temp_files(root));

    MW_CHECK(mw_atomic_write(unicode, "unicode", 7) == MW_OK);
    MW_CHECK(read_text(unicode, buf, sizeof buf) &&
             strcmp(buf, "unicode") == 0);
    MW_CHECK(mw_atomic_write(NULL, "x", 1) == MW_ERR_INVALID);
    MW_CHECK(mw_atomic_write(path, NULL, 1) == MW_ERR_INVALID);
    MW_CHECK(mw_atomic_write(path, "x", 0) == MW_OK);
    MW_CHECK(read_text(path, buf, sizeof buf) && strcmp(buf, "") == 0);
    MW_CHECK(mw_atomic_write("Q:\\no-such-dir-wp2\\x", "x", 1) == MW_ERR_IO);

    /* A directory whose DACL grants Everyone write is refused as a parent;
     * mkdir_private tightens it back to the private DACL. */
    MW_CHECK(mw_win_path_mkdir_private(broad_dir) == MW_OK);
    {
        char bad_path[1400];

        if (snprintf(bad_path, sizeof bad_path, "%s\\bad.txt", broad_dir) <
            (int)sizeof bad_path) {
            MW_CHECK(make_broad_dacl(broad_dir));
            MW_CHECK(mw_atomic_write(bad_path, "x", 1) == MW_ERR_IO);
            MW_CHECK(mw_win_path_mkdir_private(broad_dir) == MW_OK);
            MW_CHECK(mw_atomic_write(bad_path, "x", 1) == MW_OK);
            delete_path(bad_path);
        }
    }

    /* Reject a reparse-point parent if this environment can create one. */
    if (mw_win_path_mkdir_private(real_dir) == MW_OK &&
        to_wide(real_dir, wtarget, 1200) &&
        to_wide(symlink_dir, wlink, 1200) &&
        CreateSymbolicLinkW(wlink, wtarget,
                            SYMBOLIC_LINK_FLAG_DIRECTORY |
                                SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
        char child[1400];

        /* Wine 10 creates a symlink without exposing the reparse attribute
         * through GetFileInformationByHandle, so only assert where visible. */
        if (path_handle_is_reparse(wlink)) {
            MW_CHECK(mw_win_path_check_not_reparse(symlink_dir) == MW_ERR_PERM);
            MW_CHECK(mw_win_path_mkdir_private(symlink_dir) != MW_OK);
            if (snprintf(child, sizeof child, "%s\\x.txt", symlink_dir) <
                (int)sizeof child)
                MW_CHECK(mw_atomic_write(child, "x", 1) == MW_ERR_IO);
        }
    }

    /* Event log: create, append, validation, reopen, tail/read. */
    delete_path(logpath);
    MW_CHECK(mw_eventlog_open(NULL, &log) == MW_ERR_INVALID);
    MW_CHECK(mw_eventlog_open(logpath, NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_eventlog_open("Q:\\no-such-dir-wp2\\events.log", &log) ==
             MW_ERR_IO);
    MW_CHECK(mw_eventlog_write(NULL, MW_LOG_INFO, "x") == MW_ERR_INVALID);
    MW_CHECK(mw_eventlog_open(logpath, &log) == MW_OK);
    MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "hello %s", "world") == MW_OK);
    MW_CHECK(mw_eventlog_write(log, MW_LOG_ERROR, "bad %d", 7) == MW_OK);
    MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "a\nb") == MW_ERR_INVALID);
    MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "a\rb") == MW_ERR_INVALID);
    MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "a%cb", 0) ==
             MW_ERR_INVALID);
    {
        char big[700];

        memset(big, 'x', sizeof big - 1);
        big[sizeof big - 1] = '\0';
        MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "%s", big) ==
                 MW_ERR_RANGE);
    }
    MW_CHECK(mw_eventlog_write(log, MW_LOG_WARN, "third") == MW_OK);
    mw_eventlog_close(log);
    log = NULL;
    MW_CHECK(read_text(logpath, buf, sizeof buf));
    MW_CHECK(strstr(buf, " INFO  hello world\n") != NULL);
    MW_CHECK(strstr(buf, " ERROR bad 7") != NULL);
    MW_CHECK(strstr(buf, " WARN  third") != NULL);
    MW_CHECK(strstr(buf, "a\nb") == NULL);
    MW_CHECK(strlen(buf) >= 21 && buf[4] == '-' && buf[7] == '-' &&
             buf[10] == 'T' && buf[13] == ':' && buf[16] == ':' &&
             buf[19] == 'Z' && buf[20] == ' ');

    MW_CHECK(mw_eventlog_open(logpath, &log) == MW_OK);
    MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "after reopen") == MW_OK);
    MW_CHECK(mw_eventlog_tail(NULL, tailbuf, sizeof tailbuf, &used) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_eventlog_tail(log, NULL, sizeof tailbuf, &used) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_eventlog_tail(log, tailbuf, 0, &used) == MW_ERR_RANGE);
    MW_CHECK(mw_eventlog_tail(log, tailbuf, sizeof tailbuf, &used) == MW_OK);
    MW_CHECK(used > 0 && tailbuf[used - 1] == '\n');
    MW_CHECK(strstr(tailbuf, "after reopen") != NULL);
    MW_CHECK(strstr(tailbuf, "third") != NULL);
    MW_CHECK(mw_eventlog_read(log, 0, page, 64, &used, &next) == MW_OK);
    MW_CHECK(used > 0 && used < 64 && page[used - 1] == '\n');
    MW_CHECK(next > 0);
    MW_CHECK(mw_eventlog_read(log, 999999, page, sizeof page, &used, &next) ==
             MW_OK);
    MW_CHECK(used == 0 && next == 999999);
    MW_CHECK(mw_eventlog_read(NULL, 0, page, sizeof page, &used, &next) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_eventlog_read(log, 0, page, 0, &used, &next) ==
             MW_ERR_INVALID);
    mw_eventlog_close(log);
    log = NULL;
    mw_eventlog_close(NULL);

    MW_CHECK(write_text(partial, "line1\nline2\npartial"));
    MW_CHECK(mw_eventlog_open(partial, &log) == MW_OK);
    MW_CHECK(mw_eventlog_tail(log, tailbuf, sizeof tailbuf, &used) == MW_OK);
    MW_CHECK_STR(tailbuf, "line1\nline2\n");
    mw_eventlog_close(log);
    log = NULL;
    MW_CHECK(write_text(partial, "aaa\nbbb"));
    MW_CHECK(mw_eventlog_open(partial, &log) == MW_OK);
    MW_CHECK(mw_eventlog_tail(log, tailbuf, 5, &used) == MW_OK);
    MW_CHECK_STR(tailbuf, "aaa\n");
    mw_eventlog_close(log);
    log = NULL;
    MW_CHECK(write_text(partial, "aaa\nbbb\n"));
    MW_CHECK(mw_eventlog_open(partial, &log) == MW_OK);
    MW_CHECK(mw_eventlog_tail(log, tailbuf, 5, &used) == MW_OK);
    MW_CHECK_STR(tailbuf, "bbb\n");
    MW_CHECK(mw_eventlog_tail(log, tailbuf, 4, &used) == MW_OK);
    MW_CHECK(used == 0 && tailbuf[0] == '\0');
    mw_eventlog_close(log);
    log = NULL;

    delete_path(logpath);
    delete_path(partial);
    delete_path(unicode);
    delete_path(path);
    if (to_wide(symlink_dir, wlink, 1200))
        (void)RemoveDirectoryW(wlink);
    if (to_wide(real_dir, wtarget, 1200))
        (void)RemoveDirectoryW(wtarget);
    if (to_wide(broad_dir, wlink, 1200))
        (void)RemoveDirectoryW(wlink);
    (void)RemoveDirectoryW(wroot);
    return mw_test_failures ? 1 : 0;
}
