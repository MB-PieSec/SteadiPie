#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mw_test.h"
#include <mw/atomic_file.h>
#include <mw/win_path.h>
#include <mw/win_proc.h>
#include <mw/win_service.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct stop_ctx {
    char order[8];
    size_t len;
    int fail_dns;
    int fail_tz;
    int fail_wfp;
};

static mw_err stop_dns(void *ctx)
{
    struct stop_ctx *s = ctx;

    if (s->len < sizeof s->order - 1)
        s->order[s->len++] = 'd';
    return s->fail_dns ? MW_ERR_IO : MW_OK;
}

static mw_err stop_tz(void *ctx)
{
    struct stop_ctx *s = ctx;

    if (s->len < sizeof s->order - 1)
        s->order[s->len++] = 't';
    return s->fail_tz ? MW_ERR_IO : MW_OK;
}

static mw_err stop_wfp(void *ctx)
{
    struct stop_ctx *s = ctx;

    if (s->len < sizeof s->order - 1)
        s->order[s->len++] = 'f';
    return s->fail_wfp ? MW_ERR_IO : MW_OK;
}

static void test_admin_command_policy(void)
{
    MW_CHECK(mw_win_service_cmd_requires_admin("service-stop") == 1);
    MW_CHECK(mw_win_service_cmd_requires_admin("tz-set") == 1);
    MW_CHECK(mw_win_service_cmd_requires_admin("tz-restore") == 1);
    MW_CHECK(mw_win_service_cmd_requires_admin("tz-settings") == 1);
    MW_CHECK(mw_win_service_cmd_requires_admin("status") == 0);
    MW_CHECK(mw_win_service_cmd_requires_admin("tz-status") == 0);
    MW_CHECK(mw_win_service_cmd_requires_admin(NULL) == 0);
}

static void test_service_running_query(void)
{
    int running = -1;
    mw_err rc;

    MW_CHECK(mw_win_service_query_running(NULL) == MW_ERR_INVALID);
    rc = mw_win_service_query_running(&running);
    MW_CHECK(rc == MW_OK);
    if (rc == MW_OK)
        MW_CHECK(running == 0 || running == 1);
}

static void test_clean_stop(void)
{
    struct stop_ctx ctx;
    mw_svc_stop_ops ops = { stop_dns, stop_tz, stop_wfp };
    unsigned mask = 99;

    memset(&ctx, 0, sizeof ctx);
    MW_CHECK(mw_win_service_clean_stop(NULL, &ctx, &mask) == MW_ERR_INVALID);
    MW_CHECK(mw_win_service_clean_stop(&ops, &ctx, &mask) == MW_OK);
    MW_CHECK(mask == 0);
    MW_CHECK(strcmp(ctx.order, "dtf") == 0);

    memset(&ctx, 0, sizeof ctx);
    ctx.fail_dns = 1;
    ctx.fail_tz = 1;
    ctx.fail_wfp = 1;
    MW_CHECK(mw_win_service_clean_stop(&ops, &ctx, &mask) == MW_ERR_IO);
    MW_CHECK(mask == (MW_SVC_STOP_WFP_FAILED | MW_SVC_STOP_DNS_FAILED |
                      MW_SVC_STOP_TZ_FAILED));
    MW_CHECK(strcmp(ctx.order, "dtf") == 0);

    memset(&ctx, 0, sizeof ctx);
    {
        mw_svc_stop_ops partial = { NULL, stop_tz, NULL };

        MW_CHECK(mw_win_service_clean_stop(&partial, &ctx, &mask) == MW_OK);
        MW_CHECK(mask == 0);
        MW_CHECK(strcmp(ctx.order, "t") == 0);
    }
    memset(&ctx, 0, sizeof ctx);
    ctx.fail_wfp = 1;
    MW_CHECK(mw_win_service_clean_stop(&ops, &ctx, NULL) == MW_ERR_IO);
}

static void remove_dir_utf8(const char *path)
{
    wchar_t wide[1024];

    if (mw_win_utf8_to_wide(path, wide, 1024) == MW_OK)
        (void)RemoveDirectoryW(wide);
}

static void delete_file_utf8(const char *path)
{
    wchar_t wide[1024];

    if (mw_win_utf8_to_wide(path, wide, 1024) == MW_OK)
        (void)DeleteFileW(wide);
}

static int exists_utf8(const char *path)
{
    wchar_t wide[1024];

    if (mw_win_utf8_to_wide(path, wide, 1024) != MW_OK)
        return 0;
    return GetFileAttributesW(wide) != INVALID_FILE_ATTRIBUTES;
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

static void test_paths(void)
{
    char temp[900];
    char leaf[64];
    char base[1024];
    char data[1100];
    char logs[1100];
    char logfile[1200];
    char extra[1200];
    char target[1100];
    char target_log[1200];
    DWORD n;

    n = GetTempPathA(sizeof temp, temp);
    MW_CHECK(n > 0 && n < sizeof temp);
    if (n == 0 || n >= sizeof temp)
        return;
    (void)snprintf(leaf, sizeof leaf, "mw-svc-test-%lu",
                   (unsigned long)GetCurrentProcessId());
    MW_CHECK(mw_win_path_join(temp, leaf, base, sizeof base) == MW_OK);
    MW_CHECK(mw_win_path_mkdir_private(base) == MW_OK);
    MW_CHECK(mw_win_path_join(base, "data", data, sizeof data) == MW_OK);
    MW_CHECK(mw_win_path_join(base, "logs", logs, sizeof logs) == MW_OK);
    MW_CHECK(mw_win_service_prepare_paths_at(data, logs) == MW_OK);
    MW_CHECK(exists_utf8(data) && exists_utf8(logs));
    MW_CHECK(mw_win_path_join(logs, "events.log", logfile,
                              sizeof logfile) == MW_OK);
    MW_CHECK(mw_atomic_write(logfile, "log\n", 4) == MW_OK);
    MW_CHECK(mw_win_service_cleanup_paths_at(data, logs) == MW_OK);
    MW_CHECK(!exists_utf8(logfile));
    MW_CHECK(!exists_utf8(logs));
    MW_CHECK(!exists_utf8(data));

    /* Extra files stay; directories remain until empty. */
    MW_CHECK(mw_win_service_prepare_paths_at(data, logs) == MW_OK);
    MW_CHECK(mw_atomic_write(logfile, "log\n", 4) == MW_OK);
    MW_CHECK(mw_win_path_join(logs, "keep.txt", extra,
                              sizeof extra) == MW_OK);
    MW_CHECK(mw_atomic_write(extra, "x", 1) == MW_OK);
    MW_CHECK(mw_win_service_cleanup_paths_at(data, logs) == MW_OK);
    MW_CHECK(!exists_utf8(logfile));
    MW_CHECK(exists_utf8(extra));
    MW_CHECK(exists_utf8(logs));
    delete_file_utf8(extra);
    MW_CHECK(!exists_utf8(extra));
    MW_CHECK(mw_win_service_cleanup_paths_at(data, logs) == MW_OK);
    MW_CHECK(!exists_utf8(logs));
    MW_CHECK(!exists_utf8(data));

    /* A pre-created directory reparse point must be refused, not followed. */
    MW_CHECK(mw_win_path_join(base, "target", target, sizeof target) ==
             MW_OK);
    MW_CHECK(mw_win_path_mkdir_private(target) == MW_OK);
    MW_CHECK(mw_win_path_join(target, "events.log", target_log,
                              sizeof target_log) == MW_OK);
    MW_CHECK(mw_atomic_write(target_log, "keep", 4) == MW_OK);
    {
        wchar_t wtarget[1024];
        wchar_t wdata[1024];
        int linked = 0;

        if (mw_win_utf8_to_wide(target, wtarget, 1024) == MW_OK &&
            mw_win_utf8_to_wide(data, wdata, 1024) == MW_OK &&
            CreateSymbolicLinkW(wdata, wtarget,
                                SYMBOLIC_LINK_FLAG_DIRECTORY))
            linked = 1;
        if (linked) {
            /* Wine 10 creates a symlink without exposing the reparse
             * attribute through GetFileInformationByHandle. */
            if (path_handle_is_reparse(wdata)) {
                MW_CHECK(mw_win_service_cleanup_paths_at(data, logs) ==
                         MW_ERR_IO);
                MW_CHECK(exists_utf8(target_log));
            } else {
                printf("win_service: SKIP reparse cleanup rejection "
                       "(reparse attribute not visible)\n");
            }
            remove_dir_utf8(data);
            delete_file_utf8(target_log);
            remove_dir_utf8(target);
        } else {
            printf("win_service: SKIP reparse cleanup rejection "
                   "(symlink unavailable)\n");
            delete_file_utf8(target_log);
            remove_dir_utf8(target);
        }
    }
    if (exists_utf8(data))
        remove_dir_utf8(data);
    if (exists_utf8(logs))
        remove_dir_utf8(logs);
    MW_CHECK(mw_win_service_cleanup_paths_at(data, logs) == MW_OK);
    remove_dir_utf8(base);
}

static int self_path(char *out, size_t cap)
{
    wchar_t wide[4096];
    DWORD n;

    n = GetModuleFileNameW(NULL, wide,
                           (DWORD)(sizeof wide / sizeof wide[0]));
    if (n == 0 || n >= sizeof wide / sizeof wide[0])
        return 0;
    return mw_win_wide_to_utf8(wide, out, cap) == MW_OK;
}

static void test_proc_run(void)
{
    char self[900];
    const char *args[6];
    int code = 123;
    ULONGLONG start, elapsed;

    MW_CHECK(mw_win_proc_run(NULL, 1, 1000, &code) == MW_ERR_INVALID);
    MW_CHECK(mw_win_proc_run(args, 0, 1000, &code) == MW_ERR_INVALID);
    if (!self_path(self, sizeof self)) {
        printf("win_service: SKIP proc run (executable path too long)\n");
        return;
    }
    args[0] = self;
    args[1] = "--child-ok";
    code = 123;
    MW_CHECK(mw_win_proc_run(args, 2, 5000, &code) == MW_OK);
    MW_CHECK(code == 0);

    args[1] = "--child-fail";
    code = 123;
    MW_CHECK(mw_win_proc_run(args, 2, 5000, &code) == MW_OK);
    MW_CHECK(code == 7);

    args[1] = "--child-echo";
    args[2] = "hello world";
    args[3] = "trail\\";
    args[4] = "a\"b";
    args[5] = "";
    code = 123;
    MW_CHECK(mw_win_proc_run(args, 6, 5000, &code) == MW_OK);
    MW_CHECK(code == 0);

    args[0] = "Z:\\no-such-win-proc.exe";
    args[1] = "--child-ok";
    code = 123;
    MW_CHECK(mw_win_proc_run(args, 2, 5000, &code) == MW_ERR_IO);

    args[0] = self;
    args[1] = "--child-hang";
    code = 123;
    start = GetTickCount64();
    MW_CHECK(mw_win_proc_run(args, 2, 300, &code) == MW_ERR_TIMEOUT);
    elapsed = GetTickCount64() - start;
    MW_CHECK(elapsed >= 200 && elapsed < 5000);
    MW_CHECK(code == -1);

    /* A timed-out job must also kill grandchildren before a delayed marker
     * can be created. */
    {
        char marker[900];
        char temp[800];
        DWORD n = GetTempPathA(sizeof temp, temp);

        if (n > 0 && n < sizeof temp) {
            (void)snprintf(marker, sizeof marker,
                           "%smw-svc-grandchild-%lu.marker", temp,
                           (unsigned long)GetCurrentProcessId());
            delete_file_utf8(marker);
            args[0] = self;
            args[1] = "--child-spawn-hang";
            args[2] = marker;
            code = 123;
            MW_CHECK(mw_win_proc_run(args, 3, 300, &code) ==
                     MW_ERR_TIMEOUT);
            Sleep(1200);
            MW_CHECK(!exists_utf8(marker));
            delete_file_utf8(marker);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        if (strcmp(argv[1], "--child-ok") == 0 && argc == 2)
            return 0;
        if (strcmp(argv[1], "--child-fail") == 0 && argc == 2)
            return 7;
        if (strcmp(argv[1], "--child-hang") == 0 && argc == 2) {
            for (;;)
                Sleep(1000);
        }
        if (strcmp(argv[1], "--write-later") == 0 && argc == 3) {
            HANDLE h;

            Sleep(700);
            h = CreateFileA(argv[2], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE)
                CloseHandle(h);
            return 0;
        }
        if (strcmp(argv[1], "--child-spawn-hang") == 0 && argc == 3) {
            char self[700];
            char cmd[1600];
            STARTUPINFOA si;
            PROCESS_INFORMATION pi;

            if (GetModuleFileNameA(NULL, self, sizeof self) > 0 &&
                snprintf(cmd, sizeof cmd, "\"%s\" --write-later \"%s\"",
                         self, argv[2]) < (int)sizeof cmd) {
                memset(&si, 0, sizeof si);
                memset(&pi, 0, sizeof pi);
                si.cb = sizeof si;
                if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE,
                                   CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
            }
            for (;;)
                Sleep(1000);
        }
        if (strcmp(argv[1], "--child-echo") == 0 && argc == 6 &&
            strcmp(argv[2], "hello world") == 0 &&
            strcmp(argv[3], "trail\\") == 0 &&
            strcmp(argv[4], "a\"b") == 0 && argv[5][0] == '\0')
            return 0;
        return 1;
    }
    test_admin_command_policy();
    test_service_running_query();
    test_clean_stop();
    test_paths();
    test_proc_run();
    return mw_test_failures ? 1 : 0;
}
