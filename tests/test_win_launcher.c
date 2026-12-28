/* Windows per-app/hardened-browser launcher (WP15): pure CLI errors, profile
 * environment/spawn/exit propagation, private browser profile dirs/prefs,
 * argv quoting and browser discovery, using a named-pipe fake daemon and the
 * test executable itself as the child. Runnable under Wine. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mw_test.h"
#include <mw/branding.h>
#include <mw/file_io.h>
#include <mw/ipc.h>
#include <mw/win_path.h>
#include <mw/win_proc.h>
#include <windows.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define TEST_PIPE_PREFIX "\\\\.\\pipe\\steadipie-run-test-"
#define TEST_CONNECTIONS 11

static void set_env_var(const char *name, const char *value)
{
    (void)SetEnvironmentVariableA(name, value && value[0] ? value : NULL);
}

static int mem_contains(const void *body, size_t len, const char *needle)
{
    size_t n = strlen(needle), i;

    if (n == 0 || len < n)
        return 0;
    for (i = 0; i + n <= len; i++)
        if (memcmp((const unsigned char *)body + i, needle, n) == 0)
            return 1;
    return 0;
}

static int read_env_var(const char *name, char *out, size_t cap)
{
    DWORD n = GetEnvironmentVariableA(name, out, (DWORD)cap);

    if (n == 0 || n >= cap) {
        if (cap > 0)
            out[0] = '\0';
        return 0;
    }
    return 1;
}

static void appendf(char *buf, size_t cap, size_t *used, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (*used + 1 >= cap)
        return;
    va_start(ap, fmt);
    n = vsnprintf(buf + *used, cap - *used, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *used)
        *used = cap - 1;
    else
        *used += (size_t)n;
}

/* Child mode: when MW_TEST_CHILD_REPORT is set, record argv/environment and
 * exit with MW_TEST_CHILD_EXIT. This exercises the real launcher child path
 * and also serves as the fake browser executable when copied. */
static int child_report_mode(void)
{
    char path[1200], buf[8192], val[1200], codebuf[32];
    wchar_t wpath[1400];
    size_t used = 0;
    HANDLE h;
    DWORD wrote = 0;
    int i, code = 0;

    if (!read_env_var("MW_TEST_CHILD_REPORT", path, sizeof path))
        return -1;
    appendf(buf, sizeof buf, &used, "ARGC=%d\n", (int)__argc);
    for (i = 0; i < __argc; i++)
        appendf(buf, sizeof buf, &used, "ARG%d=%s\n", i, __argv[i]);
    if (read_env_var("TZ", val, sizeof val))
        appendf(buf, sizeof buf, &used, "TZ=%s\n", val);
    else
        appendf(buf, sizeof buf, &used, "TZ=\n");
    if (read_env_var("LANG", val, sizeof val))
        appendf(buf, sizeof buf, &used, "LANG=%s\n", val);
    else
        appendf(buf, sizeof buf, &used, "LANG=\n");
    if (read_env_var("LC_ALL", val, sizeof val))
        appendf(buf, sizeof buf, &used, "LC_ALL=%s\n", val);
    else
        appendf(buf, sizeof buf, &used, "LC_ALL=\n");
    if (mw_win_utf8_to_wide(path, wpath,
                            sizeof wpath / sizeof wpath[0]) != MW_OK)
        return 99;
    h = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 98;
    if (!WriteFile(h, buf, (DWORD)used, &wrote, NULL) || wrote != used) {
        CloseHandle(h);
        return 97;
    }
    CloseHandle(h);
    if (read_env_var("MW_TEST_CHILD_EXIT", codebuf, sizeof codebuf))
        code = atoi(codebuf);
    return code;
}

static int read_file_plain(const char *path, char *out, size_t cap)
{
    wchar_t wide[1400];
    HANDLE h;
    DWORD got = 0;

    if (!out || cap < 2)
        return 0;
    out[0] = '\0';
    if (mw_win_utf8_to_wide(path, wide,
                            sizeof wide / sizeof wide[0]) != MW_OK)
        return 0;
    h = CreateFileW(wide, GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (!ReadFile(h, out, (DWORD)(cap - 1), &got, NULL)) {
        CloseHandle(h);
        return 0;
    }
    out[got] = '\0';
    CloseHandle(h);
    return 1;
}

static void delete_tree_utf8(const char *path)
{
    wchar_t wdir[1400], pattern[1500];
    WIN32_FIND_DATAW fd;
    HANDLE h;

    if (mw_win_utf8_to_wide(path, wdir,
                            sizeof wdir / sizeof wdir[0]) != MW_OK)
        return;
    if (swprintf(pattern, sizeof pattern / sizeof pattern[0], L"%ls\\*",
                 wdir) < 0)
        return;
    h = FindFirstFileW(pattern, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            wchar_t child[1600];
            char child_utf8[1400];

            if (wcscmp(fd.cFileName, L".") == 0 ||
                wcscmp(fd.cFileName, L"..") == 0)
                continue;
            if (swprintf(child, sizeof child / sizeof child[0], L"%ls\\%ls",
                         wdir, fd.cFileName) < 0)
                continue;
            if (mw_win_wide_to_utf8(child, child_utf8,
                                    sizeof child_utf8) == MW_OK) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                    delete_tree_utf8(child_utf8);
                else
                    (void)DeleteFileW(child);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    (void)RemoveDirectoryW(wdir);
}

struct daemon_job {
    mw_ipc_server *server;
    mw_err rc;
    int seen;
};

static DWORD WINAPI fake_daemon_thread(LPVOID arg)
{
    struct daemon_job *j = arg;
    static const char profiles_reply[] =
        "{\"id\":27,\"ok\":1,\"count\":3,\"profiles\":\""
        "work||DE|custom|Pacific Standard Time|de_DE.UTF-8\\n"
        "geo|||follow-ip||fr_FR.UTF-8\\n"
        "sys|||system||\\n\"}";
    static const char status_reply[] =
        "{\"id\":1,\"ok\":1,\"status\":\"running\","
        "\"timezone\":\"Europe/Berlin\"}";
    int i;

    for (i = 0; i < TEST_CONNECTIONS; i++) {
        mw_ipc_conn *peer = NULL;
        const void *body = NULL;
        size_t len = 0;
        const char *reply;
        int is_profile;

        j->rc = mw_ipc_server_accept_timeout(j->server, 8000, &peer);
        if (j->rc != MW_OK)
            return 1;
        j->rc = mw_ipc_conn_recv(peer, &body, &len);
        if (j->rc != MW_OK) {
            mw_ipc_conn_close(peer);
            return 1;
        }
        is_profile = mem_contains(body, len, "\"profiles\"");
        reply = is_profile ? profiles_reply : status_reply;
        j->seen++;
        j->rc = mw_ipc_conn_send(peer, reply, strlen(reply));
        if (j->rc == MW_OK)
            Sleep(50); /* let the client read before DisconnectNamedPipe */
        mw_ipc_conn_close(peer);
        if (j->rc != MW_OK)
            return 1;
    }
    return 0;
}

static void self_paths(char *self, size_t self_cap, char *launcher,
                       size_t launcher_cap)
{
    wchar_t wide[4096], lwide[4096];
    wchar_t *slash;

    MW_CHECK(GetModuleFileNameW(NULL, wide,
                                (DWORD)(sizeof wide / sizeof wide[0])) > 0);
    MW_CHECK(mw_win_wide_to_utf8(wide, self, self_cap) == MW_OK);
    slash = wcsrchr(wide, L'\\');
    MW_CHECK(slash != NULL);
    if (slash) {
        *slash = L'\0';
        MW_CHECK(swprintf(lwide, sizeof lwide / sizeof lwide[0],
                          L"%ls\\%ls-win-run.exe", wide,
                          L"" MW_PRODUCT_SLUG) > 0);
        MW_CHECK(mw_win_wide_to_utf8(lwide, launcher, launcher_cap) ==
                 MW_OK);
    }
}

static int run_cmd(const char *launcher, const char *const extra[],
                   int nextra, int *code)
{
    const char *args[16];
    int argc = 0, i;

    args[argc++] = launcher;
    for (i = 0; i < nextra; i++)
        args[argc++] = extra[i];
    args[argc] = NULL;
    *code = -1;
    {
        mw_err rc = mw_win_proc_run(args, (size_t)argc, 20000, code);
        if (rc != MW_OK)
            fprintf(stderr, "DBG run_cmd rc=%d code=%d arg0=%s\n",
                    (int)rc, *code, args[0]);
        return rc == MW_OK;
    }
}

int main(int argc, char **argv)
{
    char temp[900], root[1200], pipe_path[900], report[1400], launcher[1400];
    char self[1400], old_path[8192], old_pf[1400], old_pfx86[1400];
    char old_local[1400], fakebin[1300], brow_root[1300], path_env[9600];
    char browser_dir[1400], userjs[1400], content[4096], expected[1500];
    wchar_t wself[1400], wff[1400], wchrome[1400];
    mw_ipc_server *server = NULL;
    struct daemon_job job;
    HANDLE thread = NULL;
    const char *args[16];
    int code = -1, child;

    (void)argc;
    (void)argv;
    child = child_report_mode();
    if (child >= 0)
        return child;
    self_paths(self, sizeof self, launcher, sizeof launcher);
    MW_CHECK(mw_win_paths_temp(temp, sizeof temp) == MW_OK);
    (void)snprintf(root, sizeof root, "%s\\steadipie-run-test-%lu", temp,
                   (unsigned long)GetCurrentProcessId());
    delete_tree_utf8(root);
    MW_CHECK(mw_win_path_mkdir_private(root) == MW_OK);
    (void)snprintf(pipe_path, sizeof pipe_path, "%s%lu", TEST_PIPE_PREFIX,
                   (unsigned long)GetCurrentProcessId());
    MW_CHECK(mw_ipc_server_open(pipe_path, &server) == MW_OK);
    memset(&job, 0, sizeof job);
    job.server = server;
    if (server)
        thread = CreateThread(NULL, 0, fake_daemon_thread, &job, 0, NULL);
    MW_CHECK(thread != NULL);

    /* CLI errors happen before any daemon connection. */
    args[0] = "--help";
    MW_CHECK(run_cmd(launcher, args, 1, &code));
    MW_CHECK(code == 0);
    args[0] = "--netns";
    args[1] = "work";
    args[2] = "--";
    args[3] = self;
    MW_CHECK(run_cmd(launcher, args, 4, &code));
    MW_CHECK(code == 125);
    args[0] = "--browser-root";
    args[1] = root;
    args[2] = "work";
    args[3] = "--";
    args[4] = self;
    MW_CHECK(run_cmd(launcher, args, 5, &code));
    MW_CHECK(code == 2);

    /* Unknown profile: one daemon request, exit 1. */
    args[0] = "--socket";
    args[1] = pipe_path;
    args[2] = "nope";
    args[3] = "--";
    args[4] = self;
    MW_CHECK(run_cmd(launcher, args, 5, &code));
    MW_CHECK(code == 1);

    (void)snprintf(report, sizeof report, "%s\\report.txt", root);
    set_env_var("MW_TEST_CHILD_REPORT", report);
    set_env_var("MW_TEST_CHILD_EXIT", "7");

    /* Custom Windows zone maps to an IANA TZ in the child; quoting and exit
     * status propagate. */
    args[0] = "--socket";
    args[1] = pipe_path;
    args[2] = "work";
    args[3] = "--";
    args[4] = self;
    args[5] = "alpha";
    args[6] = "beta two";
    (void)DeleteFileA(report);
    MW_CHECK(run_cmd(launcher, args, 7, &code));
    MW_CHECK(code == 7);
    MW_CHECK(read_file_plain(report, content, sizeof content));
    MW_CHECK(strstr(content, "ARG1=alpha\n") != NULL);
    MW_CHECK(strstr(content, "ARG2=beta two\n") != NULL);
    MW_CHECK(strstr(content, "TZ=America/Los_Angeles\n") != NULL);
    MW_CHECK(strstr(content, "LANG=de_DE.UTF-8\n") != NULL);
    MW_CHECK(strstr(content, "LC_ALL=de_DE.UTF-8\n") != NULL);

    /* follow-ip uses the daemon's geo timezone. */
    set_env_var("MW_TEST_CHILD_EXIT", "0");
    args[2] = "geo";
    (void)DeleteFileA(report);
    MW_CHECK(run_cmd(launcher, args, 5, &code));
    MW_CHECK(code == 0);
    MW_CHECK(read_file_plain(report, content, sizeof content));
    MW_CHECK(strstr(content, "TZ=Europe/Berlin\n") != NULL);
    MW_CHECK(strstr(content, "LANG=fr_FR.UTF-8\n") != NULL);

    /* system unsets TZ but leaves LANG/LC_ALL inherited when locale is empty. */
    set_env_var("TZ", "Parent/Zone");
    set_env_var("LANG", "parent_LANG");
    set_env_var("LC_ALL", "parent_LC");
    args[2] = "sys";
    (void)DeleteFileA(report);
    MW_CHECK(run_cmd(launcher, args, 5, &code));
    set_env_var("TZ", "");
    set_env_var("LANG", "");
    set_env_var("LC_ALL", "");
    MW_CHECK(code == 0);
    MW_CHECK(read_file_plain(report, content, sizeof content));
    MW_CHECK(strstr(content, "TZ=\n") != NULL);
    MW_CHECK(strstr(content, "LANG=parent_LANG\n") != NULL);
    MW_CHECK(strstr(content, "LC_ALL=parent_LC\n") != NULL);

    /* Fake browser executables in a temp bin dir. */
    (void)snprintf(fakebin, sizeof fakebin, "%s\\fakebin", root);
    MW_CHECK(mw_win_path_mkdir_private(fakebin) == MW_OK);
    MW_CHECK(mw_win_utf8_to_wide(self, wself,
                                 sizeof wself / sizeof wself[0]) == MW_OK);
    {
        char fpath[1400], cpath[1400];

        MW_CHECK(mw_win_path_join(fakebin, "firefox.exe", fpath,
                                  sizeof fpath) == MW_OK);
        MW_CHECK(mw_win_path_join(fakebin, "chrome.exe", cpath,
                                  sizeof cpath) == MW_OK);
        MW_CHECK(mw_win_utf8_to_wide(fpath, wff,
                                     sizeof wff / sizeof wff[0]) == MW_OK);
        MW_CHECK(mw_win_utf8_to_wide(cpath, wchrome,
                                     sizeof wchrome / sizeof wchrome[0]) ==
                 MW_OK);
        MW_CHECK(CopyFileW(wself, wff, FALSE));
        MW_CHECK(CopyFileW(wself, wchrome, FALSE));
    }
    MW_CHECK(read_env_var("PATH", old_path, sizeof old_path));
    MW_CHECK(read_env_var("ProgramFiles", old_pf, sizeof old_pf));
    MW_CHECK(read_env_var("ProgramFiles(x86)", old_pfx86, sizeof old_pfx86));
    MW_CHECK(read_env_var("LOCALAPPDATA", old_local, sizeof old_local));
    (void)snprintf(path_env, sizeof path_env, "%s;%s", fakebin, old_path);
    set_env_var("PATH", path_env);
    set_env_var("ProgramFiles", fakebin);
    set_env_var("ProgramFiles(x86)", fakebin);
    set_env_var("LOCALAPPDATA", fakebin);
    (void)snprintf(brow_root, sizeof brow_root, "%s\\browsers", root);

    /* Firefox hardened launch: dedicated private profile, user.js prefs,
     * -profile argument, extra args and TZ/LANG environment. */
    args[0] = "--socket";
    args[1] = pipe_path;
    args[2] = "--browser-root";
    args[3] = brow_root;
    args[4] = "--browser";
    args[5] = "firefox";
    args[6] = "work";
    args[7] = "--";
    args[8] = "--headless";
    args[9] = "https://example.com/a b";
    (void)DeleteFileA(report);
    {
        char trace_path[1500];
        (void)snprintf(trace_path, sizeof trace_path, "%s.trace", report);
        (void)DeleteFileA(trace_path);
        set_env_var("MW_TEST_LAUNCHER_TRACE", trace_path);
    }
    {
        wchar_t found[4096];
        DWORD n = SearchPathW(NULL, L"firefox.exe", NULL,
                              (DWORD)(sizeof found / sizeof found[0]),
                              found, NULL);
        char e_pf[512] = "", e_pfx[512] = "", e_lad[512] = "";
        (void)GetEnvironmentVariableA("ProgramFiles", e_pf, sizeof e_pf);
        (void)GetEnvironmentVariableA("ProgramFiles(x86)", e_pfx, sizeof e_pfx);
        (void)GetEnvironmentVariableA("LOCALAPPDATA", e_lad, sizeof e_lad);
        fprintf(stderr, "DBG fakebin=%s wff=%ls pathlen=%zu SearchPathW=%lu "
                "err=%lu found=%ls PF=[%s] PF86=[%s] LAD=[%s]\n", fakebin, wff,
                strlen(old_path), (unsigned long)n,
                (unsigned long)GetLastError(),
                n > 0 && n < sizeof found / sizeof found[0] ? found : L"(none)",
                e_pf, e_pfx, e_lad);
    }
    MW_CHECK(run_cmd(launcher, args, 10, &code));
    fprintf(stderr, "DBG firefox code=%d\n", code);
    {
        char trace_path[1500], tbuf[2048];
        FILE *tf;
        size_t got;
        (void)snprintf(trace_path, sizeof trace_path, "%s.trace", report);
        tf = fopen(trace_path, "rb");
        if (tf) {
            got = fread(tbuf, 1, sizeof tbuf - 1, tf);
            tbuf[got] = '\0';
            fclose(tf);
            fprintf(stderr, "DBG trace:\n%s\n", tbuf);
        } else {
            fprintf(stderr, "DBG no trace file\n");
        }
    }
    MW_CHECK(code == 0);
    MW_CHECK(read_file_plain(report, content, sizeof content));
    MW_CHECK(strstr(content, "ARG1=-profile\n") != NULL);
    MW_CHECK(mw_win_path_join(brow_root, "work", browser_dir,
                              sizeof browser_dir) == MW_OK);
    MW_CHECK(mw_win_path_join(browser_dir, "firefox", browser_dir,
                              sizeof browser_dir) == MW_OK);
    (void)snprintf(expected, sizeof expected, "ARG2=%s\n", browser_dir);
    MW_CHECK(strstr(content, expected) != NULL);
    MW_CHECK(strstr(content, "ARG3=--headless\n") != NULL);
    MW_CHECK(strstr(content, "ARG4=https://example.com/a b\n") != NULL);
    MW_CHECK(strstr(content, "TZ=America/Los_Angeles\n") != NULL);
    MW_CHECK(strstr(content, "LANG=de_DE.UTF-8\n") != NULL);
    MW_CHECK(mw_win_path_join(browser_dir, "user.js", userjs,
                              sizeof userjs) == MW_OK);
    {
        unsigned char *js = NULL;
        size_t js_len = 0;

        MW_CHECK(mw_file_read_all(userjs, &js, &js_len, 4096) == MW_OK);
        if (js) {
            MW_CHECK(strstr((const char *)js, "\"de-DE,de\"") != NULL);
            MW_CHECK(strstr((const char *)js, "ice.no_host") != NULL);
            free(js);
        }
    }

    /* Chromium hardened launch: user-data-dir/lang args. */
    args[4] = "--browser";
    args[5] = "chromium";
    args[6] = "work";
    args[7] = "--";
    args[8] = "--headless";
    args[9] = "https://example.com/";
    (void)DeleteFileA(report);
    {
        wchar_t found[4096];
        DWORD n = SearchPathW(NULL, L"firefox.exe", NULL,
                              (DWORD)(sizeof found / sizeof found[0]),
                              found, NULL);
        fprintf(stderr, "DBG fakebin=%s wff=%ls pathlen=%zu SearchPathW=%lu "
                "err=%lu found=%ls\n", fakebin, wff, strlen(old_path),
                (unsigned long)n, (unsigned long)GetLastError(),
                n > 0 && n < sizeof found / sizeof found[0] ? found : L"(none)");
    }
    MW_CHECK(run_cmd(launcher, args, 10, &code));
    fprintf(stderr, "DBG firefox code=%d\n", code);
    MW_CHECK(code == 0);
    MW_CHECK(read_file_plain(report, content, sizeof content));
    MW_CHECK(mw_win_path_join(brow_root, "work", browser_dir,
                              sizeof browser_dir) == MW_OK);
    MW_CHECK(mw_win_path_join(browser_dir, "chromium", browser_dir,
                              sizeof browser_dir) == MW_OK);
    (void)snprintf(expected, sizeof expected, "ARG1=--user-data-dir=%s\n",
                   browser_dir);
    MW_CHECK(strstr(content, expected) != NULL);
    MW_CHECK(strstr(content, "ARG2=--lang=de-DE\n") != NULL);
    MW_CHECK(strstr(content, "ARG3=--headless\n") != NULL);
    MW_CHECK(strstr(content, "ARG4=https://example.com/\n") != NULL);

    set_env_var("PATH", old_path);
    set_env_var("ProgramFiles", old_pf);
    set_env_var("ProgramFiles(x86)", old_pfx86);
    set_env_var("LOCALAPPDATA", old_local);
    set_env_var("MW_TEST_CHILD_REPORT", "");
    set_env_var("MW_TEST_CHILD_EXIT", "");

    if (thread) {
        MW_CHECK(WaitForSingleObject(thread, 30000) == WAIT_OBJECT_0);
        CloseHandle(thread);
    }
    MW_CHECK(job.rc == MW_OK);
    MW_CHECK(job.seen == TEST_CONNECTIONS);
    if (server)
        mw_ipc_server_close(server);
    delete_tree_utf8(root);
    return mw_test_failures ? 1 : 0;
}
