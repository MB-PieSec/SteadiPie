/* Windows native messaging host (WP14): CLI registration/unregistration,
 * manifests, extension bundle staging, and framed stdio relay over a named
 * pipe fake daemon. Runnable under Wine. */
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
#include <mw/json.h>
#include <mw/random.h>
#include <mw/win_path.h>
#include <mw/win_proc.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define TEST_PIPE_PREFIX "\\\\.\\pipe\\steadipie-nh-test-"
#define TEST_HOST_NAME MW_PRODUCT_SLUG "_native_host"
#define TEST_KEY_PREFIX "Software\\" MW_PRODUCT_SLUG "NativeHostTest\\"

static void set_env(const char *name, const char *value)
{
    char buf[1600];

    (void)snprintf(buf, sizeof buf, "%s=%s", name, value ? value : "");
    MW_CHECK(_putenv(buf) == 0);
}

static int read_file_utf8(const char *path, char *out, size_t cap)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    mw_err rc;

    if (!out || cap < 2)
        return 0;
    rc = mw_file_read_all(path, &buf, &len, cap - 1);
    if (rc != MW_OK)
        return 0;
    memcpy(out, buf, len);
    out[len] = '\0';
    free(buf);
    return 1;
}

static void json_escape_path(const char *in, char *out, size_t cap)
{
    size_t i, o = 0;

    for (i = 0; in[i] && o + 2 < cap; i++) {
        if (in[i] == '\\' || in[i] == '"')
            out[o++] = '\\';
        out[o++] = in[i];
    }
    out[o] = '\0';
}

static int path_exists(const char *path)
{
    wchar_t wide[1400];

    if (mw_win_utf8_to_wide(path, wide,
                            sizeof wide / sizeof wide[0]) != MW_OK)
        return 0;
    return GetFileAttributesW(wide) != INVALID_FILE_ATTRIBUTES;
}

static int reg_has_key(const char *subkey, char *out, size_t cap)
{
    wchar_t wkey[1024], wval[1400];
    HKEY k = NULL;
    DWORD type = 0, size = sizeof wval;

    if (mw_win_utf8_to_wide(subkey, wkey,
                            sizeof wkey / sizeof wkey[0]) != MW_OK)
        return 0;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, wkey, 0, KEY_READ, &k) !=
        ERROR_SUCCESS)
        return 0;
    if (RegQueryValueExW(k, NULL, NULL, &type, (BYTE *)wval, &size) !=
            ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ)) {
        RegCloseKey(k);
        return 0;
    }
    RegCloseKey(k);
    if (out && cap > 0) {
        if (mw_win_wide_to_utf8(wval, out, cap) != MW_OK)
            out[0] = '\0';
    }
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

static void host_path(char *out, size_t cap)
{
    wchar_t wide[4096], dir[4096];
    DWORD n = GetModuleFileNameW(NULL, wide,
                                 (DWORD)(sizeof wide / sizeof wide[0]));
    wchar_t *slash;

    MW_CHECK(n > 0 && n < sizeof wide / sizeof wide[0]);
    slash = wcsrchr(wide, L'\\');
    MW_CHECK(slash != NULL);
    if (!slash)
        return;
    *slash = L'\0';
    MW_CHECK(swprintf(dir, sizeof dir / sizeof dir[0], L"%ls\\%ls.exe",
                      wide, L"" MW_PRODUCT_SLUG "-win-native-host-test") > 0);
    MW_CHECK(mw_win_wide_to_utf8(dir, out, cap) == MW_OK);
}

struct server_job {
    mw_ipc_server *server;
    mw_err rc;
    int count;
    char req[2][2048];
};

static DWORD WINAPI fake_daemon_thread(LPVOID arg)
{
    struct server_job *j = arg;
    static const char *const replies[2] = {
        "{\"id\":41,\"ok\":1,\"status\":\"running\"}",
        "{\"id\":44,\"ok\":1,\"count\":0}"
    };
    int i;

    for (i = 0; i < 2; i++) {
        mw_ipc_conn *peer = NULL;
        const void *body = NULL;
        size_t len = 0;

        j->rc = mw_ipc_server_accept_timeout(j->server, 6000, &peer);
        if (j->rc != MW_OK)
            return 1;
        j->rc = mw_ipc_conn_recv(peer, &body, &len);
        if (j->rc != MW_OK) {
            mw_ipc_conn_close(peer);
            return 1;
        }
        if (len >= sizeof j->req[0]) {
            mw_ipc_conn_close(peer);
            return 1;
        }
        memcpy(j->req[i], body, len);
        j->req[i][len] = '\0';
        j->count++;
        j->rc = mw_ipc_conn_send(peer, replies[i], strlen(replies[i]));
        if (j->rc == MW_OK) {
            const void *ignored = NULL;
            size_t ignored_len = 0;

            (void)mw_ipc_conn_recv(peer, &ignored, &ignored_len);
            j->rc = MW_OK;
        }
        mw_ipc_conn_close(peer);
        if (j->rc != MW_OK)
            return 1;
    }
    return 0;
}

static int write_frame(HANDLE h, const char *body)
{
    DWORD wrote = 0;
    size_t len = strlen(body);
    unsigned char hdr[4];

    hdr[0] = (unsigned char)(len & 0xff);
    hdr[1] = (unsigned char)((len >> 8) & 0xff);
    hdr[2] = (unsigned char)((len >> 16) & 0xff);
    hdr[3] = (unsigned char)((len >> 24) & 0xff);
    if (!WriteFile(h, hdr, 4, &wrote, NULL) || wrote != 4)
        return 0;
    if (!WriteFile(h, body, (DWORD)len, &wrote, NULL) || wrote != len)
        return 0;
    return 1;
}

static int read_pipe_exact(HANDLE h, void *buf, size_t n)
{
    size_t got = 0;
    DWORD start = GetTickCount();

    while (got < n) {
        DWORD avail = 0, got_now = 0;

        if (!PeekNamedPipe(h, NULL, 0, NULL, &avail, NULL))
            return 0;
        if (avail == 0) {
            if (GetTickCount() - start > 6000)
                return 0;
            Sleep(5);
            continue;
        }
        if (!ReadFile(h, (char *)buf + got,
                      (DWORD)((n - got) > avail ? avail : n - got),
                      &got_now, NULL) || got_now == 0)
            return 0;
        got += got_now;
    }
    return 1;
}

static int read_frame(HANDLE h, char *out, size_t cap)
{
    unsigned char hdr[4];
    uint32_t n;

    if (!read_pipe_exact(h, hdr, 4))
        return 0;
    n = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) |
        ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
    if (n == 0 || n >= cap)
        return 0;
    if (!read_pipe_exact(h, out, n))
        return 0;
    out[n] = '\0';
    return 1;
}

static int json_ok(const char *body, uint64_t id, uint64_t want_ok)
{
    mw_json_obj obj;
    uint64_t v;

    if (mw_json_parse(body, strlen(body), &obj) != MW_OK)
        return 0;
    return mw_json_uint(&obj, "id", &v) && v == id &&
           mw_json_uint(&obj, "ok", &v) && v == want_ok;
}

static void test_register(const char *host)
{
    char temp[900], root[1200], manifest[1400], ff_manifest[1400];
    char content[4096], ff_content[4096], esc_host[2400];
    char path[1400];
    static const char *const subkeys[] = {
        TEST_KEY_PREFIX "Google\\Chrome\\NativeMessagingHosts\\"
        TEST_HOST_NAME,
        TEST_KEY_PREFIX "Chromium\\NativeMessagingHosts\\" TEST_HOST_NAME,
        TEST_KEY_PREFIX "Microsoft\\Edge\\NativeMessagingHosts\\"
        TEST_HOST_NAME,
        TEST_KEY_PREFIX "BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\"
        TEST_HOST_NAME,
        TEST_KEY_PREFIX "Mozilla\\NativeMessagingHosts\\" TEST_HOST_NAME,
    };
    const char *args[3];
    int code = 99;
    size_t i;

    MW_CHECK(mw_win_paths_temp(temp, sizeof temp) == MW_OK);
    (void)snprintf(root, sizeof root, "%s\\steadipie-nh-%lu",
                   temp, (unsigned long)GetCurrentProcessId());
    delete_tree_utf8(root);
    set_env("MW_NATIVE_HOST_TEST_ROOT", root);
    args[0] = host;
    args[1] = "--register";
    args[2] = NULL;
    MW_CHECK(mw_win_proc_run(args, 2, 10000, &code) == MW_OK);
    MW_CHECK(code == 0);
    MW_CHECK(mw_win_path_join(root, "native-messaging", path,
                              sizeof path) == MW_OK);
    MW_CHECK(mw_win_path_join(path,
                              MW_PRODUCT_SLUG "_native_host.chromium.json",
                              manifest, sizeof manifest) == MW_OK);
    MW_CHECK(mw_win_path_join(path,
                              MW_PRODUCT_SLUG "_native_host.firefox.json",
                              ff_manifest, sizeof ff_manifest) == MW_OK);
    MW_CHECK(read_file_utf8(manifest, content, sizeof content));
    MW_CHECK(read_file_utf8(ff_manifest, ff_content, sizeof ff_content));
    json_escape_path(host, esc_host, sizeof esc_host);
    {
        char expected_name[160];

        (void)snprintf(expected_name, sizeof expected_name,
                       "\"name\": \"%s_native_host\"", MW_PRODUCT_SLUG);
        MW_CHECK(strstr(content, expected_name) != NULL);
    }
    MW_CHECK(strstr(content, "\"path\": \"") != NULL &&
             strstr(content, esc_host) != NULL);
    MW_CHECK(strstr(content, "\"type\": \"stdio\"") != NULL);
    MW_CHECK(strstr(content, "\"allowed_origins\"") != NULL);
    MW_CHECK(strstr(content, "chrome-extension://" MW_CHROMIUM_EXTENSION_ID
                            "/") != NULL);
    MW_CHECK(strstr(content, "allowed_extensions") == NULL);
    MW_CHECK(strstr(ff_content, "\"path\": \"") != NULL &&
             strstr(ff_content, esc_host) != NULL);
    MW_CHECK(strstr(ff_content, "\"allowed_extensions\"") != NULL);
    MW_CHECK(strstr(ff_content, "\"" MW_FIREFOX_EXTENSION_ID "\"") != NULL);
    MW_CHECK(strstr(ff_content, "allowed_origins") == NULL);
    {
        char dir[1400];

        MW_CHECK(mw_win_path_join(root, "extension", dir,
                                  sizeof dir) == MW_OK);
        MW_CHECK(mw_win_path_join(dir, "chromium", path,
                                  sizeof path) == MW_OK);
        MW_CHECK(mw_win_path_join(path, "manifest.json", dir,
                                  sizeof dir) == MW_OK);
        MW_CHECK(path_exists(dir));
    }
    for (i = 0; i < 5; i++) {
        char value[1400];

        MW_CHECK(reg_has_key(subkeys[i], value, sizeof value));
        MW_CHECK(i == 4 ? strstr(value, "firefox.json") != NULL
                        : strstr(value, "chromium.json") != NULL);
    }
    args[1] = "--unregister";
    code = 99;
    MW_CHECK(mw_win_proc_run(args, 2, 10000, &code) == MW_OK);
    MW_CHECK(code == 0);
    for (i = 0; i < 5; i++)
        MW_CHECK(!reg_has_key(subkeys[i], NULL, 0));
    MW_CHECK(!path_exists(manifest));
    delete_tree_utf8(root);

    /* Explicit extension copy flow. */
    (void)snprintf(root, sizeof root, "%s\\steadipie-nh-copy-%lu",
                   temp, (unsigned long)GetCurrentProcessId());
    delete_tree_utf8(root);
    args[1] = "--copy-extension";
    args[2] = root;
    code = 99;
    MW_CHECK(mw_win_proc_run(args, 3, 10000, &code) == MW_OK);
    MW_CHECK(code == 0);
    {
        char dir[1400];

        MW_CHECK(mw_win_path_join(root, "firefox", dir,
                                  sizeof dir) == MW_OK);
        MW_CHECK(mw_win_path_join(dir, "manifest.json", path,
                                  sizeof path) == MW_OK);
        MW_CHECK(read_file_utf8(path, content, sizeof content) &&
                 strstr(content, "\"manifest_version\"") != NULL);
        MW_CHECK(mw_win_path_join(dir, "icons", path,
                                  sizeof path) == MW_OK);
        MW_CHECK(mw_win_path_join(path, "icon16.png", path,
                                  sizeof path) == MW_OK);
        MW_CHECK(read_file_utf8(path, content, sizeof content));
    }
    delete_tree_utf8(root);
    set_env("MW_NATIVE_HOST_TEST_ROOT", "");
}

static void test_copy_guards(const char *host)
{
    char temp[900], root[1200], longdest[1400], copied[1400];
    char dest[1300];
    wchar_t whost[1400], wcopy[1400], wsrc[1400];
    const char *args[5];
    int code = 99;

    MW_CHECK(mw_win_paths_temp(temp, sizeof temp) == MW_OK);
    memset(longdest, 'a', sizeof longdest - 1);
    longdest[sizeof longdest - 1] = '\0';
    args[0] = host;
    args[1] = "--copy-extension";
    args[2] = longdest;
    args[3] = NULL;
    code = 0;
    MW_CHECK(mw_win_proc_run(args, 3, 10000, &code) == MW_OK);
    MW_CHECK(code != 0);

    (void)snprintf(root, sizeof root, "%s\\steadipie-nh-nobundle-%lu",
                   temp, (unsigned long)GetCurrentProcessId());
    delete_tree_utf8(root);
    MW_CHECK(mw_win_path_mkdir_private(root) == MW_OK);
    if (mw_win_path_join(root, "steadipie-win-native-host.exe", copied,
                         sizeof copied) == MW_OK &&
        mw_win_utf8_to_wide(host, whost,
                            sizeof whost / sizeof whost[0]) == MW_OK &&
        mw_win_utf8_to_wide(copied, wcopy,
                            sizeof wcopy / sizeof wcopy[0]) == MW_OK &&
        CopyFileW(whost, wcopy, FALSE)) {
        (void)snprintf(dest, sizeof dest, "%s\\dest", root);
        args[0] = copied;
        args[1] = "--copy-extension";
        args[2] = dest;
        args[3] = NULL;
        code = 0;
        MW_CHECK(mw_win_proc_run(args, 3, 10000, &code) == MW_OK);
        MW_CHECK(code != 0);
        set_env("MW_NATIVE_HOST_TEST_ROOT", dest);
        args[1] = "--register";
        args[2] = NULL;
        code = 0;
        MW_CHECK(mw_win_proc_run(args, 2, 10000, &code) == MW_OK);
        MW_CHECK(code != 0);
        MW_CHECK(!reg_has_key(TEST_KEY_PREFIX "Google\\Chrome\\"
                              "NativeMessagingHosts\\" TEST_HOST_NAME,
                              NULL, 0));
        set_env("MW_NATIVE_HOST_TEST_ROOT", "");
        {
            char mp[1400], path[1400];

            MW_CHECK(mw_win_path_join(dest, "native-messaging", path,
                                      sizeof path) == MW_OK);
            MW_CHECK(mw_win_path_join(path, "steadipie_native_host.chromium.json",
                                      mp, sizeof mp) == MW_OK);
            MW_CHECK(mw_win_utf8_to_wide(mp, wsrc,
                                         sizeof wsrc / sizeof wsrc[0]) ==
                     MW_OK);
            MW_CHECK(GetFileAttributesW(wsrc) == INVALID_FILE_ATTRIBUTES);
            MW_CHECK(mw_win_path_join(dest, "extension", path,
                                      sizeof path) == MW_OK);
            MW_CHECK(mw_win_utf8_to_wide(path, wsrc,
                                         sizeof wsrc / sizeof wsrc[0]) ==
                     MW_OK);
            MW_CHECK(GetFileAttributesW(wsrc) == INVALID_FILE_ATTRIBUTES);
        }
    } else {
        MW_CHECK(0);
    }
    delete_tree_utf8(root);
}

static void test_relay(const char *host)
{
    char pipe_path[256];
    char cmdline[6000], reply[4096];
    wchar_t whost[4096], wcmd[6000];
    SECURITY_ATTRIBUTES sa;
    HANDLE in_rd = NULL, in_wr = NULL, out_rd = NULL, out_wr = NULL;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    mw_ipc_server *server = NULL;
    struct server_job job;
    HANDLE thread = NULL;
    DWORD code = 99;
    int ok;

    (void)snprintf(pipe_path, sizeof pipe_path, "%s%lu", TEST_PIPE_PREFIX,
                   (unsigned long)GetCurrentProcessId());
    MW_CHECK(mw_ipc_server_open(pipe_path, &server) == MW_OK);
    memset(&job, 0, sizeof job);
    job.server = server;
    thread = CreateThread(NULL, 0, fake_daemon_thread, &job, 0, NULL);
    MW_CHECK(thread != NULL);

    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    sa.bInheritHandle = TRUE;
    MW_CHECK(CreatePipe(&in_rd, &in_wr, &sa, 0));
    MW_CHECK(CreatePipe(&out_rd, &out_wr, &sa, 0));
    MW_CHECK(SetHandleInformation(in_wr, HANDLE_FLAG_INHERIT, 0));
    MW_CHECK(SetHandleInformation(out_rd, HANDLE_FLAG_INHERIT, 0));

    MW_CHECK(mw_win_utf8_to_wide(host, whost,
                                 sizeof whost / sizeof whost[0]) == MW_OK);
    (void)snprintf(cmdline, sizeof cmdline,
                   "\"%s\" chrome-extension://"
                   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/ --socket \"%s\"",
                   host, pipe_path);
    MW_CHECK(mw_win_utf8_to_wide(cmdline, wcmd,
                                 sizeof wcmd / sizeof wcmd[0]) == MW_OK);
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_rd;
    si.hStdOutput = out_wr;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    ok = CreateProcessW(whost, wcmd, NULL, NULL, TRUE, 0, NULL, NULL, &si,
                        &pi) ? 1 : 0;
    MW_CHECK(ok);
    CloseHandle(in_rd);
    CloseHandle(out_wr);
    if (!ok) {
        CloseHandle(in_wr);
        CloseHandle(out_rd);
        if (thread) {
            (void)WaitForSingleObject(thread, 7000);
            CloseHandle(thread);
        }
        mw_ipc_server_close(server);
        return;
    }

    MW_CHECK(write_frame(in_wr, "{\"id\":41,\"cmd\":\"browser-status\"}"));
    MW_CHECK(read_frame(out_rd, reply, sizeof reply));
    MW_CHECK(json_ok(reply, 41, 1));
    MW_CHECK(write_frame(in_wr, "{\"id\":42,\"cmd\":\"nope\"}"));
    MW_CHECK(read_frame(out_rd, reply, sizeof reply));
    MW_CHECK(json_ok(reply, 42, 0));
    MW_CHECK(write_frame(in_wr, "{\"id\":43}"));
    MW_CHECK(read_frame(out_rd, reply, sizeof reply));
    MW_CHECK(json_ok(reply, 43, 0));
    MW_CHECK(write_frame(in_wr, "{\"id\":44,\"cmd\":\"rules\"}"));
    MW_CHECK(read_frame(out_rd, reply, sizeof reply));
    MW_CHECK(json_ok(reply, 44, 1));
    CloseHandle(in_wr);
    MW_CHECK(WaitForSingleObject(pi.hProcess, 6000) == WAIT_OBJECT_0);
    MW_CHECK(GetExitCodeProcess(pi.hProcess, &code));
    MW_CHECK(code == 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(out_rd);
    if (thread) {
        MW_CHECK(WaitForSingleObject(thread, 7000) == WAIT_OBJECT_0);
        CloseHandle(thread);
    }
    MW_CHECK(job.rc == MW_OK);
    MW_CHECK(job.count == 2);
    MW_CHECK(strstr(job.req[0], "\"id\":41") != NULL);
    MW_CHECK(strstr(job.req[1], "\"id\":44") != NULL);
    mw_ipc_server_close(server);
}

int main(void)
{
    char host[1200];

    host_path(host, sizeof host);
    MW_CHECK(path_exists(host));
    test_register(host);
    test_copy_guards(host);
    test_relay(host);
    return mw_test_failures ? 1 : 0;
}
