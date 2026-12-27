/* Windows global panic hotkey helper (WP16): combo parsing, helper startup
 * errors, RegisterHotKey conflict, WM_HOTKEY -> panic named-pipe request and
 * graceful WM_QUIT shutdown. Runs under Wine. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#define main win_hotkey_main_unused
#include "../src/hotkey/win_main.c"
#undef main

#include "mw_test.h"
#include <mw/win_path.h>
#include <mw/win_proc.h>
#include <stdio.h>
#include <string.h>

#define TEST_PIPE_PREFIX "\\\\.\\pipe\\steadipie-hotkey-test-"

static void hotkey_exe(char *out, size_t cap)
{
    wchar_t wide[4096], exe[4096];
    wchar_t *slash;

    MW_CHECK(GetModuleFileNameW(NULL, wide,
                                (DWORD)(sizeof wide / sizeof wide[0])) > 0);
    slash = wcsrchr(wide, L'\\');
    MW_CHECK(slash != NULL);
    if (!slash)
        return;
    *slash = L'\0';
    MW_CHECK(swprintf(exe, sizeof exe / sizeof exe[0], L"%ls\\%ls-win-hotkey.exe",
                      wide, L"" MW_PRODUCT_SLUG) > 0);
    MW_CHECK(mw_win_wide_to_utf8(exe, out, cap) == MW_OK);
}

static int parse_ok(const char *combo, unsigned want_mods, unsigned want_vk)
{
    unsigned mods = 0, vk = 0;

    return parse_combo(combo, &mods, &vk) && mods == want_mods &&
           vk == want_vk;
}

struct panic_job {
    mw_ipc_server *server;
    mw_err rc;
    int seen;
    char req[2048];
    HANDLE arrived;
};

static DWORD WINAPI fake_daemon_thread(LPVOID arg)
{
    struct panic_job *j = arg;
    static const char reply[] = "{\"id\":38,\"ok\":1}";
    mw_ipc_conn *peer = NULL;
    const void *body = NULL;
    size_t len = 0;

    j->rc = mw_ipc_server_accept_timeout(j->server, 8000, &peer);
    if (j->rc != MW_OK)
        return 1;
    j->rc = mw_ipc_conn_recv(peer, &body, &len);
    if (j->rc != MW_OK) {
        mw_ipc_conn_close(peer);
        return 1;
    }
    if (len >= sizeof j->req) {
        mw_ipc_conn_close(peer);
        return 1;
    }
    memcpy(j->req, body, len);
    j->req[len] = '\0';
    j->seen++;
    j->rc = mw_ipc_conn_send(peer, reply, strlen(reply));
    if (j->rc == MW_OK)
        Sleep(50); /* let the helper read before DisconnectNamedPipe */
    mw_ipc_conn_close(peer);
    SetEvent(j->arrived);
    return 0;
}

static int spawn_helper(const char *helper, const char *pipe,
                        const char *combo, PROCESS_INFORMATION *pi, int *ok)
{
    char cmdline[2400], quoted_helper[1600];
    wchar_t whelper[1400], wcmd[3000];
    STARTUPINFOW si;
    size_t i, o = 0;

    *ok = 0;
    memset(pi, 0, sizeof *pi);
    quoted_helper[0] = '"';
    for (i = 0; helper[i] && o + 2 < sizeof quoted_helper; i++)
        quoted_helper[++o] = helper[i];
    if (helper[i] != '\0')
        return 0;
    quoted_helper[++o] = '"';
    quoted_helper[++o] = '\0';
    if (snprintf(cmdline, sizeof cmdline, "%s --socket \"%s\" --combo \"%s\"",
                 quoted_helper, pipe, combo) >= (int)sizeof cmdline)
        return 0;
    if (mw_win_utf8_to_wide(helper, whelper,
                            sizeof whelper / sizeof whelper[0]) != MW_OK ||
        mw_win_utf8_to_wide(cmdline, wcmd,
                            sizeof wcmd / sizeof wcmd[0]) != MW_OK)
        return 0;
    memset(&si, 0, sizeof si);
    si.cb = (DWORD)sizeof si;
    *ok = CreateProcessW(whelper, wcmd, NULL, NULL, FALSE, 0, NULL, NULL,
                         &si, pi) != 0;
    return *ok;
}

int main(void)
{
    char helper[1400], pipe_path[256], other_pipe[256];
    struct panic_job job;
    HANDLE thread = NULL, arrived = NULL;
    PROCESS_INFORMATION pi;
    DWORD code = 1;
    int proc_code = 1;
    int ok = 0, tries;

    /* Pure combo parser. */
    MW_CHECK(parse_ok(MW_HOTKEY_DEFAULT_COMBO,
                      MOD_CONTROL | MOD_ALT, 'P'));
    MW_CHECK(parse_ok(" ctrl + shift + f12 ",
                      MOD_CONTROL | MOD_SHIFT, VK_F12));
    MW_CHECK(parse_ok("Win+Escape", MOD_WIN, VK_ESCAPE));
    MW_CHECK(parse_ok("Super+Space", MOD_WIN, VK_SPACE));
    MW_CHECK(parse_ok("Alt+0", MOD_ALT, '0'));
    MW_CHECK(parse_ok("Shift+PageDown", MOD_SHIFT, VK_NEXT));
    MW_CHECK(parse_ok("Control+Alt+Delete",
                      MOD_CONTROL | MOD_ALT, VK_DELETE));
    MW_CHECK(!parse_combo("P", NULL, NULL));
    MW_CHECK(!parse_combo("P", &(unsigned){ 0 }, &(unsigned){ 0 }));
    MW_CHECK(!parse_combo("Ctrl+", &(unsigned){ 0 }, &(unsigned){ 0 }));
    MW_CHECK(!parse_combo("+P", &(unsigned){ 0 }, &(unsigned){ 0 }));
    MW_CHECK(!parse_combo("Ctrl+NoSuchKey", &(unsigned){ 0 },
                          &(unsigned){ 0 }));
    MW_CHECK(!parse_combo("Hyper+P", &(unsigned){ 0 }, &(unsigned){ 0 }));
    MW_CHECK(!parse_combo("Ctrl+Alt+Q+P", &(unsigned){ 0 },
                          &(unsigned){ 0 }));
    MW_CHECK(!parse_combo(NULL, &(unsigned){ 0 }, &(unsigned){ 0 }));

    hotkey_exe(helper, sizeof helper);
    MW_CHECK(helper[0] != '\0');

    /* CLI errors exit before touching the daemon. */
    {
        const char *args[4];

        args[0] = helper;
        args[1] = "--help";
        args[2] = NULL;
        MW_CHECK(mw_win_proc_run(args, 2, 5000, &proc_code) == MW_OK);
        MW_CHECK(proc_code == 0);
        args[1] = "--combo";
        args[2] = "P";
        MW_CHECK(mw_win_proc_run(args, 3, 5000, &proc_code) == MW_OK);
        MW_CHECK(proc_code == 2);
        args[1] = "--bogus";
        args[2] = NULL;
        MW_CHECK(mw_win_proc_run(args, 2, 5000, &proc_code) == MW_OK);
        MW_CHECK(proc_code == 2);
    }

    (void)snprintf(pipe_path, sizeof pipe_path, "%s%lu", TEST_PIPE_PREFIX,
                   (unsigned long)GetCurrentProcessId());
    (void)snprintf(other_pipe, sizeof other_pipe, "%s%lu-b", TEST_PIPE_PREFIX,
                   (unsigned long)GetCurrentProcessId());
    memset(&job, 0, sizeof job);
    MW_CHECK(mw_ipc_server_open(pipe_path, &job.server) == MW_OK);
    job.arrived = CreateEventW(NULL, TRUE, FALSE, NULL);
    arrived = job.arrived;
    MW_CHECK(arrived != NULL);
    if (job.server)
        thread = CreateThread(NULL, 0, fake_daemon_thread, &job, 0, NULL);
    MW_CHECK(thread != NULL);

    MW_CHECK(spawn_helper(helper, pipe_path, "Ctrl+Alt+F12", &pi, &ok));
    MW_CHECK(ok);
    if (ok) {
        /* Wait for the helper's message queue, then deliver WM_HOTKEY. */
        for (tries = 0; tries < 100; tries++) {
            if (PostThreadMessageW(pi.dwThreadId, WM_HOTKEY, MW_HOTKEY_ID,
                                   0))
                break;
            Sleep(20);
        }
        MW_CHECK(tries < 100);
        MW_CHECK(WaitForSingleObject(arrived, 5000) == WAIT_OBJECT_0);
        MW_CHECK(job.seen == 1);
        MW_CHECK(strstr(job.req, "\"cmd\":\"panic\"") != NULL);
        MW_CHECK(strstr(job.req, "\"id\":38") != NULL);

        /* A second helper on the same combo must fail registration. */
        {
            PROCESS_INFORMATION conflict_pi;
            int conflict_ok = 0;
            DWORD wait_rc;

            MW_CHECK(spawn_helper(helper, other_pipe, "Ctrl+Alt+F12",
                                  &conflict_pi, &conflict_ok));
            MW_CHECK(conflict_ok);
            if (conflict_ok) {
                wait_rc = WaitForSingleObject(conflict_pi.hProcess, 4000);
                MW_CHECK(wait_rc == WAIT_OBJECT_0);
                if (wait_rc == WAIT_OBJECT_0) {
                    MW_CHECK(GetExitCodeProcess(conflict_pi.hProcess,
                                                &code));
                    MW_CHECK(code != 0);
                } else {
                    (void)TerminateProcess(conflict_pi.hProcess, 1);
                }
                CloseHandle(conflict_pi.hThread);
                CloseHandle(conflict_pi.hProcess);
            }
        }

        MW_CHECK(PostThreadMessageW(pi.dwThreadId, WM_QUIT, 0, 0));
        MW_CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0);
        if (WaitForSingleObject(pi.hProcess, 0) != WAIT_OBJECT_0)
            (void)TerminateProcess(pi.hProcess, 1);
        MW_CHECK(GetExitCodeProcess(pi.hProcess, &code));
        MW_CHECK(code == 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    if (thread) {
        MW_CHECK(WaitForSingleObject(thread, 9000) == WAIT_OBJECT_0);
        CloseHandle(thread);
    }
    MW_CHECK(job.rc == MW_OK);
    MW_CHECK(job.seen == 1);
    if (job.server)
        mw_ipc_server_close(job.server);
    if (arrived)
        CloseHandle(arrived);
    return mw_test_failures ? 1 : 0;
}
