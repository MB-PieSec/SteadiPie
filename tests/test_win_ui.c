/* Windows UI support (WP12): thread-based off-frame actions, Win32 sibling /
 * process helpers, temp exports and the shared autostart/instance stubs. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mw_test.h"
#include <mw/branding.h>
#include <mw/file_io.h>
#include <mw/win_path.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ui.h"
#include "daemon_client.h"
#include "desktop.h"

struct rec {
    volatile LONG calls;
    int rc;
    int payload;
};

struct action_arg {
    int payload;
    struct rec *rec;
};

static int sync_worker(const char *socket_path, void *arg)
{
    struct action_arg *a = arg;

    (void)socket_path;
    (void)a;
    return 3;
}

static int worker_delay(const char *socket_path, void *arg)
{
    struct action_arg *a = arg;

    (void)socket_path;
    Sleep(30);
    if (a->payload >= 20)
        Sleep(20);
    a->payload += 100;
    return a->payload;
}

static void done_rec(cui_ctx *ui, dashboard_state *d, int rc, void *arg,
                     const char *socket_path)
{
    struct action_arg *a = arg;

    (void)ui;
    (void)d;
    (void)socket_path;
    if (a && a->rec) {
        a->rec->rc = rc;
        a->rec->payload = a->payload;
        InterlockedIncrement(&a->rec->calls);
    }
}

static void test_actions(void)
{
    struct rec r1 = {0}, r2 = {0}, r3 = {0};
    struct action_arg a1 = { 7, &r1 }, a2 = { 20, &r2 }, a3 = { 9, &r3 };
    int i;

    ui_action_set_async(0);
    MW_CHECK(ui_action_submit(NULL, NULL, "\\\\.\\pipe\\x", sync_worker,
                              &a1, sizeof a1, done_rec) == 1);
    MW_CHECK(r1.calls == 1 && r1.rc == 3 && r1.payload == 7);
    MW_CHECK(ui_action_busy() == 0);

    ui_action_set_async(1);
    memset(&r1, 0, sizeof r1);
    MW_CHECK(ui_action_submit(NULL, NULL, "\\\\.\\pipe\\x", worker_delay,
                              &a1, sizeof a1, done_rec) == 1);
    MW_CHECK(ui_action_submit(NULL, NULL, "\\\\.\\pipe\\x", worker_delay,
                              &a2, sizeof a2, done_rec) == 1);
    MW_CHECK(ui_action_busy() == 1);
    for (i = 0; i < 300 && (r1.calls == 0 || r2.calls == 0); i++) {
        ui_action_poll(NULL, NULL);
        Sleep(10);
    }
    MW_CHECK(r1.calls == 1 && r1.payload == 107 && r1.rc == 107);
    MW_CHECK(r2.calls == 1 && r2.payload == 120 && r2.rc == 120);
    for (i = 0; i < 100 && ui_action_busy(); i++) {
        ui_action_poll(NULL, NULL);
        Sleep(10);
    }
    MW_CHECK(ui_action_busy() == 0);

    /* Submission failures and immediate synchronous mode still behave. */
    MW_CHECK(ui_action_submit(NULL, NULL, "\\\\.\\pipe\\x", worker_delay,
                              NULL, 1, done_rec) == 0);
    MW_CHECK(ui_action_submit(NULL, NULL, "\\\\.\\pipe\\x", worker_delay,
                              &a3, sizeof a3, done_rec) == 1);
    for (i = 0; i < 300 && r3.calls == 0; i++) {
        ui_action_poll(NULL, NULL);
        Sleep(10);
    }
    MW_CHECK(r3.calls == 1 && r3.payload == 109 && r3.rc == 109);
    ui_action_set_async(0);
}

static int read_win_file(const char *path, char *out, size_t cap)
{
    wchar_t wide[1400];
    HANDLE h;
    DWORD got = 0;
    int ok = 0;

    if (mw_win_utf8_to_wide(path, wide,
                            sizeof wide / sizeof wide[0]) != MW_OK)
        return 0;
    h = CreateFileW(wide, GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (cap > 1 && ReadFile(h, out, (DWORD)(cap - 1), &got, NULL)) {
        out[got] = '\0';
        ok = 1;
    }
    CloseHandle(h);
    return ok;
}

static void test_exports_and_temp(void)
{
    char p1[1024], p2[1024], content[512];
    history_state h;

    memset(&h, 0, sizeof h);
    h.sites_count = 2;
    (void)snprintf(h.sites[0].host, sizeof h.sites[0].host, "bank.example");
    (void)snprintf(h.sites[0].ip, sizeof h.sites[0].ip, "198.51.100.7");
    (void)snprintf(h.sites[1].host, sizeof h.sites[1].host, "news.example");
    (void)snprintf(h.sites[1].ip, sizeof h.sites[1].ip, "203.0.113.9");
    MW_CHECK(ui_temp_file_path(p1, sizeof p1, "steadipie-ui-test"));
    MW_CHECK(ui_temp_file_path(p2, sizeof p2, "steadipie-ui-test"));
    MW_CHECK(strcmp(p1, p2) != 0);
    MW_CHECK(export_sites(&h, p1));
    MW_CHECK(read_win_file(p1, content, sizeof content));
    MW_CHECK(strcmp(content,
                    "bank.example\t198.51.100.7\n"
                    "news.example\t203.0.113.9\n") == 0);
    ui_temp_file_delete(p1);
    MW_CHECK(!mw_file_exists(p1));
    MW_CHECK(!export_sites(NULL, p1));
    MW_CHECK(!export_sites(&h, ""));
    ui_temp_file_delete(p2);
}

static int child_mode(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--child-ok") == 0)
        return 1;
    if (argc == 2 && strcmp(argv[1], "--sleep-child") == 0) {
        Sleep(10000);
        return 1;
    }
    return 0;
}

static void self_path(char *out, size_t cap)
{
    wchar_t wide[4096];
    DWORD n = GetModuleFileNameW(NULL, wide,
                                 (DWORD)(sizeof wide / sizeof wide[0]));

    MW_CHECK(n > 0 && n < sizeof wide / sizeof wide[0]);
    if (n > 0 && n < sizeof wide / sizeof wide[0]) {
        MW_CHECK(mw_win_wide_to_utf8(wide, out, cap) == MW_OK);
    }
}

static void test_process_and_sibling(void)
{
    char self[1200], sibling[1200], child_sib[1200];
    const char *argv[3];
    int pid = 0;
    int i;

    self_path(self, sizeof self);
    argv[0] = self;
    argv[1] = "--child-ok";
    argv[2] = NULL;
    MW_CHECK(ui_process_start(argv, &pid) == 1);
    MW_CHECK(pid > 0);
    for (i = 0; i < 500 && ui_process_running(pid); i++)
        Sleep(10);
    MW_CHECK(ui_process_running(pid) == 0);

    argv[1] = "--sleep-child";
    pid = 0;
    MW_CHECK(ui_process_start(argv, &pid) == 1);
    MW_CHECK(pid > 0);
    MW_CHECK(ui_process_running(pid) == 1);
    MW_CHECK(ui_process_terminate(pid) == 1);
    for (i = 0; i < 500 && ui_process_running(pid); i++)
        Sleep(10);
    MW_CHECK(ui_process_running(pid) == 0);

    MW_CHECK(ui_process_start(NULL, &pid) == 0);
    argv[0] = "Z:\\no\\such\\steadipie-ui-helper.exe";
    MW_CHECK(ui_process_start(argv, &pid) == 0);

    ui_sibling_binary(MW_PRODUCT_SLUG "-win-svc", sibling, sizeof sibling);
    MW_CHECK(strlen(sibling) > 4 &&
             strcmp(sibling + strlen(sibling) - 4, ".exe") == 0);
    MW_CHECK(strstr(sibling, MW_PRODUCT_SLUG "-win-svc.exe") != NULL);
    ui_sibling_binary("custom-name", child_sib, sizeof child_sib);
    MW_CHECK(strlen(child_sib) > 4 &&
             strcmp(child_sib + strlen(child_sib) - 4, ".exe") == 0);
}

int main(int argc, char **argv)
{
    if (child_mode(argc, argv))
        return 0;

    test_actions();
    test_exports_and_temp();
    test_process_and_sibling();
    return mw_test_failures ? 1 : 0;
}
