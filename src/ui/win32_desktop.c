/* Windows desktop helpers for the CUI app: sibling binaries, UAC service
 * start, process launch/tracking used by Apps/Browser, temp export paths,
 * and placeholder tray/instance/autostart hooks that WP13 replaces with the
 * full desktop lifecycle. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <mw/branding.h>
#include <mw/win_path.h>
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "desktop.h"
#include "instance.h"
#include "tray.h"
#include "window.h"
#include "ui.h"

int ui_autostart_available(void)
{
    return 0;
}

int ui_autostart_enabled(void)
{
    return 0;
}

mw_err ui_autostart_set(int enabled)
{
    (void)enabled;
    return MW_ERR_UNSUPPORTED;
}

int ui_service_start_exec(const char *pkexec, const char *systemctl,
                          const char *unit)
{
    (void)pkexec;
    (void)systemctl;
    (void)unit;
    return 0;
}

const char *ui_sibling_binary(const char *name, char *out, size_t cap)
{
    wchar_t wide[4096];
    char path[4096];
    DWORD n;
    char *slash;
    size_t len, nlen;
    static const char ext[] = ".exe";

    if (!out || cap == 0)
        return "";
    out[0] = '\0';
    if (!name || !name[0])
        return out;
    n = GetModuleFileNameW(NULL, wide,
                           (DWORD)(sizeof wide / sizeof wide[0]));
    if (n == 0 || n >= sizeof wide / sizeof wide[0])
        return out;
    if (mw_win_wide_to_utf8(wide, path, sizeof path) != MW_OK)
        return out;
    slash = strrchr(path, '\\');
    if (!slash)
        slash = strrchr(path, '/');
    if (!slash)
        return out;
    len = (size_t)(slash - path) + 1;
    nlen = strlen(name);
    if (len + nlen + sizeof ext >= cap)
        return out;
    memcpy(out, path, len);
    memcpy(out + len, name, nlen);
    out[len + nlen] = '\0';
    if (nlen < 4 || _stricmp(out + len + nlen - 4, ext) != 0) {
        if (len + nlen + sizeof ext > cap)
            return out;
        memcpy(out + len + nlen, ext, sizeof ext);
    }
    return out;
}

int ui_service_start(void)
{
    char sibling[4096];
    char args[128];
    wchar_t wpath[4096];
    wchar_t wargs[128];
    SHELLEXECUTEINFOW sei;
    int ok = 0;

    (void)ui_sibling_binary(MW_PRODUCT_SLUG "-win-svc", sibling,
                            sizeof sibling);
    if (!sibling[0] ||
        mw_win_utf8_to_wide(sibling, wpath,
                            sizeof wpath / sizeof wpath[0]) != MW_OK)
        return 0;
    (void)snprintf(args, sizeof args, "start");
    if (mw_win_utf8_to_wide(args, wargs,
                            sizeof wargs / sizeof wargs[0]) != MW_OK)
        return 0;
    memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = L"runas";
    sei.lpFile = wpath;
    sei.lpParameters = wargs;
    sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei) || !sei.hProcess)
        return 0;
    if (WaitForSingleObject(sei.hProcess, 60000) == WAIT_OBJECT_0) {
        DWORD code = 1;

        if (GetExitCodeProcess(sei.hProcess, &code))
            ok = code == 0;
    }
    CloseHandle(sei.hProcess);
    return ok;
}

int ui_process_start(const char *const *argv, int *pid_out)
{
    char cmd[16384];
    size_t used = 0;
    int i;
    wchar_t *wcmd = NULL, *wexe = NULL;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    int ok = 0;
    size_t needed;

    if (!argv || !argv[0] || !argv[0][0])
        return 0;
    for (i = 0; argv[i]; i++) {
        const char *p = argv[i];
        int quote = (*p == '\0') || strpbrk(p, " \t\"") != NULL;

        if (quote) {
            if (used + 1 >= sizeof cmd)
                return 0;
            cmd[used++] = '"';
        }
        for (; *p; p++) {
            if (*p == '"') {
                size_t bs = 0;

                while (p[bs] == '\\')
                    bs++;
                if (used + bs * 2 + 2 >= sizeof cmd)
                    return 0;
                while (bs-- > 0) {
                    cmd[used++] = '\\';
                    cmd[used++] = '\\';
                }
                cmd[used++] = '\\';
                cmd[used++] = '"';
            } else {
                if (used + 1 >= sizeof cmd)
                    return 0;
                cmd[used++] = *p;
            }
        }
        if (quote) {
            size_t bs = 0;
            const char *end = p;

            while (end > argv[i] && end[-1] == '\\') {
                bs++;
                end--;
            }
            if (used + bs + 2 >= sizeof cmd)
                return 0;
            while (bs-- > 0)
                cmd[used++] = '\\';
            cmd[used++] = '"';
        }
        if (argv[i + 1]) {
            if (used + 1 >= sizeof cmd)
                return 0;
            cmd[used++] = ' ';
        }
    }
    cmd[used] = '\0';
    needed = strlen(cmd) + 1;
    wcmd = calloc(needed, sizeof(wchar_t));
    if (!wcmd)
        return 0;
    if (mw_win_utf8_to_wide(cmd, wcmd, needed) != MW_OK)
        goto done;
    {
        size_t elen = strlen(argv[0]) + 1;

        wexe = calloc(elen, sizeof(wchar_t));
        if (!wexe ||
            mw_win_utf8_to_wide(argv[0], wexe, elen) != MW_OK)
            goto done;
    }
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    if (!CreateProcessW(wexe, wcmd, NULL, NULL, FALSE, 0, NULL, NULL, &si,
                        &pi))
        goto done;
    if (pid_out)
        *pid_out = (int)GetProcessId(pi.hProcess);
    ok = 1;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
done:
    free(wcmd);
    free(wexe);
    return ok;
}

int ui_process_running(int pid)
{
    HANDLE h;
    DWORD rc;

    if (pid <= 0)
        return 0;
    h = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)pid);
    if (!h)
        return 0;
    rc = WaitForSingleObject(h, 0);
    CloseHandle(h);
    return rc == WAIT_TIMEOUT;
}

int ui_process_terminate(int pid)
{
    HANDLE h;
    int ok;

    if (pid <= 0)
        return 0;
    h = OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)pid);
    if (!h)
        return 0;
    ok = TerminateProcess(h, 1) ? 1 : 0;
    CloseHandle(h);
    return ok;
}

int ui_temp_file_path(char *out, size_t cap, const char *prefix)
{
    char base[1024];
    static volatile LONG counter;
    int i;

    if (!out || cap == 0 || mw_win_paths_temp(base, sizeof base) != MW_OK)
        return 0;
    for (i = 0; i < 100; i++) {
        char leaf[128];
        wchar_t wide[1400];
        LONG n = InterlockedIncrement(&counter);

        (void)snprintf(leaf, sizeof leaf, "%s-%lu-%ld.tmp", prefix,
                       (unsigned long)GetCurrentProcessId(), (long)n);
        if (mw_win_path_join(base, leaf, out, cap) != MW_OK)
            return 0;
        if (mw_win_utf8_to_wide(out, wide,
                                sizeof wide / sizeof wide[0]) != MW_OK)
            return 0;
        if (GetFileAttributesW(wide) == INVALID_FILE_ATTRIBUTES)
            return 1;
    }
    return 0;
}

void ui_temp_file_delete(const char *path)
{
    wchar_t wide[1400];

    if (path && path[0] &&
        mw_win_utf8_to_wide(path, wide,
                            sizeof wide / sizeof wide[0]) == MW_OK)
        (void)DeleteFileW(wide);
}

/* WP13 replaces these placeholders with the named-mutex activation channel
 * and native tray icon. */
int ui_instance_acquire(ui_instance **instance)
{
    if (instance)
        *instance = NULL;
    return -1;
}

int ui_instance_poll(ui_instance *instance)
{
    (void)instance;
    return 0;
}

void ui_instance_close(ui_instance *instance)
{
    (void)instance;
}

ui_tray *ui_tray_create(const char *app_id, const char *icon_name,
                        const char *title, const ui_tray_labels *labels)
{
    (void)app_id;
    (void)icon_name;
    (void)title;
    (void)labels;
    return NULL;
}

void ui_tray_poll(ui_tray *tray)
{
    (void)tray;
}

ui_tray_action ui_tray_take_action(ui_tray *tray)
{
    (void)tray;
    return UI_TRAY_NONE;
}

void ui_tray_destroy(ui_tray *tray)
{
    (void)tray;
}

void ui_window_bring_to_front(cui_app *app)
{
    HWND hwnd;

    if (!app)
        return;
    if (cui_app_window_state(app) == CUI_WINDOW_MINIMIZED)
        cui_app_restore(app);
    hwnd = (HWND)(uintptr_t)cui_app_native_window(app);
    if (hwnd && IsWindow(hwnd)) {
        ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
    }
}
