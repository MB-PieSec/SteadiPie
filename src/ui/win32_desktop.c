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
#include <objbase.h>
#include <shellapi.h>
#include <shobjidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "desktop.h"
#include "instance.h"
#include "tray.h"
#include "window.h"
#include "ui.h"

#define MW_UI_RUN_KEY L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define MW_UI_TRAY_ICON_ID 101
#define MW_UI_TRAY_CALLBACK (WM_APP + 1)

static int widen(const char *src, wchar_t *dst, size_t cap)
{
    return mw_win_utf8_to_wide(src, dst, cap) == MW_OK;
}

void ui_desktop_init(void)
{
    char app_id[128];
    wchar_t wide[128];

    /* Must be set before any HWND (including the tray window). */
    if (!SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2))
        (void)SetProcessDPIAware();
    (void)snprintf(app_id, sizeof app_id, "MB-PieSec." MW_PRODUCT_SLUG);
    if (widen(app_id, wide, sizeof wide / sizeof wide[0]))
        (void)SetCurrentProcessExplicitAppUserModelID(wide);
}

static int run_value_name(wchar_t *name, size_t cap)
{
    return widen(MW_PRODUCT_SLUG, name, cap);
}

int ui_autostart_available(void)
{
    HKEY key = NULL;
    LONG rc;

    rc = RegCreateKeyExW(HKEY_CURRENT_USER, MW_UI_RUN_KEY, 0, NULL, 0,
                         KEY_QUERY_VALUE | KEY_SET_VALUE, NULL, &key, NULL);
    if (rc != ERROR_SUCCESS)
        return 0;
    RegCloseKey(key);
    return 1;
}

int ui_autostart_enabled(void)
{
    wchar_t name[128];
    HKEY key = NULL;
    DWORD type = 0, size = 0;
    int enabled = 0;

    if (!run_value_name(name, sizeof name / sizeof name[0]) ||
        RegOpenKeyExW(HKEY_CURRENT_USER, MW_UI_RUN_KEY, 0, KEY_QUERY_VALUE,
                      &key) != ERROR_SUCCESS)
        return 0;
    if (RegQueryValueExW(key, name, NULL, &type, NULL, &size) ==
            ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ) && size >= 2)
        enabled = 1;
    RegCloseKey(key);
    return enabled;
}

mw_err ui_autostart_set(int enabled)
{
    wchar_t name[128];
    HKEY key = NULL;
    LONG rc;

    if (!run_value_name(name, sizeof name / sizeof name[0]))
        return MW_ERR_INVALID;
    rc = RegCreateKeyExW(HKEY_CURRENT_USER, MW_UI_RUN_KEY, 0, NULL, 0,
                         KEY_SET_VALUE | KEY_QUERY_VALUE, NULL, &key, NULL);
    if (rc != ERROR_SUCCESS)
        return MW_ERR_IO;
    if (!enabled) {
        rc = RegDeleteValueW(key, name);
        RegCloseKey(key);
        return rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND ? MW_OK
                                                                 : MW_ERR_IO;
    }
    {
        wchar_t self[4096], cmd[4200];
        DWORD n = GetModuleFileNameW(NULL, self,
                                     (DWORD)(sizeof self / sizeof self[0]));
        size_t len;

        if (n == 0 || n >= sizeof self / sizeof self[0]) {
            RegCloseKey(key);
            return MW_ERR_IO;
        }
        cmd[0] = L'"';
        memcpy(cmd + 1, self, (size_t)n * sizeof(wchar_t));
        len = (size_t)n + 1;
        cmd[len++] = L'"';
        cmd[len++] = L' ';
        cmd[len++] = L'-';
        cmd[len++] = L'-';
        cmd[len++] = L'm';
        cmd[len++] = L'i';
        cmd[len++] = L'n';
        cmd[len++] = L'i';
        cmd[len++] = L'm';
        cmd[len++] = L'i';
        cmd[len++] = L'z';
        cmd[len++] = L'e';
        cmd[len++] = L'd';
        cmd[len] = L'\0';
        rc = RegSetValueExW(key, name, 0, REG_SZ, (const BYTE *)cmd,
                            (DWORD)((len + 1) * sizeof(wchar_t)));
    }
    RegCloseKey(key);
    return rc == ERROR_SUCCESS ? MW_OK : MW_ERR_IO;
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
    HRESULT hr;
    int com = 0;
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
    hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (SUCCEEDED(hr))
        com = 1;
    else if (hr == RPC_E_CHANGED_MODE)
        com = 0;
    memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = L"runas";
    sei.lpFile = wpath;
    sei.lpParameters = wargs;
    sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei) || !sei.hProcess) {
        if (com)
            CoUninitialize();
        return 0;
    }
    if (WaitForSingleObject(sei.hProcess, 60000) == WAIT_OBJECT_0) {
        DWORD code = 1;

        if (GetExitCodeProcess(sei.hProcess, &code))
            ok = code == 0;
    }
    CloseHandle(sei.hProcess);
    if (com)
        CoUninitialize();
    return ok;
}

struct tracked_proc {
    DWORD pid;
    HANDLE h;
};

static struct tracked_proc tracked_procs[64];

static int cmd_append(char *cmd, size_t cap, size_t *used, const char *s,
                      size_t n)
{
    if (*used + n >= cap)
        return 0;
    memcpy(cmd + *used, s, n);
    *used += n;
    cmd[*used] = '\0';
    return 1;
}

static int cmd_append_char(char *cmd, size_t cap, size_t *used, char ch)
{
    return cmd_append(cmd, cap, used, &ch, 1);
}

static int cmd_append_arg(char *cmd, size_t cap, size_t *used, const char *arg)
{
    int quote = *arg == '\0' || strpbrk(arg, " \t\"") != NULL;
    const char *p = arg;

    if (quote && !cmd_append_char(cmd, cap, used, '"'))
        return 0;
    while (*p) {
        size_t bs = 0;

        while (*p == '\\') {
            bs++;
            p++;
        }
        if (*p == '"') {
            size_t i;

            for (i = 0; i < bs * 2 + 1; i++)
                if (!cmd_append_char(cmd, cap, used, '\\'))
                    return 0;
            if (!cmd_append_char(cmd, cap, used, '"'))
                return 0;
            p++;
        } else if (*p == '\0') {
            size_t i;

            for (i = 0; i < bs * (quote ? 2u : 1u); i++)
                if (!cmd_append_char(cmd, cap, used, '\\'))
                    return 0;
        } else {
            size_t i;

            for (i = 0; i < bs; i++)
                if (!cmd_append_char(cmd, cap, used, '\\'))
                    return 0;
            if (!cmd_append_char(cmd, cap, used, *p))
                return 0;
            p++;
        }
    }
    if (quote && !cmd_append_char(cmd, cap, used, '"'))
        return 0;
    return 1;
}

int ui_process_start(const char *const *argv, int *pid_out)
{
    char cmd[16384];
    size_t used = 0;
    size_t i;
    wchar_t *wcmd = NULL, *wexe = NULL;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    int ok = 0;
    size_t needed;
    DWORD pid;
    int stored = 0;

    if (!argv || !argv[0] || !argv[0][0])
        return 0;
    cmd[0] = '\0';
    for (i = 0; argv[i]; i++) {
        if (i > 0 && !cmd_append_char(cmd, sizeof cmd, &used, ' '))
            return 0;
        if (!cmd_append_arg(cmd, sizeof cmd, &used, argv[i]))
            return 0;
    }
    needed = used + 1;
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
    /* The UI is a GUI process: launched helpers/launchers are console
     * binaries, so suppress their console windows (the hotkey helper runs
     * until Stop; the launcher hosts the user's app). */
    if (!CreateProcessW(wexe, wcmd, NULL, NULL, FALSE, CREATE_NO_WINDOW,
                        NULL, NULL, &si, &pi))
        goto done;
    pid = GetProcessId(pi.hProcess);
    if (pid_out) {
        size_t slot;

        *pid_out = (int)pid;
        for (slot = 0; slot < sizeof tracked_procs /
                                      sizeof tracked_procs[0]; slot++) {
            if (!tracked_procs[slot].h) {
                tracked_procs[slot].pid = pid;
                tracked_procs[slot].h = pi.hProcess;
                stored = 1;
                break;
            }
        }
    }
    ok = 1;
    CloseHandle(pi.hThread);
    if (!stored)
        CloseHandle(pi.hProcess);
done:
    free(wcmd);
    free(wexe);
    return ok;
}

int ui_process_running(int pid)
{
    size_t i;

    if (pid <= 0)
        return 0;
    for (i = 0; i < sizeof tracked_procs / sizeof tracked_procs[0]; i++) {
        if (tracked_procs[i].h && tracked_procs[i].pid == (DWORD)pid) {
            DWORD rc = WaitForSingleObject(tracked_procs[i].h, 0);

            if (rc == WAIT_OBJECT_0) {
                CloseHandle(tracked_procs[i].h);
                tracked_procs[i].h = NULL;
                tracked_procs[i].pid = 0;
                return 0;
            }
            return 1;
        }
    }
    {
        HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)pid);
        DWORD rc;

        if (!h)
            return 0;
        rc = WaitForSingleObject(h, 0);
        CloseHandle(h);
        return rc == WAIT_TIMEOUT;
    }
}

int ui_process_terminate(int pid)
{
    size_t i;

    if (pid <= 0)
        return 0;
    for (i = 0; i < sizeof tracked_procs / sizeof tracked_procs[0]; i++) {
        if (tracked_procs[i].h && tracked_procs[i].pid == (DWORD)pid)
            return TerminateProcess(tracked_procs[i].h, 1) ? 1 : 0;
    }
    {
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)pid);
        int ok;

        if (!h)
            return 0;
        ok = TerminateProcess(h, 1) ? 1 : 0;
        CloseHandle(h);
        return ok;
    }
}

int ui_process_wait(int pid, int timeout_ms, int *exit_code)
{
    size_t i;

    if (pid <= 0)
        return 0;
    for (i = 0; i < sizeof tracked_procs / sizeof tracked_procs[0]; i++) {
        if (tracked_procs[i].h && tracked_procs[i].pid == (DWORD)pid) {
            DWORD rc = WaitForSingleObject(tracked_procs[i].h,
                                           timeout_ms < 0 ? INFINITE
                                                          : (DWORD)timeout_ms);

            if (rc == WAIT_OBJECT_0) {
                DWORD code = 1;

                if (exit_code && GetExitCodeProcess(tracked_procs[i].h, &code))
                    *exit_code = (int)code;
                else if (exit_code)
                    *exit_code = 1;
                CloseHandle(tracked_procs[i].h);
                tracked_procs[i].h = NULL;
                tracked_procs[i].pid = 0;
                return 1;
            }
            return 0;
        }
    }
    return 0;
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

/* --- Single instance: per-session named mutex + activation event -------- */

struct ui_instance {
    HANDLE mutex;
    HANDLE activate;
};

int ui_instance_acquire(ui_instance **out)
{
    char mutex_name[160], event_name[160];
    wchar_t wmutex[160], wevent[160];
    HANDLE mutex, event;
    DWORD err;
    ui_instance *inst;

    if (!out)
        return -1;
    *out = NULL;
    (void)snprintf(mutex_name, sizeof mutex_name,
                   "Local\\" MW_PRODUCT_SLUG "-ui-single");
    (void)snprintf(event_name, sizeof event_name,
                   "Local\\" MW_PRODUCT_SLUG "-ui-activate");
    if (!widen(mutex_name, wmutex, sizeof wmutex / sizeof wmutex[0]) ||
        !widen(event_name, wevent, sizeof wevent / sizeof wevent[0]))
        return -1;
    event = CreateEventW(NULL, TRUE, FALSE, wevent);
    if (!event)
        return -1;
    mutex = CreateMutexW(NULL, FALSE, wmutex);
    err = GetLastError();
    if (!mutex) {
        CloseHandle(event);
        return -1;
    }
    if (err == ERROR_ALREADY_EXISTS) {
        (void)SetEvent(event);
        CloseHandle(mutex);
        CloseHandle(event);
        return 0;
    }
    inst = calloc(1, sizeof *inst);
    if (!inst) {
        CloseHandle(mutex);
        CloseHandle(event);
        return -1;
    }
    inst->mutex = mutex;
    inst->activate = event;
    *out = inst;
    return 1;
}

int ui_instance_poll(ui_instance *instance)
{
    if (!instance || !instance->activate)
        return 0;
    if (WaitForSingleObject(instance->activate, 0) != WAIT_OBJECT_0)
        return 0;
    (void)ResetEvent(instance->activate);
    return 1;
}

void ui_instance_close(ui_instance *instance)
{
    if (!instance)
        return;
    if (instance->activate)
        CloseHandle(instance->activate);
    if (instance->mutex)
        CloseHandle(instance->mutex);
    free(instance);
}

/* --- Native tray icon --------------------------------------------------- */

struct ui_tray {
    HWND hwnd;
    HICON icon;
    UINT taskbar_created;
    int icon_added;
    wchar_t open[128];
    wchar_t settings[128];
    wchar_t event_log[128];
    wchar_t quit[128];
    wchar_t tip[128];
    volatile LONG action;
};

static wchar_t tray_class[128];

static int tray_add_icon(ui_tray *t)
{
    NOTIFYICONDATAW nid;

    memset(&nid, 0, sizeof nid);
    nid.cbSize = sizeof nid;
    nid.hWnd = t->hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = MW_UI_TRAY_CALLBACK;
    nid.hIcon = t->icon;
    (void)wcsncpy(nid.szTip, t->tip, sizeof nid.szTip / sizeof nid.szTip[0] - 1);
    nid.szTip[sizeof nid.szTip / sizeof nid.szTip[0] - 1] = L'\0';
    t->icon_added = Shell_NotifyIconW(NIM_ADD, &nid) ? 1 : 0;
    return t->icon_added;
}

static void tray_show_menu(ui_tray *t, HWND hwnd)
{
    HMENU menu = CreatePopupMenu();
    POINT pt;
    int cmd;

    if (!menu) {
        return;
    }
    (void)AppendMenuW(menu, MF_STRING, 1, t->open);
    (void)AppendMenuW(menu, MF_STRING, 2, t->settings);
    (void)AppendMenuW(menu, MF_STRING, 3, t->event_log);
    (void)AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    (void)AppendMenuW(menu, MF_STRING, 4, t->quit);
    (void)GetCursorPos(&pt);
    (void)SetForegroundWindow(hwnd);
    cmd = (int)TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                              pt.x, pt.y, 0, hwnd, NULL);
    (void)DestroyMenu(menu);
    (void)PostMessageW(hwnd, WM_NULL, 0, 0);
    if (cmd == 1)
        InterlockedExchange(&t->action, UI_TRAY_OPEN);
    else if (cmd == 2)
        InterlockedExchange(&t->action, UI_TRAY_SETTINGS);
    else if (cmd == 3)
        InterlockedExchange(&t->action, UI_TRAY_EVENT_LOG);
    else if (cmd == 4)
        InterlockedExchange(&t->action, UI_TRAY_QUIT);
}

static LRESULT CALLBACK tray_wndproc(HWND hwnd, UINT msg, WPARAM wp,
                                     LPARAM lp)
{
    ui_tray *t = (ui_tray *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);

    if (msg == WM_NCCREATE) {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)lp;

        t = (ui_tray *)cs->lpCreateParams;
        (void)SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)t);
        if (t)
            t->hwnd = hwnd;
        return TRUE;
    }
    if (!t)
        return DefWindowProcW(hwnd, msg, wp, lp);
    if (t->taskbar_created && msg == t->taskbar_created) {
        t->icon_added = 0;
        (void)tray_add_icon(t);
        return 0;
    }
    if (msg == MW_UI_TRAY_CALLBACK) {
        UINT ev = (UINT)LOWORD(lp);

        if (ev == WM_LBUTTONDBLCLK || ev == WM_LBUTTONUP)
            InterlockedExchange(&t->action, UI_TRAY_OPEN);
        else if (ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU)
            tray_show_menu(t, hwnd);
        return 0;
    }
    if (msg == WM_CLOSE) {
        InterlockedExchange(&t->action, UI_TRAY_QUIT);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

ui_tray *ui_tray_create(const char *app_id, const char *icon_name,
                        const char *title, const ui_tray_labels *labels)
{
    ui_tray *t;
    WNDCLASSEXW wc;
    int cx, cy;

    (void)app_id;
    (void)icon_name;
    if (!labels)
        return NULL;
    t = calloc(1, sizeof *t);
    if (!t)
        return NULL;
    if (!widen(labels->open, t->open, sizeof t->open / sizeof t->open[0]) ||
        !widen(labels->settings, t->settings,
               sizeof t->settings / sizeof t->settings[0]) ||
        !widen(labels->event_log, t->event_log,
               sizeof t->event_log / sizeof t->event_log[0]) ||
        !widen(labels->quit, t->quit, sizeof t->quit / sizeof t->quit[0]) ||
        !widen(title ? title : MW_PRODUCT_NAME, t->tip, sizeof t->tip /
               sizeof t->tip[0])) {
        free(t);
        return NULL;
    }
    if (!tray_class[0] &&
        !widen(MW_PRODUCT_SLUG "-tray-window", tray_class,
               sizeof tray_class / sizeof tray_class[0])) {
        free(t);
        return NULL;
    }
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = tray_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = tray_class;
    (void)RegisterClassExW(&wc);
    t->taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
    t->hwnd = CreateWindowExW(0, tray_class, L"", 0, 0, 0, 0, 0, NULL,
                              NULL, wc.hInstance, t);
    if (!t->hwnd) {
        free(t);
        return NULL;
    }
    cx = GetSystemMetrics(SM_CXSMICON);
    cy = GetSystemMetrics(SM_CYSMICON);
    if (cx <= 0)
        cx = 16;
    if (cy <= 0)
        cy = 16;
    t->icon = (HICON)LoadImageW(GetModuleHandleW(NULL),
                                MAKEINTRESOURCEW(MW_UI_TRAY_ICON_ID),
                                IMAGE_ICON, cx, cy, LR_DEFAULTCOLOR);
    if (!t->icon)
        t->icon = LoadIconW(NULL, MAKEINTRESOURCEW(32512));
    if (!tray_add_icon(t)) {
        DestroyWindow(t->hwnd);
        t->hwnd = NULL;
        if (tray_class[0])
            (void)UnregisterClassW(tray_class, GetModuleHandleW(NULL));
        free(t);
        return NULL;
    }
    return t;
}

void ui_tray_poll(ui_tray *tray)
{
    MSG msg;

    if (!tray)
        return;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        (void)TranslateMessage(&msg);
        (void)DispatchMessageW(&msg);
    }
}

ui_tray_action ui_tray_take_action(ui_tray *tray)
{
    LONG a;

    if (!tray)
        return UI_TRAY_NONE;
    a = InterlockedExchange(&tray->action, 0);
    if (a < UI_TRAY_OPEN || a > UI_TRAY_QUIT)
        return UI_TRAY_NONE;
    return (ui_tray_action)a;
}

void ui_tray_destroy(ui_tray *tray)
{
    NOTIFYICONDATAW nid;

    if (!tray)
        return;
    if (tray->hwnd && tray->icon_added) {
        memset(&nid, 0, sizeof nid);
        nid.cbSize = sizeof nid;
        nid.hWnd = tray->hwnd;
        nid.uID = 1;
        (void)Shell_NotifyIconW(NIM_DELETE, &nid);
    }
    if (tray->hwnd)
        (void)DestroyWindow(tray->hwnd);
    if (tray_class[0])
        (void)UnregisterClassW(tray_class, GetModuleHandleW(NULL));
    free(tray);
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
        if (IsIconic(hwnd))
            ShowWindow(hwnd, SW_RESTORE);
        else
            ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);
        SetWindowPos(hwnd, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    }
}
