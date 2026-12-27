/* Windows global panic hotkey helper (F21, WP16). Registers one key combo
 * with RegisterHotKey(NULL, ...) using MOD_NOREPEAT, runs a thread message
 * loop, and on WM_HOTKEY sends the same panic command as the UI button to
 * the service's named pipe. It runs as the normal user, never uses a shell,
 * and is started/stopped from the Settings screen or by hand. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MW_HOTKEY_DEFAULT_COMBO "Ctrl+Alt+P"
#define MW_HOTKEY_PANIC_ID      38
#define MW_HOTKEY_ID            0x4D57

#ifndef MOD_NOREPEAT
#define MOD_NOREPEAT 0x4000
#endif
#ifndef ERROR_HOTKEY_ALREADY_REGISTERED
#define ERROR_HOTKEY_ALREADY_REGISTERED 1409
#endif

static DWORD g_hotkey_thread;

static int ascii_eq_ci(const char *a, const char *b)
{
    size_t i;

    for (i = 0;; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];

        if (ca >= 'A' && ca <= 'Z')
            ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb)
            return 0;
        if (ca == '\0')
            return 1;
    }
}

static unsigned key_name_to_vk(const char *word)
{
    static const struct {
        const char *name;
        unsigned vk;
    } names[] = {
        { "escape", VK_ESCAPE }, { "esc", VK_ESCAPE },
        { "space", VK_SPACE }, { "tab", VK_TAB },
        { "enter", VK_RETURN }, { "return", VK_RETURN },
        { "backspace", VK_BACK }, { "back", VK_BACK },
        { "delete", VK_DELETE }, { "del", VK_DELETE },
        { "insert", VK_INSERT }, { "ins", VK_INSERT },
        { "home", VK_HOME }, { "end", VK_END },
        { "pageup", VK_PRIOR }, { "pgup", VK_PRIOR },
        { "pagedown", VK_NEXT }, { "pgdn", VK_NEXT },
        { "up", VK_UP }, { "arrowup", VK_UP },
        { "down", VK_DOWN }, { "arrowdown", VK_DOWN },
        { "left", VK_LEFT }, { "arrowleft", VK_LEFT },
        { "right", VK_RIGHT }, { "arrowright", VK_RIGHT },
        { "pause", VK_PAUSE }, { "printscreen", VK_SNAPSHOT },
        { "prtsc", VK_SNAPSHOT }, { "capslock", VK_CAPITAL },
        { "minus", VK_OEM_MINUS }, { "equal", VK_OEM_PLUS },
        { "equals", VK_OEM_PLUS }, { "plus", VK_OEM_PLUS },
        { "comma", VK_OEM_COMMA }, { "period", VK_OEM_PERIOD },
        { "slash", VK_OEM_2 }, { "backslash", VK_OEM_5 },
        { "semicolon", VK_OEM_1 }, { "quote", VK_OEM_7 },
        { "backtick", VK_OEM_3 }, { "leftbracket", VK_OEM_4 },
        { "rightbracket", VK_OEM_6 },
    };
    size_t i, len = strlen(word);

    if (len == 1) {
        unsigned char c = (unsigned char)word[0];

        if (c >= 'a' && c <= 'z')
            return (unsigned)(c - 'a' + 'A');
        if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
            return c;
        return 0;
    }
    for (i = 0; i < sizeof names / sizeof names[0]; i++) {
        if (ascii_eq_ci(word, names[i].name))
            return names[i].vk;
    }
    if (len >= 2 && len <= 3 && (word[0] == 'F' || word[0] == 'f')) {
        unsigned n = 0;

        for (i = 1; i < len; i++) {
            if (word[i] < '0' || word[i] > '9')
                return 0;
            n = n * 10u + (unsigned)(word[i] - '0');
        }
        if (n >= 1 && n <= 24)
            return VK_F1 + n - 1u;
    }
    return 0;
}

/* Splits combo on '+': every token but the last is a modifier name
 * (Ctrl/Control, Alt, Shift, Win/Windows/Super), the last is a key name or
 * single character. At least one modifier is required, so a plain letter can
 * never be swallowed system-wide. Returns 1 on success. */
static int parse_combo(const char *combo, unsigned *modifiers, unsigned *vk)
{
    const char *p;
    unsigned mods = 0, key = 0;
    int modifiers_seen = 0;

    if (!combo || !modifiers || !vk)
        return 0;
    if (strlen(combo) > 64)
        return 0;
    p = combo;
    for (;;) {
        const char *plus = strchr(p, '+');
        size_t len = plus ? (size_t)(plus - p) : strlen(p);
        char word[32];
        size_t a = 0, e = len;

        while (a < len && (p[a] == ' ' || p[a] == '\t'))
            a++;
        while (e > a && (p[e - 1] == ' ' || p[e - 1] == '\t'))
            e--;
        if (e <= a || e - a >= sizeof word)
            return 0;
        memcpy(word, p + a, e - a);
        word[e - a] = '\0';
        if (plus != NULL) {
            if (ascii_eq_ci(word, "ctrl") ||
                ascii_eq_ci(word, "control"))
                mods |= MOD_CONTROL;
            else if (ascii_eq_ci(word, "alt"))
                mods |= MOD_ALT;
            else if (ascii_eq_ci(word, "shift"))
                mods |= MOD_SHIFT;
            else if (ascii_eq_ci(word, "win") ||
                     ascii_eq_ci(word, "windows") ||
                     ascii_eq_ci(word, "super"))
                mods |= MOD_WIN;
            else
                return 0;
            modifiers_seen = 1;
            p = plus + 1;
        } else {
            key = key_name_to_vk(word);
            if (key == 0)
                return 0;
            break;
        }
    }
    if (!modifiers_seen || key == 0)
        return 0;
    *modifiers = mods;
    *vk = key;
    return 1;
}

static int send_panic(const char *socket_path)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":38,\"" MW_IPC_F_CMD
                                  "\":\"" MW_IPC_CMD_PANIC "\"}";
    const void *body = NULL;
    size_t len = 0;
    mw_ipc_conn *conn = NULL;
    mw_json_obj reply;
    uint64_t id = 0, ok = 0;
    mw_err rc;

    rc = mw_ipc_client_connect(socket_path, &conn);
    if (rc != MW_OK) {
        fprintf(stderr, "%s-hotkey: cannot reach the service at %s: %s\n",
                MW_PRODUCT_SLUG, socket_path, mw_strerror(rc));
        return 0;
    }
    rc = mw_ipc_conn_send(conn, request, strlen(request));
    if (rc == MW_OK)
        rc = mw_ipc_conn_recv(conn, &body, &len);
    if (rc == MW_OK)
        rc = mw_json_parse(body, len, &reply);
    mw_ipc_conn_close(conn);
    if (rc != MW_OK || !mw_json_uint(&reply, MW_IPC_F_ID, &id) ||
        id != MW_HOTKEY_PANIC_ID || !mw_json_uint(&reply, MW_IPC_F_OK, &ok)) {
        fprintf(stderr, "%s-hotkey: panic reply was not understood\n",
                MW_PRODUCT_SLUG);
        return 0;
    }
    if (ok == 1) {
        fprintf(stderr, "%s-hotkey: panic sent (traffic blocked)\n",
                MW_PRODUCT_SLUG);
        return 1;
    }
    fprintf(stderr,
            "%s-hotkey: the service refused panic (kill switch off?)\n",
            MW_PRODUCT_SLUG);
    return 0;
}

static BOOL WINAPI on_console_ctrl(DWORD type)
{
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) {
        if (g_hotkey_thread != 0)
            (void)PostThreadMessageW(g_hotkey_thread, WM_QUIT, 0, 0);
        return TRUE;
    }
    return FALSE;
}

static void usage(void)
{
    fprintf(stderr,
            "usage: %s-win-hotkey [--socket PATH] [--combo TEXT]\n"
            "  combo: modifiers plus one key, e.g. Ctrl+Alt+P "
            "(default %s)\n"
            "  modifiers: Ctrl, Alt, Shift, Win; keys: A-Z, 0-9, F1-F24,\n"
            "  Escape, Space, Tab, Enter, Backspace, Delete, Insert, Home,\n"
            "  End, PageUp, PageDown, arrows and common punctuation names.\n"
            "  -h, --help  show this usage and exit.\n",
            MW_PRODUCT_SLUG, MW_HOTKEY_DEFAULT_COMBO);
}

int main(int argc, char **argv)
{
    char default_path[512];
    const char *socket_path = NULL;
    const char *combo = MW_HOTKEY_DEFAULT_COMBO;
    unsigned modifiers = 0, vk = 0;
    MSG msg;
    BOOL got;
    int i, rc = 0;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            socket_path = argv[++i];
        } else if (strcmp(argv[i], "--combo") == 0 && i + 1 < argc) {
            combo = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            usage();
            return 0;
        } else {
            usage();
            return 2;
        }
    }
    if (!parse_combo(combo, &modifiers, &vk)) {
        fprintf(stderr,
                "%s-hotkey: invalid combo '%s' (want modifiers plus one"
                " key, e.g. %s)\n",
                MW_PRODUCT_SLUG, combo, MW_HOTKEY_DEFAULT_COMBO);
        return 2;
    }
    if (!socket_path) {
        if (mw_ipc_default_path(default_path, sizeof default_path) != MW_OK) {
            fprintf(stderr, "%s-hotkey: pipe path too long\n",
                    MW_PRODUCT_SLUG);
            return 1;
        }
        socket_path = default_path;
    }

    /* Create this thread's message queue before RegisterHotKey(NULL, ...). */
    (void)PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    if (!RegisterHotKey(NULL, MW_HOTKEY_ID, modifiers | MOD_NOREPEAT, vk)) {
        DWORD err = GetLastError();

        if (err == ERROR_HOTKEY_ALREADY_REGISTERED)
            fprintf(stderr,
                    "%s-hotkey: combo '%s' is already taken by another"
                    " program\n",
                    MW_PRODUCT_SLUG, combo);
        else
            fprintf(stderr,
                    "%s-hotkey: cannot register '%s' (Win32 error %lu)\n",
                    MW_PRODUCT_SLUG, combo, (unsigned long)err);
        return 1;
    }
    g_hotkey_thread = GetCurrentThreadId();
    (void)SetConsoleCtrlHandler(on_console_ctrl, TRUE);
    fprintf(stderr, "%s-hotkey: grabbing %s for panic (service %s)\n",
            MW_PRODUCT_SLUG, combo, socket_path);

    while ((got = GetMessageW(&msg, NULL, 0, 0)) > 0) {
        if (msg.message == WM_HOTKEY &&
            (UINT)msg.wParam == MW_HOTKEY_ID)
            (void)send_panic(socket_path);
    }
    if (got == -1)
        rc = 1;
    (void)UnregisterHotKey(NULL, MW_HOTKEY_ID);
    return rc;
}
