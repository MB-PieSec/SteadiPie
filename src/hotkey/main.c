/* Global panic hotkey helper (F21, M11.5). A small X11 program that grabs
 * one key combination on the root window and, when it is pressed anywhere,
 * sends the daemon the same panic command the UI button uses (block
 * everything, revert the timezone). It runs as the normal user, talks only
 * to the daemon socket, and is started/stopped from the Settings screen or
 * by hand. On Wayland there is no X11 grab to take, so it says so and
 * exits; use the desktop environment's own custom-shortcut feature to run
 * `steadipiectl panic` there instead. */
#define _POSIX_C_SOURCE 200809L

#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <mw/mem.h>
#include <X11/Xlib.h>
#include <X11/XKBlib.h>
#include <X11/keysym.h>
#include <ctype.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define MW_HOTKEY_DEFAULT_COMBO "Super+Shift+P"
#define MW_HOTKEY_PANIC_ID      38

static volatile sig_atomic_t stop_requested;

static void on_signal(int sig)
{
    (void)sig;
    stop_requested = 1;
}

static int grab_failed;

static int on_x_error(Display *display, XErrorEvent *event)
{
    (void)display;
    (void)event;
    grab_failed = 1;
    return 0;
}

/* Splits combo on '+': every token but the last is a modifier name
 * (Super, Ctrl/Control, Alt, Shift), the last is a key name or single
 * character. At least one modifier is required, so a plain letter can
 * never be swallowed system-wide. Returns 1 on success. */
static int parse_combo(const char *combo, unsigned *modifiers,
                       KeySym *keysym)
{
    unsigned mods = 0;
    int modifiers_seen = 0;

    if (!combo || !modifiers || !keysym)
        return 0;
    *modifiers = 0;
    *keysym = 0;
    {
        const char *p = combo;
        int ntokens = 0;

        while (*p) {
            const char *plus = strchr(p, '+');
            size_t len = plus ? (size_t)(plus - p) : strlen(p);
            char word[24];
            int last = plus == NULL;

            while (len > 0 && isspace((unsigned char)*p)) {
                p++;
                len--;
            }
            while (len > 0 && isspace((unsigned char)p[len - 1]))
                len--;
            if (len == 0 || len >= sizeof word)
                return 0;
            memcpy(word, p, len);
            word[len] = '\0';
            ntokens++;
            if (!last) {
                if (strcasecmp(word, "super") == 0)
                    mods |= Mod4Mask;
                else if (strcasecmp(word, "ctrl") == 0 ||
                         strcasecmp(word, "control") == 0)
                    mods |= ControlMask;
                else if (strcasecmp(word, "alt") == 0)
                    mods |= Mod1Mask;
                else if (strcasecmp(word, "shift") == 0)
                    mods |= ShiftMask;
                else
                    return 0;
                modifiers_seen = 1;
            } else {
                KeySym ks = XStringToKeysym(word);

                if (ks == NoSymbol && len == 1)
                    ks = (KeySym)(unsigned char)word[0];
                if (ks == NoSymbol)
                    return 0;
                *keysym = ks;
            }
            if (!plus)
                break;
            p = plus + 1;
        }
        if (ntokens == 0 || !modifiers_seen || *keysym == 0)
            return 0;
    }
    *modifiers = mods;
    return 1;
}

static int send_panic(const char *socket_path)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":38,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_PANIC "\"}";
    const void *body = NULL;
    size_t len = 0;
    mw_ipc_conn *conn = NULL;
    mw_json_obj reply;
    uint64_t id = 0, ok = 0;
    mw_err rc;

    rc = mw_ipc_client_connect(socket_path, &conn);
    if (rc != MW_OK) {
        fprintf(stderr, "%s-hotkey: cannot reach the daemon at %s: %s\n",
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
            "%s-hotkey: the daemon refused panic (kill switch off?)\n",
            MW_PRODUCT_SLUG);
    return 0;
}

/* One panic per physical press: with detectable auto-repeat the server sends
 * repeated KeyPress events without a release, so `pressed` suppresses them
 * until the real KeyRelease. If the server lacks detectable repeat, its
 * synthetic repeat pairs share one timestamp; ignore a matching press that
 * immediately follows a release at the same time. */
typedef struct hotkey_press_state {
    int pressed;
    int have_release;
    Time last_release;
} hotkey_press_state;

static int hotkey_key_event(int type, KeyCode keycode, unsigned state,
                            Time time, KeyCode want_keycode,
                            unsigned want_modifiers, int detectable,
                            hotkey_press_state *press)
{
    const unsigned mask = ShiftMask | ControlMask | Mod1Mask | Mod4Mask;

    if (!press)
        return 0;
    if (type == KeyRelease) {
        if (keycode != want_keycode)
            return 0;
        press->pressed = 0;
        press->have_release = 1;
        press->last_release = time;
        return 0;
    }
    if (type != KeyPress || keycode != want_keycode)
        return 0;
    if ((state & mask) != want_modifiers)
        return 0;
    if (press->pressed)
        return 0;
    if (!detectable && press->have_release && time == press->last_release)
        return 0;
    press->pressed = 1;
    return 1;
}

static void usage(void)
{
    fprintf(stderr,
            "usage: %s-hotkey [--socket PATH] [--combo TEXT]\n"
            "  combo: modifiers plus one key, e.g. Super+Shift+P "
            "(default %s)\n"
            "  -h, --help  show this usage and exit.\n",
            MW_PRODUCT_SLUG, MW_HOTKEY_DEFAULT_COMBO);
}

int main(int argc, char **argv)
{
    static const struct timespec tick = { 0, 50 * 1000 * 1000 };
    char default_path[128];
    const char *socket_path = NULL;
    const char *combo = MW_HOTKEY_DEFAULT_COMBO;
    unsigned modifiers = 0;
    KeySym keysym = 0;
    Display *display;
    Window root;
    KeyCode keycode;
    Bool detectable = False;
    hotkey_press_state press;
    int i;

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
    if (!parse_combo(combo, &modifiers, &keysym)) {
        fprintf(stderr, "%s-hotkey: invalid combo '%s' "
                        "(want modifiers plus one key, e.g. %s)\n",
                MW_PRODUCT_SLUG, combo, MW_HOTKEY_DEFAULT_COMBO);
        return 2;
    }
    if (!socket_path) {
        if (mw_ipc_default_path(default_path, sizeof default_path) != MW_OK) {
            fprintf(stderr, "%s-hotkey: socket path too long\n",
                    MW_PRODUCT_SLUG);
            return 1;
        }
        socket_path = default_path;
    }

    display = XOpenDisplay(NULL);
    if (!display) {
        fprintf(stderr,
                "%s-hotkey: cannot open the X display. A global hotkey "
                "needs X11; under Wayland, bind your desktop's custom "
                "shortcut to `%sctl panic` instead.\n",
                MW_PRODUCT_SLUG, MW_PRODUCT_SLUG);
        return 1;
    }
    if (getenv("WAYLAND_DISPLAY")) {
        /* XWayland grabs only fire for X11 windows, not the Wayland
         * session at large; warn but keep trying for X11-only desktops
         * that happen to export both. */
        fprintf(stderr,
                "%s-hotkey: warning: a Wayland session is detected; this "
                "grab only sees X11 windows. For a true global shortcut, "
                "bind `%sctl panic` in your desktop's shortcut settings.\n",
                MW_PRODUCT_SLUG, MW_PRODUCT_SLUG);
    }
    memset(&press, 0, sizeof press);
    (void)XkbSetDetectableAutoRepeat(display, True, &detectable);
    keycode = XKeysymToKeycode(display, keysym);
    if (keycode == 0) {
        fprintf(stderr, "%s-hotkey: key '%s' has no keycode on this "
                        "keyboard\n",
                MW_PRODUCT_SLUG, combo);
        XCloseDisplay(display);
        return 1;
    }

    root = DefaultRootWindow(display);
    XSetErrorHandler(on_x_error);
    grab_failed = 0;
    /* CapsLock (LockMask) and NumLock (Mod2Mask) states must not stop the
     * grab from firing, so grab all four combinations. */
    {
        unsigned extras[4] = { 0, LockMask, Mod2Mask, LockMask | Mod2Mask };
        int k;

        for (k = 0; k < 4; k++)
            XGrabKey(display, keycode, modifiers | extras[k], root, False,
                     GrabModeAsync, GrabModeAsync);
    }
    XSync(display, False);
    XSetErrorHandler(NULL);
    if (grab_failed) {
        fprintf(stderr,
                "%s-hotkey: combo '%s' is already taken by another "
                "program\n",
                MW_PRODUCT_SLUG, combo);
        XCloseDisplay(display);
        return 1;
    }

    {
        struct sigaction sa;

        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_signal;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0; /* no SA_RESTART: the wait below must wake */
        (void)sigaction(SIGTERM, &sa, NULL);
        (void)sigaction(SIGINT, &sa, NULL);
    }

    fprintf(stderr, "%s-hotkey: grabbing %s for panic (daemon %s)\n",
            MW_PRODUCT_SLUG, combo, socket_path);
    while (!stop_requested) {
        while (XPending(display) > 0 && !stop_requested) {
            XEvent event;

            XNextEvent(display, &event);
            if ((event.type == KeyPress || event.type == KeyRelease) &&
                hotkey_key_event(event.type, event.xkey.keycode,
                                 event.xkey.state, event.xkey.time, keycode,
                                 modifiers, detectable ? 1 : 0, &press))
                (void)send_panic(socket_path);
        }
        (void)nanosleep(&tick, NULL);
    }

    {
        unsigned extras[4] = { 0, LockMask, Mod2Mask, LockMask | Mod2Mask };
        int k;

        for (k = 0; k < 4; k++)
            XUngrabKey(display, keycode, modifiers | extras[k], root);
    }
    XCloseDisplay(display);
    return 0;
}
