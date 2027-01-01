#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
/* The frame loop: window, the one-second refresh, and the shell. Navigation
 * and the page registry live in shell.c. */
#include <cui/cui_app.h>
#include <mw/branding.h>
#include <mw/ipc.h>
#ifndef _WIN32
#include <signal.h>
#else
#include <windows.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "daemon_client.h"
#include "instance.h"
#include "refresh.h"
#include "shell.h"
#include "tray.h"
#include "ui.h"
#include "window.h"

#ifdef _WIN32
static volatile int quit_signal;

static void install_signal_handlers(void)
{
}
#else
static volatile sig_atomic_t quit_signal;

static void handle_signal(int sig)
{
    (void)sig;
    quit_signal = 1;
}

static void install_signal_handlers(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
}
#endif

/* Applied once per change, not per frame: following the system theme asks the
 * desktop for its setting, which is not free. */
static void apply_appearance(cui_app *app, cui_ctx *ui,
                             const appearance_settings_state *look, int *theme,
                             int *accent, int *motion)
{
    if (!look->ok)
        return;
    if (look->theme != *theme) {
        *theme = look->theme;
        if (look->theme == 2) {
            cui_app_follow_system_theme(app, true);
        } else {
            cui_app_follow_system_theme(app, false);
            cui_set_theme(ui, look->theme == 0 ? CUI_THEME_LIGHT
                                              : CUI_THEME_DARK);
        }
    }
    if (look->accent != *accent) {
        *accent = look->accent;
        cui_set_accent(ui, (cui_accent)look->accent);
    }
    if (look->reduce_motion != *motion) {
        *motion = look->reduce_motion;
        cui_set_reduced_motion(ui, look->reduce_motion != 0);
    }
}

static ui_tray *ensure_tray(ui_tray *tray)
{
    if (tray)
        return tray;
    return ui_tray_create(MW_PRODUCT_SLUG, MW_PRODUCT_SLUG,
                          MW_PRODUCT_NAME,
                          &(ui_tray_labels){
                              text.tray_open, text.tray_settings,
                              text.tray_event_log, text.tray_quit });
}

/* Wait while the window is closed and only the tray indicator is visible.
 * GTK dispatches tray/menu callbacks from its own main context, so poll it
 * alongside the single-instance socket. */
static ui_tray_action wait_in_tray(ui_tray *tray, ui_instance *instance)
{
    while (!quit_signal) {
        ui_tray_action action;

        ui_tray_poll(tray);
        action = ui_tray_take_action(tray);
        if (action != UI_TRAY_NONE)
            return action;
        if (ui_instance_poll(instance))
            return UI_TRAY_OPEN;
#ifdef _WIN32
        Sleep(50);
#else
        {
            struct timespec ts = { 0, 50 * 1000 * 1000L };

            if (nanosleep(&ts, NULL) != 0 && quit_signal)
                break;
        }
#endif
    }
    return UI_TRAY_QUIT;
}

#ifndef NDEBUG
/* Harness-only window size, "1280x800". The screenshot script uses it for
 * the wide and minimum-size captures; invalid values keep the default. */
static int window_size(const char *value, int *width, int *height)
{
    int w = 0, h = 0;
    char tail = 0;

    if (!value || sscanf(value, "%dx%d%c", &w, &h, &tail) != 2)
        return 0;
    if (w < 900 || h < 600 || w > 4096 || h > 4096)
        return 0;
    *width = w;
    *height = h;
    return 1;
}
#endif

#ifndef NDEBUG
/* Screenshot runs pick the theme explicitly; the demo state otherwise keeps
 * its real Settings appearance value (dark). */
static void demo_theme_from_env(dashboard_state *dashboard)
{
    const char *theme = getenv("CUI_THEME");

    if (theme && strcmp(theme, "light") == 0)
        dashboard->appearance.theme = 0;
    else if (theme && strcmp(theme, "dark") == 0)
        dashboard->appearance.theme = 1;
}
#endif

static void usage(void)
{
    fprintf(stderr,
            "usage: %s [-h|--help] [--minimized]\n"
            "  Opens the %s desktop window.\n"
            "  --minimized  Start in the system tray without showing the window.\n",
            MW_PRODUCT_SLUG, MW_PRODUCT_NAME);
}

int main(int argc, char **argv)
{
    cui_app *app = NULL;
    dashboard_state dashboard = {0};
    char socket_path[128];
    double refresh_at = 0.0;
    int last_tab = 0;
    /* One drawn frame before the first fetch: the loading skeleton is on
     * screen while the blocking daemon call runs, not only in the source. */
    int fetch_wait = 1;
    const char *demo = NULL;
    int width = 1100, height = 720;
    int start_minimized = 0;
    int interactive = 1;
    int show_window = 1;
    int quitting = 0;
    page pages[MW_PAGE_COUNT];
    int page_count = shell_pages(pages, MW_PAGE_COUNT);
    int applied_theme, applied_accent, applied_motion;
    ui_tray *tray = NULL;
    ui_instance *instance = NULL;
    cui_window_placement placement;
    int have_placement = 0;

#ifdef _WIN32
    ui_desktop_init();
#endif
    if (argc > 1) {
        if (argc == 2 && (strcmp(argv[1], "-h") == 0 ||
                          strcmp(argv[1], "--help") == 0)) {
            usage();
            return 0;
        }
        if (argc == 2 && strcmp(argv[1], "--minimized") == 0) {
            start_minimized = 1;
        } else {
            usage();
            return 2;
        }
    }

#ifndef NDEBUG
    demo = getenv("MW_UI_DEMO_STATE");
    (void)window_size(getenv("MW_UI_WINDOW_SIZE"), &width, &height);
#endif
    if (demo)
        interactive = 0;
#ifndef NDEBUG
    if (getenv("CUI_SCREENSHOT"))
        interactive = 0;
#endif

    if (mw_ipc_default_path(socket_path, sizeof socket_path) != MW_OK)
        return 1;
    if (demo && !demo_apply(&dashboard, demo)) {
        fprintf(stderr, "unknown MW_UI_DEMO_STATE: %s\n", demo);
        return 1;
    }
#ifndef NDEBUG
    if (demo)
        demo_theme_from_env(&dashboard);
#endif
    if (!demo) {
        dashboard.appearance.theme = 1;
        daemon_client_begin_cycle(MW_UI_IPC_TIMEOUT_MS,
                                  MW_UI_IPC_TIMEOUT_MS);
        (void)read_appearance_settings(socket_path, &dashboard.appearance, 1);
        daemon_client_end_cycle();
    }
    if (interactive) {
        install_signal_handlers();
        if (ui_instance_acquire(&instance) == 0)
            return 0;
        if (start_minimized) {
            tray = ensure_tray(tray);
            if (tray)
                show_window = 0;
        }
    }

    while (!quitting && !quit_signal) {
        if (!show_window) {
            ui_tray_action action = wait_in_tray(tray, instance);

            if (action == UI_TRAY_QUIT) {
                quitting = 1;
                break;
            }
            if (action == UI_TRAY_SETTINGS)
                dashboard.tab = MW_PAGE_SETTINGS;
            else if (action == UI_TRAY_EVENT_LOG)
                dashboard.tab = MW_PAGE_EVENT_LOG;
            show_window = 1;
            continue;
        }
        app = cui_app_create(&(cui_app_desc){
            .title = MW_PRODUCT_NAME, .width = width, .height = height,
            .min_width = 900, .min_height = 600,
            .app_id = MW_PRODUCT_SLUG,
            .placement = have_placement ? &placement : NULL,
            .theme = dashboard.appearance.theme == 0 ? CUI_THEME_LIGHT
                                                     : CUI_THEME_DARK,
            .accent = (cui_accent)dashboard.appearance.accent,
            .follow_system_theme = dashboard.appearance.theme == 2 });
        if (!app) {
            quitting = 1;
            break;
        }
        /* A recreated CUI context resets cui_time(); do not carry a notice
         * whose 60-second deadline was measured with the previous clock. */
        dashboard.notice = NULL;
        dashboard.notice_tone = CUI_TONE_NEUTRAL;
        dashboard.notice_until = 0.0;
        if (!demo)
            ui_action_set_async(1);
        applied_theme = -1;
        applied_accent = -1;
        applied_motion = -1;
        refresh_at = 0.0;
        fetch_wait = 1;
        /* Force the first frame to refresh whichever tab opens. */
        last_tab = demo ? dashboard.tab : -1;
        while (!quitting && cui_app_frame(app)) {
            cui_ctx *ui = cui_app_ui(app);
            double now;
            ui_tray_action tray_action = UI_TRAY_NONE;

            if (quit_signal) {
                quitting = 1;
                break;
            }
            if (tray) {
                ui_tray_poll(tray);
                tray_action = ui_tray_take_action(tray);
                if (tray_action == UI_TRAY_QUIT) {
                    quitting = 1;
                    break;
                }
                if (tray_action == UI_TRAY_SETTINGS)
                    dashboard.tab = MW_PAGE_SETTINGS;
                else if (tray_action == UI_TRAY_EVENT_LOG)
                    dashboard.tab = MW_PAGE_EVENT_LOG;
                if (tray_action == UI_TRAY_OPEN ||
                    tray_action == UI_TRAY_SETTINGS ||
                    tray_action == UI_TRAY_EVENT_LOG)
                    ui_window_bring_to_front(app);
            }
            if (instance && ui_instance_poll(instance))
                ui_window_bring_to_front(app);
            now = cui_time(ui);
            if (dashboard.tab != last_tab) {
                last_tab = dashboard.tab;
                dashboard.refresh_now = 1;
                /* A tab the user just opened has not been fetched for this
                 * visit: its page shows the loading state until the read. */
                fetch_wait = 1;
                dashboard.health.checked = 0;
                if (dashboard.connected || demo) {
                    dashboard.settings_checked = 0;
                    dashboard.profiles.checked = 0;
                    dashboard.rules.checked = 0;
                    dashboard.apps.checked = 0;
                    dashboard.browser.checked = 0;
                    dashboard.leak.checked = 0;
                    dashboard.history.checked = 0;
                }
            }

            if (!demo)
                ui_action_poll(ui, &dashboard);
            if (fetch_wait > 0) {
                fetch_wait--;
            } else if (dashboard.refresh_now || now >= refresh_at) {
                if (demo) {
                    (void)demo_apply(&dashboard, demo);
#ifndef NDEBUG
                    demo_theme_from_env(&dashboard);
#endif
                } else
                    dashboard_refresh(socket_path, &dashboard, now);
                dashboard.refresh_now = 0;
                refresh_at = now + 1.0;
            }
            if (!demo && dashboard.history.mismatch_raise) {
                dashboard.history.mismatch_raise = false;
                ui_window_bring_to_front(app);
            }
            if (!demo && dashboard.tab == MW_PAGE_LEAK &&
                dashboard.connected && !dashboard.leak.checked &&
                !ui_action_busy())
                leak_request(ui, socket_path, &dashboard);
            if (!demo && dashboard.tab == MW_PAGE_HEALTH &&
                !dashboard.health.checked && !dashboard.health.running &&
                !ui_action_busy())
                health_request(ui, socket_path, &dashboard);

            apply_appearance(app, ui, &dashboard.appearance, &applied_theme,
                             &applied_accent, &applied_motion);
            /* Reap finished launcher children on every tab, not only on Apps. */
            apps_reap(&dashboard.apps);
            browser_reap(&dashboard.browser);
            draw_content(ui, pages, page_count, socket_path, &dashboard);
            cui_request_wakeup(ui, 1.0f);
        }
        if (cui_app_placement(app, &placement))
            have_placement = 1;
        cui_app_destroy(app);
        app = NULL;
        /* Textures belong to the destroyed CUI context; recreate lazily. */
        dashboard.brand_ui = NULL;
        dashboard.brand_logo_light = 0;
        dashboard.brand_logo_dark = 0;
        dashboard.brand_github = 0;
        dashboard.brand_heart = 0;
        if (quitting || quit_signal || !interactive)
            break;
        tray = ensure_tray(tray);
        if (!tray)
            break;
        show_window = 0;
    }
    ui_tray_destroy(tray);
    ui_instance_close(instance);
    return 0;
}
