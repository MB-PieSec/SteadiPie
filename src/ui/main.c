/* The frame loop: window, the one-second refresh, and the shell. Navigation
 * and the page registry live in shell.c. */
#include <cui/cui_app.h>
#include <mw/branding.h>
#include <mw/ipc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "daemon_client.h"
#include "refresh.h"
#include "shell.h"
#include "ui.h"
#include "window.h"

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

static void usage(void)
{
    fprintf(stderr,
            "usage: %s [-h|--help]\n"
            "  Opens the %s desktop window.\n",
            MW_PRODUCT_SLUG, MW_PRODUCT_NAME);
}

int main(int argc, char **argv)
{
    cui_app *app;
    dashboard_state dashboard = {0};
    char socket_path[128];
    double refresh_at = 0.0;
    int last_tab = 0;
    /* One drawn frame before the first fetch: the loading skeleton is on
     * screen while the blocking daemon call runs, not only in the source. */
    int fetch_wait = 1;
    const char *demo = NULL;
    int width = 1100, height = 720;
    page pages[MW_PAGE_COUNT];
    int page_count = shell_pages(pages, MW_PAGE_COUNT);
    int applied_theme, applied_accent, applied_motion;

    if (argc > 1) {
        if (argc == 2 && (strcmp(argv[1], "-h") == 0 ||
                          strcmp(argv[1], "--help") == 0)) {
            usage();
            return 0;
        }
        usage();
        return 2;
    }

#ifndef NDEBUG
    demo = getenv("MW_UI_DEMO_STATE");
    (void)window_size(getenv("MW_UI_WINDOW_SIZE"), &width, &height);
#endif

    if (mw_ipc_default_path(socket_path, sizeof socket_path) != MW_OK)
        return 1;
    if (demo && !demo_apply(&dashboard, demo)) {
        fprintf(stderr, "unknown MW_UI_DEMO_STATE: %s\n", demo);
        return 1;
    }
    if (demo)
        last_tab = dashboard.tab;
    /* Dark until the daemon says otherwise, so an unreachable daemon does not
     * change how the window looks. */
    if (!demo) {
        dashboard.appearance.theme = 1;
        daemon_client_begin_cycle(MW_UI_IPC_TIMEOUT_MS,
                                  MW_UI_IPC_TIMEOUT_MS);
        (void)read_appearance_settings(socket_path, &dashboard.appearance, 1);
        daemon_client_end_cycle();
    }
    app = cui_app_create(&(cui_app_desc){
        .title = MW_PRODUCT_NAME, .width = width, .height = height,
        .min_width = 900, .min_height = 600,
        .theme = dashboard.appearance.theme == 0 ? CUI_THEME_LIGHT
                                                 : CUI_THEME_DARK,
        .accent = (cui_accent)dashboard.appearance.accent,
        .follow_system_theme = dashboard.appearance.theme == 2 });
    if (!app)
        return 1;
    if (!demo)
        ui_action_set_async(1);
    cui_set_reduced_motion(cui_app_ui(app),
                           dashboard.appearance.reduce_motion != 0);
    applied_theme = dashboard.appearance.theme;
    applied_accent = dashboard.appearance.accent;
    applied_motion = dashboard.appearance.reduce_motion;

    while (cui_app_frame(app)) {
        cui_ctx *ui = cui_app_ui(app);
        double now = cui_time(ui);
        if (dashboard.tab != last_tab) {
            last_tab = dashboard.tab;
            dashboard.refresh_now = 1;
            /* A tab the user just opened has not been fetched for this visit:
             * its page shows the loading state until the read below. */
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
            if (demo)
                (void)demo_apply(&dashboard, demo);
            else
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
    cui_app_destroy(app);
    return 0;
}
