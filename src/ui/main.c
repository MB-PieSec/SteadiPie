/* The frame loop: window, the one-second refresh, and the shell. Navigation
 * and the page registry live in shell.c. */
#include <cui/cui_app.h>
#include <mw/branding.h>
#include <mw/ipc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "daemon_client.h"
#include "shell.h"
#include "ui.h"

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
        (void)read_appearance_settings(socket_path, &dashboard.appearance, 1);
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
            dashboard.settings_checked = 0;
            dashboard.profiles.checked = 0;
            dashboard.rules.checked = 0;
            dashboard.apps.checked = 0;
            dashboard.browser.checked = 0;
            dashboard.leak.checked = 0;
            dashboard.history.checked = 0;
        }

        if (fetch_wait > 0) {
            fetch_wait--;
        } else if (dashboard.refresh_now || now >= refresh_at) {
            if (demo) {
                (void)demo_apply(&dashboard, demo);
            } else {
                {
                    char daemon_version[MW_IPC_MAX_VERSION];
                    int hello = read_hello(socket_path, daemon_version,
                                           sizeof daemon_version);

                    dashboard.version_mismatch = hello < 0;
                    dashboard.connected = hello == 1 &&
                        read_status(socket_path, &dashboard.status);
                }
                dashboard.status_checked = 1;
                dashboard.events_ok =
                    read_events(socket_path, dashboard.events,
                                sizeof dashboard.events);
                dashboard.events_checked = 1;
                dashboard.unsafe_ok =
                    read_unsafe_periods(socket_path, dashboard.unsafe_periods,
                                        sizeof dashboard.unsafe_periods);
                dashboard.unsafe_checked = 1;
                /* Read on every tab: the look is not owned by the page. */
                dashboard.appearance.ok = read_appearance_settings(
                    socket_path, &dashboard.appearance,
                    !dashboard.appearance.loaded);
                if (dashboard.appearance.ok)
                    dashboard.appearance.loaded = 1;
                if (dashboard.tab == 2) {
                    dashboard.settings.ok =
                        read_settings(socket_path, &dashboard.settings,
                                      !dashboard.settings.loaded);
                    dashboard.kill_switch.ok = read_kill_switch_settings(
                        socket_path, &dashboard.kill_switch,
                        !dashboard.kill_switch.loaded);
                    dashboard.reconnect.ok = read_reconnect_settings(
                        socket_path, &dashboard.reconnect,
                        !dashboard.reconnect.loaded);
                    dashboard.dns.ok =
                        read_dns_settings(socket_path, &dashboard.dns,
                                          !dashboard.dns.loaded);
                    dashboard.geo.ok =
                        read_geo_settings(socket_path, &dashboard.geo,
                                          !dashboard.geo.loaded);
                    /* While a check is in flight the form reloads each
                     * refresh so the verdict lands as soon as it does. */
                    dashboard.reputation.ok = read_reputation_settings(
                        socket_path, &dashboard.reputation,
                        !dashboard.reputation.loaded ||
                            dashboard.reputation.checking);
                    dashboard.tz.ok =
                        read_tz_status(socket_path, &dashboard.tz,
                                       !dashboard.tz.loaded);
                    if (dashboard.settings.ok)
                        dashboard.settings.loaded = 1;
                    if (dashboard.kill_switch.ok)
                        dashboard.kill_switch.loaded = 1;
                    if (dashboard.reconnect.ok)
                        dashboard.reconnect.loaded = 1;
                    if (dashboard.dns.ok)
                        dashboard.dns.loaded = 1;
                    if (dashboard.geo.ok)
                        dashboard.geo.loaded = 1;
                    if (dashboard.reputation.ok)
                        dashboard.reputation.loaded = 1;
                    if (dashboard.tz.ok)
                        dashboard.tz.loaded = 1;
                    dashboard.settings_checked = 1;
                } else {
                    /* Reload the form next visit. */
                    dashboard.settings.loaded = 0;
                    dashboard.kill_switch.loaded = 0;
                    dashboard.reconnect.loaded = 0;
                    dashboard.dns.loaded = 0;
                    dashboard.geo.loaded = 0;
                    dashboard.reputation.loaded = 0;
                    dashboard.tz.loaded = 0;
                    dashboard.appearance.loaded = 0;
                    dashboard.settings_checked = 0;
                }
                if (dashboard.tab == 3 && !dashboard.profiles.loaded) {
                    dashboard.profiles.ok =
                        read_profiles(socket_path, &dashboard.profiles);
                    dashboard.profiles.loaded = dashboard.profiles.ok;
                    dashboard.profiles.checked = 1;
                } else if (dashboard.tab != 3) {
                    dashboard.profiles.loaded = 0;
                    dashboard.profiles.checked = 0;
                }
                if (dashboard.tab == MW_PAGE_APPS) {
                    if (!dashboard.apps.loaded) {
                        dashboard.apps.ok =
                            read_apps(socket_path, &dashboard.apps);
                        dashboard.apps.loaded = dashboard.apps.ok;
                        dashboard.apps.checked = 1;
                    }
                } else {
                    dashboard.apps.loaded = 0;
                    dashboard.apps.checked = 0;
                }
                if (dashboard.tab == MW_PAGE_BROWSER) {
                    if (!dashboard.browser.loaded) {
                        dashboard.browser.ok = read_browser_status(
                            socket_path, &dashboard.browser);
                        dashboard.browser.loaded = dashboard.browser.ok;
                        dashboard.browser.checked = 1;
                        /* Profile names for the hardened-launch card. */
                        dashboard.browser.profiles.ok = read_profiles(
                            socket_path, &dashboard.browser.profiles);
                        if (dashboard.browser.profiles.ok &&
                            dashboard.browser.profiles.set.count > 0 &&
                            !dashboard.browser.launch_profile[0])
                            (void)snprintf(
                                dashboard.browser.launch_profile,
                                sizeof dashboard.browser.launch_profile,
                                "%s",
                                dashboard.browser.profiles.set.items[0].name);
                    }
                } else {
                    dashboard.browser.loaded = 0;
                    dashboard.browser.checked = 0;
                }
                if (dashboard.tab == MW_PAGE_LEAK) {
                    /* A run is a snapshot of the daemon's view; leaving the
                     * page and coming back asks again. */
                    if (!dashboard.leak.checked)
                        leak_refresh(socket_path, &dashboard.leak);
                } else {
                    dashboard.leak.checked = 0;
                }
                if (dashboard.tab == 4) {
                    if (!dashboard.rules.loaded) {
                        dashboard.rules.ok =
                            read_rules(socket_path, &dashboard.rules);
                        dashboard.rules.loaded = dashboard.rules.ok;
                        dashboard.rules.checked = 1;
                    }
                    /* The rule editor names the timezone a required profile
                     * brings (M8.4), so keep a display copy of the profiles. */
                    dashboard.rules.profiles_ok =
                        read_profiles(socket_path, &dashboard.rules.profiles);
                } else {
                    dashboard.rules.loaded = 0;
                    dashboard.rules.checked = 0;
                }
                /* Read on every tab: the dashboard shows the locked banner too,
                 * and a lock/unlock changes what the resolver enforces. */
                dashboard.history.ok =
                    read_history(socket_path, &dashboard.history);
                dashboard.history.checked = 1;
                /* The browsable list (M7.4) is only needed on its page, and is
                 * re-read whenever the count changed under us. */
                if (dashboard.tab == 5 && dashboard.history.ok &&
                    !dashboard.history.locked) {
                    if (!dashboard.history.sites_loaded ||
                        dashboard.history.sites_count !=
                            dashboard.history.count)
                        dashboard.history.sites_loaded =
                            read_sites(socket_path, &dashboard.history);
                } else {
                    dashboard.history.sites_loaded = 0;
                }
                /* Site mismatch (M7.3): one dialog per newly blocked site. A
                 * sequence number lower than the last one means the daemon
                 * restarted and counted from zero again. */
                if (dashboard.history.ok && !dashboard.history.locked &&
                    read_mismatch(socket_path,
                                  &dashboard.history.mismatch)) {
                    if (dashboard.history.mismatch.seq <
                        dashboard.history.mismatch_seen)
                        dashboard.history.mismatch_seen = 0;
                    if (dashboard.history.mismatch.seq >
                        dashboard.history.mismatch_seen) {
                        dashboard.history.mismatch_seen =
                            dashboard.history.mismatch.seq;
                        dashboard.history.mismatch_dialog = true;
                    }
                }
            }
            dashboard.refresh_now = 0;
            refresh_at = now + 1.0;
        }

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
