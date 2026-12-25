/* Drives the Browser panel's real drawing code with synthetic mouse
 * input: mode segmented + gated Apply failure, launch validation
 * (unknown profile, daemon unreachable), launching the stub launcher and
 * the running badge/reap cycle. */
#define _DEFAULT_SOURCE
#define main ui_main_unused
#include "../src/ui/strings.c"
#include "../src/ui/daemon_client.c"
#include "../src/ui/page_browser.c"
#undef main

#include <cui/cui_render.h>
#include "ui_fake_daemon.h"
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int failed;

#define CHECK(cond) do { \
    if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failed++; } \
} while (0)

static void wait_ms(long ms)
{
    struct timespec ts;

    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0)
        ;
}

static void frames(cui_ctx *ui, dashboard_state *d, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        cui_begin_frame(ui, 1.0f / 60.0f);
        draw_browser(ui, "/tmp/no-such-socket", d);
        cui_end_frame(ui);
    }
}

static void click_at(cui_ctx *ui, dashboard_state *d, float x, float y)
{
    cui_input_mouse_move(ui, x, y);
    frames(ui, d, 1);
    cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
    frames(ui, d, 1);
    cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
    frames(ui, d, 3);
}

static void click(cui_ctx *ui, dashboard_state *d, const char *id)
{
    cui_rect r = cui_get_rect(ui, cui_make_id(ui, id));

    click_at(ui, d, r.x + r.w / 2, r.y + r.h / 2);
}

int main(void)
{
    cui_sw_renderer *sw = cui_sw_create();
    cui_ctx *ui = cui_create(&(cui_ctx_desc){ .renderer = cui_sw_iface(sw) });
    dashboard_state d;

    memset(&d, 0, sizeof d);
    d.connected = 1;
    d.browser.ok = 1;
    d.browser.mode = 3;
    d.browser.form_mode = 3;
    d.browser.profiles.ok = 1;
    d.browser.profiles.set.count = 1;
    (void)snprintf(d.browser.profiles.set.items[0].name,
                   sizeof d.browser.profiles.set.items[0].name, "%s",
                   "berlin");
    (void)snprintf(d.browser.launch_profile,
                   sizeof d.browser.launch_profile, "%s", "berlin");
    cui_set_viewport(ui, 480, 2000, 1);
    cui_set_reduced_motion(ui, true);
    frames(ui, &d, 3); /* loading card */
    d.browser.checked = 1;
    frames(ui, &d, 3);
    CHECK(cui_get_rect(ui, cui_make_id(ui, text.browser_save)).y <
          cui_get_rect(ui, cui_make_id(ui, "b_mode")).y);
    CHECK(cui_get_rect(ui, cui_make_id(ui, text.browser_launch)).y <
          cui_get_rect(ui, cui_make_id(ui, "b_profile")).y);

    /* Segmented mode control: clicking the third segment (Hardened)
     * flips form_mode and marks the form dirty. */
    {
        cui_rect r = cui_get_rect(ui, cui_make_id(ui, "b_mode"));

        CHECK(r.w > 0);
        click_at(ui, &d, r.x + r.w * (2.5f / 4.0f), r.y + r.h / 2);
        CHECK(d.browser.form_mode == 2);
        CHECK(d.browser.dirty == 1);
    }

    /* Apply against a dead socket: inline danger notice, still dirty. */
    click(ui, &d, text.browser_save);
    CHECK(d.browser.notice == text.browser_unavailable);
    CHECK(d.browser.notice_tone == CUI_TONE_DANGER);
    CHECK(d.browser.dirty == 1);
    d.browser.notice = NULL;

    /* Unknown profile is refused before any fork. */
    (void)snprintf(d.browser.launch_profile,
                   sizeof d.browser.launch_profile, "%s", "nope");
    frames(ui, &d, 2);
    click(ui, &d, text.browser_launch);
    CHECK(!d.browser.running && d.browser.pid == 0);
    CHECK(d.browser.notice == text.browser_launch_invalid);

    /* Disconnected daemon: its own message, still no fork. */
    (void)snprintf(d.browser.launch_profile,
                   sizeof d.browser.launch_profile, "%s", "berlin");
    d.connected = 0;
    frames(ui, &d, 2);
    click(ui, &d, text.browser_launch);
    CHECK(!d.browser.running);
    CHECK(d.browser.notice == text.apps_launch_unreachable);

    /* Connected launch starts the stub launcher; badge names the profile
     * snapshot and re-launch is disabled while running. */
    d.connected = 1;
    frames(ui, &d, 2);
    click(ui, &d, text.browser_launch);
    CHECK(d.browser.running == 1 && d.browser.pid > 0);
    CHECK(strstr(d.browser.running_label, "berlin") != NULL);
    CHECK(d.browser.notice == NULL);
    {
        pid_t started = d.browser.pid;

        click(ui, &d, text.browser_launch);
        CHECK(d.browser.pid == started);
        (void)kill(started, SIGTERM);
    }
    for (int k = 0; k < 1000 && d.browser.running; k++) {
        wait_ms(5);
        frames(ui, &d, 1);
    }
    CHECK(d.browser.running == 0 && d.browser.pid == 0);
    CHECK(d.browser.running_label[0] == '\0');

    /* BUG-090: load browser status and profiles from the shared fake daemon. */
    {
        ui_fake_daemon fd;
        dashboard_state loaded;
        int fi;

        memset(&loaded, 0, sizeof loaded);
        CHECK(ui_fake_start(&fd, "browser"));
        if (fd.pid > 0) {
            CHECK(ui_fake_load_all(&loaded, fd.path));
            CHECK(loaded.browser.ok && loaded.browser.mode == 3);
            CHECK(loaded.browser.form_mode == 3);
            CHECK(loaded.browser.contexts == 4 &&
                  loaded.browser.visits == 9);
            CHECK(loaded.browser.profiles.ok &&
                  loaded.browser.profiles.set.count == 2);
            CHECK(strcmp(loaded.browser.launch_profile, "home") == 0);
            cui_set_viewport(ui, 900, 1200, 1);
            for (fi = 0; fi < 2; fi++) {
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_browser(ui, fd.path, &loaded);
                cui_end_frame(ui);
            }
            CHECK(ui_draw_nonempty(ui));
            CHECK(cui_get_rect(ui, cui_make_id(ui, "browser-mode")).w > 0);
            ui_fake_stop(&fd);
        }
    }

    cui_destroy(ui);
    cui_sw_destroy(sw);
    if (failed) {
        printf("browser UI: %d check(s) failed\n", failed);
        return 1;
    }
    printf("browser UI: all checks passed\n");
    return 0;
}
