#define _DEFAULT_SOURCE
/* Drives the Apps screen's real drawing code with synthetic mouse input:
 * add/remove/stable ids, launch validation, spawning the launcher stub,
 * running badge and profile, and save failure feedback. */
#define main ui_main_unused
#include "../src/ui/strings.c"
#include "../src/ui/daemon_client.c"
#include "../src/ui/page_apps.c"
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
        draw_apps(ui, "/tmp/no-such-socket", d);
        cui_end_frame(ui);
    }
}

static void click(cui_ctx *ui, dashboard_state *d, const char *id)
{
    cui_rect r = cui_get_rect(ui, cui_make_id(ui, id));

    if (r.w <= 0 || r.h <= 0) {
        printf("FAIL %s:%d: click target has zero rect\n", __FILE__, __LINE__);
        failed++;
        return;
    }
    cui_input_mouse_move(ui, r.x + r.w / 2, r.y + r.h / 2);
    frames(ui, d, 1);
    cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
    frames(ui, d, 1);
    cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
    frames(ui, d, 3);
}

int main(void)
{
    cui_sw_renderer *sw = cui_sw_create();
    cui_ctx *ui = cui_create(&(cui_ctx_desc){ .renderer = cui_sw_iface(sw) });
    dashboard_state d;
    char id[64];

    memset(&d, 0, sizeof d);
    d.connected = 1;
    d.apps.ok = 1;
    cui_set_viewport(ui, 480, 2000, 1);
    cui_set_reduced_motion(ui, true);
    frames(ui, &d, 3); /* first fetch: loading card */
    d.apps.checked = 1;
    frames(ui, &d, 3);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "apps-empty")).h > 0);

    click(ui, &d, text.apps_add);
    CHECK(d.apps.set.count == 1);
    click(ui, &d, text.apps_add);
    CHECK(d.apps.set.count == 2);
    CHECK(d.apps.set.count == 2 &&
          strcmp(d.apps.set.items[1].name, "app2") == 0);
    CHECK(d.apps.row_id[0] == 0 && d.apps.row_id[1] == 1);
    CHECK(d.apps.dirty == 1);
    frames(ui, &d, 3);
    CHECK(cui_get_rect(ui, cui_make_id(ui, text.apps_add)).y <
          cui_get_rect(ui, cui_make_id(ui, "app-0")).y);
    CHECK(cui_get_rect(ui, cui_make_id(ui, text.apps_save)).y <
          cui_get_rect(ui, cui_make_id(ui, "app-0")).y);

    /* Delete the first card, then add again: the surviving id is untouched
     * and the new row gets a fresh id, not the deleted slot's. */
    (void)snprintf(id, sizeof id, "%s###app-0", text.apps_remove);
    frames(ui, &d, 3);
    click(ui, &d, id);
    CHECK(d.apps.set.count == 1);
    CHECK(strcmp(d.apps.set.items[0].name, "app2") == 0);
    CHECK(d.apps.row_id[0] == 1);
    click(ui, &d, text.apps_add);
    CHECK(d.apps.set.count == 2 && d.apps.row_id[1] == 2);

    /* Empty command/profile is refused before forking. */
    (void)snprintf(id, sizeof id, "%s###launch-%u", text.apps_launch,
                   d.apps.row_id[0]);
    frames(ui, &d, 3);
    click(ui, &d, id);
    CHECK(!d.apps.running[0] && d.apps.pid[0] == 0);
    CHECK(d.apps.notice == text.apps_launch_invalid);
    CHECK(d.apps.notice_tone == CUI_TONE_DANGER);

    /* With the daemon unreachable, launch is refused with its own message. */
    (void)snprintf(d.apps.set.items[0].command,
                   sizeof d.apps.set.items[0].command, "%s", "/bin/true");
    (void)snprintf(d.apps.set.items[0].profile,
                   sizeof d.apps.set.items[0].profile, "%s", "home");
    d.connected = 0;
    frames(ui, &d, 2);
    click(ui, &d, id);
    CHECK(!d.apps.running[0] && d.apps.notice == text.apps_launch_unreachable);

    /* Connected launch starts the stub; the row is running under its profile
     * and cannot be launched or deleted again until it exits. */
    d.connected = 1;
    frames(ui, &d, 2);
    click(ui, &d, id);
    CHECK(d.apps.running[0] == 1 && d.apps.pid[0] > 0);
    CHECK(strcmp(d.apps.running_profile[0], "home") == 0);
    CHECK(d.apps.notice == NULL);
    {
        pid_t started = d.apps.pid[0];

        click(ui, &d, id);
        CHECK(d.apps.pid[0] == started);
        (void)snprintf(id, sizeof id, "%s###app-%u", text.apps_remove,
                       d.apps.row_id[0]);
        frames(ui, &d, 1);
        click(ui, &d, id);
        CHECK(d.apps.set.count == 2);
        (void)kill(started, SIGTERM);
    }
    for (int k = 0; k < 1000 && d.apps.running[0]; k++) {
        wait_ms(5);
        frames(ui, &d, 1);
    }
    CHECK(d.apps.running[0] == 0 && d.apps.pid[0] == 0);
    CHECK(d.apps.running_profile[0][0] == '\0');

    /* One gated Apply: clean saves nothing, dirty reports the missing daemon
     * inline and keeps the edit marked for retry. */
    d.apps.notice = NULL;
    d.apps.dirty = 0;
    frames(ui, &d, 3);
    click(ui, &d, text.apps_save);
    CHECK(d.apps.notice == NULL);
    click(ui, &d, "a1_cmd");
    cui_input_text(ui, "x");
    frames(ui, &d, 2);
    CHECK(d.apps.dirty == 1);
    click(ui, &d, text.apps_save);
    /* The second added row is still empty: the local check refuses it before
     * any IPC, then a complete set reaches the dead socket. */
    CHECK(d.apps.notice == text.apps_invalid);
    CHECK(d.apps.notice_tone == CUI_TONE_DANGER);
    CHECK(d.apps.dirty == 1);
    (void)snprintf(d.apps.set.items[1].command,
                   sizeof d.apps.set.items[1].command, "%s", "/bin/true");
    (void)snprintf(d.apps.set.items[1].profile,
                   sizeof d.apps.set.items[1].profile, "%s", "home");
    frames(ui, &d, 2);
    click(ui, &d, text.apps_save);
    CHECK(d.apps.notice == text.apps_unavailable);
    CHECK(d.apps.notice_tone == CUI_TONE_DANGER);
    CHECK(d.apps.dirty == 1);

    /* BUG-090: load the Apps state from the shared fake daemon. */
    {
        ui_fake_daemon fd;
        dashboard_state loaded;
        int fi;

        memset(&loaded, 0, sizeof loaded);
        CHECK(ui_fake_start(&fd, "apps"));
        if (fd.pid > 0) {
            CHECK(ui_fake_load_all(&loaded, fd.path));
            CHECK(loaded.apps.ok && loaded.apps.set.count == 1);
            CHECK(strcmp(loaded.apps.set.items[0].name, "browser") == 0);
            CHECK(strcmp(loaded.apps.set.items[0].profile, "home") == 0);
            cui_set_viewport(ui, 900, 1200, 1);
            for (fi = 0; fi < 2; fi++) {
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_apps(ui, fd.path, &loaded);
                cui_end_frame(ui);
            }
            CHECK(ui_draw_nonempty(ui));
            CHECK(cui_get_rect(ui, cui_make_id(ui, "app-0")).w > 0);
            ui_fake_stop(&fd);
        }
    }

    cui_destroy(ui);
    cui_sw_destroy(sw);
    if (failed) {
        printf("apps UI: %d check(s) failed\n", failed);
        return 1;
    }
    printf("apps UI: all checks passed\n");
    return 0;
}
