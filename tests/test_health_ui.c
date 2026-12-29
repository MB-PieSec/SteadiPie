/* Health screen: summary counts, failure-before-warning ordering, compact
 * passed list, empty/loading states, diagnostics toggle, and old-report
 * retention while a re-run is in flight. Drives the real drawing code with
 * synthetic input. */
#define _GNU_SOURCE
#define _DEFAULT_SOURCE
#define main ui_main_unused
#include "../src/ui/strings.c"
#include "../src/ui/daemon_client.c"
#include "../src/ui/page_health.c"
#undef main

#include <cui/cui_render.h>
#include "ui_test_ids.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int failed;
static const char *g_socket = "/tmp/no-such-health-ui.sock";

#define CHECK(cond) do { \
    if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failed++; } \
} while (0)

static void frames(cui_ctx *ui, dashboard_state *d, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        cui_begin_frame(ui, 1.0f / 60.0f);
        draw_health(ui, g_socket, d);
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

    CHECK(r.w > 0 && r.h > 0);
    if (r.w > 0 && r.h > 0)
        click_at(ui, d, r.x + r.w / 2, r.y + r.h / 2);
}

static void add_check(mw_diag_report *r, const char *name,
                      mw_diag_status status, const char *detail,
                      const char *fix)
{
    mw_diag_check *c = &r->checks[r->count++];

    (void)snprintf(c->name, sizeof c->name, "%s", name);
    c->status = status;
    (void)snprintf(c->detail, sizeof c->detail, "%s", detail);
    (void)snprintf(c->fix, sizeof c->fix, "%s", fix);
}

static int has_draw(cui_ctx *ui)
{
    const cui_draw_data *dd = cui_get_draw_data(ui);

    return dd && dd->command_count > 0 && dd->vertex_count > 0;
}

int main(void)
{
    cui_sw_renderer *sw = cui_sw_create();
    cui_ctx *ui = cui_create(&(cui_ctx_desc){ .renderer = cui_sw_iface(sw) });
    dashboard_state d;

    memset(&d, 0, sizeof d);
    d.connected = 1;
    cui_set_viewport(ui, 1000, 2200, 1);
    cui_set_reduced_motion(ui, true);

    /* First visit: loading skeleton, no summary card yet. */
    frames(ui, &d, 3);
    CHECK(has_draw(ui));
    CHECK(cui_get_rect(ui, cui_make_id(ui, "health-loading")).h > 0);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "health-summary")).h == 0);

    /* Mixed report: PASS, FAIL, PASS, WARN. Counts are computed from checks;
     * FAIL must be drawn before WARN even though WARN appears later here,
     * and both before the compact passed card + diagnostics strip. */
    d.health.checked = 1;
    add_check(&d.health.report, "Service active", MW_DIAG_PASS,
              "daemon socket accepts connections", "");
    add_check(&d.health.report, "nft tables", MW_DIAG_FAIL,
              "cannot read nftables tables", "Run: sudo steadipectl doctor");
    add_check(&d.health.report, "Allow-list", MW_DIAG_PASS,
              "current uid is allowed", "");
    add_check(&d.health.report, "resolv.conf mode", MW_DIAG_WARN,
              "not pointed at local DNS", "Enable DNS takeover");
    frames(ui, &d, 3);
    {
        unsigned passed = 0, warned = 0, fail = 0;
        cui_rect summary = cui_get_rect(ui, cui_make_id(ui, "health-summary"));
        cui_rect issue0 = cui_get_rect(ui, cui_make_id(ui, "health-issue-1"));
        cui_rect issue1 = cui_get_rect(ui, cui_make_id(ui, "health-issue-3"));
        cui_rect passed_card = cui_get_rect(ui, cui_make_id(ui, "health-passed"));
        cui_rect diag = cui_get_rect(ui, cui_make_id(ui, "health-diagnostics"));

        health_counts(&d.health.report, &passed, &warned, &fail);
        CHECK(passed == 2 && warned == 1 && fail == 1);
        CHECK(summary.w > 0 && summary.h > 0);
        CHECK(issue0.h > 0 && issue1.h > 0);
        CHECK(issue0.y < issue1.y);
        CHECK(issue1.y < passed_card.y);
        CHECK(passed_card.y < diag.y);
        CHECK(has_draw(ui));
    }

    /* Diagnostics toggle flips the stored preference and clears notice. */
    d.health.notice = text.health_copied_redacted;
    frames(ui, &d, 2);
    ui_action_set_async(1);
    {
        cui_rect sw_rect = cui_get_rect(
            ui, ui_switch_id(text.health_include_ips));

        CHECK(sw_rect.w > 0 && sw_rect.h > 0);
        click_at(ui, &d, sw_rect.x + sw_rect.w / 2,
                 sw_rect.y + sw_rect.h / 2);
        CHECK(d.health.include_ips == 1);
        CHECK(d.health.notice == NULL);
        sw_rect = cui_get_rect(ui, ui_switch_id(text.health_include_ips));
        click_at(ui, &d, sw_rect.x + sw_rect.w / 2,
                 sw_rect.y + sw_rect.h / 2);
        CHECK(d.health.include_ips == 0);
    }

    /* Re-run keeps the old report visible and does not show the skeleton. */
    {
        int loops = 0;

        frames(ui, &d, 2);
        click(ui, &d, text.health_rerun);
        CHECK(d.health.running == 1);
        CHECK(d.health.checked == 1);
        CHECK(d.health.report.count == 4);
        frames(ui, &d, 1);
        CHECK(cui_get_rect(ui, cui_make_id(ui, "health-summary")).h > 0);
        while (d.health.running && loops++ < 500) {
            ui_action_poll(ui, &d);
            frames(ui, &d, 1);
            usleep(10000);
        }
        CHECK(d.health.running == 0);
        CHECK(d.health.checked == 1);
        CHECK(d.health.report.count > 0);
    }

    /* Empty report: empty state offers Run; diagnostics strip still exists. */
    {
        int loops = 0;

        memset(&d.health.report, 0, sizeof d.health.report);
        d.health.checked = 1;
        d.health.running = 0;
        d.health.notice = NULL;
        frames(ui, &d, 3);
        CHECK(cui_get_rect(ui, cui_make_id(ui, "health-empty")).h > 0);
        CHECK(cui_get_rect(ui, cui_make_id(ui, "health-diagnostics")).h > 0);
        click(ui, &d, text.health_run);
        CHECK(d.health.running == 1);
        frames(ui, &d, 1);
        CHECK(cui_get_rect(ui, cui_make_id(ui, "health-loading")).h > 0);
        while (d.health.running && loops++ < 500) {
            ui_action_poll(ui, &d);
            frames(ui, &d, 1);
            usleep(10000);
        }
        CHECK(d.health.running == 0 && d.health.checked == 1);
        CHECK(d.health.report.count > 0);
    }

    ui_action_set_async(0);
    cui_destroy(ui);
    if (sw)
        cui_sw_destroy(sw);
    if (failed) {
        printf("health ui: %d check(s) failed\n", failed);
        return 1;
    }
    puts("health ui: all checks passed");
    return 0;
}
