/* Leak test screen (F13, M11.2). The daemon owns the checks; this page runs
 * them on demand, shows each one with its explanation and fix step, and can
 * add the safe kill switch drill. A run pages through the daemon's answers
 * because the IPC JSON is flat with a member cap. */
#include <stdio.h>
#include <string.h>

#include "daemon_client.h"
#include "palette.h"
#include "ui.h"

void leak_refresh(const char *socket_path, leak_state *leak)
{
    mw_leak_check check;
    uint64_t count = 0, i;
    size_t stored = 0;

    if (!leak)
        return;
    leak->notice = NULL;
    leak->checked = 1;
    leak->ok = 0;
    leak->count = 0;
    leak->passed = leak->failed = leak->warned = leak->skipped = 0;

    for (i = 0; i == 0 || i < count; i++) {
        if (i >= MW_LEAK_MAX + 1 ||
            !read_selftest_check(socket_path, i, leak->drill, &check, &count))
            return;
        leak->checks[stored++] = check;
    }
    leak->count = stored;
    leak->ok = 1;
    for (i = 0; i < stored; i++) {
        switch (leak->checks[i].status) {
        case MW_LEAK_PASS:
            leak->passed++;
            break;
        case MW_LEAK_FAIL:
            leak->failed++;
            break;
        case MW_LEAK_WARN:
            leak->warned++;
            break;
        case MW_LEAK_SKIP:
            leak->skipped++;
            break;
        }
    }
}

/* D2: the paged selftest runs off the frame loop as one action. */
static int leak_worker(const char *socket_path, void *arg)
{
    leak_state tmp = *(leak_state *)arg;

    leak_refresh(socket_path, &tmp);
    *(leak_state *)arg = tmp;
    return tmp.ok != 0 ? 1 : 0;
}

static void leak_done(cui_ctx *ui, dashboard_state *dashboard, int rc,
                      void *arg, const char *socket_path)
{
    leak_state *result = arg;
    int drill = dashboard->leak.drill;

    (void)ui;
    (void)socket_path;
    dashboard->leak = *result;
    dashboard->leak.drill = drill;
    dashboard->leak.running = 0;
    dashboard->leak.checked = 1;
    if (!rc)
        dashboard->leak.ok = 0;
}

void leak_request(cui_ctx *ui, const char *socket_path,
                  dashboard_state *dashboard)
{
    leak_state snapshot;

    if (dashboard->leak.running)
        return;
    snapshot = dashboard->leak;
    snapshot.running = 0;
    dashboard->leak.running = 1;
    if (!ui_action_submit(ui, dashboard, socket_path, leak_worker, &snapshot,
                          sizeof snapshot, leak_done)) {
        dashboard->leak.running = 0;
        dashboard->leak.checked = 1;
        dashboard->leak.ok = 0;
    }
}

static const char *status_label(mw_leak_status status)
{
    switch (status) {
    case MW_LEAK_PASS:
        return text.leak_status_pass;
    case MW_LEAK_FAIL:
        return text.leak_status_fail;
    case MW_LEAK_WARN:
        return text.leak_status_warn;
    case MW_LEAK_SKIP:
        return text.leak_status_skip;
    }
    return text.leak_status_skip;
}

static cui_tone status_tone(mw_leak_status status)
{
    switch (status) {
    case MW_LEAK_PASS:
        return CUI_TONE_SUCCESS;
    case MW_LEAK_FAIL:
        return CUI_TONE_DANGER;
    case MW_LEAK_WARN:
        return CUI_TONE_WARNING;
    case MW_LEAK_SKIP:
        return CUI_TONE_NEUTRAL;
    }
    return CUI_TONE_NEUTRAL;
}

static const char *leak_run_label(const leak_state *leak)
{
    return leak->ok && leak->count > 0 ? text.leak_run_again
                                       : text.leak_run;
}

static void leak_loading(cui_ctx *ui)
{
    cui_card(ui, .id = "leak-loading", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        cui_skeleton_group(ui, .dither = true) {
            cui_skeleton(ui, CUI_PCT(24), 20);
            cui_skeleton(ui, CUI_FILL, 12);
            cui_skeleton(ui, CUI_PCT(55), 12);
        }
        cui_row(ui, .gap = MW_UI_SPACE_2, .align = CUI_ALIGN_CENTER) {
            cui_spinner(ui, 16, .style = CUI_SPINNER_COMET);
            cui_secondary(ui, text.loading);
        }
    }
}

/* Summary surface matches the Health tab: neutral ink card, quiet hairline,
 * one status rail. The semantic color lives in the rail and icon only. */
static void paint_leak_summary(cui_ctx *ui, const char *id, cui_color rail)
{
    cui_rect r = cui_get_rect(ui, cui_make_id(ui, id));
    cui_theme *theme = cui_theme_get(ui);
    float radius = theme ? theme->radius_surface : 18.0f;

    if (r.w <= 0 || r.h <= 0)
        return;
    cui_draw_rect(ui, r, CUI_CORNERS(radius),
                  cui_color_of(ui, CUI_COLOR_SURFACE));
    cui_draw_rect_border(ui, r, CUI_CORNERS(radius), (cui_color){ 0 },
                         cui_color_of(ui, CUI_COLOR_BORDER), 1.0f);
    {
        float rail_h = r.h > radius * 2.0f ? r.h - radius * 2.0f : r.h;
        float rail_y = r.h > radius * 2.0f ? r.y + radius : r.y;
        cui_rect bar = { r.x, rail_y, 3.0f, rail_h };

        cui_draw_rect(ui, bar, CUI_CORNERS(1.5f), rail);
    }
}

static void draw_leak_summary(cui_ctx *ui, const leak_state *leak,
                              bool connected, int *run_clicked)
{
    const char *title;
    cui_color rail;
    char counts[400];

    if (leak->failed) {
        title = text.leak_summary_fail;
        rail = cui_color_of(ui, CUI_COLOR_DANGER);
    } else if (leak->warned) {
        title = text.leak_summary_warn;
        rail = cui_color_of(ui, CUI_COLOR_WARNING);
    } else {
        title = text.leak_summary_pass;
        rail = cui_color_of(ui, CUI_COLOR_SUCCESS);
    }
    (void)snprintf(counts, sizeof counts, text.leak_summary_format,
                   leak->passed, leak->failed, leak->warned,
                   leak->warned == 1 ? "" : "s", leak->skipped);

    paint_leak_summary(ui, "leak-summary", rail);
    cui_box(ui, .id = "leak-summary", .width = CUI_FILL,
            .pad = MW_UI_SPACE_4, .gap = MW_UI_SPACE_3) {
        cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_4,
                .align = CUI_ALIGN_START) {
            cui_column(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2) {
                cui_row(ui, .gap = MW_UI_SPACE_2, .align = CUI_ALIGN_CENTER) {
                    cui_icon(ui, CUI_ICON_SHIELD, 24, rail);
                    cui_heading(ui, title, 3);
                }
                cui_secondary(ui, counts);
                if (leak->running) {
                    cui_row(ui, .gap = MW_UI_SPACE_2,
                            .align = CUI_ALIGN_CENTER) {
                        cui_spinner(ui, 16, .style = CUI_SPINNER_COMET);
                        cui_secondary(ui, text.loading);
                    }
                }
            }
            cui_column(ui, .width = CUI_PX(180), .gap = MW_UI_SPACE_2) {
                if (cui_button(ui, leak_run_label(leak),
                               .variant = CUI_BUTTON_PRIMARY,
                               .disabled = !connected || leak->running,
                               .full_width = true))
                    *run_clicked = 1;
            }
        }
    }
}

static void draw_leak_options(cui_ctx *ui, leak_state *leak)
{
    bool drill = leak->drill != 0;

    cui_card(ui, .id = "leak-options", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_3,
                .align = CUI_ALIGN_CENTER, .wrap = true) {
            cui_column(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_1) {
                cui_label(ui, text.leak_options_title);
                cui_secondary(ui, text.leak_drill_hint);
            }
            if (cui_switch(ui, text.leak_drill, &drill,
                           .description = NULL))
                leak->drill = drill ? 1 : 0;
        }
    }
}

static void draw_leak_issue(cui_ctx *ui, size_t index,
                            const mw_leak_check *check)
{
    char id[32];

    (void)snprintf(id, sizeof id, "leak-issue-%llu",
                 (unsigned long long)index);
    cui_card(ui, .id = id, .pad = MW_UI_SPACE_4, .gap = MW_UI_SPACE_2,
             .width = CUI_FILL) {
        cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
                .align = CUI_ALIGN_CENTER) {
            cui_badge(ui, status_label(check->status),
                      .tone = status_tone(check->status), .dot = true,
                      .size = CUI_SIZE_SM);
            cui_heading(ui, check->title, 3);
        }
        if (check->detail[0])
            cui_secondary(ui, check->detail);
        if (check->fix[0]) {
            cui_column(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_1) {
                cui_muted(ui, text.leak_fix_label);
                cui_label(ui, check->fix);
            }
        }
    }
}

static void draw_leak_compact(cui_ctx *ui, const leak_state *leak,
                              mw_leak_status status, const char *id,
                              const char *title_format)
{
    unsigned count = 0;
    char title[80];
    int first = 1;
    size_t i;

    for (i = 0; i < leak->count; i++)
        if (leak->checks[i].status == status)
            count++;
    if (count == 0)
        return;
    (void)snprintf(title, sizeof title, title_format, count);
    cui_heading(ui, title, 4);
    cui_card(ui, .id = id, .pad = MW_UI_SPACE_3,
             .gap = MW_UI_SPACE_2, .width = CUI_FILL) {
        for (i = 0; i < leak->count; i++) {
            const mw_leak_check *check = &leak->checks[i];

            if (check->status != status)
                continue;
            if (!first)
                cui_separator(ui);
            first = 0;
            cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
                    .align = CUI_ALIGN_START) {
                cui_badge(ui, status_label(check->status),
                          .tone = status_tone(check->status), .dot = true,
                          .size = CUI_SIZE_SM);
                cui_column(ui, .width = CUI_FILL,
                           .gap = MW_UI_SPACE_1) {
                    cui_label(ui, check->title);
                    if (check->detail[0])
                        cui_secondary(ui, check->detail);
                }
            }
        }
    }
}

static int draw_leak_empty(cui_ctx *ui)
{
    int clicked = 0;

    cui_card(ui, .id = "leak-empty", .pad = MW_UI_SPACE_4,
             .width = CUI_FILL) {
        if (cui_empty_state(ui, text.leak_never_run,
                            .icon = CUI_ICON_SHIELD,
                            .description = text.leak_never_run_hint,
                            .action = text.leak_run))
            clicked = 1;
    }
    return clicked;
}

static int draw_leak_error(cui_ctx *ui, const leak_state *leak,
                           bool connected)
{
    int clicked = 0;

    cui_card(ui, .id = "leak-unavailable", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        cui_alert(ui, connected ? text.leak_unavailable
                                : text.daemon_unreachable,
                  .tone = CUI_TONE_DANGER);
        cui_row(ui, .width = CUI_FILL, .justify = CUI_JUSTIFY_END) {
            if (cui_button(ui, leak_run_label(leak),
                           .variant = CUI_BUTTON_PRIMARY,
                           .disabled = !connected || leak->running))
                clicked = 1;
        }
    }
    return clicked;
}

void draw_leak(cui_ctx *ui, const char *socket_path,
               dashboard_state *dashboard)
{
    leak_state *leak = &dashboard->leak;
    bool connected = dashboard->connected != 0;
    int run_clicked = 0;
    bool error_shows_disconnect = false;
    size_t i;

    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        cui_heading(ui, text.leak_test, 2);
        cui_secondary(ui, text.leak_description);

        if (!connected && !leak->checked) {
            if (draw_leak_error(ui, leak, false))
                run_clicked = 1;
            error_shows_disconnect = true;
        } else if (!leak->checked ||
                   (leak->running && (!leak->ok || leak->count == 0))) {
            leak_loading(ui);
        } else if (!leak->ok) {
            if (draw_leak_error(ui, leak, connected))
                run_clicked = 1;
            error_shows_disconnect = !connected;
        } else if (leak->count == 0) {
            if (draw_leak_empty(ui))
                run_clicked = 1;
            draw_leak_options(ui, leak);
        } else {
            draw_leak_summary(ui, leak, connected, &run_clicked);
            draw_leak_options(ui, leak);
            if (leak->failed || leak->warned) {
                cui_heading(ui, text.leak_checks_title, 4);
                for (i = 0; i < leak->count; i++) {
                    if (leak->checks[i].status == MW_LEAK_FAIL)
                        draw_leak_issue(ui, i, &leak->checks[i]);
                }
                for (i = 0; i < leak->count; i++) {
                    if (leak->checks[i].status == MW_LEAK_WARN)
                        draw_leak_issue(ui, i, &leak->checks[i]);
                }
            }
            draw_leak_compact(ui, leak, MW_LEAK_PASS, "leak-passed",
                              text.leak_passed_format);
            draw_leak_compact(ui, leak, MW_LEAK_SKIP, "leak-skipped",
                              text.leak_skipped_format);
        }
        if (leak->notice)
            cui_alert(ui, leak->notice, .tone = leak->notice_tone);
        if (!connected && !error_shows_disconnect)
            cui_alert(ui, text.daemon_unreachable, .tone = CUI_TONE_DANGER);
    }

    /* Outside the CUI blocks: the run talks to the daemon and must not happen
     * mid-frame inside containers. */
    if (run_clicked)
        leak_request(ui, socket_path, dashboard);
}
