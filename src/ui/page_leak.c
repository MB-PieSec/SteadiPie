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

static void leak_loading(cui_ctx *ui)
{
    cui_card(ui, .id = "leak-loading", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        cui_skeleton_group(ui, .dither = true) {
            cui_skeleton(ui, CUI_PCT(30), 20);
            cui_skeleton(ui, CUI_FILL, 12);
            cui_skeleton(ui, CUI_FILL, 48);
            cui_skeleton(ui, CUI_FILL, 48);
        }
        cui_secondary(ui, text.loading);
    }
}

static void leak_results(cui_ctx *ui, const leak_state *leak)
{
    char line[400];
    cui_tone tone;

    if (leak->count == 0) {
        cui_card(ui, .id = "leak-empty", .pad = MW_UI_SPACE_4,
                 .gap = MW_UI_SPACE_2, .width = CUI_FILL) {
            cui_heading(ui, text.leak_never_run, 3);
            cui_secondary(ui, text.leak_never_run_hint);
        }
        return;
    }

    (void)snprintf(line, sizeof line, text.leak_summary_format, leak->passed,
                   leak->failed, leak->warned, leak->warned == 1 ? "" : "s",
                   leak->skipped);
    tone = leak->failed ? CUI_TONE_DANGER
           : leak->warned ? CUI_TONE_WARNING
                          : CUI_TONE_SUCCESS;
    cui_alert(ui, line, .tone = tone);
    if (leak->failed) {
        (void)snprintf(line, sizeof line, text.leak_failed_format,
                       leak->failed, leak->failed == 1 ? "" : "s");
        cui_secondary(ui, line);
    } else {
        cui_secondary(ui, text.leak_clear);
    }

    {
        size_t i;

        for (i = 0; i < leak->count; i++) {
            const mw_leak_check *check = &leak->checks[i];
            char id[32];

            (void)snprintf(id, sizeof id, "leak-c%zu", i);
            cui_card(ui, .id = id, .pad = MW_UI_SPACE_4,
                     .gap = MW_UI_SPACE_2, .width = CUI_FILL) {
                cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
                        .align = CUI_ALIGN_CENTER) {
                    cui_badge(ui, status_label(check->status),
                              .tone = status_tone(check->status), .dot = true);
                    cui_heading(ui, check->title, 3);
                    cui_spacer(ui);
                }
                if (check->detail[0])
                    cui_label(ui, check->detail);
                if (check->fix[0]) {
                    (void)snprintf(line, sizeof line, text.leak_fix_format,
                                   check->fix);
                    cui_secondary(ui, line);
                }
            }
        }
    }
}

void draw_leak(cui_ctx *ui, const char *socket_path,
               dashboard_state *dashboard)
{
    leak_state *leak = &dashboard->leak;
    bool drill = leak->drill != 0;
    int run_clicked = 0;

    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        cui_heading(ui, text.leak_test, 2);
        cui_secondary(ui, text.leak_description);

        cui_card(ui, .id = "leak-controls", .pad = MW_UI_SPACE_4,
                 .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
            if (cui_switch(ui, text.leak_drill, &drill, .description = NULL))
                leak->drill = drill ? 1 : 0;
            cui_secondary(ui, text.leak_drill_hint);
            cui_row(ui, .justify = CUI_JUSTIFY_END) {
                const char *label = leak->ok && leak->count > 0
                                        ? text.leak_run_again
                                        : text.leak_run;

                if (cui_button(ui, label, .variant = CUI_BUTTON_PRIMARY,
                               .disabled = !dashboard->connected ||
                                           leak->running))
                    run_clicked = 1;
            }
        }

        if (!leak->checked) {
            leak_loading(ui);
        } else if (!leak->ok) {
            cui_alert(ui, text.leak_unavailable, .tone = CUI_TONE_DANGER);
        } else {
            leak_results(ui, leak);
        }
        if (leak->notice)
            cui_alert(ui, leak->notice, .tone = leak->notice_tone);
        if (!dashboard->connected)
            cui_alert(ui, text.daemon_unreachable, .tone = CUI_TONE_DANGER);
    }

    /* Outside the CUI blocks: the run talks to the daemon and must not happen
     * mid-frame inside containers. */
    if (run_clicked)
        leak_request(ui, socket_path, dashboard);
}
