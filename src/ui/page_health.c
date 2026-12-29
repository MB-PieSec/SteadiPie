#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
/* Installation diagnostics (D9): Health panel + redacted bundle copy. */
#include <mw/branding.h>
#include <mw/diagnostics.h>
#include <mw/file_io.h>
#include <mw/json.h>
#include <mw/mem.h>
#include <mw/version.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#include "daemon_client.h"
#include "palette.h"
#include "ui.h"

static int diag_worker(const char *socket_path, void *arg)
{
    mw_diag_report *report = arg;

    if (!mw_diag_fetch_ipc(socket_path, report))
        mw_diag_run_for(report, socket_path);
    return 1;
}

static void diag_done(cui_ctx *ui, dashboard_state *dashboard, int rc,
                      void *arg, const char *socket_path)
{
    health_state *h = &dashboard->health;

    (void)ui;
    (void)socket_path;
    if (rc) {
        h->report = *(mw_diag_report *)arg;
        h->notice = NULL;
    } else {
        h->notice = text.action_failed;
        h->notice_tone = CUI_TONE_DANGER;
        memset(&h->report, 0, sizeof h->report);
    }
    h->checked = 1;
    h->running = 0;
}

void health_request(cui_ctx *ui, const char *socket_path,
                    dashboard_state *dashboard)
{
    health_state *h = &dashboard->health;
    mw_diag_report snapshot;

    if (h->running)
        return;
    memset(&snapshot, 0, sizeof snapshot);
    h->running = 1;
    if (!ui_action_submit(ui, dashboard, socket_path, diag_worker, &snapshot,
                          sizeof snapshot, diag_done)) {
        h->running = 0;
        h->checked = 1;
        h->notice = text.action_failed;
        h->notice_tone = CUI_TONE_DANGER;
    }
}

typedef struct bundle_ctx {
    int include_ips;
    char ui_version[32];
    char daemon_version[MW_IPC_MAX_VERSION];
    char state[1024];
    char interfaces[1024];
    char ruleset[512];
    char log_tail[8192];
    char bundle[MW_DIAG_BUNDLE_MAX];
} bundle_ctx;

static void tail_200(const char *path, char *out, size_t cap)
{
    FILE *fp = NULL;
    char all[32768];
    size_t got;
    size_t i, lines = 0;
    const char *start;

    if (!out || cap == 0)
        return;
    out[0] = '\0';
    if (mw_file_open_read(path, &fp) != MW_OK || !fp) {
        (void)snprintf(out, cap, "(event log unavailable)\n");
        return;
    }
    {
        int partial = 0;
        const char *base;

        if (fseek(fp, 0, SEEK_END) == 0) {
            long sz = ftell(fp);

            if (sz > (long)(sizeof all - 1)) {
                (void)fseek(fp, sz - (long)(sizeof all - 1), SEEK_SET);
                partial = 1;
            } else {
                (void)fseek(fp, 0, SEEK_SET);
            }
        }
        got = fread(all, 1, sizeof all - 1, fp);
        (void)fclose(fp);
        all[got] = '\0';
        base = all;
        if (partial) {
            const char *nl = strchr(all, '\n');

            if (nl)
                base = nl + 1;
        }
        start = base;
        for (i = got; i > (size_t)(base - all); i--) {
            if (all[i - 1] == '\n') {
                if (++lines > 200) {
                    start = all + i;
                    break;
                }
            }
        }
    }
    if (strlen(start) >= cap) {
        const char *end = start + strlen(start);
        const char *cut = end - (cap - 1);
        const char *nl = memchr(cut, '\n', (size_t)(end - cut));

        if (nl && nl + 1 < end)
            start = nl + 1;
        else if (!nl)
            start = cut;
        else
            start = end - (cap - 1);
    }
    {
        size_t n = strlen(start);

        if (n >= cap)
            n = cap - 1;
        memcpy(out, start, n);
        out[n] = '\0';
    }
}

static int bundle_worker(const char *socket_path, void *arg)
{
    bundle_ctx *ctx = arg;
    char tmp[256];
#ifndef _WIN32
    const char *rdir = getenv("XDG_RUNTIME_DIR");
    int fd;
#endif
    mw_diag_bundle_input in;

#ifdef _WIN32
    if (ui_temp_file_path(tmp, sizeof tmp, MW_PRODUCT_SLUG "-diag")) {
        if (socket_path && socket_path[0] &&
            export_events(socket_path, tmp))
            tail_200(tmp, ctx->log_tail, sizeof ctx->log_tail);
        else
            (void)snprintf(ctx->log_tail, sizeof ctx->log_tail,
                           "(event log unavailable)\n");
        ui_temp_file_delete(tmp);
    } else {
        (void)snprintf(ctx->log_tail, sizeof ctx->log_tail,
                       "(event log unavailable)\n");
    }
#else
    {
        const char *base = rdir && rdir[0] == '/' ? rdir : "/tmp";
        int tn = snprintf(tmp, sizeof tmp, "%s/" MW_PRODUCT_SLUG
                          "-diag-XXXXXX", base);

        if (tn <= 0 || (size_t)tn >= sizeof tmp) {
            (void)snprintf(tmp, sizeof tmp, "/tmp/" MW_PRODUCT_SLUG
                           "-diag-XXXXXX");
        }
    }
    fd = mkstemp(tmp);
    if (fd < 0) {
        (void)snprintf(tmp, sizeof tmp, "%s", "/tmp/" MW_PRODUCT_SLUG
                       "-diag-XXXXXX");
        fd = mkstemp(tmp);
    }
    if (fd >= 0) {
        (void)close(fd);
        if (socket_path && socket_path[0] &&
            export_events(socket_path, tmp))
            tail_200(tmp, ctx->log_tail, sizeof ctx->log_tail);
        else
            (void)snprintf(ctx->log_tail, sizeof ctx->log_tail,
                           "(event log unavailable)\n");
        (void)unlink(tmp);
    } else {
        (void)snprintf(ctx->log_tail, sizeof ctx->log_tail,
                       "(event log unavailable)\n");
    }
#endif
    memset(&in, 0, sizeof in);
    in.ui_version = ctx->ui_version;
    in.daemon_version = ctx->daemon_version;
    in.state_summary = ctx->state;
    in.interfaces = ctx->interfaces;
    in.ruleset_summary = ctx->ruleset;
    in.log_tail = ctx->log_tail;
    in.include_ips = ctx->include_ips;
    return mw_diag_bundle_format(&in, ctx->bundle, sizeof ctx->bundle);
}

static void bundle_done(cui_ctx *ui, dashboard_state *dashboard, int rc,
                        void *arg, const char *socket_path)
{
    bundle_ctx *ctx = arg;
    health_state *h = &dashboard->health;

    (void)socket_path;
    h->copying = 0;
    if (rc && ctx->bundle[0]) {
        cui_set_clipboard_text(ui, ctx->bundle);
        h->notice = ctx->include_ips ? text.health_copied_ips
                                     : text.health_copied_redacted;
        h->notice_tone = CUI_TONE_SUCCESS;
    } else {
        h->notice = text.health_copy_failed;
        h->notice_tone = CUI_TONE_DANGER;
    }
}

static void fill_bundle_ctx(bundle_ctx *ctx, const dashboard_state *d)
{
    const mw_json_obj *s = &d->status;
    const char *ip = mw_json_str(s, MW_IPC_F_IP);
    const char *expected = mw_json_str(s, MW_IPC_F_EXPECTED);
    const char *ks = mw_json_str(s, MW_IPC_F_KILLSWITCH);
    const char *fw = mw_json_str(s, MW_IPC_F_FW_TRUTH);
    const char *rt = mw_json_str(s, MW_IPC_F_RULESET_TRUTH);
    const char *dns = mw_json_str(s, MW_IPC_F_DNS_TRUTH);
    const char *tz = mw_json_str(s, MW_IPC_F_TZ_TRUTH);
    const char *ver = mw_json_str(s, MW_IPC_F_VERSION);
    char ip_part[256] = "";
    uint64_t tunnel = 0;

    memset(ctx, 0, sizeof *ctx);
    ctx->include_ips = d->health.include_ips;
    (void)snprintf(ctx->ui_version, sizeof ctx->ui_version, "%s", mw_version());
    (void)snprintf(ctx->daemon_version, sizeof ctx->daemon_version, "%s",
                   ver ? ver : "unknown");
    if (ctx->include_ips)
        (void)snprintf(ip_part, sizeof ip_part, " ip=%s expected=%s",
                       ip ? ip : "", expected ? expected : "");
    (void)snprintf(ctx->state, sizeof ctx->state,
                   "connected=%d link_state=%d killswitch=%s tunnel=%d%s",
                   d->connected, (int)d->link_state, ks ? ks : "unknown",
                   mw_json_uint(s, MW_IPC_F_TUNNEL, &tunnel) ? (int)tunnel : 0,
                   ip_part);
    (void)snprintf(ctx->ruleset, sizeof ctx->ruleset,
                   "killswitch=%s fw_truth=%s ruleset_truth=%s dns_truth=%s "
                   "tz_truth=%s",
                   ks ? ks : "unknown", fw ? fw : "unknown",
                   rt ? rt : "unknown", dns ? dns : "unknown",
                   tz ? tz : "unknown");
    (void)snprintf(ctx->interfaces, sizeof ctx->interfaces, "%.1023s",
                   d->settings.interfaces);
}

static cui_tone diag_tone(mw_diag_status status)
{
    if (status == MW_DIAG_PASS)
        return CUI_TONE_SUCCESS;
    if (status == MW_DIAG_WARN)
        return CUI_TONE_WARNING;
    return CUI_TONE_DANGER;
}

static void health_counts(const mw_diag_report *r, unsigned *passed,
                          unsigned *warned, unsigned *failed)
{
    size_t i;

    *passed = 0;
    *warned = 0;
    *failed = 0;
    for (i = 0; i < r->count; i++) {
        mw_diag_status status = r->checks[i].status;

        if (status == MW_DIAG_PASS)
            (*passed)++;
        else if (status == MW_DIAG_WARN)
            (*warned)++;
        else
            (*failed)++;
    }
}

/* Summary card surface: neutral ink surface, quiet hairline, one status rail
 * matching the dashboard's visual signature. The rail carries the only color
 * on the surface; pass/warn/fail text stays neutral. */
static void paint_health_summary(cui_ctx *ui, const char *id, cui_color rail)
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

static void draw_health_loading(cui_ctx *ui)
{
    cui_card(ui, .id = "health-loading", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        cui_skeleton_group(ui, .dither = true) {
            cui_skeleton(ui, CUI_PCT(24), 20);
            cui_skeleton(ui, CUI_FILL, 12);
            cui_skeleton(ui, CUI_PCT(55), 12);
        }
        cui_row(ui, .gap = MW_UI_SPACE_2, .align = CUI_ALIGN_CENTER) {
            cui_spinner(ui, 16, .style = CUI_SPINNER_COMET);
            cui_secondary(ui, text.health_checking);
        }
    }
}

static int draw_health_empty(cui_ctx *ui)
{
    int clicked = 0;

    cui_card(ui, .id = "health-empty", .pad = MW_UI_SPACE_4,
             .width = CUI_FILL) {
        if (cui_empty_state(ui, text.health_empty_title,
                            .icon = CUI_ICON_SHIELD,
                            .description = text.health_no_checks,
                            .action = text.health_run))
            clicked = 1;
    }
    return clicked;
}

static void draw_health_summary(cui_ctx *ui, health_state *h,
                                int *run_clicked)
{
    unsigned passed, warned, failed;
    const char *title;
    cui_color rail;
    char counts[160];

    health_counts(&h->report, &passed, &warned, &failed);
    title = failed ? text.health_summary_fail
          : warned ? text.health_summary_warn
                   : text.health_summary_pass;
    rail = cui_color_of(ui, failed ? CUI_COLOR_DANGER
                          : warned ? CUI_COLOR_WARNING
                                   : CUI_COLOR_SUCCESS);
    (void)snprintf(counts, sizeof counts, text.health_summary_format,
                   passed, warned, warned == 1 ? "" : "s", failed);

    paint_health_summary(ui, "health-summary", rail);
    cui_box(ui, .id = "health-summary", .width = CUI_FILL,
            .pad = MW_UI_SPACE_4, .gap = MW_UI_SPACE_3) {
        cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_4,
                .align = CUI_ALIGN_START) {
            cui_column(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2) {
                cui_row(ui, .gap = MW_UI_SPACE_2, .align = CUI_ALIGN_CENTER) {
                    cui_icon(ui, CUI_ICON_SHIELD, 24, rail);
                    cui_heading(ui, title, 3);
                }
                cui_secondary(ui, counts);
                if (h->running) {
                    cui_row(ui, .gap = MW_UI_SPACE_2,
                            .align = CUI_ALIGN_CENTER) {
                        cui_spinner(ui, 16, .style = CUI_SPINNER_COMET);
                        cui_secondary(ui, text.health_checking);
                    }
                }
            }
            cui_column(ui, .width = CUI_PX(180), .gap = MW_UI_SPACE_2) {
                if (cui_button(ui, h->report.count > 0 ? text.health_rerun
                                                       : text.health_run,
                               .variant = CUI_BUTTON_PRIMARY,
                               .disabled = h->running,
                               .full_width = true))
                    *run_clicked = 1;
            }
        }
    }
}

static void draw_health_issue(cui_ctx *ui, size_t index,
                              const mw_diag_check *c)
{
    char id[32];

    (void)snprintf(id, sizeof id, "health-issue-%llu",
                 (unsigned long long)index);
    cui_card(ui, .id = id, .pad = MW_UI_SPACE_4, .gap = MW_UI_SPACE_2,
             .width = CUI_FILL) {
        cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
                .align = CUI_ALIGN_CENTER) {
            cui_badge(ui, mw_diag_status_name(c->status),
                      .tone = diag_tone(c->status), .dot = true,
                      .size = CUI_SIZE_SM);
            cui_heading(ui, c->name, 3);
        }
        if (c->detail[0])
            cui_secondary(ui, c->detail);
        if (c->fix[0]) {
            cui_column(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_1) {
                cui_muted(ui, text.health_fix_label);
                cui_label(ui, c->fix);
            }
        }
    }
}

static void draw_health_passed(cui_ctx *ui, const mw_diag_report *r,
                               unsigned count)
{
    char title[80];
    int first = 1;
    size_t i;

    (void)snprintf(title, sizeof title, text.health_passed_format, count);
    cui_heading(ui, title, 4);
    cui_card(ui, .id = "health-passed", .pad = MW_UI_SPACE_3,
             .gap = MW_UI_SPACE_2, .width = CUI_FILL) {
        for (i = 0; i < r->count; i++) {
            const mw_diag_check *c = &r->checks[i];

            if (c->status != MW_DIAG_PASS)
                continue;
            if (!first)
                cui_separator(ui);
            first = 0;
            cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
                    .align = CUI_ALIGN_CENTER) {
                cui_badge(ui, mw_diag_status_name(c->status),
                          .tone = CUI_TONE_SUCCESS, .dot = true,
                          .size = CUI_SIZE_SM);
                cui_label(ui, c->name);
                cui_spacer(ui);
                if (c->detail[0])
                    cui_secondary(ui, c->detail);
            }
        }
    }
}

static void draw_health_diagnostics(cui_ctx *ui, health_state *h,
                                    int *copy_clicked)
{
    bool include = h->include_ips != 0;

    cui_card(ui, .id = "health-diagnostics", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_3,
                .align = CUI_ALIGN_CENTER, .wrap = true) {
            cui_column(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_1) {
                cui_label(ui, text.health_diagnostics_title);
                cui_secondary(ui, text.health_include_ips_hint);
            }
            if (cui_switch(ui, text.health_include_ips, &include,
                           .description = NULL)) {
                h->include_ips = include ? 1 : 0;
                h->notice = NULL;
            }
            if (cui_button(ui, text.health_copy,
                           .variant = CUI_BUTTON_SECONDARY,
                           .disabled = h->copying))
                *copy_clicked = 1;
        }
        if (h->notice)
            cui_alert(ui, h->notice, .tone = h->notice_tone);
    }
}

void draw_health(cui_ctx *ui, const char *socket_path,
                 dashboard_state *dashboard)
{
    health_state *h = &dashboard->health;
    int run_clicked = 0;
    int copy_clicked = 0;
    unsigned passed = 0, warned = 0, failed = 0;
    size_t i;

    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        cui_heading(ui, text.health_title, 2);
        cui_secondary(ui, text.health_description);
        if (!h->checked || (h->running && h->report.count == 0)) {
            draw_health_loading(ui);
        } else if (h->report.count == 0) {
            if (draw_health_empty(ui))
                run_clicked = 1;
            draw_health_diagnostics(ui, h, &copy_clicked);
        } else {
            health_counts(&h->report, &passed, &warned, &failed);
            draw_health_summary(ui, h, &run_clicked);
            if (failed || warned) {
                cui_heading(ui, text.health_needs_attention_title, 4);
                for (i = 0; i < h->report.count; i++) {
                    if (h->report.checks[i].status == MW_DIAG_FAIL)
                        draw_health_issue(ui, i, &h->report.checks[i]);
                }
                for (i = 0; i < h->report.count; i++) {
                    if (h->report.checks[i].status == MW_DIAG_WARN)
                        draw_health_issue(ui, i, &h->report.checks[i]);
                }
            }
            if (passed > 0)
                draw_health_passed(ui, &h->report, passed);
            draw_health_diagnostics(ui, h, &copy_clicked);
        }
    }

    if (run_clicked && !h->running) {
        h->notice = NULL;
        health_request(ui, socket_path, dashboard);
    }
    if (copy_clicked && !h->copying) {
        bundle_ctx ctx;

        fill_bundle_ctx(&ctx, dashboard);
        h->copying = 1;
        if (!ui_action_submit(ui, dashboard, socket_path, bundle_worker, &ctx,
                              sizeof ctx, bundle_done)) {
            h->copying = 0;
            h->notice = text.health_copy_failed;
            h->notice_tone = CUI_TONE_DANGER;
        }
    }
}
