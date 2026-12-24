#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
/* Installation diagnostics (D9): Health panel + redacted bundle copy. */
#include <mw/branding.h>
#include <mw/diagnostics.h>
#include <mw/json.h>
#include <mw/mem.h>
#include <mw/version.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "daemon_client.h"
#include "palette.h"
#include "ui.h"

static int diag_worker(const char *socket_path, void *arg)
{
    mw_diag_run_for((mw_diag_report *)arg, socket_path);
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
    FILE *fp = fopen(path, "r");
    char all[32768];
    size_t got;
    size_t i, lines = 0;
    const char *start;

    if (!out || cap == 0)
        return;
    out[0] = '\0';
    if (!fp) {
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
    const char *rdir = getenv("XDG_RUNTIME_DIR");
    int fd;
    mw_diag_bundle_input in;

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

void draw_health(cui_ctx *ui, const char *socket_path,
                 dashboard_state *dashboard)
{
    health_state *h = &dashboard->health;
    bool include = h->include_ips != 0;
    int run_clicked = 0;
    int copy_clicked = 0;
    size_t i;

    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        cui_heading(ui, text.health_title, 2);
        cui_secondary(ui, text.health_description);
        cui_card(ui, .id = "health-controls", .pad = MW_UI_SPACE_4,
                 .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
            if (cui_switch(ui, text.health_include_ips, &include,
                           .description = NULL)) {
                h->include_ips = include ? 1 : 0;
                h->notice = NULL;
            }
            cui_secondary(ui, text.health_include_ips_hint);
            cui_row(ui, .gap = MW_UI_SPACE_2, .justify = CUI_JUSTIFY_END) {
                if (cui_button(ui, text.health_copy,
                               .variant = CUI_BUTTON_SECONDARY,
                               .disabled = h->copying))
                    copy_clicked = 1;
                if (cui_button(ui, h->checked ? text.health_rerun
                                               : text.health_run,
                               .variant = CUI_BUTTON_PRIMARY,
                               .disabled = h->running))
                    run_clicked = 1;
            }
            if (h->running) {
                cui_row(ui, .gap = MW_UI_SPACE_2, .align = CUI_ALIGN_CENTER) {
                    cui_spinner(ui, 16, .style = CUI_SPINNER_COMET);
                    cui_secondary(ui, text.health_checking);
                }
            }
            if (h->notice)
                cui_alert(ui, h->notice, .tone = h->notice_tone);
        }
        if (!h->checked) {
            cui_card(ui, .id = "health-loading", .pad = MW_UI_SPACE_4,
                     .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                cui_skeleton_group(ui, .dither = true) {
                    cui_skeleton(ui, CUI_PCT(32), 20);
                    cui_skeleton(ui, CUI_FILL, 12);
                    cui_skeleton(ui, CUI_FILL, 48);
                }
                cui_secondary(ui, text.health_checking);
            }
        } else if (h->report.count == 0) {
            (void)cui_empty_state(ui, text.health_empty_title,
                                  .icon = CUI_ICON_SHIELD,
                                  .description = text.health_no_checks);
        } else {
            for (i = 0; i < h->report.count; i++) {
                const mw_diag_check *c = &h->report.checks[i];
                cui_tone tone = c->status == MW_DIAG_PASS ? CUI_TONE_SUCCESS
                              : c->status == MW_DIAG_WARN ? CUI_TONE_WARNING
                                                          : CUI_TONE_DANGER;

                cui_card(ui, .pad = MW_UI_SPACE_3, .gap = MW_UI_SPACE_1,
                         .width = CUI_FILL) {
                    cui_row(ui, .gap = MW_UI_SPACE_2,
                            .align = CUI_ALIGN_CENTER) {
                        cui_badge(ui, mw_diag_status_name(c->status),
                                  .tone = tone, .dot = true);
                        cui_heading(ui, c->name, 3);
                    }
                    if (c->detail[0])
                        cui_label(ui, c->detail);
                    if (c->status != MW_DIAG_PASS && c->fix[0]) {
                        char line[256];

                        (void)snprintf(line, sizeof line,
                                       text.leak_fix_format, c->fix);
                        cui_secondary(ui, line);
                    }
                }
            }
        }
    }

    if (run_clicked && !h->running) {
        h->checked = 0;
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
