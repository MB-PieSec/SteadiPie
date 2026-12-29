/* Site history (M7.1, M7.3, M7.4): the lock state of the encrypted site
 * memory, the unlock/create flow, the browsable list with per-site forget,
 * export and wipe, and the dialog explaining a site the resolver refused
 * because it was remembered with another IP, with its three actions. */
#include <stdio.h>
#include <string.h>

#include <mw/branding.h>
#include <mw/mem.h>

#include "daemon_client.h"
#include "palette.h"
#include "ui.h"

static void passphrase_wipe(history_state *history)
{
    mw_memzero(history->passphrase, sizeof history->passphrase);
}

static void history_loading(cui_ctx *ui)
{
    cui_card(ui, .id = "history-loading", .pad = MW_UI_SPACE_4,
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

/* Unlocked summary surface: neutral ink card, quiet hairline, one success
 * status rail, matching the Health/Leak summary cards. */
static void paint_history_summary(cui_ctx *ui, const char *id, cui_color rail)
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

/* D2: history actions run off the frame loop; their callbacks report on the
 * UI thread and ask the regular refresh (or the sync read in tests) to reload
 * the history status and invalidate the browsable list. */
static void history_result(cui_ctx *ui, dashboard_state *dashboard, int rc,
                           const char *ok, int ok_tone, const char *fail,
                           const char *socket_path)
{
    history_state *history = &dashboard->history;

    (void)ui;
    history->notice = rc == 1 ? ok
                      : rc < 0
                            ? daemon_client_error_into(
                                  history->error_notice,
                                  sizeof history->error_notice, fail)
                            : fail;
    history->notice_tone = rc == 1 ? (cui_tone)ok_tone : CUI_TONE_DANGER;
    history->sites_loaded = 0;
    if (ui_action_async_enabled()) {
        dashboard->refresh_now = 1;
    } else {
        (void)read_history(socket_path, history);
        history->sites_loaded = 0;
    }
}

typedef struct history_pass_ctx {
    char passphrase[MW_HISTORY_PASS_MAX + 1];
    int create;
    int use_key;
} history_pass_ctx;

static int history_pass_worker(const char *socket_path, void *arg)
{
    history_pass_ctx *ctx = arg;

    if (ctx->use_key)
        return history_unlock_key(socket_path);
    return ctx->create
               ? history_create(socket_path, ctx->passphrase)
               : history_unlock(socket_path, ctx->passphrase);
}

static void history_pass_done(cui_ctx *ui, dashboard_state *dashboard,
                              int rc, void *arg, const char *socket_path)
{
    history_pass_ctx *ctx = arg;
    history_state *history = &dashboard->history;
    int create = ctx->create;

    (void)ui;
    if (rc == 1) {
        history->notice = create ? text.history_created_toast
                                 : text.history_unlocked_toast;
        history->notice_tone = CUI_TONE_SUCCESS;
        history->sites_loaded = 0;
        if (ui_action_async_enabled()) {
            dashboard->refresh_now = 1;
        } else {
            (void)read_history(socket_path, history);
            history->sites_loaded = 0;
        }
    } else if (rc < 0) {
        const char *fallback = create ? text.history_create_failed
                               : ctx->use_key ? text.history_unavailable
                                              : text.history_wrong_passphrase;

        history->notice = daemon_client_error_into(
            history->error_notice, sizeof history->error_notice, fallback);
        history->notice_tone = CUI_TONE_DANGER;
    } else {
        history->notice = text.history_unavailable;
        history->notice_tone = CUI_TONE_DANGER;
    }
}

static int history_lock_worker(const char *socket_path, void *arg)
{
    (void)arg;
    return history_lock(socket_path);
}

static void history_lock_done(cui_ctx *ui, dashboard_state *dashboard,
                              int rc, void *arg, const char *socket_path)
{
    (void)arg;
    passphrase_wipe(&dashboard->history);
    history_result(ui, dashboard, rc, text.history_locked_toast,
                   CUI_TONE_WARNING, text.history_unavailable, socket_path);
}

static int history_wipe_worker(const char *socket_path, void *arg)
{
    (void)arg;
    return wipe_history(socket_path);
}

static void history_wipe_done(cui_ctx *ui, dashboard_state *dashboard,
                              int rc, void *arg, const char *socket_path)
{
    (void)arg;
    history_result(ui, dashboard, rc, text.history_wiped_toast,
                   CUI_TONE_SUCCESS, text.action_failed, socket_path);
}

static int history_forget_worker(const char *socket_path, void *arg)
{
    return forget_site(socket_path, (const char *)arg);
}

static void history_forget_done(cui_ctx *ui, dashboard_state *dashboard,
                                int rc, void *arg, const char *socket_path)
{
    (void)arg;
    history_result(ui, dashboard, rc, text.history_forgot_toast,
                   CUI_TONE_SUCCESS, text.action_failed, socket_path);
}

typedef struct history_site_action_ctx {
    char site[MW_HISTORY_HOST_MAX];
    int action;
} history_site_action_ctx;

static int history_site_action_worker(const char *socket_path, void *arg)
{
    history_site_action_ctx *ctx = arg;

    return site_action(socket_path, ctx->site, ctx->action);
}

static void history_site_action_done(cui_ctx *ui, dashboard_state *dashboard,
                                     int rc, void *arg,
                                     const char *socket_path)
{
    history_site_action_ctx *ctx = arg;
    const char *toast;
    int tone;

    if (ctx->action == 0) {
        toast = text.mismatch_allowed_toast;
        tone = CUI_TONE_SUCCESS;
    } else if (ctx->action == 1) {
        toast = text.mismatch_remembered_toast;
        tone = CUI_TONE_SUCCESS;
    } else {
        toast = text.mismatch_blocked_toast;
        tone = CUI_TONE_WARNING;
    }
    dashboard->history.mismatch_dialog = false;
    history_result(ui, dashboard, rc, toast, tone, text.action_failed,
                   socket_path);
}

/* Runs the requested unlock/create action outside the CUI block. */
static void history_submit(cui_ctx *ui, const char *socket_path,
                           dashboard_state *dashboard, int create)
{
    history_state *history = &dashboard->history;
    history_pass_ctx ctx;

    memset(&ctx, 0, sizeof ctx);
    (void)snprintf(ctx.passphrase, sizeof ctx.passphrase, "%s",
                   history->passphrase);
    ctx.create = create;
    if (!create && history->passphrase[0] == '\0')
        ctx.use_key = 1;
    if (ui_action_submit(ui, dashboard, socket_path, history_pass_worker,
                         &ctx, sizeof ctx, history_pass_done))
        passphrase_wipe(history);
    else {
        history->notice = text.history_unavailable;
        history->notice_tone = CUI_TONE_DANGER;
    }
    mw_memzero(&ctx, sizeof ctx);
}

/* One row of the site list. Returns 1 when its Forget button was clicked. */
static int site_row(cui_ctx *ui, const mw_history_site *site)
{
    char id[MW_HISTORY_HOST_MAX + 32];
    int clicked = 0;

    (void)snprintf(id, sizeof id, "%s###forget-%s", text.history_forget,
                   site->host);
    /* The height matches the virtual list's row height, or the rows drift.
     * Reserve the overlay scrollbar strip on the right so Forget stays clear. */
    cui_row(ui, .width = CUI_FILL, .height = CUI_PX(48),
            .pad_right = MW_UI_SPACE_4, .align = CUI_ALIGN_CENTER) {
        cui_column(ui, .width = CUI_FILL) {
            cui_label(ui, site->host);
            if (site->ip[0])
                cui_secondary(ui, site->ip);
        }
        if (cui_button(ui, id, .variant = CUI_BUTTON_OUTLINE))
            clicked = 1;
    }
    return clicked;
}

void draw_history(cui_ctx *ui, const char *socket_path,
                  dashboard_state *dashboard)
{
    history_state *history = &dashboard->history;
    size_t len = strlen(history->passphrase);
    int submit = 0; /* 0 none, 1 unlock, 2 create */
    int lock = 0;
    int wipe_confirm = 0;
    int forget_at = -1;
    static bool wipe_open;
    static bool export_open;
    static char export_dest[1024];
    static int export_failed;

    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        cui_heading(ui, text.history, 2);
        cui_secondary(ui, text.history_description);
        {
            bool locked_view = history->checked && history->ok &&
                               history->locked;

            if (history->notice && !locked_view)
                cui_alert(ui, history->notice, .tone = history->notice_tone);
        }

        if (!history->checked) {
            history_loading(ui);
        } else if (!history->ok) {
            cui_alert(ui, text.history_unavailable, .tone = CUI_TONE_DANGER);
        } else if (history->locked) {
            cui_color rail = cui_color_of(ui, CUI_COLOR_WARNING);

            paint_history_summary(ui, "history-summary", rail);
            cui_box(ui, .id = "history-summary", .width = CUI_FILL,
                    .pad = MW_UI_SPACE_4, .gap = MW_UI_SPACE_3) {
                cui_row(ui, .gap = MW_UI_SPACE_2, .align = CUI_ALIGN_CENTER) {
                    cui_icon(ui, CUI_ICON_LOCK, 24, rail);
                    cui_heading(ui, history->exists
                                        ? text.history_locked_title
                                        : text.history_create_title,
                                3);
                }
                cui_secondary(ui, history->exists
                                      ? (history->checks_on
                                             ? text.history_locked_checks_on_detail
                                             : text.history_locked_detail)
                                      : text.history_create_detail);
            }
            cui_card(ui, .id = "history-unlock", .pad = MW_UI_SPACE_4,
                     .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                if (cui_input(ui, "history-passphrase", history->passphrase,
                              sizeof history->passphrase,
                              .label = text.history_passphrase,
                              .hint = text.history_passphrase_hint,
                              .password = true,
                              .autofocus = true) &
                    CUI_SUBMITTED)
                    submit = history->exists
                                 ? ((len > 0 || history->has_key) ? 1 : 0)
                                 : 2;
                if (history->notice)
                    cui_alert(ui, history->notice,
                              .tone = history->notice_tone);
                if (history->exists) {
                    cui_row(ui, .width = CUI_FILL,
                            .justify = CUI_JUSTIFY_END) {
                        if (cui_button(ui, text.history_unlock,
                                       .variant = CUI_BUTTON_PRIMARY,
                                       .disabled = len == 0 &&
                                                   !history->has_key))
                            submit = 1;
                    }
                } else {
                    cui_row(ui, .width = CUI_FILL,
                            .justify = CUI_JUSTIFY_END) {
                        if (cui_button(ui, text.history_create,
                                       .variant = CUI_BUTTON_PRIMARY,
                                       .disabled = len < MW_HISTORY_PASS_MIN))
                            submit = 2;
                    }
                }
            }
        } else {
            char count_line[64];
            char default_name[128];

            (void)snprintf(count_line, sizeof count_line,
                           text.history_sites_format,
                           (unsigned long long)history->count,
                           history->count == 1 ? "" : "s");
            paint_history_summary(ui, "history-summary",
                                  cui_color_of(ui, CUI_COLOR_SUCCESS));
            cui_box(ui, .id = "history-summary", .width = CUI_FILL,
                    .pad = MW_UI_SPACE_4, .gap = MW_UI_SPACE_3) {
                cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_4,
                        .align = CUI_ALIGN_START) {
                    cui_column(ui, .width = CUI_FILL,
                               .gap = MW_UI_SPACE_2) {
                        cui_row(ui, .gap = MW_UI_SPACE_2,
                                .align = CUI_ALIGN_CENTER) {
                            cui_icon(ui, CUI_ICON_HISTORY, 24,
                                     cui_color_of(ui, CUI_COLOR_SUCCESS));
                            cui_heading(ui, text.history_unlocked_title, 3);
                        }
                        cui_secondary(ui, count_line);
                    }
                    cui_column(ui, .width = CUI_PX(180),
                               .gap = MW_UI_SPACE_2) {
                        if (cui_button(ui, text.history_lock,
                                       .variant = CUI_BUTTON_OUTLINE,
                                       .full_width = true))
                            lock = 1;
                    }
                }
            }

            cui_card(ui, .id = "history-actions", .pad = MW_UI_SPACE_4,
                     .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_3,
                        .align = CUI_ALIGN_CENTER, .wrap = true) {
                    cui_column(ui, .width = CUI_FILL,
                               .gap = MW_UI_SPACE_1) {
                        cui_label(ui, text.history_actions_title);
                        cui_secondary(ui, text.history_export_hint);
                    }
                    if (cui_button(ui, text.export_button,
                                   .variant = CUI_BUTTON_SECONDARY,
                                   .icon = CUI_ICON_DOWNLOAD,
                                   .disabled = !history->sites_loaded)) {
                        export_failed = 0;
                        export_open = true;
                    }
                    if (cui_button(ui, text.history_wipe,
                                   .variant = CUI_BUTTON_OUTLINE))
                        wipe_open = true;
                }
                if (export_failed)
                    cui_alert(ui, text.history_export_failed,
                              .tone = CUI_TONE_DANGER);
            }

            (void)snprintf(default_name, sizeof default_name,
                           text.history_export_name_format, MW_PRODUCT_SLUG);
            if (cui_file_picker(ui, "history-export", &export_open,
                                export_dest, sizeof export_dest, .save = true,
                                .title = text.export_title,
                                .name = default_name, .filter = "*.txt",
                                .filter_label = text.history)) {
                if (export_sites(history, export_dest)) {
                    cui_toast(ui, text.history_export_saved,
                              .tone = CUI_TONE_SUCCESS);
                    export_failed = 0;
                } else {
                    export_failed = 1;
                }
            }

            cui_heading(ui, text.history_sites_heading, 4);
            cui_card(ui, .id = "history-sites-card", .pad = MW_UI_SPACE_3,
                     .gap = MW_UI_SPACE_2, .width = CUI_FILL) {
                if (!history->sites_loaded) {
                    cui_row(ui, .gap = MW_UI_SPACE_2,
                            .align = CUI_ALIGN_CENTER) {
                        cui_spinner(ui, 16, .style = CUI_SPINNER_COMET);
                        cui_secondary(ui, text.history_sites_loading);
                    }
                } else if (history->sites_count == 0) {
                    (void)cui_empty_state(ui, text.history_sites_empty,
                                          .icon = CUI_ICON_HISTORY,
                                          .description =
                                              text.history_sites_empty_hint);
                } else {
                    int first, last, i;

                    cui_virtual_list_begin(ui, "history-sites",
                                           (int)history->sites_count, 48,
                                           CUI_PX(300), &first, &last);
                    for (i = first; i < last; i++)
                        if (site_row(ui, &history->sites[i]))
                            forget_at = i;
                    cui_virtual_list_end(ui);
                }
            }
        }
    }

    /* Wiping the list is not undoable, so it asks first (F10). */
    cui_dialog(ui, text.history_wipe_title, &wipe_open,
               .description = text.history_wipe_description) {
        cui_dialog_footer(ui) {
            if (cui_button(ui, text.cancel, .variant = CUI_BUTTON_SECONDARY))
                wipe_open = false;
            if (cui_button(ui, text.history_wipe_confirm,
                           .variant = CUI_BUTTON_DANGER))
                wipe_confirm = 1;
        }
    }
    if (wipe_confirm) {
        if (ui_action_submit(ui, dashboard, socket_path,
                             history_wipe_worker, NULL, 0,
                             history_wipe_done))
            wipe_open = false;
        else {
            history->notice = text.action_failed;
            history->notice_tone = CUI_TONE_DANGER;
        }
    }
    if (lock) {
        if (ui_action_submit(ui, dashboard, socket_path, history_lock_worker,
                             NULL, 0, history_lock_done))
            passphrase_wipe(history);
        else {
            history->notice = text.history_unavailable;
            history->notice_tone = CUI_TONE_DANGER;
        }
    }
    if (forget_at >= 0) {
        char host[MW_HISTORY_HOST_MAX];

        (void)snprintf(host, sizeof host, "%s",
                       history->sites[forget_at].host);
        if (!ui_action_submit(ui, dashboard, socket_path,
                              history_forget_worker, host,
                              strlen(host) + 1, history_forget_done)) {
            history->notice = text.action_failed;
            history->notice_tone = CUI_TONE_DANGER;
        }
    }
    if (submit)
        history_submit(ui, socket_path, dashboard, submit == 2);
}

void draw_mismatch_dialog(cui_ctx *ui, const char *socket_path,
                          dashboard_state *dashboard)
{
    history_state *history = &dashboard->history;
    const site_mismatch *m = &history->mismatch;
    char seen[256], now[256];
    int action = -1;

    if (!history->mismatch_dialog || m->site[0] == '\0')
        return;
    if (m->seen_where[0])
        (void)snprintf(seen, sizeof seen, text.mismatch_seen_format,
                       m->seen_ip, m->seen_where);
    else
        (void)snprintf(seen, sizeof seen, text.mismatch_seen_ip_format,
                       m->seen_ip);
    if (m->now_where[0])
        (void)snprintf(now, sizeof now, text.mismatch_now_format, m->now_ip,
                       m->now_where);
    else
        (void)snprintf(now, sizeof now, text.mismatch_now_ip_format,
                       m->now_ip);

    /* Wide enough for the four actions side by side. */
    cui_dialog(ui, text.mismatch_title, &history->mismatch_dialog,
               .description = text.mismatch_description, .width = 520) {
        cui_heading(ui, m->site, 3);
        cui_secondary(ui, seen);
        cui_secondary(ui, now);
        cui_secondary(ui, text.mismatch_why);
        cui_secondary(ui, text.mismatch_hint);
        cui_dialog_footer(ui) {
            if (cui_button(ui, text.mismatch_close,
                           .variant = CUI_BUTTON_SECONDARY))
                history->mismatch_dialog = false;
            if (cui_button(ui, text.mismatch_allow_once,
                           .variant = CUI_BUTTON_SECONDARY))
                action = 0;
            if (cui_button(ui, text.mismatch_remember,
                           .variant = CUI_BUTTON_PRIMARY))
                action = 1;
            if (cui_button(ui, text.mismatch_block,
                           .variant = CUI_BUTTON_DANGER))
                action = 2;
        }
    }
    if (action >= 0) {
        history_site_action_ctx ctx;

        memset(&ctx, 0, sizeof ctx);
        (void)snprintf(ctx.site, sizeof ctx.site, "%s", m->site);
        ctx.action = action;
        if (!ui_action_submit(ui, dashboard, socket_path,
                              history_site_action_worker, &ctx, sizeof ctx,
                              history_site_action_done)) {
            history->notice = text.action_failed;
            history->notice_tone = CUI_TONE_DANGER;
        }
    }
}
