#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <mw/branding.h>
#include <mw/killswitch.h>
#include <mw/netmon.h>
#include <mw/tz.h>
#ifndef _WIN32
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#include <stdio.h>
#include <string.h>

#include "daemon_client.h"
#include "desktop.h"
#include "palette.h"
#include "ui.h"

static const char *settings_hotkey_binary(char *buf, size_t cap)
{
#ifdef MW_HOTKEY_BINARY
    (void)buf;
    (void)cap;
    return MW_HOTKEY_BINARY;
#elif defined(_WIN32)
    return ui_sibling_binary(MW_PRODUCT_SLUG "-win-hotkey", buf, cap);
#else
    return ui_sibling_binary(MW_PRODUCT_SLUG "-hotkey", buf, cap);
#endif
}

/* A plain-language helper note under an option (DESIGN 6.4, RD2). Neutral
 * explanations stay quiet secondary text; genuine weakening/risk notes add a
 * warning icon and tone rather than becoming full alert boxes. */
static void note(cui_ctx *ui, const char *line, int warn)
{
    if (!warn) {
        cui_text(ui, line, .color = cui_color_of(
                                   ui, CUI_COLOR_TEXT_SECONDARY));
        return;
    }
    cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
            .align = CUI_ALIGN_START) {
        cui_icon(ui, CUI_ICON_TRIANGLE_ALERT, 16,
                 cui_color_of(ui, CUI_COLOR_WARNING));
        cui_text(ui, line, .width = CUI_FILL,
                 .color = cui_color_of(ui, CUI_COLOR_WARNING));
    }
}

/* Bottom of a tab: that tab's one Apply, disabled until something changed.
 * Returns true only when the user pressed the enabled button. */
static int apply_row(cui_ctx *ui, const char *label, int dirty)
{
    int pressed = 0;

    cui_row(ui, .justify = CUI_JUSTIFY_END) {
        if (cui_button(ui, label, .variant = CUI_BUTTON_PRIMARY,
                       .disabled = !dirty))
            pressed = 1;
    }
    return pressed;
}

/* Save feedback (DESIGN 6.4): success is a toast and clears the unsaved mark;
 * a failure stays inline in the existing wording. The save_* calls return
 * 1 saved, -1 rejected, 0 daemon unreachable. */
static void save_done(cui_ctx *ui, int rc, const char *saved,
                      const char *invalid, const char *unavailable, int *dirty,
                      const char **notice, cui_tone *tone,
                      char *errbuf, size_t errcap)
{
    if (rc == 1) {
        cui_toast(ui, saved, .tone = CUI_TONE_SUCCESS);
        *dirty = 0;
        *notice = NULL;
        *tone = CUI_TONE_NEUTRAL;
        return;
    }
    *notice = rc < 0 ? daemon_client_error_into(errbuf, errcap, invalid)
                     : unavailable;
    *tone = CUI_TONE_DANGER;
}

/* Reaps the hotkey helper when it exits on its own (or after Stop). */
static void hotkey_poll(dashboard_state *dashboard)
{
#ifdef _WIN32
    if (dashboard->hotkey_pid > 0 &&
        !ui_process_running(dashboard->hotkey_pid))
        dashboard->hotkey_pid = 0;
#else
    int status;

    if (dashboard->hotkey_pid > 0 &&
        waitpid(dashboard->hotkey_pid, &status, WNOHANG) ==
            dashboard->hotkey_pid)
        dashboard->hotkey_pid = 0;
#endif
}

/* Starts the helper detached (it must outlive this window: a global
 * shortcut that dies with the window is useless) or asks it to stop. */
static void hotkey_toggle(const char *socket_path,
                          dashboard_state *dashboard)
{
    char hotkey_buf[MW_UI_HELPER_PATH_MAX];
    const char *hotkey_bin = settings_hotkey_binary(hotkey_buf,
                                                    sizeof hotkey_buf);
#ifdef _WIN32
    int pid = 0;
#else
    pid_t pid;
#endif

    if (dashboard->hotkey_pid > 0) {
#ifdef _WIN32
        (void)ui_process_terminate(dashboard->hotkey_pid);
#else
        (void)kill(dashboard->hotkey_pid, SIGTERM);
#endif
        return; /* hotkey_poll reaps it next frame */
    }
#ifdef _WIN32
    if (hotkey_bin[0]) {
        const char *argv[4] = { hotkey_bin, "--socket", socket_path, NULL };

        (void)ui_process_start(argv, &pid);
    }
    if (pid <= 0)
        goto fail;
#else
    if (access(hotkey_bin, X_OK) != 0)
        goto fail;
    pid = fork();
    if (pid == 0) {
        (void)setsid();
        execl(hotkey_bin, hotkey_bin, "--socket", socket_path,
              (char *)NULL);
        _exit(127);
    }
    if (pid < 0)
        goto fail;
#endif
    dashboard->hotkey_pid = (int)pid;
    if (dashboard->kill_switch.notice == text.hotkey_failed)
        dashboard->kill_switch.notice = NULL;
    return;
fail:
    dashboard->kill_switch.notice = text.hotkey_failed;
    dashboard->kill_switch.notice_tone = CUI_TONE_DANGER;
}

/* D2: every daemon write runs as an off-frame action. The worker gets a
 * snapshot copy; the callback applies the result on the UI thread and asks
 * the normal refresh to reload forms when async. */
/* In-flight edit guard: an async save only clears dirty/reloads when the
 * form still equals the snapshot the worker saved. */
static int ks_same(const kill_switch_settings_state *a,
                   const kill_switch_settings_state *b)
{
    int i;

    if (a->enabled != b->enabled ||
        a->arm_at_startup != b->arm_at_startup ||
        a->block_on_stop != b->block_on_stop ||
        a->allow_lan != b->allow_lan ||
        a->allow_ipv6_tunnel != b->allow_ipv6_tunnel ||
        a->pin_count != b->pin_count || a->exempt_count != b->exempt_count ||
        a->auto_resume != b->auto_resume ||
        strcmp(a->expected, b->expected) != 0)
        return 0;
    for (i = 0; i < MW_NFT_MAX_PINS; i++)
        if (strcmp(a->pins[i], b->pins[i]) != 0)
            return 0;
    for (i = 0; i < MW_NFT_MAX_EXEMPT; i++)
        if (strcmp(a->exempt[i], b->exempt[i]) != 0)
            return 0;
    return 1;
}

static int reconnect_same(const reconnect_settings_state *a,
                          const reconnect_settings_state *b)
{
    return a->enabled == b->enabled &&
           strcmp(a->command, b->command) == 0;
}

static int dns_same(const dns_settings_state *a, const dns_settings_state *b)
{
    return a->enabled == b->enabled && a->mode == b->mode &&
           a->takeover == b->takeover &&
           a->requested_takeover == b->requested_takeover &&
           strcmp(a->listen, b->listen) == 0 &&
           strcmp(a->upstream, b->upstream) == 0 &&
           strcmp(a->doh, b->doh) == 0 && strcmp(a->dot, b->dot) == 0;
}

static int appearance_same(const appearance_settings_state *a,
                           const appearance_settings_state *b)
{
    return a->theme == b->theme && a->accent == b->accent &&
           a->reduce_motion == b->reduce_motion;
}

static int settings_same(const settings_state *a, const settings_state *b)
{
    int i;

    if (a->interval != b->interval)
        return 0;
    for (i = 0; i < MW_ENDPOINT_MAX; i++)
        if (strcmp(a->endpoints[i], b->endpoints[i]) != 0)
            return 0;
    return 1;
}

static int geo_same(const geo_settings_state *a,
                    const geo_settings_state *b)
{
    return a->mode == b->mode && strcmp(a->url, b->url) == 0 &&
           strcmp(a->path, b->path) == 0;
}

static int reputation_same(const reputation_settings_state *a,
                           const reputation_settings_state *b)
{
    return a->enabled == b->enabled &&
           strcmp(a->sources, b->sources) == 0;
}

static int ks_save_worker(const char *socket_path, void *arg)
{
    return write_kill_switch_settings(
        socket_path, (const kill_switch_settings_state *)arg);
}

static void ks_save_done(cui_ctx *ui, dashboard_state *dashboard, int rc,
                         void *arg, const char *socket_path)
{
    kill_switch_settings_state *ks = &dashboard->kill_switch;

    if (rc == 1 && !ks_same(ks, (const kill_switch_settings_state *)arg)) {
        ks->notice = NULL;
        return;
    }
    save_done(ui, rc, text.ks_saved, text.ks_invalid, text.ks_unavailable,
              &ks->dirty, &ks->notice, &ks->notice_tone,
              ks->error_notice, sizeof ks->error_notice);
    if (ks->dirty == 0) {
        if (ui_action_async_enabled()) {
            ks->loaded = 0;
            dashboard->refresh_now = 1;
        } else {
            (void)read_kill_switch_settings(socket_path, ks, 1);
        }
    }
}

static int reconnect_save_worker(const char *socket_path, void *arg)
{
    return write_reconnect_settings(
        socket_path, (const reconnect_settings_state *)arg);
}

static void reconnect_save_done(cui_ctx *ui, dashboard_state *dashboard,
                                int rc, void *arg, const char *socket_path)
{
    reconnect_settings_state *rc_state = &dashboard->reconnect;

    if (rc == 1 &&
        !reconnect_same(rc_state, (const reconnect_settings_state *)arg)) {
        rc_state->notice = NULL;
        return;
    }
    save_done(ui, rc, text.rc_saved, text.rc_invalid, text.rc_unavailable,
              &rc_state->dirty, &rc_state->notice, &rc_state->notice_tone,
              rc_state->error_notice, sizeof rc_state->error_notice);
    if (rc_state->dirty == 0) {
        if (ui_action_async_enabled()) {
            rc_state->loaded = 0;
            dashboard->refresh_now = 1;
        } else {
            (void)read_reconnect_settings(socket_path, rc_state, 1);
        }
    }
}

static int reconnect_run_worker(const char *socket_path, void *arg)
{
    (void)arg;
    return run_reconnect(socket_path);
}

static void reconnect_run_done(cui_ctx *ui, dashboard_state *dashboard,
                               int rc, void *arg, const char *socket_path)
{
    reconnect_settings_state *r = &dashboard->reconnect;

    (void)arg;
    if (rc == 1) {
        r->notice = NULL;
        cui_toast(ui, text.rc_ran_ok, .tone = CUI_TONE_SUCCESS);
    } else if (rc == 0) {
        r->notice = NULL;
        cui_toast(ui, text.rc_ran_fail, .tone = CUI_TONE_DANGER);
    } else {
        r->notice = daemon_client_error_into(
            r->error_notice, sizeof r->error_notice,
            text.rc_run_unavailable);
        r->notice_tone = CUI_TONE_DANGER;
    }
    if (rc >= 0 && !r->dirty) {
        if (ui_action_async_enabled()) {
            r->loaded = 0;
            dashboard->refresh_now = 1;
        } else {
            (void)read_reconnect_settings(socket_path, r, 1);
        }
    }
}

static int dns_save_worker(const char *socket_path, void *arg)
{
    return write_dns_settings(socket_path, (const dns_settings_state *)arg);
}

static void dns_save_done(cui_ctx *ui, dashboard_state *dashboard, int rc,
                          void *arg, const char *socket_path)
{
    dns_settings_state *dns = &dashboard->dns;

    if (rc == 1 && !dns_same(dns, (const dns_settings_state *)arg)) {
        dns->notice = NULL;
        return;
    }
    save_done(ui, rc, text.dns_saved, text.dns_invalid, text.dns_unavailable,
              &dns->dirty, &dns->notice, &dns->notice_tone,
              dns->error_notice, sizeof dns->error_notice);
    if (ui_action_async_enabled()) {
        if (dns->dirty == 0)
            dns->loaded = 0;
        dashboard->refresh_now = 1;
    } else {
        (void)read_dns_settings(socket_path, dns, dns->dirty == 0);
    }
}

static int appearance_save_worker(const char *socket_path, void *arg)
{
    return write_appearance_settings(
        socket_path, (const appearance_settings_state *)arg);
}

static void appearance_save_done(cui_ctx *ui, dashboard_state *dashboard,
                                 int rc, void *arg, const char *socket_path)
{
    appearance_settings_state *look = &dashboard->appearance;

    if (rc == 1 &&
        !appearance_same(look, (const appearance_settings_state *)arg)) {
        look->notice = NULL;
        return;
    }
    save_done(ui, rc, text.appearance_saved, text.appearance_invalid,
              text.appearance_unavailable, &look->dirty, &look->notice,
              &look->notice_tone, look->error_notice,
              sizeof look->error_notice);
    if (look->dirty == 0) {
        if (ui_action_async_enabled()) {
            look->loaded = 0;
            dashboard->refresh_now = 1;
        } else {
            (void)read_appearance_settings(socket_path, look, 1);
        }
    }
}

static int reputation_run_worker(const char *socket_path, void *arg)
{
    (void)arg;
    return run_reputation_check(socket_path);
}

static void reputation_run_done(cui_ctx *ui, dashboard_state *dashboard,
                                int rc, void *arg, const char *socket_path)
{
    reputation_settings_state *rep = &dashboard->reputation;

    (void)ui;
    (void)arg;
    (void)socket_path;
    if (rc == 1) {
        rep->notice = NULL;
        rep->checking = 1;
        rep->running = 1;
        rep->check_from_at = rep->at;
    } else {
        rep->notice = daemon_client_error_into(
            rep->error_notice, sizeof rep->error_notice,
            text.reputation_run_unavailable);
        rep->notice_tone = CUI_TONE_DANGER;
    }
}

typedef struct network_save_ctx {
    settings_state settings;
    geo_settings_state geo;
    reputation_settings_state reputation;
    int had_settings;
    int had_geo;
    int had_reputation;
    int settings_rc;
    int geo_rc;
    int reputation_rc;
    char settings_code[MW_IPC_MAX_CODE];
    char settings_message[MW_IPC_MAX_ERROR];
    char geo_code[MW_IPC_MAX_CODE];
    char geo_message[MW_IPC_MAX_ERROR];
    char reputation_code[MW_IPC_MAX_CODE];
    char reputation_message[MW_IPC_MAX_ERROR];
} network_save_ctx;

static void capture_reply(char *code, char *message)
{
    (void)snprintf(code, MW_IPC_MAX_CODE, "%s",
                   daemon_client_last_reply_code());
    (void)snprintf(message, MW_IPC_MAX_ERROR, "%s",
                   daemon_client_last_reply_message());
}

static int network_save_worker(const char *socket_path, void *arg)
{
    network_save_ctx *ctx = arg;

    ctx->settings_code[0] = '\0';
    ctx->settings_message[0] = '\0';
    ctx->geo_code[0] = '\0';
    ctx->geo_message[0] = '\0';
    ctx->reputation_code[0] = '\0';
    ctx->reputation_message[0] = '\0';
    if (ctx->had_settings) {
        daemon_client_clear_error_reply();
        ctx->settings_rc = save_settings(socket_path, &ctx->settings);
        capture_reply(ctx->settings_code, ctx->settings_message);
    } else {
        ctx->settings_rc = 1;
    }
    if (ctx->had_geo) {
        daemon_client_clear_error_reply();
        ctx->geo_rc = write_geo_settings(socket_path, &ctx->geo);
        capture_reply(ctx->geo_code, ctx->geo_message);
    } else {
        ctx->geo_rc = 1;
    }
    if (ctx->had_reputation) {
        daemon_client_clear_error_reply();
        ctx->reputation_rc =
            write_reputation_settings(socket_path, &ctx->reputation);
        capture_reply(ctx->reputation_code, ctx->reputation_message);
    } else {
        ctx->reputation_rc = 1;
    }
    return 1;
}

static void save_group_result(cui_ctx *ui, dashboard_state *dashboard,
                              int had, int rc, int *dirty,
                              const char **notice, cui_tone *tone,
                              int *loaded, const char *invalid,
                              const char *unavailable, int *ok,
                              const char *code, const char *message,
                              char *errbuf, size_t errcap)
{
    (void)ui;
    (void)dashboard;
    if (!had)
        return;
    *notice = rc < 0
        ? daemon_client_format_error(code, message, errbuf, errcap, invalid)
        : rc == 0 ? unavailable : NULL;
    *tone = CUI_TONE_DANGER;
    if (rc == 1) {
        *dirty = 0;
        if (ui_action_async_enabled())
            *loaded = 0;
    } else {
        *ok = 0;
    }
}

static void network_save_done(cui_ctx *ui, dashboard_state *dashboard,
                              int rc, void *arg, const char *socket_path)
{
    network_save_ctx *ctx = arg;
    settings_state *settings = &dashboard->settings;
    geo_settings_state *geo = &dashboard->geo;
    reputation_settings_state *rep = &dashboard->reputation;
    int ok = 1;
    int changed = 0;

    (void)rc;
    if (ctx->had_settings && ctx->settings_rc == 1 &&
        !settings_same(settings, &ctx->settings)) {
        settings->notice = NULL;
        changed = 1;
    } else {
        save_group_result(ui, dashboard, ctx->had_settings,
                          ctx->settings_rc, &settings->dirty,
                          &settings->notice, &settings->notice_tone,
                          &settings->loaded, text.settings_invalid,
                          text.settings_unavailable, &ok,
                          ctx->settings_code, ctx->settings_message,
                          settings->error_notice,
                          sizeof settings->error_notice);
    }
    if (ctx->had_geo && ctx->geo_rc == 1 &&
        !geo_same(geo, &ctx->geo)) {
        geo->notice = NULL;
        changed = 1;
    } else {
        save_group_result(ui, dashboard, ctx->had_geo, ctx->geo_rc,
                          &geo->dirty, &geo->notice, &geo->notice_tone,
                          &geo->loaded, text.geo_invalid,
                          text.geo_unavailable, &ok, ctx->geo_code,
                          ctx->geo_message, geo->error_notice,
                          sizeof geo->error_notice);
    }
    if (ctx->had_settings && ctx->settings_rc == 1 &&
        (!ctx->had_reputation || ctx->reputation_rc == 1))
        rep->notice = NULL; /* stale "no public IP" alert after fixing endpoints */
    if (ctx->had_reputation && ctx->reputation_rc == 1 &&
        !reputation_same(rep, &ctx->reputation)) {
        rep->notice = NULL;
        changed = 1;
    } else {
        save_group_result(ui, dashboard, ctx->had_reputation,
                          ctx->reputation_rc, &rep->dirty, &rep->notice,
                          &rep->notice_tone, &rep->loaded,
                          text.reputation_invalid,
                          text.reputation_unavailable, &ok,
                          ctx->reputation_code, ctx->reputation_message,
                          rep->error_notice, sizeof rep->error_notice);
    }
    if (ctx->had_reputation && ctx->reputation_rc == 1)
        rep->checking = 0; /* setting save cancels/ignores in-flight check */
    if (ok && !changed)
        cui_toast(ui, text.settings_saved, .tone = CUI_TONE_SUCCESS);
    if (ui_action_async_enabled()) {
        if (ctx->had_settings || ctx->had_geo || ctx->had_reputation)
            dashboard->refresh_now = 1;
        return;
    }
    if (ctx->had_settings && ctx->settings_rc == 1 &&
        !settings->dirty)
        (void)read_settings(socket_path, settings, 1);
    if (ctx->had_geo && ctx->geo_rc == 1 && !geo->dirty)
        (void)read_geo_settings(socket_path, geo, 1);
    if (ctx->had_reputation && ctx->reputation_rc == 1 &&
        !rep->dirty)
        (void)read_reputation_settings(socket_path, rep, 1);
}

enum tz_action { TZ_ACT_SAVE = 0, TZ_ACT_SET = 1, TZ_ACT_RESTORE = 2 };
typedef struct tz_action_ctx {
    int kind;
    char zone[MW_TZ_ID_MAX];
    int revert_on_exit;
    int follow_profile;
} tz_action_ctx;

static int tz_action_worker(const char *socket_path, void *arg)
{
    tz_action_ctx *ctx = arg;

    if (ctx->kind == TZ_ACT_SET)
        return tz_set_zone(socket_path, ctx->zone);
    if (ctx->kind == TZ_ACT_RESTORE)
        return tz_restore_zone(socket_path);
    return tz_write_settings(socket_path, ctx->revert_on_exit,
                             ctx->follow_profile);
}

static void tz_action_done(cui_ctx *ui, dashboard_state *dashboard, int rc,
                           void *arg, const char *socket_path)
{
    tz_action_ctx *ctx = arg;
    tz_state *tz = &dashboard->tz;

    (void)ui;
    if (rc == 1) {
        tz->notice = ctx->kind == TZ_ACT_SET ? text.tz_set_toast
                     : ctx->kind == TZ_ACT_RESTORE ? text.tz_restored_toast
                                                   : text.tz_saved_toast;
        tz->notice_tone = CUI_TONE_SUCCESS;
        if (ctx->kind == TZ_ACT_RESTORE)
            tz->follow_profile = 0;
    } else {
        tz->notice = rc < 0
            ? daemon_client_error_into(tz->error_notice,
                                       sizeof tz->error_notice,
                                       text.action_failed)
            : text.action_failed;
        tz->notice_tone = CUI_TONE_DANGER;
    }
    if (ui_action_async_enabled()) {
        tz->loaded = 0;
        dashboard->refresh_now = 1;
    } else {
        tz->ok = read_tz_status(socket_path, tz, 1);
        tz->loaded = tz->ok;
    }
}

/* RD3: one typography treatment for every Settings card heading and its
 * optional description. Page title is level 2, card titles level 4 and all
 * labels/helpers share the body size via weight/color. */
static void card_intro(cui_ctx *ui, const char *title, const char *description)
{
    cui_heading(ui, title, 4);
    if (description)
        cui_secondary(ui, description);
}

static void override_note(cui_ctx *ui, const dashboard_state *dashboard,
                          const char *flag)
{
    char line[256];

    if (!flag_overridden(&dashboard->status, flag))
        return;
    (void)snprintf(line, sizeof line, text.override_note_format, flag);
    note(ui, line, 1);
}

static void kill_switch_tab(cui_ctx *ui, const char *socket_path,
                            dashboard_state *dashboard)
{
    kill_switch_settings_state *kill_switch = &dashboard->kill_switch;
    int i;

    if (!kill_switch->ok) {
        cui_card(ui, .id = "kill-switch-settings", .pad = MW_UI_SPACE_4,
                 .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
            card_intro(ui, text.ks_settings, text.ks_settings_description);
            cui_alert(ui, text.ks_unavailable, .tone = CUI_TONE_DANGER);
        }
        return;
    }

    {
        bool arm = kill_switch->enabled != 0;
        bool arm_start = kill_switch->arm_at_startup != 0;
        bool block_on_stop = kill_switch->block_on_stop != 0;
        bool allow_lan = kill_switch->allow_lan != 0;
        bool allow_ipv6 = kill_switch->allow_ipv6_tunnel != 0;

        hotkey_poll(dashboard);
        cui_column(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_5) {
            cui_card(ui, .id = "kill-switch-settings", .pad = MW_UI_SPACE_4,
                     .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                card_intro(ui, text.ks_settings,
                           text.ks_settings_description);
                if (cui_switch(ui, text.ks_arm, &arm, .description = NULL)) {
                    kill_switch->enabled = arm ? 1 : 0;
                    kill_switch->dirty = 1;
                }
                if (cui_switch(ui, text.ks_arm_at_startup, &arm_start,
                               .description = NULL)) {
                    kill_switch->arm_at_startup = arm_start ? 1 : 0;
                    kill_switch->dirty = 1;
                }
                note(ui, text.ks_arm_at_startup_hint, 0);
                if (cui_switch(ui, text.ks_block_on_stop, &block_on_stop,
                               .description = NULL)) {
                    kill_switch->block_on_stop = block_on_stop ? 1 : 0;
                    kill_switch->dirty = 1;
                }
                note(ui, text.ks_block_on_stop_hint, 0);
                override_note(ui, dashboard, "--block-on-stop");
                if (kill_switch->enabled) {
                    if (cui_input(ui, "kill-switch-expected",
                                  kill_switch->expected,
                                  sizeof kill_switch->expected,
                                  .label = text.ks_expected,
                                  .placeholder = "203.0.113.7") & CUI_CHANGED)
                        kill_switch->dirty = 1;
                    note(ui, text.ks_expected_hint, 0);
                    override_note(ui, dashboard, "--expect-ip");
                }
            }

            cui_card(ui, .id = "kill-switch-exceptions", .pad = MW_UI_SPACE_4,
                     .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                card_intro(ui, text.ks_group_exceptions,
                           text.ks_exceptions_description);
                if (cui_switch(ui, text.ks_allow_lan, &allow_lan,
                               .description = NULL)) {
                    kill_switch->allow_lan = allow_lan ? 1 : 0;
                    kill_switch->dirty = 1;
                }
                note(ui, text.ks_allow_lan_hint, 1);
                override_note(ui, dashboard, "--allow-lan");
                if (cui_switch(ui, text.ks_allow_ipv6, &allow_ipv6,
                               .description = NULL)) {
                    kill_switch->allow_ipv6_tunnel = allow_ipv6 ? 1 : 0;
                    kill_switch->dirty = 1;
                }
                note(ui, text.ks_allow_ipv6_hint, 1);
                override_note(ui, dashboard, "--allow-ipv6-tunnel");
            }

            cui_card(ui, .id = "kill-switch-interfaces", .pad = MW_UI_SPACE_4,
                     .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                card_intro(ui, text.ks_ifaces, NULL);
                {
                    char iflines[MW_JSON_STR_MAX];
                    char *iface;

                    (void)snprintf(iflines, sizeof iflines, "%s",
                                   dashboard->settings.interfaces);
                    iface = iflines;
                    if (!iface[0])
                        cui_secondary(ui, text.settings_no_interfaces);
                    while (iface && *iface) {
                        char *nl = strchr(iface, '\n');
                        char *space;

                        if (nl)
                            *nl = '\0';
                        space = strrchr(iface, ' ');
                        if (space) {
                            char label[64];
                            char name[MW_NFT_IFNAME_MAX];
                            int len;
                            bool protect;

                            *space = '\0';
                            len = snprintf(name, sizeof name, "%s", iface);
                            if (len > 0 && (size_t)len < sizeof name) {
                                protect = !exempted(kill_switch, name);
                                (void)snprintf(label, sizeof label,
                                               text.ks_iface_format, name);
                                if (cui_switch(ui, label, &protect,
                                               .description = NULL)) {
                                    set_exempt(kill_switch, name, !protect);
                                    kill_switch->dirty = 1;
                                }
                            }
                        }
                        if (!nl)
                            break;
                        iface = nl + 1;
                    }
                }
                note(ui, text.ks_ifaces_hint, 1);
            }

            cui_card(ui, .id = "kill-switch-recovery", .pad = MW_UI_SPACE_4,
                     .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                card_intro(ui, text.ks_group_recovery,
                           text.ks_recovery_description);
                if (cui_number(ui, "kill-switch-auto-resume",
                               &kill_switch->auto_resume, 0,
                               MW_KS_AUTO_RESUME_MAX,
                               .label = text.ks_auto_resume, .step = 1,
                               .suffix = "s"))
                    kill_switch->dirty = 1;
                note(ui, text.ks_auto_resume_hint, 0);
                override_note(ui, dashboard, "--auto-resume");
                cui_label(ui, text.ks_pins);
                for (i = 0; i < MW_NFT_MAX_PINS; i++) {
                    char label[32];
                    char id[32];

                    (void)snprintf(label, sizeof label,
                                   text.ks_pin_format, i + 1);
                    (void)snprintf(id, sizeof id, "kill-switch-pin%d", i);
                    if (cui_input(ui, id, kill_switch->pins[i],
                                  sizeof kill_switch->pins[i],
                                  .label = label,
                                  .placeholder = "198.51.100.1:51820") &
                        CUI_CHANGED)
                        kill_switch->dirty = 1;
                    if (kill_switch->pins[i][0] &&
                        i >= (int)kill_switch->pin_count)
                        kill_switch->pin_count = i + 1;
                }
                override_note(ui, dashboard, "--pin");
                cui_label(ui, text.hotkey_title);
                cui_secondary(ui, text.hotkey_description);
                if (dashboard->hotkey_pid > 0) {
                    char line[96];

                    (void)snprintf(line, sizeof line,
                                   text.hotkey_running_format,
                                   dashboard->hotkey_pid);
                    cui_secondary(ui, line);
                } else {
                    cui_secondary(ui, text.hotkey_not_running);
                }
                cui_row(ui, .justify = CUI_JUSTIFY_END) {
                    if (cui_button(ui, dashboard->hotkey_pid > 0
                                            ? text.hotkey_stop
                                            : text.hotkey_start,
                                   .variant = CUI_BUTTON_OUTLINE))
                        hotkey_toggle(socket_path, dashboard);
                }
            }

            if (apply_row(ui, text.ks_save, kill_switch->dirty)) {
                size_t count = 0;
                kill_switch_settings_state snapshot;

                for (i = MW_NFT_MAX_PINS - 1; i >= 0; i--) {
                    if (kill_switch->pins[i][0]) {
                        count = (size_t)i + 1;
                        break;
                    }
                }
                kill_switch->pin_count = count;
                snapshot = *kill_switch;
                if (!ui_action_submit(ui, dashboard, socket_path,
                                      ks_save_worker, &snapshot,
                                      sizeof snapshot, ks_save_done)) {
                    kill_switch->notice = text.ks_unavailable;
                    kill_switch->notice_tone = CUI_TONE_DANGER;
                }
            }
            if (kill_switch->notice)
                cui_alert(ui, kill_switch->notice,
                          .tone = kill_switch->notice_tone);
        }
    }
}

/* VPN reconnect command (M11.3). One argument per line is exactly the argv
 * array the daemon runs; nothing is parsed by a shell. */
static void reconnect_tab(cui_ctx *ui, const char *socket_path,
                          dashboard_state *dashboard)
{
    reconnect_settings_state *rc = &dashboard->reconnect;
    char line[96];

    cui_card(ui, .id = "reconnect-settings", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        card_intro(ui, text.settings_tab_reconnect, text.rc_description);
        if (!rc->ok) {
            cui_alert(ui, text.rc_unavailable, .tone = CUI_TONE_DANGER);
        } else {
            bool on = rc->enabled != 0;
            int run_clicked = 0;
            int save_clicked = 0;

            if (cui_switch(ui, text.rc_enable, &on, .description = NULL)) {
                rc->enabled = on ? 1 : 0;
                rc->dirty = 1;
            }
            note(ui, text.rc_enable_hint, 0);
            if (cui_textarea(ui, "reconnect-command", rc->command,
                             sizeof rc->command, .label = text.rc_command,
                             .placeholder = "wg-quick", .height = 96,
                             .width = CUI_FILL) & CUI_CHANGED)
                rc->dirty = 1;
            note(ui, text.rc_command_hint, 0);
            if (rc->attempts == 0) {
                cui_secondary(ui, text.rc_never);
            } else {
                (void)snprintf(line, sizeof line,
                               rc->last_ok ? text.rc_last_ok_format
                                           : text.rc_last_fail_format,
                               rc->last_age);
                cui_secondary(ui, line);
            }
            cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
                    .justify = CUI_JUSTIFY_END) {
                /* Runs the saved command, so unsaved edits must be saved
                 * first; otherwise the user cannot tell what ran. */
                if (cui_button(ui, text.rc_run,
                               .variant = CUI_BUTTON_OUTLINE,
                               .disabled = rc->dirty || !rc->enabled ||
                                           rc->command[0] == '\0'))
                    run_clicked = 1;
                if (cui_button(ui, text.rc_save,
                               .variant = CUI_BUTTON_PRIMARY,
                               .disabled = !rc->dirty))
                    save_clicked = 1;
            }
            if (save_clicked) {
                reconnect_settings_state snapshot = *rc;

                if (!ui_action_submit(ui, dashboard, socket_path,
                                      reconnect_save_worker, &snapshot,
                                      sizeof snapshot, reconnect_save_done)) {
                    rc->notice = text.rc_unavailable;
                    rc->notice_tone = CUI_TONE_DANGER;
                }
            }
            if (run_clicked &&
                !ui_action_submit(ui, dashboard, socket_path,
                                  reconnect_run_worker, NULL, 0,
                                  reconnect_run_done)) {
                rc->notice = text.rc_run_unavailable;
                rc->notice_tone = CUI_TONE_DANGER;
            }
            if (rc->notice)
                cui_alert(ui, rc->notice, .tone = rc->notice_tone);
        }
    }
}

static void dns_tab(cui_ctx *ui, const char *socket_path,
                    dashboard_state *dashboard)
{
    static const char *const modes[] = { "Plain", "DoH", "DoT" };
    dns_settings_state *dns = &dashboard->dns;

    cui_card(ui, .id = "dns-settings", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        card_intro(ui, text.dns_settings, text.dns_description);
        if (!dns->ok) {
            cui_alert(ui, text.dns_unavailable, .tone = CUI_TONE_DANGER);
        } else {
            bool on = dns->enabled != 0;
            bool take = dns->requested_takeover != 0;
            int mode = dns->mode;
            const char *state = dns->takeover_state[0] ? dns->takeover_state
                                                       : "ok";
            const char *state_text = strcmp(state, "rollback_failed") == 0
                                         ? text.dns_state_rollback_failed
                                     : strcmp(state, "partial") == 0
                                         ? text.dns_state_partial
                                     : strcmp(state, "degraded") == 0
                                         ? text.dns_state_degraded
                                         : text.dns_state_ok;
            char status_line[320];

            (void)snprintf(status_line, sizeof status_line,
                           text.dns_status_format, state_text,
                           dns->resolvconf_state, dns->nm_state,
                           dns->resolved_state, dns->listening);
            note(ui, status_line, strcmp(state, "ok") != 0);
            if (dns->last_error[0]) {
                (void)snprintf(status_line, sizeof status_line,
                               text.dns_last_error_format, dns->last_error);
                note(ui, status_line, 1);
            }
            if (strcmp(state, "ok") != 0 && dns->active_config[0]) {
                char active_short[200];
                size_t i;

                (void)snprintf(active_short, sizeof active_short, "%.190s",
                               dns->active_config);
                for (i = 0; active_short[i] != '\0'; i++)
                    if (active_short[i] == '\n')
                        active_short[i] = ' ';
                (void)snprintf(status_line, sizeof status_line,
                               text.dns_active_config_format, active_short);
                note(ui, status_line, 1);
            }

            if (cui_switch(ui, text.dns_enable, &on, .description = NULL)) {
                dns->enabled = on ? 1 : 0;
                dns->dirty = 1;
            }
            note(ui, text.dns_enable_hint, 0);
            override_note(ui, dashboard, "--dns-listen");
            override_note(ui, dashboard, "--dns-upstream");
            override_note(ui, dashboard, "--dns-doh");
            override_note(ui, dashboard, "--dns-dot");
            if (dns->enabled) {
                if (cui_segmented(ui, "dns-mode", modes, 3, &mode,
                                  .full_width = true)) {
                    dns->mode = mode;
                    dns->dirty = 1;
                }
                note(ui, text.dns_mode_hint, 0);
                if (cui_input(ui, "dns-listen", dns->listen,
                              sizeof dns->listen, .label = text.dns_listen,
                              .placeholder = "127.0.0.1:53") & CUI_CHANGED)
                    dns->dirty = 1;
                if (dns->mode == 0) {
                    if (cui_input(ui, "dns-upstream", dns->upstream,
                                  sizeof dns->upstream,
                                  .label = text.dns_upstream,
                                  .placeholder = "9.9.9.9:53") & CUI_CHANGED)
                        dns->dirty = 1;
                } else if (dns->mode == 1) {
                    if (cui_input(ui, "dns-doh", dns->doh, sizeof dns->doh,
                                  .label = text.dns_doh,
                                  .placeholder = "https://") & CUI_CHANGED)
                        dns->dirty = 1;
                } else {
                    if (cui_input(ui, "dns-dot", dns->dot, sizeof dns->dot,
                                  .label = text.dns_dot,
                                  .placeholder = "9.9.9.9:853") & CUI_CHANGED)
                        dns->dirty = 1;
                }
                if (cui_switch(ui, text.dns_takeover, &take,
                               .description = NULL)) {
                    dns->requested_takeover = take ? 1 : 0;
                    dns->dirty = 1;
                }
                note(ui, dns->requested_takeover ? text.dns_takeover_hint
                                                 : text.dns_takeover_off_hint,
                     !dns->requested_takeover);
                override_note(ui, dashboard, "--dns-takeover");
            }
            if (apply_row(ui, text.dns_save, dns->dirty)) {
                dns_settings_state snapshot = *dns;

                if (!ui_action_submit(ui, dashboard, socket_path,
                                      dns_save_worker, &snapshot,
                                      sizeof snapshot, dns_save_done)) {
                    dns->notice = text.dns_unavailable;
                    dns->notice_tone = CUI_TONE_DANGER;
                }
            }
            if (dns->notice)
                cui_alert(ui, dns->notice, .tone = dns->notice_tone);
        }
    }
}

/* Theme, accent and reduced motion (R7b1). The UI applies what the daemon
 * reports, so a failed save leaves the window as it was. */
static void appearance_tab(cui_ctx *ui, const char *socket_path,
                           dashboard_state *dashboard)
{
    const char *themes[] = { text.appearance_light, text.appearance_dark,
                             text.appearance_system };
    const char *accents[] = {
        text.appearance_accent_neutral, text.appearance_accent_violet,
        text.appearance_accent_blue,   text.appearance_accent_green,
        text.appearance_accent_amber,  text.appearance_accent_orange,
        text.appearance_accent_coral,  text.appearance_accent_rose
    };
    appearance_settings_state *look = &dashboard->appearance;

    cui_card(ui, .id = "appearance-settings", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        card_intro(ui, text.settings_tab_appearance,
                   text.appearance_description);
        if (!look->ok) {
            cui_alert(ui, text.appearance_unavailable,
                      .tone = CUI_TONE_DANGER);
        } else {
            int theme = look->theme;
            int accent = look->accent;
            bool reduce = look->reduce_motion != 0;

            cui_label(ui, text.appearance_theme);
            if (cui_segmented(ui, "appearance-theme", themes, 3, &theme,
                              .full_width = true)) {
                look->theme = theme;
                look->dirty = 1;
            }
            note(ui, text.appearance_theme_hint, 0);
            cui_label(ui, text.appearance_accent);
            if (cui_select(ui, "appearance-accent", accents, 8, &accent,
                           .width = CUI_FILL)) {
                look->accent = accent;
                look->dirty = 1;
            }
            if (cui_switch(ui, text.appearance_motion, &reduce,
                           .description = NULL)) {
                look->reduce_motion = reduce ? 1 : 0;
                look->dirty = 1;
            }
            note(ui, text.appearance_motion_hint, 0);
            if (apply_row(ui, text.appearance_save, look->dirty)) {
                appearance_settings_state snapshot = *look;

                if (!ui_action_submit(ui, dashboard, socket_path,
                                      appearance_save_worker, &snapshot,
                                      sizeof snapshot, appearance_save_done)) {
                    look->notice = text.appearance_unavailable;
                    look->notice_tone = CUI_TONE_DANGER;
                }
            }
            if (look->notice)
                cui_alert(ui, look->notice, .tone = look->notice_tone);
        }
    }
    {
        desktop_state *desk = &dashboard->desktop;

        if (!desk->checked) {
            desk->checked = 1;
            desk->available = ui_autostart_available();
            desk->autostart = desk->available ? ui_autostart_enabled() : 0;
        }
        cui_card(ui, .id = "desktop-settings", .pad = MW_UI_SPACE_4,
                 .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
            card_intro(ui, text.desktop_settings_title,
                       text.desktop_settings_description);
            if (!desk->available) {
                cui_alert(ui, text.autostart_unavailable,
                          .tone = CUI_TONE_DANGER);
            } else {
                bool launch = desk->autostart != 0;

                if (cui_switch(ui, text.autostart_launch, &launch,
                               .description = NULL)) {
                    mw_err rc = ui_autostart_set(launch ? 1 : 0);

                    if (mw_err_committed(rc)) {
                        desk->autostart = launch ? 1 : 0;
                        desk->notice = NULL;
                        cui_toast(ui, text.autostart_saved,
                                  .tone = CUI_TONE_SUCCESS);
                    } else {
                        desk->notice = text.autostart_failed;
                        desk->notice_tone = CUI_TONE_DANGER;
                    }
                }
                note(ui, text.autostart_hint, 0);
                if (desk->notice)
                    cui_alert(ui, desk->notice, .tone = desk->notice_tone);
            }
            note(ui, text.desktop_tray_hint, 0);
        }
    }
}

static int ip_check_worker(const char *socket_path, void *arg)
{
    (void)arg;
    return run_ip_check(socket_path);
}

static void ip_check_done(cui_ctx *ui, dashboard_state *dashboard, int rc,
                          void *arg, const char *socket_path)
{
    settings_state *settings = &dashboard->settings;

    (void)arg;
    (void)socket_path;
    if (rc == 1) {
        settings->notice = NULL;
        settings->notice_tone = CUI_TONE_NEUTRAL;
        if (ui)
            cui_toast(ui, text.settings_check_ip_started,
                      .tone = CUI_TONE_INFO);
        dashboard->refresh_now = 1;
    } else {
        settings->notice = daemon_client_error_into(
            settings->error_notice, sizeof settings->error_notice,
            text.settings_check_ip_failed);
        settings->notice_tone = CUI_TONE_DANGER;
    }
}

/* One Apply for the whole tab: IP checks, the geo source and the reputation
 * check are saved by three daemon commands, so each group reports its own
 * failure inline and a toast only appears when every changed group saved. */
static void network_tab(cui_ctx *ui, const char *socket_path,
                        dashboard_state *dashboard)
{
    static const char *const geo_modes[] = { "Off", "Online", "Offline" };
    settings_state *settings = &dashboard->settings;
    geo_settings_state *geo = &dashboard->geo;
    reputation_settings_state *reputation = &dashboard->reputation;
    char lines[MW_JSON_STR_MAX];
    char *line;
    int i;
    int check_clicked = 0;

    (void)snprintf(lines, sizeof lines, "%s", settings->interfaces);
    line = lines;

    cui_column(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_5) {
    cui_card(ui, .id = "network-settings", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        card_intro(ui, text.settings_ip_checks, NULL);
        if (!settings->ok) {
            cui_alert(ui, text.settings_unavailable, .tone = CUI_TONE_DANGER);
        } else {
            if (cui_number(ui, "interval", &settings->interval, MW_POLL_MIN_S,
                           MW_POLL_MAX_S, .label = text.settings_interval,
                           .step = 1, .suffix = "s"))
                settings->dirty = 1;
            note(ui, text.settings_interval_hint, 0);
            override_note(ui, dashboard, "--interval");
            cui_label(ui, text.settings_endpoints);
            cui_box(ui, .dir = CUI_GRID, .columns = 2,
                    .min_column_width = 300, .gap = MW_UI_SPACE_3,
                    .width = CUI_FILL) {
                for (i = 0; i < MW_ENDPOINT_MAX; i++) {
                    char label[32];
                    char id[16];

                    (void)snprintf(label, sizeof label,
                                   text.settings_endpoint_format, i + 1);
                    (void)snprintf(id, sizeof id, "endpoint%d", i);
                    if (cui_input(ui, id, settings->endpoints[i],
                                  sizeof settings->endpoints[i],
                                  .label = label,
                                  .placeholder = i == 0 ? "https://" : NULL) &
                        CUI_CHANGED)
                        settings->dirty = 1;
                }
            }
            note(ui, text.settings_endpoints_hint, 0);
            override_note(ui, dashboard, "--endpoint");
            {
                const char *ip = mw_json_str(&dashboard->status, MW_IPC_F_IP);
                char ip_line[128];

                if (ip && ip[0]) {
                    (void)snprintf(ip_line, sizeof ip_line,
                                   text.settings_current_ip_format, ip);
                    cui_secondary(ui, ip_line);
                } else {
                    cui_secondary(ui, text.settings_current_ip_unknown);
                }
            }
            cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
                    .align = CUI_ALIGN_CENTER) {
                if (cui_button(ui, text.settings_endpoint_defaults,
                               .variant = CUI_BUTTON_OUTLINE)) {
                    static const char *const defaults[] = {
                        "https://api.ipify.org", "https://ifconfig.me/ip",
                        "https://icanhazip.com"};
                    size_t j;

                    for (j = 0; j < sizeof defaults / sizeof *defaults &&
                                j < MW_ENDPOINT_MAX;
                         j++)
                        (void)snprintf(settings->endpoints[j],
                                       sizeof settings->endpoints[j], "%s",
                                       defaults[j]);
                    settings->dirty = 1;
                    cui_toast(ui, text.settings_endpoint_filled,
                              .tone = CUI_TONE_INFO);
                }
                cui_spacer(ui);
                if (cui_button(ui, text.settings_check_ip,
                               .variant = CUI_BUTTON_SECONDARY,
                               .disabled = settings->dirty ||
                                           settings->endpoint_count == 0))
                    check_clicked = 1;
            }
            note(ui, text.settings_check_ip_hint, 0);
            if (settings->notice)
                cui_alert(ui, settings->notice,
                          .tone = settings->notice_tone);
        }
    }

    cui_card(ui, .id = "geo-settings", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        card_intro(ui, text.geo_settings, text.geo_description);
        if (!geo->ok) {
            cui_alert(ui, text.geo_unavailable, .tone = CUI_TONE_DANGER);
        } else {
            int mode = geo->mode;

            if (cui_segmented(ui, "geo-mode", geo_modes, 3, &mode,
                              .full_width = true)) {
                geo->mode = mode;
                geo->dirty = 1;
            }
            if (geo->mode == 1) {
                if (cui_input(ui, "geo-url", geo->url, sizeof geo->url,
                              .label = text.geo_url,
                              .placeholder = "https://ipwho.is/{ip}") &
                    CUI_CHANGED)
                    geo->dirty = 1;
            } else if (geo->mode == 2) {
                if (cui_input(ui, "geo-path", geo->path, sizeof geo->path,
                              .label = text.geo_path,
                              .placeholder = "/path/GeoLite2-City.mmdb") &
                    CUI_CHANGED)
                    geo->dirty = 1;
            }
            override_note(ui, dashboard, "--geo-url");
            override_note(ui, dashboard, "--geo-db");
            if (geo->notice)
                cui_alert(ui, geo->notice, .tone = geo->notice_tone);
        }
    }

    cui_card(ui, .id = "reputation-settings", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        card_intro(ui, text.reputation_settings,
                   text.reputation_description);
        if (!reputation->ok) {
            cui_alert(ui, text.reputation_unavailable,
                      .tone = CUI_TONE_DANGER);
        } else {
            bool on = reputation->enabled != 0;
            int run_clicked = 0;
            char line[400];

            if (cui_switch(ui, text.reputation_enable, &on,
                           .description = NULL)) {
                reputation->enabled = on ? 1 : 0;
                reputation->dirty = 1;
            }
            note(ui, text.reputation_what_sent, 1);
            if (reputation->enabled) {
                if (cui_textarea(ui, "reputation-sources", reputation->sources,
                                 sizeof reputation->sources,
                                 .label = text.reputation_url,
                                 .placeholder = "https://", .height = 64,
                                 .width = CUI_FILL) & CUI_CHANGED)
                    reputation->dirty = 1;
                note(ui, text.reputation_response_hint, 0);
                if (!reputation->checked) {
                    cui_secondary(ui, text.reputation_never);
                } else if (reputation->result == MW_REPUTATION_FLAGGED) {
                    (void)snprintf(line, sizeof line,
                                   text.reputation_result_flagged_format,
                                   reputation->ip, reputation->last_age);
                    cui_secondary(ui, line);
                    if (reputation->detail[0]) {
                        (void)snprintf(line, sizeof line,
                                       text.reputation_detail_format,
                                       reputation->detail);
                        cui_secondary(ui, line);
                    }
                } else if (reputation->result == MW_REPUTATION_CLEAN) {
                    (void)snprintf(line, sizeof line,
                                   text.reputation_result_clean_format,
                                   reputation->ip, reputation->last_age);
                    cui_secondary(ui, line);
                } else {
                    (void)snprintf(line, sizeof line,
                                   text.reputation_result_unknown_format,
                                   reputation->ip, reputation->last_age);
                    cui_secondary(ui, line);
                }
                cui_row(ui, .justify = CUI_JUSTIFY_END,
                        .gap = MW_UI_SPACE_2, .align = CUI_ALIGN_CENTER) {
                    /* The check runs in the daemon; this row only reports
                     * progress, so the window never waits on the network. */
                    if (reputation->checking) {
                        cui_spinner(ui, 16, .style = CUI_SPINNER_COMET);
                        cui_secondary(ui, text.reputation_checking);
                    }
                    if (cui_button(ui, text.reputation_suggested,
                                   .variant = CUI_BUTTON_OUTLINE,
                                   .disabled = reputation->checking)) {
                        static const char *const suggested[] = {
                            "https://ipfighter.com/ip-lookup/{ip}",
                            "https://scamalytics.com/ip/{ip}"};

                        (void)snprintf(reputation->sources,
                                       sizeof reputation->sources, "%s\n%s",
                                       suggested[0], suggested[1]);
                        reputation->dirty = 1;
                        cui_toast(ui, text.reputation_suggested_filled,
                                  .tone = CUI_TONE_INFO);
                    }
                    /* Runs the saved settings, so unsaved edits go first. */
                    if (cui_button(ui, text.reputation_check_now,
                                   .disabled = reputation->dirty ||
                                               reputation->checking ||
                                               reputation->sources[0] == '\0'))
                        run_clicked = 1;
                }
                if (run_clicked &&
                    !ui_action_submit(ui, dashboard, socket_path,
                                      reputation_run_worker, NULL, 0,
                                      reputation_run_done)) {
                    reputation->notice = text.reputation_run_unavailable;
                    reputation->notice_tone = CUI_TONE_DANGER;
                }
                /* The verdict lands through the regular settings refresh
                 * (main.c reloads this form while checking); a new attempt
                 * time or the daemon reporting no queued/running check means
                 * it finished or was cleared by an endpoint change. */
                if (reputation->checking &&
                    (reputation->at != reputation->check_from_at ||
                     !reputation->running)) {
                    reputation->checking = 0;
                    if (reputation->result == MW_REPUTATION_FLAGGED)
                        cui_toast(ui, text.reputation_ran_flagged,
                                  .tone = CUI_TONE_WARNING);
                    else if (reputation->result == MW_REPUTATION_CLEAN)
                        cui_toast(ui, text.reputation_ran_clean,
                                  .tone = CUI_TONE_SUCCESS);
                    else
                        cui_toast(ui, text.reputation_ran_unknown,
                                  .tone = CUI_TONE_WARNING);
                }
            }
            if (reputation->notice)
                cui_alert(ui, reputation->notice,
                          .tone = reputation->notice_tone);
        }
    }

    cui_card(ui, .id = "network-interfaces", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        card_intro(ui, text.settings_interfaces, NULL);
        if (!line[0]) {
            cui_secondary(ui, text.settings_no_interfaces);
        } else {
            while (line && *line) {
                char *nl = strchr(line, '\n');
                char *space;

                if (nl)
                    *nl = '\0';
                space = strrchr(line, ' ');
                if (space) {
                    int kind = space[1] - '0';

                    *space = '\0';
                    cui_row(ui, .gap = 8) {
                        cui_label(ui, line);
                        if (kind == MW_IFACE_TUNNEL)
                            cui_badge(ui, text.iface_tunnel,
                                      .tone = CUI_TONE_SUCCESS);
                        else if (kind == MW_IFACE_PHYSICAL)
                            cui_badge(ui, text.iface_physical,
                                      .tone = CUI_TONE_INFO);
                        else
                            cui_badge(ui, text.iface_other,
                                      .tone = CUI_TONE_NEUTRAL);
                    }
                } else {
                    cui_secondary(ui, line);
                }
                if (!nl)
                    break;
                line = nl + 1;
            }
        }
        cui_secondary(ui, text.settings_interfaces_hint);
    }

    if (check_clicked) {
        if (!ui_action_submit(ui, dashboard, socket_path, ip_check_worker,
                              NULL, 0, ip_check_done)) {
            settings->notice = text.settings_check_ip_failed;
            settings->notice_tone = CUI_TONE_DANGER;
        }
    }
    if (apply_row(ui, text.settings_save,
                  settings->dirty || geo->dirty || reputation->dirty)) {
        network_save_ctx ctx;

        memset(&ctx, 0, sizeof ctx);
        ctx.settings = *settings;
        ctx.geo = *geo;
        ctx.reputation = *reputation;
        ctx.had_settings = settings->dirty != 0;
        ctx.had_geo = geo->dirty != 0;
        ctx.had_reputation = reputation->dirty != 0;
        if (!ui_action_submit(ui, dashboard, socket_path,
                              network_save_worker, &ctx, sizeof ctx,
                              network_save_done)) {
            if (ctx.had_settings) {
                settings->notice = text.settings_unavailable;
                settings->notice_tone = CUI_TONE_DANGER;
            }
            if (ctx.had_geo) {
                geo->notice = text.geo_unavailable;
                geo->notice_tone = CUI_TONE_DANGER;
            }
            if (ctx.had_reputation) {
                reputation->notice = text.reputation_unavailable;
                reputation->notice_tone = CUI_TONE_DANGER;
            }
        }
    }
    }
}

/* First read of the settings groups (DESIGN 7). */
static void settings_loading(cui_ctx *ui)
{
    cui_card(ui, .id = "settings-loading", .pad = MW_UI_SPACE_4,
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

/* Timezone tab (M8.4): original vs current zone, the two switches, a manual
 * set, and instant revert. Switches and buttons act immediately (no Save);
 * every action runs after the block and re-reads the status. */
static void timezone_tab(cui_ctx *ui, const char *socket_path,
                         dashboard_state *dashboard)
{
    tz_state *tz = &dashboard->tz;
    int apply_zone = 0;
    int revert = 0;
    int write_settings = 0;

    cui_card(ui, .id = "timezone-settings", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        char line[192];
        bool on;

        card_intro(ui, text.settings_tab_timezone, text.tz_description);
        if (!tz->ok) {
            cui_alert(ui, text.tz_unavailable, .tone = CUI_TONE_DANGER);
        } else {
            if (!tz->readable)
                cui_alert(ui, text.tz_unreadable, .tone = CUI_TONE_WARNING);
            (void)snprintf(line, sizeof line, text.tz_original_format,
                           tz->original[0] ? tz->original : "-");
            cui_secondary(ui, line);
            (void)snprintf(line, sizeof line, text.tz_current_format,
                           tz->current[0] ? tz->current : "-");
            cui_secondary(ui, line);
            if (tz->changed) {
                (void)snprintf(line, sizeof line, text.tz_applied_format,
                               tz->applied);
                note(ui, line, 1);
            } else {
                cui_secondary(ui, text.tz_unchanged);
            }

            on = tz->revert_on_exit != 0;
            if (cui_switch(ui, text.tz_revert_on_exit, &on,
                           .description = NULL)) {
                tz->revert_on_exit = on ? 1 : 0;
                write_settings = 1;
            }
            note(ui, text.tz_revert_on_exit_hint, 0);
            on = tz->follow_profile != 0;
            if (cui_switch(ui, text.tz_follow_profile, &on,
                           .description = NULL)) {
                tz->follow_profile = on ? 1 : 0;
                write_settings = 1;
            }
            note(ui, text.tz_follow_profile_hint, 0);

            if (cui_input(ui, "tz-zone", tz->zone, sizeof tz->zone,
                          .label = text.tz_zone_label,
                          .hint = text.tz_zone_hint) &
                CUI_SUBMITTED)
                apply_zone = 1;
            cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
                    .align = CUI_ALIGN_CENTER) {
                if (cui_button(ui, text.tz_apply,
                               .variant = CUI_BUTTON_PRIMARY,
                               .disabled = mw_tz_validate(tz->zone) != MW_OK))
                    apply_zone = 1;
                if (cui_button(ui, text.tz_revert,
                               .variant = CUI_BUTTON_SECONDARY,
                               .disabled = !tz->changed))
                    revert = 1;
            }
            if (tz->notice)
                cui_alert(ui, tz->notice, .tone = tz->notice_tone);
        }
    }

    /* Outside the block, like the other tabs' saves. */
    if (write_settings || apply_zone || revert) {
        tz_action_ctx ctx;

        memset(&ctx, 0, sizeof ctx);
        ctx.kind = apply_zone ? TZ_ACT_SET
                  : revert    ? TZ_ACT_RESTORE : TZ_ACT_SAVE;
        (void)snprintf(ctx.zone, sizeof ctx.zone, "%s", tz->zone);
        ctx.revert_on_exit = tz->revert_on_exit;
        ctx.follow_profile = tz->follow_profile;
        if (!ui_action_submit(ui, dashboard, socket_path, tz_action_worker,
                              &ctx, sizeof ctx, tz_action_done)) {
            tz->notice = text.action_failed;
            tz->notice_tone = CUI_TONE_DANGER;
        }
    }
}

void draw_settings(cui_ctx *ui, const char *socket_path,
                   dashboard_state *dashboard)
{
    settings_state *settings = &dashboard->settings;
    const char *tabs[] = { text.settings_tab_ks, text.settings_tab_dns,
                           text.settings_tab_network,
                           text.settings_tab_appearance,
                           text.settings_tab_timezone,
                           text.settings_tab_reconnect };
    char stored[160];

    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        cui_heading(ui, text.settings, 2);
        cui_secondary(ui, text.settings_description);
        /* The tag sits by the tabs so it stays visible above a long tab. */
        cui_row(ui, .gap = MW_UI_SPACE_3, .align = CUI_ALIGN_CENTER) {
            (void)cui_tabs(ui, "settings-tabs", tabs, 6, &settings->section,
                           .variant = CUI_TABS_UNDERLINE);
            if ((settings->section == 0 && dashboard->kill_switch.dirty) ||
                (settings->section == 1 && dashboard->dns.dirty) ||
                (settings->section == 2 &&
                 (dashboard->settings.dirty || dashboard->geo.dirty ||
                  dashboard->reputation.dirty)) ||
                (settings->section == 3 && dashboard->appearance.dirty) ||
                (settings->section == 5 && dashboard->reconnect.dirty))
                cui_badge(ui, text.unsaved, .tone = CUI_TONE_WARNING);
        }
        if (!dashboard->settings_checked) {
            settings_loading(ui);
        } else {
            switch (settings->section) {
            case 0:
                kill_switch_tab(ui, socket_path, dashboard);
                break;
            case 1:
                dns_tab(ui, socket_path, dashboard);
                break;
            case 3:
                appearance_tab(ui, socket_path, dashboard);
                break;
            case 4:
                timezone_tab(ui, socket_path, dashboard);
                break;
            case 5:
                reconnect_tab(ui, socket_path, dashboard);
                break;
            default:
                network_tab(ui, socket_path, dashboard);
                break;
            }
        }
        /* The UI cannot read the daemon's --config, so this names the
         * default path the daemon uses when started without one. */
        (void)snprintf(stored, sizeof stored, text.settings_stored_format,
                       "/var/lib/" MW_PRODUCT_SLUG "/settings.conf");
        cui_secondary(ui, stored);
    }
}
