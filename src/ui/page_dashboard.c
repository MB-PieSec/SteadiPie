#include <mw/branding.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <cui/cui.h>

#include "daemon_client.h"
#include "palette.h"
#include "refresh.h"
#include "shell.h"
#include "ui.h"

/* The five states of DESIGN.md §5.1, taken only from the status reply. */
enum hero_state {
    HERO_UNREACHABLE,
    HERO_NOT_RUNNING,
    HERO_PERMISSION_DENIED,
    HERO_UNRESPONSIVE,
    HERO_CONNECTION_FAILED,
    HERO_VERSION_MISMATCH,
    HERO_INACTIVE,
    HERO_PROTECTED,
    HERO_PAUSED,
    HERO_BLOCKED_IP,
    HERO_BLOCKED_NET
};

typedef struct hero_look {
    mw_ui_role fill;   /* fill, glow and icon */
    mw_ui_role edge;   /* border */
    const char *icon;
    const char *word;
    /* Animation is state-gated here, never by a timer we own: the beam and the
     * headline drift run only in Protected, the icon pulse only in Blocked.
     * CUI suppresses all of it under reduced motion. */
    int beam;          /* travelling light around the edge (Protected) */
    int drift;         /* headline gradient drifts (Protected) */
    int pulse;         /* slow status-icon pulse (Blocked) */
    int gradient;      /* 0 keeps the two still states flat and desaturated */
} hero_look;

static enum hero_state hero_state_of(int connected, int version_mismatch,
                                     const char *killswitch)
{
    if (version_mismatch)
        return HERO_VERSION_MISMATCH;
    if (!connected)
        return HERO_UNREACHABLE;
    if (!killswitch || !killswitch[0] || strcmp(killswitch, "init") == 0)
        return HERO_INACTIVE;
    if (strcmp(killswitch, "armed-ok") == 0)
        return HERO_PROTECTED;
    if (strcmp(killswitch, "paused-by-user") == 0)
        return HERO_PAUSED;
    if (strcmp(killswitch, "blocked-ip-changed") == 0)
        return HERO_BLOCKED_IP;
    if (strcmp(killswitch, "blocked-no-connection") == 0)
        return HERO_BLOCKED_NET;
    return HERO_INACTIVE;
}

/* D2: the detailed link states still map to the same hero vocabulary, with
 * separate failure words/explanations so the user knows whether the daemon
 * is absent, denied this user, hung, or dropped the connection. */
static enum hero_state hero_state_for_dashboard(const dashboard_state *d,
                                                const char *killswitch)
{
    ui_link_state link;

    if (!d)
        return HERO_UNREACHABLE;
    if (d->status_checked) {
        link = ui_link_state_of(d);
        if (link == UI_LINK_VERSION_MISMATCH)
            return HERO_VERSION_MISMATCH;
        if (link != UI_LINK_CONNECTED) {
            switch (link) {
            case UI_LINK_PERMISSION_DENIED:
                return HERO_PERMISSION_DENIED;
            case UI_LINK_UNRESPONSIVE:
                return HERO_UNRESPONSIVE;
            case UI_LINK_CONNECTION_FAILED:
                return HERO_CONNECTION_FAILED;
            case UI_LINK_NOT_RUNNING:
                return HERO_NOT_RUNNING;
            default:
                return HERO_UNREACHABLE;
            }
        }
    }
    return hero_state_of(d->connected, d->version_mismatch, killswitch);
}

typedef struct hero_fade {
    mw_ui_role from_fill;  /* role the fade started from */
    mw_ui_role from_edge;
    mw_ui_role role_fill;  /* role we are fading to (and have settled on) */
    mw_ui_role role_edge;
    float t; /* 0 = from, 1 = settled; cui_animate owns the timing */
    int init;
} hero_fade;

static cui_color mixc(cui_color a, cui_color b, float t)
{
    return cui_mix(a, b, t);
}

static mw_ui_glow mix_glow(mw_ui_glow a, mw_ui_glow b, float t)
{
    mw_ui_glow g;

    g.edge = mixc(a.edge, b.edge, t);
    g.glow = mixc(a.glow, b.glow, t);
    g.top = mixc(a.top, b.top, t);
    g.bottom = mixc(a.bottom, b.bottom, t);
    return g;
}

/* The hero's surface: fill, glow and border from the palette, drawn under the
 * box that holds the content (its rectangle comes from the previous frame).
 * When the role changes, colors ease from the old role to the new one over
 * about 400 ms (cui_animate's default spring) and then stop asking for frames;
 * under reduced motion cui_animate snaps, so the fade is instant. */
static void paint_hero(cui_ctx *ui, const char *id, const hero_look *look,
                       int light, hero_fade *fade)
{
    cui_rect r = cui_get_rect(ui, cui_make_id(ui, id));
    mw_ui_glow fill = mw_ui_glow_of(look->fill, light);
    mw_ui_glow edge = mw_ui_glow_of(look->edge, light);
    mw_ui_glow shown_fill = fill;
    mw_ui_glow shown_edge = edge;
    float radius = cui_theme_get(ui)->radius_surface;

    if (!fade->init) {
        fade->from_fill = fade->role_fill = look->fill;
        fade->from_edge = fade->role_edge = look->edge;
        fade->t = 1.0f;
        fade->init = 1;
    }
    if (look->fill != fade->role_fill || look->edge != fade->role_edge) {
        fade->from_fill = fade->role_fill;
        fade->from_edge = fade->role_edge;
        fade->role_fill = look->fill;
        fade->role_edge = look->edge;
        fade->t = 0.0f;
    }
    fade->t = cui_animate(ui, cui_make_id(ui, "hero-fade"), 1.0f);
    if (fade->t < 1.0f) {
        shown_fill = mix_glow(mw_ui_glow_of(fade->from_fill, light), fill,
                              fade->t);
        shown_edge = mix_glow(mw_ui_glow_of(fade->from_edge, light), edge,
                              fade->t);
    }
    if (r.w <= 0 || r.h <= 0)
        return;
    cui_draw_shadow(ui, r, CUI_CORNERS(radius), 24, 1, (cui_vec2){ 0, 5 },
                    shown_fill.glow);
    cui_draw_rect_gradient(ui, r, CUI_CORNERS(radius), shown_fill.top,
                           shown_fill.bottom);
    cui_draw_rect_border(ui, r, CUI_CORNERS(radius), (cui_color){ 0 },
                         shown_edge.edge, 1.0f);
    /* Travelling light (DESIGN 5.1, Protected only). CUI's spotlight beam
     * cannot be used here: its node paints an opaque surface background
     * over this gradient. So the beam is drawn the same way CUI draws it
     * -- clipped border bands around a point moving along the perimeter --
     * and stops asking for frames centre when the state leaves Protected
     * or reduced motion is on. */
    if (look->beam && cui_theme_get(ui)->motion > 0.0f) {
        float per = 2.0f * (r.w + r.h);
        float d = fmodf((float)cui_time(ui) * 140.0f, per);
        float bx, by;
        cui_color beam = mw_ui_solid(look->fill, light);
        int i;

        if (d < r.w) { bx = r.x + d; by = r.y; }
        else if (d < r.w + r.h) { bx = r.x + r.w; by = r.y + d - r.w; }
        else if (d < 2 * r.w + r.h) {
            bx = r.x + r.w - (d - r.w - r.h); by = r.y + r.h;
        } else { bx = r.x; by = r.y + r.h - (d - 2 * r.w - r.h); }
        for (i = 0; i < 12; i++) {
            float reach = 70.0f * (1.0f - (float)i / 12.0f);

            cui_push_clip(ui, (cui_rect){ bx - reach, by - reach,
                                          reach * 2, reach * 2 });
            cui_draw_rect_border(ui, r, CUI_CORNERS(radius),
                                 (cui_color){ 0 },
                                 cui_alpha(beam, 1.0f / 12.0f), 1.5f);
            cui_pop_clip(ui);
        }
        cui_request_redraw(ui);
    }
}

static void explain(char *out, size_t size, enum hero_state state,
                    uint64_t pause_seconds, int have_pause)
{
    switch (state) {
    case HERO_UNREACHABLE:
        (void)snprintf(out, size, text.hero_start_format,
                       text.daemon_unreachable_description,
                       MW_PRODUCT_SLUG);
        break;
    case HERO_NOT_RUNNING:
        (void)snprintf(out, size, "%s", text.hero_not_running_description);
        break;
    case HERO_PERMISSION_DENIED:
        (void)snprintf(out, size, "%s",
                       text.hero_permission_denied_description);
        break;
    case HERO_UNRESPONSIVE:
        (void)snprintf(out, size, "%s",
                       text.hero_unresponsive_description);
        break;
    case HERO_CONNECTION_FAILED:
        (void)snprintf(out, size, "%s",
                       text.hero_connection_failed_description);
        break;
    case HERO_VERSION_MISMATCH:
        (void)snprintf(out, size, "%s", text.version_mismatch_description);
        break;
    case HERO_INACTIVE:
        (void)snprintf(out, size, "%s", text.hero_inactive_description);
        break;
    case HERO_PROTECTED:
        (void)snprintf(out, size, "%s", text.hero_protected_description);
        break;
    case HERO_PAUSED:
        if (have_pause) {
            char left[64];

            (void)snprintf(left, sizeof left, text.pause_remaining_format,
                           (unsigned long long)pause_seconds);
            (void)snprintf(out, size, "%s %s", text.paused_description, left);
        } else {
            (void)snprintf(out, size, "%s", text.paused_description);
        }
        break;
    case HERO_BLOCKED_IP:
        (void)snprintf(out, size, "%s", text.hero_blocked_ip_description);
        break;
    case HERO_BLOCKED_NET:
        (void)snprintf(out, size, "%s", text.hero_blocked_net_description);
        break;
    }
}

/* One metric card: label, value, optional secondary line. Only called for
 * fields the status reply actually reported. */
static void metric(cui_ctx *ui, const char *icon, const char *label,
                   const char *value, const char *detail, cui_color color)
{
    cui_card(ui, .pad = MW_UI_SPACE_3, .gap = MW_UI_SPACE_1,
             .width = CUI_FILL) {
        cui_row(ui, .gap = MW_UI_SPACE_2, .align = CUI_ALIGN_CENTER) {
            cui_icon(ui, icon, 16, color);
            cui_label(ui, label);
        }
        if (value && value[0])
            cui_code(ui, value);
        if (detail && detail[0])
            cui_secondary(ui, detail);
    }
}

static int has(const char *s)
{
    return s && s[0];
}

/* D2: pause/resume/panic run off the frame loop. */
enum dash_control { DASH_PAUSE = 0, DASH_RESUME = 1, DASH_PANIC = 2 };
static const char dash_pause_request[] =
    "{\"" MW_IPC_F_ID "\":2,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_PAUSE "\",\"" MW_IPC_F_SECONDS "\":300}";
static const char dash_resume_request[] =
    "{\"" MW_IPC_F_ID "\":31,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_RESUME "\"}";
static const char dash_panic_request[] =
    "{\"" MW_IPC_F_ID "\":38,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_PANIC "\"}";

static int dash_control_worker(const char *socket_path, void *arg)
{
    int kind = *(int *)arg;

    if (kind == DASH_PAUSE)
        return send_control(socket_path, dash_pause_request, 2);
    if (kind == DASH_RESUME)
        return send_control(socket_path, dash_resume_request, 31);
    return send_control(socket_path, dash_panic_request, 38);
}

static void dash_control_done(cui_ctx *ui, dashboard_state *dashboard,
                              int rc, void *arg, const char *socket_path)
{
    int kind = *(int *)arg;

    (void)ui;
    (void)socket_path;
    if (kind == DASH_PAUSE) {
        dashboard->notice = rc > 0 ? NULL
            : daemon_client_error_into(dashboard->error_notice,
                                       sizeof dashboard->error_notice,
                                       text.action_failed);
        dashboard->notice_tone = rc > 0 ? CUI_TONE_WARNING : CUI_TONE_DANGER;
        dashboard->pause_dialog = 0;
    } else if (kind == DASH_RESUME) {
        dashboard->notice = rc > 0 ? text.resume_notice
            : daemon_client_error_into(dashboard->error_notice,
                                       sizeof dashboard->error_notice,
                                       text.action_failed);
        dashboard->notice_tone = rc > 0 ? CUI_TONE_INFO : CUI_TONE_DANGER;
        dashboard->resume_dialog = 0;
    } else {
        dashboard->notice = rc > 0 ? NULL
            : daemon_client_error_into(dashboard->error_notice,
                                       sizeof dashboard->error_notice,
                                       text.action_failed);
        dashboard->notice_tone = CUI_TONE_DANGER;
    }
    dashboard->refresh_now = 1;
}

static void dash_control_submit(cui_ctx *ui, const char *socket_path,
                                dashboard_state *dashboard, int kind)
{
    if (!ui_action_submit(ui, dashboard, socket_path, dash_control_worker,
                          &kind, sizeof kind, dash_control_done)) {
        dashboard->notice = text.action_failed;
        dashboard->notice_tone = CUI_TONE_DANGER;
    }
}

/* BUG-148: true only when the state machine believes armed-ok but the
 * daemon's own firewall probe could not confirm it. A killswitch state
 * other than armed-ok, or a truth value other than "unknown", is left
 * alone -- this never overrides Blocked/Paused/Inactive wording, only
 * tempers an otherwise-confident Protected display. Pure function so it
 * can be unit tested without a CUI context. */
static int kill_switch_unverified(const char *killswitch,
                                  const char *fw_truth)
{
    return has(killswitch) && strcmp(killswitch, "armed-ok") == 0 &&
           has(fw_truth) && strcmp(fw_truth, "unknown") == 0;
}

/* D5b: maps the daemon's dns_truth field (present only when a takeover was
 * requested, see main.c reply_status) to the same label text already used
 * by the Settings -> DNS tab for the identical four values, so the dashboard
 * and Settings never show different wording for the same state. Returns
 * NULL when dns_truth is absent/empty -- the caller must then skip the card
 * entirely (DESIGN 5.2: only for data the daemon reported). An unrecognized
 * non-empty value falls back to the "ok" wording rather than hiding the
 * card, consistent with the dns_tab() Settings page (page_settings.c) doing
 * the same for forward compatibility with a daemon reporting a state this
 * build does not know yet. Pure function so it can be unit tested without a
 * CUI context. */
static const char *dns_truth_label(const char *dns_truth)
{
    if (!has(dns_truth))
        return NULL;
    if (strcmp(dns_truth, "rollback_failed") == 0)
        return text.dns_state_rollback_failed;
    if (strcmp(dns_truth, "partial") == 0)
        return text.dns_state_partial;
    if (strcmp(dns_truth, "degraded") == 0)
        return text.dns_state_degraded;
    return text.dns_state_ok;
}

/* D5b: true for any dns_truth value other than "ok" -- degraded, partial and
 * rollback_failed are all "do not trust this as confidently protected",
 * same as kill_switch_unverified's warning gate above. */
static int dns_truth_warning(const char *dns_truth)
{
    return has(dns_truth) && strcmp(dns_truth, "ok") != 0;
}

/* D5c: maps the daemon's tz_truth field (present only when this daemon has
 * applied a timezone change, see main.c reply_status) to its label text.
 * Returns NULL when tz_truth is absent/empty -- the caller must then skip
 * the card entirely (DESIGN 5.2: only for data the daemon reported). An
 * unrecognized non-empty value falls back to the "match" wording rather
 * than silently vanishing, same forward-compat convention as
 * dns_truth_label. Pure function so it can be unit tested without a CUI
 * context. */
static const char *tz_truth_label(const char *tz_truth)
{
    if (!has(tz_truth))
        return NULL;
    if (strcmp(tz_truth, "unknown") == 0)
        return text.tz_state_unknown;
    if (strcmp(tz_truth, "mismatch") == 0)
        return text.tz_state_mismatch;
    return text.tz_state_match;
}

/* D5c: true for any tz_truth value other than "match" -- a live read that
 * disagrees with what the daemon applied, or one that could not be taken at
 * all, both mean the dashboard should not show a confident timezone
 * state. */
static int tz_truth_warning(const char *tz_truth)
{
    return has(tz_truth) && strcmp(tz_truth, "match") != 0;
}

/* D5d-2: maps the daemon's ruleset_truth field (present only when a
 * kill-switch ruleset is currently supposed to be installed, see main.c
 * reply_status / mw_ksctl_ruleset_truth) to label text. Reuses the
 * tz_state_* strings -- "match"/"mismatch"/"unknown" mean the identical
 * thing for either card (an independent live read agrees, disagrees, or
 * could not be taken), so only the metric label differs between them.
 * Returns NULL when ruleset_truth is absent/empty -- the caller must then
 * skip the card entirely (DESIGN 5.2). Same forward-compat fallback as
 * dns_truth_label/tz_truth_label for a value this build does not know yet. */
static const char *truth_state_label(const char *value)
{
    if (!has(value))
        return NULL;
    if (strcmp(value, "unknown") == 0)
        return text.tz_state_unknown;
    if (strcmp(value, "mismatch") == 0)
        return text.tz_state_mismatch;
    return text.tz_state_match;
}

static int truth_state_warning(const char *value)
{
    return has(value) && strcmp(value, "match") != 0;
}

static const char *ruleset_truth_label(const char *ruleset_truth)
{
    return truth_state_label(ruleset_truth);
}

/* D5d-2: true for any ruleset_truth value other than "match", same gating
 * convention as tz_truth_warning. */
static int ruleset_truth_warning(const char *ruleset_truth)
{
    return truth_state_warning(ruleset_truth);
}

/* Maps a hero state to its colors, icon, word and animation gates. Kept
 * separate from draw_dashboard so the gating rules (DESIGN 5.3: only
 * Protected animates freely, only Blocked pulses) can be pinned by a test
 * without rendering a frame. */
static void hero_look_of(enum hero_state state, hero_look *look)
{
    int failure = state == HERO_UNREACHABLE || state == HERO_NOT_RUNNING ||
                  state == HERO_PERMISSION_DENIED ||
                  state == HERO_UNRESPONSIVE ||
                  state == HERO_CONNECTION_FAILED ||
                  state == HERO_VERSION_MISMATCH;

    look->fill = state == HERO_PROTECTED ? MW_UI_ACTIVE :
                 state == HERO_PAUSED ? MW_UI_PAUSED :
                 state == HERO_BLOCKED_IP || state == HERO_BLOCKED_NET
                     ? MW_UI_BLOCKED : MW_UI_INACTIVE;
    look->edge = failure ? MW_UI_BLOCKED : look->fill;
    look->icon = state == HERO_PROTECTED ? CUI_ICON_SHIELD :
                 state == HERO_PAUSED ? CUI_ICON_PAUSE :
                 state == HERO_BLOCKED_IP || state == HERO_BLOCKED_NET
                     ? CUI_ICON_TRIANGLE_ALERT :
                 failure ? CUI_ICON_CIRCLE_ALERT : CUI_ICON_CIRCLE_DOT;
    look->word = state == HERO_PROTECTED ? text.hero_protected :
                 state == HERO_PAUSED ? text.hero_paused :
                 state == HERO_BLOCKED_IP || state == HERO_BLOCKED_NET
                     ? text.hero_blocked :
                 state == HERO_UNREACHABLE ? text.daemon_unreachable :
                 state == HERO_NOT_RUNNING ? text.daemon_not_running :
                 state == HERO_PERMISSION_DENIED
                     ? text.hero_permission_denied :
                 state == HERO_UNRESPONSIVE ? text.hero_unresponsive :
                 state == HERO_CONNECTION_FAILED
                     ? text.hero_connection_failed :
                 state == HERO_VERSION_MISMATCH ? text.version_mismatch
                                               : text.kill_switch_not_armed;
    look->gradient = state == HERO_PROTECTED || state == HERO_PAUSED ||
                     state == HERO_BLOCKED_IP || state == HERO_BLOCKED_NET;
    look->beam = state == HERO_PROTECTED;
    look->drift = state == HERO_PROTECTED;
    look->pulse = state == HERO_BLOCKED_IP || state == HERO_BLOCKED_NET;
}

/* First fetch from the daemon (DESIGN 7): placeholders where the hero and the
 * metric cards will land, so the window never claims a state it has not read. */
static void draw_loading(cui_ctx *ui)
{
    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        cui_skeleton_group(ui, .dither = true, .gap = MW_UI_SPACE_3) {
            cui_skeleton(ui, CUI_FILL, 150);
            cui_row(ui, .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                cui_skeleton(ui, CUI_FILL, 84);
                cui_skeleton(ui, CUI_FILL, 84);
                cui_skeleton(ui, CUI_FILL, 84);
            }
        }
        cui_secondary(ui, text.loading);
    }
}

/* First run (D7): on the dashboard until at least one IP-check endpoint is
 * configured. The sidebar remains usable, and the action jumps straight to
 * Settings -> Network with the endpoint fields. */
static void draw_first_run(cui_ctx *ui, dashboard_state *dashboard)
{
    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        cui_card(ui, .id = "first-run", .pad = MW_UI_SPACE_5,
                 .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
            cui_row(ui, .gap = MW_UI_SPACE_3, .align = CUI_ALIGN_CENTER) {
                cui_icon(ui, CUI_ICON_GLOBE, 28,
                         cui_color_of(ui, CUI_COLOR_ACCENT));
                cui_heading(ui, text.first_run_title, 2);
            }
            cui_secondary(ui, text.first_run_body);
            cui_row(ui, .gap = MW_UI_SPACE_2) {
                if (cui_button(ui, text.first_run_action,
                               .variant = CUI_BUTTON_PRIMARY)) {
                    dashboard->tab = MW_PAGE_SETTINGS;
                    dashboard->settings.section = 2;
                    dashboard->settings_checked = 0;
                    dashboard->settings.loaded = 0;
                    dashboard->refresh_now = 1;
                }
            }
            cui_secondary(ui, text.first_run_hint);
        }
    }
}

void draw_dashboard(cui_ctx *ui, const char *socket_path,
                    dashboard_state *dashboard)
{
    const mw_json_obj *status = &dashboard->status;
    const char *ip, *country, *region, *city, *timezone, *killswitch;
    const char *fw_truth;
    const char *dns_truth;
    const char *tz_truth;
    const char *ruleset_truth;
    const char *app_rules_truth;
    const char *cgroup_dirs_truth;
    const char *dns_rules_truth;
    const char *expected;
    uint64_t tunnel = 0, pause_seconds = 0, panic = 0, since = 0;
    int have_pause, can_resume;
    int light = cui_get_theme_mode(ui) == CUI_THEME_LIGHT;
    int reduced = cui_theme_get(ui)->motion <= 0.0f;
    enum hero_state state;
    hero_look look;
    /* cui_state persists per window: the fade remembers the last role it
     * painted, so a state change can ease from it instead of snapping. */
    hero_fade *fade = cui_state(ui, cui_make_id(ui, "hero-fade-state"),
                                sizeof *fade);
    char why[256];
    char loc_line[128];
    char expected_line[96];

    if (!dashboard->status_checked) {
        draw_loading(ui);
        return;
    }
    if (first_run_needed(dashboard)) {
        draw_first_run(ui, dashboard);
        return;
    }

    killswitch = mw_json_str(status, MW_IPC_F_KILLSWITCH);
    /* BUG-148: the daemon's own firewall probe, independent of whether the
     * state machine believes it is armed (see test_daemon_controls.c D5).
     * "unknown" means the probe itself failed, not that rules are absent. */
    fw_truth = mw_json_str(status, MW_IPC_F_FW_TRUTH);
    /* D5b: present only when a DNS takeover was requested (main.c
     * reply_status); its value is the same ok/degraded/partial/
     * rollback_failed state dns-settings/dns-error already report. */
    dns_truth = mw_json_str(status, MW_IPC_F_DNS_TRUTH);
    /* D5c: present only when this daemon has applied a timezone change
     * (main.c reply_status); match/mismatch/unknown against an independent
     * live read of the timezone backend. */
    tz_truth = mw_json_str(status, MW_IPC_F_TZ_TRUTH);
    /* D5d-2: present only when a kill-switch ruleset (blocked or
     * armed-baseline) is currently supposed to be installed (main.c
     * reply_status, mw_ksctl_ruleset_truth); match/mismatch/unknown against
     * an independent live read of the installed nft table. */
    ruleset_truth = mw_json_str(status, MW_IPC_F_RULESET_TRUTH);
    /* D5e-2: per-app cgroup rules, cgroup directories, and resolver DNS
     * rules truth fields; absent when the corresponding plane is not in
     * use. */
    app_rules_truth = mw_json_str(status, MW_IPC_F_APP_RULES_TRUTH);
    cgroup_dirs_truth = mw_json_str(status, MW_IPC_F_CGROUP_DIRS_TRUTH);
    dns_rules_truth = mw_json_str(status, MW_IPC_F_DNS_RULES_TRUTH);
    state = hero_state_for_dashboard(dashboard, killswitch);
    have_pause = mw_json_uint(status, MW_IPC_F_PAUSE_SECONDS, &pause_seconds) != 0;
    explain(why, sizeof why, state, pause_seconds, have_pause);

    hero_look_of(state, &look);

    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        paint_hero(ui, "hero", &look, light, fade);
        cui_box(ui, .id = "hero", .width = CUI_FILL, .pad = MW_UI_SPACE_5,
                .gap = MW_UI_SPACE_3) {
            cui_row(ui, .gap = MW_UI_SPACE_3, .align = CUI_ALIGN_CENTER) {
                cui_color icon_color = mw_ui_solid(look.fill, light);

                if (look.pulse && !reduced) {
                    /* Slow pulse on the icon only (DESIGN §5.1 Blocked):
                     * alpha breathes between 55% and 100% over ~2.4 s. This
                     * is the one place Blocked keeps the frame loop awake,
                     * and it stops the moment the state leaves Blocked. */
                    float ph = (float)cui_time(ui) * 2.618f;
                    float a = 0.55f + 0.45f * (0.5f + 0.5f * sinf(ph));

                    icon_color = cui_alpha(icon_color, a);
                    cui_request_redraw(ui);
                }
                cui_icon(ui, look.icon, 30, icon_color);
                if (look.gradient) {
                    mw_ui_gradient g = mw_ui_gradient_of(look.fill, light);

                    cui_gradient_text(ui, look.word,
                                      .font = CUI_FONT_DISPLAY, .size = 34,
                                      .from = g.from, .to = g.to,
                                      .animate = look.drift);
                } else {
                    cui_heading(ui, look.word, 1);
                }
            }
            cui_secondary(ui, why);
            if (state == HERO_NOT_RUNNING) {
                /* D7: exact start command, never elevated by the UI. */
                cui_row(ui, .gap = MW_UI_SPACE_2,
                        .align = CUI_ALIGN_CENTER) {
                    cui_code(ui, text.service_start_command);
                    cui_copy_button(ui, "copy-start-command",
                                    text.service_start_command);
                }
            }

            if (dashboard->connected && killswitch && killswitch[0]) {
                can_resume = strncmp(killswitch, "blocked-", 8) == 0 ||
                             strcmp(killswitch, "paused-by-user") == 0;
                cui_row(ui, .gap = MW_UI_SPACE_2, .wrap = true) {
                    if (cui_button(ui, text.pause_button,
                                   .variant = CUI_BUTTON_DANGER,
                                   .disabled = strcmp(killswitch,
                                                      "init") == 0))
                        dashboard->pause_dialog = 1;
                    if (cui_button(ui, text.panic_button,
                                   .variant = CUI_BUTTON_DANGER))
                        dash_control_submit(ui, socket_path, dashboard,
                                            DASH_PANIC);
                    if (can_resume &&
                        cui_button(ui, text.resume_button,
                                   .variant = CUI_BUTTON_PRIMARY))
                        dashboard->resume_dialog = 1;
                }
            }
        }

        /* A connected refresh may be showing retained data while the daemon
         * is busy in a network/helper call. Never present it as freshly
         * confirmed; the sidebar age badge and this banner agree. */
        if (ui_link_state_of(dashboard) == UI_LINK_CONNECTED &&
            ui_data_stale(dashboard, cui_time(ui)))
            cui_alert(ui, text.status_stale_banner,
                      .tone = CUI_TONE_WARNING);

        /* F6: a locked site history means the resolver enforces no site
         * policy. That must be visible without opening the history page. */
        if (dashboard->connected && dashboard->history.ok &&
            dashboard->history.locked)
            cui_alert(ui, text.history_locked_banner,
                      .tone = CUI_TONE_WARNING);

        /* F19: a flagged reputation is shown where the user already looks,
         * with the service's own words when it gave any. */
        {
            const char *rep = mw_json_str(status, MW_IPC_F_REPUTATION);

            if (dashboard->connected && rep &&
                strcmp(rep, "flagged") == 0) {
                const char *detail = mw_json_str(status,
                                                 MW_IPC_F_REPUTATION_DETAIL);

                cui_alert(ui, text.reputation_flagged,
                          .description = has(detail) ? detail
                                                     : text.reputation_flagged_hint,
                          .tone = CUI_TONE_WARNING);
            }
        }

        if (dashboard->connected) {
            (void)mw_json_uint(status, MW_IPC_F_TUNNEL, &tunnel);
            (void)mw_json_uint(status, MW_IPC_F_SINCE, &since);
            (void)mw_json_uint(status, MW_IPC_F_PANIC, &panic);
            ip = mw_json_str(status, MW_IPC_F_IP);
            country = mw_json_str(status, MW_IPC_F_COUNTRY);
            region = mw_json_str(status, MW_IPC_F_REGION);
            city = mw_json_str(status, MW_IPC_F_CITY);
            timezone = mw_json_str(status, MW_IPC_F_TIMEZONE);
            expected = mw_json_str(status, MW_IPC_F_EXPECTED);

            loc_line[0] = '\0';
            if (has(city) && has(region))
                (void)snprintf(loc_line, sizeof loc_line, "%s, %s", city,
                               region);
            else if (has(city))
                (void)snprintf(loc_line, sizeof loc_line, "%s", city);
            else if (has(region))
                (void)snprintf(loc_line, sizeof loc_line, "%s", region);
            expected_line[0] = '\0';
            if (has(expected))
                (void)snprintf(expected_line, sizeof expected_line, "%s %s",
                               text.ks_expected, expected);

            /* Cards only for data the daemon reported (DESIGN 5.2). The IP
             * card is always present when connected so "unknown" is a card,
             * not a missing page; its value falls back to the unknown text.
             * It carries its own copy button instead of using metric(). */
            cui_box(ui, .dir = CUI_GRID, .columns = 3,
                    .min_column_width = 180, .gap = MW_UI_SPACE_3,
                    .width = CUI_FILL) {
                cui_card(ui, .pad = MW_UI_SPACE_3, .gap = MW_UI_SPACE_1,
                         .width = CUI_FILL) {
                    cui_row(ui, .gap = MW_UI_SPACE_2,
                            .align = CUI_ALIGN_CENTER) {
                        cui_icon(ui, CUI_ICON_GLOBE, 16,
                                 cui_color_of(ui, CUI_COLOR_TEXT_SECONDARY));
                        cui_label(ui, text.current_ip);
                        if (has(ip))
                            cui_copy_button(ui, "copy-ip", ip);
                    }
                    if (has(ip))
                        cui_code(ui, ip);
                    else
                        cui_secondary(ui, text.ip_unknown);
                }
                if (has(loc_line) || has(country))
                    metric(ui, CUI_ICON_MAP_PIN, text.location,
                           has(loc_line) ? loc_line : country,
                           has(loc_line) && has(country) ? country : "",
                           cui_color_of(ui, CUI_COLOR_TEXT_SECONDARY));
                if (has(timezone))
                    metric(ui, CUI_ICON_CLOCK, text.timezone, timezone, "",
                           cui_color_of(ui, CUI_COLOR_TEXT_SECONDARY));
                /* Tunnel card wording is exact per DESIGN 5.2: it does
                 * not mean traffic is routed through the tunnel. */
                metric(ui, CUI_ICON_LINK, text.tunnel,
                       tunnel ? text.tunnel_present : text.tunnel_no,
                       tunnel ? text.tunnel_explainer : "",
                       tunnel ? cui_color_of(ui, CUI_COLOR_SUCCESS)
                              : cui_color_of(ui, CUI_COLOR_TEXT_SECONDARY));
                {
                    int unverified = kill_switch_unverified(killswitch,
                                                            fw_truth);

                    /* Raw state string is kept as-is (DESIGN 5.2) even when
                     * unverified -- we don't fake a different state, we add
                     * a warning color and swap the detail line to the
                     * probe-failure notice, which takes priority over the
                     * expected-IP line since it is the more important thing
                     * for the user to see here. */
                    metric(ui, CUI_ICON_SHIELD, text.kill_switch,
                           has(killswitch) ? killswitch
                                           : text.kill_switch_not_armed,
                           unverified ? text.kill_switch_unverified
                                      : expected_line,
                           unverified
                               ? cui_color_of(ui, CUI_COLOR_WARNING)
                               : cui_color_of(ui, CUI_COLOR_TEXT_SECONDARY));
                }
                {
                    /* D5b: shown only when the daemon reported dns_truth,
                     * i.e. only when a DNS takeover was requested (DESIGN
                     * 5.2). Degraded/partial/rollback_failed all warn; the
                     * wording matches the Settings -> DNS tab exactly. */
                    const char *dns_label = dns_truth_label(dns_truth);

                    if (dns_label)
                        metric(ui, CUI_ICON_GLOBE, text.dns_truth_metric_label,
                               dns_label, "",
                               dns_truth_warning(dns_truth)
                                   ? cui_color_of(ui, CUI_COLOR_WARNING)
                                   : cui_color_of(ui,
                                                 CUI_COLOR_TEXT_SECONDARY));
                }
                {
                    /* D5c: shown only when the daemon reported tz_truth,
                     * i.e. only when this daemon has applied a timezone
                     * change (DESIGN 5.2). Mismatch and unknown both warn --
                     * an independent live read either disagrees with what
                     * was applied or could not be taken at all. */
                    const char *tz_label = tz_truth_label(tz_truth);

                    if (tz_label)
                        metric(ui, CUI_ICON_CLOCK, text.tz_truth_metric_label,
                               tz_label, "",
                               tz_truth_warning(tz_truth)
                                   ? cui_color_of(ui, CUI_COLOR_WARNING)
                                   : cui_color_of(ui,
                                                 CUI_COLOR_TEXT_SECONDARY));
                }
                {
                    /* D5d-2: shown only when the daemon reported
                     * ruleset_truth, i.e. only when a kill-switch ruleset is
                     * currently supposed to be installed (DESIGN 5.2).
                     * Mismatch and unknown both warn, same as the fw/dns/tz
                     * truth cards above. */
                    const char *ruleset_label =
                        ruleset_truth_label(ruleset_truth);

                    if (ruleset_label)
                        metric(ui, CUI_ICON_SHIELD,
                               text.ruleset_truth_metric_label,
                               ruleset_label, "",
                               ruleset_truth_warning(ruleset_truth)
                                   ? cui_color_of(ui, CUI_COLOR_WARNING)
                                   : cui_color_of(ui,
                                                 CUI_COLOR_TEXT_SECONDARY));
                }
                {
                    const char *label = truth_state_label(app_rules_truth);

                    if (label)
                        metric(ui, CUI_ICON_SHIELD,
                               text.app_rules_truth_metric_label, label, "",
                               truth_state_warning(app_rules_truth)
                                   ? cui_color_of(ui, CUI_COLOR_WARNING)
                                   : cui_color_of(ui,
                                                 CUI_COLOR_TEXT_SECONDARY));
                }
                {
                    const char *label = truth_state_label(cgroup_dirs_truth);

                    if (label)
                        metric(ui, CUI_ICON_LINK,
                               text.cgroup_dirs_truth_metric_label, label, "",
                               truth_state_warning(cgroup_dirs_truth)
                                   ? cui_color_of(ui, CUI_COLOR_WARNING)
                                   : cui_color_of(ui,
                                                 CUI_COLOR_TEXT_SECONDARY));
                }
                {
                    const char *label = truth_state_label(dns_rules_truth);

                    if (label)
                        metric(ui, CUI_ICON_GLOBE,
                               text.dns_rules_truth_metric_label, label, "",
                               truth_state_warning(dns_rules_truth)
                                   ? cui_color_of(ui, CUI_COLOR_WARNING)
                                   : cui_color_of(ui,
                                                 CUI_COLOR_TEXT_SECONDARY));
                }
                if (since) {
                    char since_value[48];
                    long long ago = (long long)time(NULL) - (long long)since;

                    if (ago < 60)
                        (void)snprintf(since_value, sizeof since_value, "%s",
                                       text.since_now);
                    else if (ago < 3600)
                        (void)snprintf(since_value, sizeof since_value,
                                       text.since_min,
                                       (unsigned long long)(ago / 60));
                    else if (ago < 86400)
                        (void)snprintf(since_value, sizeof since_value,
                                       text.since_hour,
                                       (unsigned long long)(ago / 3600));
                    else
                        (void)snprintf(since_value, sizeof since_value,
                                       text.since_day,
                                       (unsigned long long)(ago / 86400));
                    metric(ui, CUI_ICON_COMPASS, text.metric_since,
                           since_value, "",
                           cui_color_of(ui, CUI_COLOR_TEXT_SECONDARY));
                }
            }
            if (panic)
                cui_alert(ui, text.panic_alert,
                          .description = text.panic_description,
                          .tone = CUI_TONE_DANGER);
        }
        if (dashboard->notice)
            cui_alert(ui, dashboard->notice,
                      .tone = dashboard->notice_tone);
    }

    cui_dialog(ui, text.pause_title, &dashboard->pause_dialog,
               .description = text.pause_description) {
        cui_dialog_footer(ui) {
            if (cui_button(ui, text.cancel, .variant = CUI_BUTTON_SECONDARY))
                dashboard->pause_dialog = 0;
            if (cui_button(ui, text.pause_confirm,
                           .variant = CUI_BUTTON_DANGER))
                dash_control_submit(ui, socket_path, dashboard, DASH_PAUSE);
        }
    }

    cui_dialog(ui, text.resume_title, &dashboard->resume_dialog,
               .description = text.resume_description) {
        cui_dialog_footer(ui) {
            if (cui_button(ui, text.cancel, .variant = CUI_BUTTON_SECONDARY))
                dashboard->resume_dialog = 0;
            if (cui_button(ui, text.resume_confirm,
                           .variant = CUI_BUTTON_PRIMARY))
                dash_control_submit(ui, socket_path, dashboard,
                                    DASH_RESUME);
        }
    }
}
