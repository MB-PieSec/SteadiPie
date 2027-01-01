#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
/* The dashboard hero picks its state from the status reply alone (DESIGN.md
 * §5.1), and its animation is gated by state (§5.3): only Protected gets the
 * travelling beam and the drifting headline, only Blocked pulses its icon,
 * the still states animate nothing. A wrong mapping means the UI claims a
 * protection level it does not have, so every killswitch string and every
 * gate is pinned here. */
#define main ui_main_unused
#include "../src/ui/strings.c"
#include "../src/ui/daemon_client.c"
#include "../src/ui/page_dashboard.c"
#undef main

#include "../src/ui/ui.h"
#include <cui/cui_render.h>
#include "ui_fake_daemon.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failed;

#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        failed++; \
    } \
} while (0)

static void check_gates(enum hero_state state, int beam, int drift, int pulse)
{
    hero_look look;

    hero_look_of(state, &look);
    if (look.beam != beam || look.drift != drift || look.pulse != pulse) {
        printf("FAIL gates state=%d got beam=%d drift=%d pulse=%d "
               "want beam=%d drift=%d pulse=%d\n",
               (int)state, look.beam, look.drift, look.pulse, beam, drift,
               pulse);
        failed++;
    }
}

int main(void)
{
    /* No daemon connection: unreachable wins over every other field. */
    CHECK(hero_state_of(0, 0, "armed-ok") == HERO_UNREACHABLE);
    CHECK(hero_state_of(0, 0, NULL) == HERO_UNREACHABLE);

    CHECK(hero_state_of(1, 0, NULL) == HERO_INACTIVE);
    CHECK(hero_state_of(1, 0, "") == HERO_INACTIVE);
    CHECK(hero_state_of(1, 0, "init") == HERO_INACTIVE);
    CHECK(hero_state_of(1, 0, "armed-ok") == HERO_PROTECTED);
    CHECK(hero_state_of(1, 0, "paused-by-user") == HERO_PAUSED);
    CHECK(hero_state_of(1, 0, "blocked-ip-changed") == HERO_BLOCKED_IP);
    CHECK(hero_state_of(1, 0, "blocked-no-connection") == HERO_BLOCKED_NET);
    /* An unknown state must never look protected. */
    CHECK(hero_state_of(1, 0, "armed-somehow") == HERO_INACTIVE);
    /* D1: a version mismatch must win over a connected/killswitch reply. */
    CHECK(hero_state_of(0, 1, "armed-ok") == HERO_VERSION_MISMATCH);
    CHECK(hero_state_of(1, 1, "armed-ok") == HERO_VERSION_MISMATCH);
    CHECK(text.version_mismatch_description != NULL &&
          strstr(text.version_mismatch_description,
                 "Restart the app or the service: versions differ") != NULL);

    /* BUG-148: the dashboard must not show a confident armed-ok when the
     * daemon's own firewall probe could not confirm it (fw_truth
     * "unknown", independent of the state machine's belief -- see
     * test_daemon_controls.c D5). It must stay silent/false for every
     * other killswitch state and every other truth value, including
     * missing/empty ones, so it never overrides Blocked/Paused/Inactive
     * wording or claims doubt where the daemon expressed none. */
    CHECK(kill_switch_unverified("armed-ok", "unknown") == 1);
    CHECK(kill_switch_unverified("armed-ok", "confirmed") == 0);
    CHECK(kill_switch_unverified("armed-ok", NULL) == 0);
    CHECK(kill_switch_unverified("armed-ok", "") == 0);
    CHECK(kill_switch_unverified(NULL, "unknown") == 0);
    CHECK(kill_switch_unverified("", "unknown") == 0);
    CHECK(kill_switch_unverified("blocked-ip-changed", "unknown") == 0);
    CHECK(kill_switch_unverified("blocked-no-connection", "unknown") == 0);
    CHECK(kill_switch_unverified("paused-by-user", "unknown") == 0);
    CHECK(kill_switch_unverified("init", "unknown") == 0);

    /* D5b: the dashboard's DNS takeover card must only appear when the
     * daemon actually reported dns_truth (a takeover was requested, see
     * main.c reply_status) and must word each state exactly like the
     * Settings -> DNS tab's existing takeover_state ladder
     * (page_settings.c dns_tab), so the two surfaces never disagree. */
    CHECK(dns_truth_label(NULL) == NULL);
    CHECK(dns_truth_label("") == NULL);
    CHECK(dns_truth_label("ok") == text.dns_state_ok);
    CHECK(dns_truth_label("degraded") == text.dns_state_degraded);
    CHECK(dns_truth_label("partial") == text.dns_state_partial);
    CHECK(dns_truth_label("rollback_failed") ==
          text.dns_state_rollback_failed);
    /* An unrecognized value still gets a card (forward-compat with a newer
     * daemon), worded as "ok" rather than silently vanishing. */
    CHECK(dns_truth_label("some-future-state") == text.dns_state_ok);

    /* Only "ok" is confident; everything else, including a value this
     * build does not recognize, must warn rather than stay silent. */
    CHECK(dns_truth_warning("ok") == 0);
    CHECK(dns_truth_warning("degraded") == 1);
    CHECK(dns_truth_warning("partial") == 1);
    CHECK(dns_truth_warning("rollback_failed") == 1);
    CHECK(dns_truth_warning("some-future-state") == 1);
    CHECK(dns_truth_warning(NULL) == 0);
    CHECK(dns_truth_warning("") == 0);

    /* D5c: the dashboard's timezone-integrity card must only appear when
     * the daemon actually reported tz_truth (a change was applied, see
     * main.c reply_status), worded match/mismatch/unknown. */
    CHECK(tz_truth_label(NULL) == NULL);
    CHECK(tz_truth_label("") == NULL);
    CHECK(tz_truth_label("match") == text.tz_state_match);
    CHECK(tz_truth_label("mismatch") == text.tz_state_mismatch);
    CHECK(tz_truth_label("unknown") == text.tz_state_unknown);
    /* An unrecognized value still gets a card, worded as "match" rather
     * than silently vanishing (forward-compat, same convention as
     * dns_truth_label's fallback). */
    CHECK(tz_truth_label("some-future-state") == text.tz_state_match);

    CHECK(tz_truth_warning("match") == 0);
    CHECK(tz_truth_warning("mismatch") == 1);
    CHECK(tz_truth_warning("unknown") == 1);
    CHECK(tz_truth_warning("some-future-state") == 1);
    CHECK(tz_truth_warning(NULL) == 0);
    CHECK(tz_truth_warning("") == 0);

    /* D5d-2: the dashboard's kill-switch-ruleset integrity card behaves the
     * same way for ruleset_truth, reusing the tz_state_* wording. */
    CHECK(ruleset_truth_label(NULL) == NULL);
    CHECK(ruleset_truth_label("") == NULL);
    CHECK(ruleset_truth_label("match") == text.tz_state_match);
    CHECK(ruleset_truth_label("mismatch") == text.tz_state_mismatch);
    CHECK(ruleset_truth_label("unknown") == text.tz_state_unknown);
    /* Unrecognized non-empty value falls back to "match" wording, same
     * forward-compat convention as tz_truth_label. */
    CHECK(ruleset_truth_label("some-future-state") == text.tz_state_match);

    CHECK(ruleset_truth_warning("match") == 0);
    CHECK(ruleset_truth_warning("mismatch") == 1);
    CHECK(ruleset_truth_warning("unknown") == 1);
    CHECK(ruleset_truth_warning("some-future-state") == 1);
    CHECK(ruleset_truth_warning(NULL) == 0);
    CHECK(ruleset_truth_warning("") == 0);

    /* D5e-2: the three new rules truth cards share the same match/mismatch/
     * unknown wording helper. */
    CHECK(truth_state_label(NULL) == NULL);
    CHECK(truth_state_label("") == NULL);
    CHECK(truth_state_label("match") == text.tz_state_match);
    CHECK(truth_state_label("mismatch") == text.tz_state_mismatch);
    CHECK(truth_state_label("unknown") == text.tz_state_unknown);
    CHECK(truth_state_label("future") == text.tz_state_match);
    CHECK(truth_state_warning("match") == 0);
    CHECK(truth_state_warning("mismatch") == 1);
    CHECK(truth_state_warning("unknown") == 1);
    CHECK(truth_state_warning("future") == 1);
    CHECK(truth_state_warning(NULL) == 0);
    CHECK(truth_state_warning("") == 0);
    CHECK(text.app_rules_truth_metric_label != NULL);
    CHECK(text.cgroup_dirs_truth_metric_label != NULL);
    CHECK(text.dns_rules_truth_metric_label != NULL);

    /* Dashboard metric maps raw kill-switch state names to plain words. */
    CHECK(strcmp(killswitch_word("armed-ok"), text.hero_armed) == 0);
    CHECK(strcmp(killswitch_word("paused-by-user"), text.hero_paused) == 0);
    CHECK(strcmp(killswitch_word("blocked-ip-changed"),
                 text.hero_blocked) == 0);
    CHECK(strcmp(killswitch_word("blocked-no-connection"),
                 text.hero_blocked) == 0);
    CHECK(strcmp(killswitch_word("init"), text.kill_switch_not_armed) == 0);
    CHECK(strcmp(killswitch_word(""), text.kill_switch_not_armed) == 0);
    CHECK(strcmp(killswitch_word(NULL), text.kill_switch_not_armed) == 0);
    CHECK(strcmp(killswitch_word("unknown-future"),
                 text.kill_switch_not_armed) == 0);

    /* Firewall probe truth wording and warning gate. */
    CHECK(fw_truth_label(NULL) == NULL);
    CHECK(fw_truth_label("") == NULL);
    CHECK(strcmp(fw_truth_label("armed"), text.hero_armed) == 0);
    CHECK(strcmp(fw_truth_label("unarmed"),
                 text.kill_switch_not_armed) == 0);
    CHECK(strcmp(fw_truth_label("unknown"), text.tz_state_unknown) == 0);
    CHECK(fw_truth_warning("armed") == 0);
    CHECK(fw_truth_warning("unarmed") == 0);
    CHECK(fw_truth_warning("unknown") == 1);
    CHECK(fw_truth_warning(NULL) == 0);

    /* Animation gates (DESIGN 5.3): beam+drift only in Protected, pulse only
     * in Blocked, nothing in Paused/Inactive/Unreachable. */
    check_gates(HERO_PROTECTED, 1, 1, 0);
    check_gates(HERO_PAUSED, 0, 0, 0);
    check_gates(HERO_BLOCKED_IP, 0, 0, 1);
    check_gates(HERO_BLOCKED_NET, 0, 0, 1);
    check_gates(HERO_INACTIVE, 0, 0, 0);
    check_gates(HERO_UNREACHABLE, 0, 0, 0);
    check_gates(HERO_NOT_RUNNING, 0, 0, 0);
    check_gates(HERO_PERMISSION_DENIED, 0, 0, 0);
    check_gates(HERO_UNRESPONSIVE, 0, 0, 0);
    check_gates(HERO_CONNECTION_FAILED, 0, 0, 0);
    check_gates(HERO_VERSION_MISMATCH, 0, 0, 0);

    /* D2: the detailed link states map to distinct honest dashboard heroes
     * and explanation text, never to a confident Protected state. */
    {
        dashboard_state link;
        hero_look look;
        char why[256];

        memset(&link, 0, sizeof link);
        link.status_checked = 1;
        link.link_state = UI_LINK_NOT_RUNNING;
        CHECK(hero_state_for_dashboard(&link, "armed-ok") == HERO_NOT_RUNNING);
        link.link_state = UI_LINK_PERMISSION_DENIED;
        CHECK(hero_state_for_dashboard(&link, "armed-ok") ==
              HERO_PERMISSION_DENIED);
        link.link_state = UI_LINK_UNRESPONSIVE;
        CHECK(hero_state_for_dashboard(&link, "armed-ok") ==
              HERO_UNRESPONSIVE);
        link.link_state = UI_LINK_CONNECTION_FAILED;
        CHECK(hero_state_for_dashboard(&link, "armed-ok") ==
              HERO_CONNECTION_FAILED);
        link.link_state = UI_LINK_VERSION_MISMATCH;
        CHECK(hero_state_for_dashboard(&link, "armed-ok") ==
              HERO_VERSION_MISMATCH);
        link.link_state = UI_LINK_CONNECTED;
        link.connected = 1;
        CHECK(hero_state_for_dashboard(&link, "armed-ok") == HERO_PROTECTED);

        explain(why, sizeof why, HERO_NOT_RUNNING, 0, 0);
        CHECK(strstr(why, "not running") != NULL);
        explain(why, sizeof why, HERO_PERMISSION_DENIED, 0, 0);
        CHECK(strstr(why, "permission denied") != NULL);
        explain(why, sizeof why, HERO_UNRESPONSIVE, 0, 0);
        CHECK(strstr(why, "did not answer") != NULL);
        explain(why, sizeof why, HERO_CONNECTION_FAILED, 0, 0);
        CHECK(strstr(why, "closed the connection") != NULL);
        CHECK(text.daemon_not_running != NULL &&
              text.hero_permission_denied != NULL &&
              text.hero_unresponsive != NULL &&
              text.hero_connection_failed != NULL);
        hero_look_of(HERO_NOT_RUNNING, &look);
        CHECK(look.edge == MW_UI_BLOCKED &&
              strcmp(look.icon, CUI_ICON_CIRCLE_ALERT) == 0 &&
              strcmp(look.word, text.daemon_not_running) == 0);
        hero_look_of(HERO_PERMISSION_DENIED, &look);
        CHECK(strcmp(look.word, text.hero_permission_denied) == 0);
        hero_look_of(HERO_UNRESPONSIVE, &look);
        CHECK(strcmp(look.word, text.hero_unresponsive) == 0);
        hero_look_of(HERO_CONNECTION_FAILED, &look);
        CHECK(strcmp(look.word, text.hero_connection_failed) == 0);
    }

    /* Color roles: Protected is the only ACTIVE fill, the two still states
     * are INACTIVE, unreachable keeps an INACTIVE fill, BLOCKED edge. */

    {
        hero_look look;

        hero_look_of(HERO_PROTECTED, &look);
        CHECK(look.fill == MW_UI_ACTIVE && look.edge == MW_UI_ACTIVE);
        hero_look_of(HERO_PAUSED, &look);
        CHECK(look.fill == MW_UI_PAUSED && look.edge == MW_UI_PAUSED);
        hero_look_of(HERO_BLOCKED_IP, &look);
        CHECK(look.fill == MW_UI_BLOCKED && look.edge == MW_UI_BLOCKED);
        hero_look_of(HERO_INACTIVE, &look);
        CHECK(look.fill == MW_UI_INACTIVE && look.edge == MW_UI_INACTIVE);
        CHECK(look.gradient == 0);
        hero_look_of(HERO_UNREACHABLE, &look);
        CHECK(look.fill == MW_UI_INACTIVE && look.edge == MW_UI_BLOCKED);
        CHECK(look.gradient == 0);
        hero_look_of(HERO_VERSION_MISMATCH, &look);
        CHECK(look.fill == MW_UI_INACTIVE && look.edge == MW_UI_BLOCKED);
        CHECK(look.gradient == 0);
    }

    /* D7: first-run gating is pure and exact. */
    {
        dashboard_state fr;

        memset(&fr, 0, sizeof fr);
        CHECK(first_run_needed(&fr) == 0);
        fr.connected = 1;
        fr.settings.ok = 1;
        fr.settings.endpoint_count = 0;
        CHECK(first_run_needed(&fr) == 1);
        fr.settings.endpoint_count = 1;
        CHECK(first_run_needed(&fr) == 0);
        fr.settings.ok = 0;
        fr.settings.endpoint_count = 0;
        CHECK(first_run_needed(&fr) == 0);
        CHECK(text.first_run_title && text.first_run_body &&
              text.first_run_action && text.first_run_hint);
        CHECK(text.service_start_command &&
              strstr(text.service_start_command, "systemctl start ") != NULL);
    }

    /* D7: the first-run screen draws on the dashboard and its action opens
     * Settings -> Network without blocking the sidebar; checkpoint the state
     * transition by clicking the real button. */
    {
        cui_sw_renderer *sw = cui_sw_create();
        cui_ctx *ui = cui_create(&(cui_ctx_desc){
            .renderer = cui_sw_iface(sw) });
        dashboard_state fr;

        CHECK(sw != NULL && ui != NULL);
        if (ui) {
            memset(&fr, 0, sizeof fr);
            fr.connected = 1;
            fr.status_checked = 1;
            fr.settings.ok = 1;
            fr.settings_checked = 1;
            fr.settings.endpoint_count = 0;
            fr.tab = MW_PAGE_DASHBOARD;
            cui_set_viewport(ui, 1100, 720, 1);
            cui_set_reduced_motion(ui, true);
            cui_begin_frame(ui, 1.0f / 60.0f);
            draw_dashboard(ui, "/tmp/no-such-socket", &fr);
            cui_end_frame(ui);
            CHECK(ui_draw_nonempty(ui));
            {
                cui_rect r = cui_get_rect(
                    ui, cui_make_id(ui, text.first_run_action));

                CHECK(r.w > 0 && r.h > 0);
                if (r.w > 0 && r.h > 0) {
                    cui_input_mouse_move(ui, r.x + r.w / 2,
                                         r.y + r.h / 2);
                    cui_begin_frame(ui, 1.0f / 60.0f);
                    draw_dashboard(ui, "/tmp/no-such-socket", &fr);
                    cui_end_frame(ui);
                    cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
                    cui_begin_frame(ui, 1.0f / 60.0f);
                    draw_dashboard(ui, "/tmp/no-such-socket", &fr);
                    cui_end_frame(ui);
                    cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
                    cui_begin_frame(ui, 1.0f / 60.0f);
                    draw_dashboard(ui, "/tmp/no-such-socket", &fr);
                    cui_end_frame(ui);
                    CHECK(fr.tab == MW_PAGE_SETTINGS);
                    CHECK(fr.settings.section == 2);
                }
            }
        }
        if (ui)
            cui_destroy(ui);
        if (sw)
            cui_sw_destroy(sw);
    }

    /* BUG-090: draw the real dashboard with state loaded from a fake daemon. */
    {
        cui_sw_renderer *sw = cui_sw_create();
        cui_ctx *ui = cui_create(&(cui_ctx_desc){
            .renderer = cui_sw_iface(sw) });
        ui_fake_daemon fd;
        dashboard_state loaded;
        int fi;

        CHECK(sw != NULL && ui != NULL);
        if (ui) {
            memset(&loaded, 0, sizeof loaded);
            cui_set_viewport(ui, 1100, 720, 1);
            cui_set_reduced_motion(ui, true);
            CHECK(ui_fake_start(&fd, "dashboard"));
            if (fd.pid > 0) {
                CHECK(ui_fake_load_all(&loaded, fd.path));
                CHECK(loaded.connected && loaded.status_checked);
                CHECK(hero_state_of(loaded.connected,
                                     loaded.version_mismatch,
                                     mw_json_str(&loaded.status,
                                                 "killswitch")) ==
                      HERO_PROTECTED);
                for (fi = 0; fi < 2; fi++) {
                    cui_begin_frame(ui, 1.0f / 60.0f);
                    draw_dashboard(ui, fd.path, &loaded);
                    cui_end_frame(ui);
                }
                CHECK(ui_draw_nonempty(ui));
                CHECK(cui_get_rect(ui, cui_make_id(ui, "hero")).w > 0);
                CHECK(cui_get_rect(ui, cui_make_id(ui, "hero")).h > 0);
                ui_fake_stop(&fd);
            }
        }
        if (ui)
            cui_destroy(ui);
        if (sw)
            cui_sw_destroy(sw);
    }

    /* Alert collection order: panic first, then notice, stale, locked history
     * with checks off, and flagged reputation; max caps the list. A list-only
     * lock (checks on) is expected and raises no dashboard warning. */
    {
        dashboard_state ad;
        dash_alert alerts[6];
        const char *status_json =
            "{\"panic\":1,\"reputation\":\"flagged\","
            "\"reputation_detail\":\"service said so\"}";
        int n;

        memset(&ad, 0, sizeof ad);
        CHECK(mw_json_parse(status_json, strlen(status_json), &ad.status) ==
              MW_OK);
        ad.connected = 1;
        ad.status_checked = 1;
        ad.notice = "Notice";
        ad.notice_tone = CUI_TONE_INFO;
        ad.notice_until = 160.0;
        ad.have_updated = 1;
        ad.last_updated = 50.0;
        ad.history.ok = 1;
        ad.history.locked = 1;
        n = dash_collect_alerts(&ad, alerts, 6, 100.0);
        CHECK(n == 5);
        CHECK(strcmp(alerts[0].title, text.panic_alert) == 0);
        CHECK(alerts[0].tone == CUI_TONE_DANGER);
        CHECK(strcmp(alerts[1].title, "Notice") == 0);
        CHECK(strcmp(alerts[2].title, text.status_stale_banner) == 0);
        CHECK(strcmp(alerts[3].title, text.history_locked_banner) == 0);
        CHECK(strcmp(alerts[4].title, text.reputation_flagged) == 0);
        CHECK(strcmp(alerts[4].description, "service said so") == 0);
        ad.history.checks_on = 1;
        n = dash_collect_alerts(&ad, alerts, 6, 100.0);
        CHECK(n == 4);
        CHECK(strcmp(alerts[0].title, text.panic_alert) == 0);
        CHECK(strcmp(alerts[1].title, "Notice") == 0);
        CHECK(strcmp(alerts[2].title, text.status_stale_banner) == 0);
        CHECK(strcmp(alerts[3].title, text.reputation_flagged) == 0);
        /* The action notice disappears at its 60-second deadline. */
        n = dash_collect_alerts(&ad, alerts, 6, 159.9);
        CHECK(n == 4);
        CHECK(strcmp(alerts[1].title, "Notice") == 0);
        n = dash_collect_alerts(&ad, alerts, 6, 160.0);
        CHECK(n == 3);
        CHECK(strcmp(alerts[0].title, text.panic_alert) == 0);
        CHECK(strcmp(alerts[1].title, text.status_stale_banner) == 0);
        CHECK(strcmp(alerts[2].title, text.reputation_flagged) == 0);
        ad.notice_until = 160.0;
        n = dash_collect_alerts(&ad, alerts, 2, 100.0);
        CHECK(n == 2);
        CHECK(strcmp(alerts[0].title, text.panic_alert) == 0);
        CHECK(strcmp(alerts[1].title, "Notice") == 0);
    }

    /* Inactive hero arm button jumps to Settings -> Kill switch. */
    {
        cui_sw_renderer *sw = cui_sw_create();
        cui_ctx *ui = cui_create(&(cui_ctx_desc){
            .renderer = cui_sw_iface(sw) });
        dashboard_state inact;

        CHECK(sw != NULL && ui != NULL);
        if (ui) {
            memset(&inact, 0, sizeof inact);
            inact.connected = 1;
            inact.status_checked = 1;
            inact.tab = MW_PAGE_DASHBOARD;
            inact.settings.section = 2;
            cui_set_viewport(ui, 1100, 720, 1);
            cui_set_reduced_motion(ui, true);
            cui_begin_frame(ui, 1.0f / 60.0f);
            draw_dashboard(ui, "/tmp/no-such-socket", &inact);
            cui_end_frame(ui);
            {
                cui_rect r = cui_get_rect(ui, cui_make_id(ui, text.ks_arm));

                CHECK(r.w > 0 && r.h > 0);
                if (r.w > 0 && r.h > 0) {
                    cui_input_mouse_move(ui, r.x + r.w / 2,
                                         r.y + r.h / 2);
                    cui_begin_frame(ui, 1.0f / 60.0f);
                    draw_dashboard(ui, "/tmp/no-such-socket", &inact);
                    cui_end_frame(ui);
                    cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
                    cui_begin_frame(ui, 1.0f / 60.0f);
                    draw_dashboard(ui, "/tmp/no-such-socket", &inact);
                    cui_end_frame(ui);
                    cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
                    cui_begin_frame(ui, 1.0f / 60.0f);
                    draw_dashboard(ui, "/tmp/no-such-socket", &inact);
                    cui_end_frame(ui);
                    CHECK(inact.tab == MW_PAGE_SETTINGS);
                    CHECK(inact.settings.section == 0);
                    CHECK(inact.settings_checked == 0);
                    CHECK(inact.settings.loaded == 0);
                    CHECK(inact.kill_switch.loaded == 0);
                    CHECK(inact.refresh_now == 1);
                }
            }
            /* Action notices receive a 60-second deadline; clearing resets it. */
            dash_set_notice(ui, &inact, text.resume_notice, CUI_TONE_INFO);
            CHECK(inact.notice == text.resume_notice);
            CHECK(inact.notice_tone == CUI_TONE_INFO);
            CHECK(inact.notice_until ==
                  (double)cui_time(ui) + MW_UI_NOTICE_LINGER_SEC);
            dash_clear_notice(&inact);
            CHECK(inact.notice == NULL &&
                  inact.notice_tone == CUI_TONE_NEUTRAL &&
                  inact.notice_until == 0.0);
        }
        if (ui)
            cui_destroy(ui);
        if (sw)
            cui_sw_destroy(sw);
    }

    /* Truth strip renders only when at least one truth field is present. */
    {
        cui_sw_renderer *sw = cui_sw_create();
        cui_ctx *ui = cui_create(&(cui_ctx_desc){
            .renderer = cui_sw_iface(sw) });

        CHECK(sw != NULL && ui != NULL);
        if (ui) {
            cui_set_viewport(ui, 1100, 720, 1);
            cui_set_reduced_motion(ui, true);
            cui_begin_frame(ui, 1.0f / 60.0f);
            draw_truth_strip(ui, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
            cui_end_frame(ui);
            CHECK(cui_get_rect(ui, cui_make_id(ui, "truth-strip")).w == 0);
            cui_begin_frame(ui, 1.0f / 60.0f);
            draw_truth_strip(ui, "armed", "ok", "match", "match", "match",
                             "match", "match");
            cui_end_frame(ui);
            CHECK(cui_get_rect(ui, cui_make_id(ui, "truth-strip")).w > 0);
            CHECK(ui_draw_nonempty(ui));
        }
        if (ui)
            cui_destroy(ui);
        if (sw)
            cui_sw_destroy(sw);
    }

    /* Service start helper: fixed argv through pkexec, failure paths closed. */
    {
        char dir[] = MW_TEST_TMP_DIR "/dash-svc-XXXXXX";
        char helper[sizeof dir + 24];
        char logp[sizeof dir + 24];
        char buf[512];
        FILE *fp;
        size_t got;

        CHECK(mkdtemp(dir) != NULL);
        CHECK(snprintf(helper, sizeof helper, "%s/fake-pkexec", dir) > 0);
        CHECK(snprintf(logp, sizeof logp, "%s/args", dir) > 0);
        fp = fopen(helper, "w");
        CHECK(fp != NULL);
        if (fp) {
            (void)fprintf(fp,
                          "#!/bin/sh\nprintf '%%s\\n' \"$@\" > '%s'\nexit 0\n",
                          logp);
            (void)fclose(fp);
            CHECK(chmod(helper, 0700) == 0);
        }
        CHECK(ui_service_start_exec(helper, "/bin/true",
                                    MW_PRODUCT_SLUG ".service") == 1);
        fp = fopen(logp, "r");
        got = fp ? fread(buf, 1, sizeof buf - 1, fp) : 0;
        if (fp)
            (void)fclose(fp);
        buf[got] = '\0';
        CHECK(strcmp(buf, "--disable-internal-agent\n/bin/true\nstart\n"
                          MW_PRODUCT_SLUG ".service\n") == 0);
        CHECK(ui_service_start_exec("/no/such/pkexec", "/bin/true",
                                    MW_PRODUCT_SLUG ".service") == 0);
        CHECK(ui_service_start_exec(helper, "/no/such/systemctl",
                                    MW_PRODUCT_SLUG ".service") == 0);
        fp = fopen(helper, "w");
        if (fp) {
            (void)fprintf(fp, "#!/bin/sh\nexit 7\n");
            (void)fclose(fp);
        }
        CHECK(chmod(helper, 0700) == 0);
        CHECK(ui_service_start_exec(helper, "/bin/true",
                                    MW_PRODUCT_SLUG ".service") == 0);
        (void)unlink(logp);
        (void)unlink(helper);
        (void)rmdir(dir);
        CHECK(text.service_start_failed_help != NULL &&
              strstr(text.service_start_failed_help,
                     "systemctl start " MW_PRODUCT_SLUG ".service") != NULL);
    }

    /* Background service card: Stop asks first and then requests a daemon
     * stop; Start invokes the approved helper; Stopping hides actions. */
    {
        cui_sw_renderer *sw = cui_sw_create();
        cui_ctx *ui = cui_create(&(cui_ctx_desc){
            .renderer = cui_sw_iface(sw) });
        ui_fake_daemon fd;
        dashboard_state svc, off;
        cui_rect r;

        CHECK(sw != NULL && ui != NULL);
        if (ui) {
            memset(&svc, 0, sizeof svc);
            cui_set_viewport(ui, 1100, 720, 1);
            cui_set_reduced_motion(ui, true);
            CHECK(ui_fake_start(&fd, "service-card"));
            if (fd.pid > 0) {
                CHECK(ui_fake_load_all(&svc, fd.path));
                svc.tab = MW_PAGE_DASHBOARD;
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_dashboard(ui, fd.path, &svc);
                cui_end_frame(ui);
                CHECK(cui_get_rect(ui, cui_make_id(
                                       ui, "background-service")).w > 0);
                r = cui_get_rect(ui, cui_make_id(ui, text.service_stop));
                CHECK(r.w > 0 && r.h > 0);
                CHECK(cui_get_rect(ui, cui_make_id(
                                       ui, text.service_start)).w == 0);
                cui_input_mouse_move(ui, r.x + r.w / 2, r.y + r.h / 2);
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_dashboard(ui, fd.path, &svc);
                cui_end_frame(ui);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_dashboard(ui, fd.path, &svc);
                cui_end_frame(ui);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_dashboard(ui, fd.path, &svc);
                cui_end_frame(ui);
                CHECK(svc.service_stop_dialog);
                CHECK(svc.connected);

                /* Dialog content is namespaced under the modal id, so drive
                 * the confirmed action directly after checking it opened. */
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_dashboard(ui, fd.path, &svc);
                cui_end_frame(ui);
                CHECK(ui_draw_nonempty(ui));
                dash_control_submit(ui, fd.path, &svc, DASH_STOP_SERVICE);
                CHECK(!svc.service_stop_dialog);
                CHECK(svc.service_stopping);
                CHECK(!svc.connected);
                CHECK(svc.refresh_now);
                /* Stopping shows no stale Stop/Start action. */
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_dashboard(ui, fd.path, &svc);
                cui_end_frame(ui);
                CHECK(cui_get_rect(ui, cui_make_id(
                                       ui, text.service_start)).w == 0);
                ui_fake_stop(&fd);
            }

            memset(&off, 0, sizeof off);
            off.tab = MW_PAGE_DASHBOARD;
            off.status_checked = 1;
            off.link_state = UI_LINK_NOT_RUNNING;
            off.service_start_failed = 1;
            cui_begin_frame(ui, 1.0f / 60.0f);
            draw_dashboard(ui, "/tmp/no-such-socket", &off);
            cui_end_frame(ui);
            CHECK(cui_get_rect(ui,
                               cui_make_id(ui, "background-service")).w > 0);
            r = cui_get_rect(ui, cui_make_id(ui, text.service_start));
            CHECK(r.w > 0 && r.h > 0);
            if (r.w > 0 && r.h > 0) {
                cui_input_mouse_move(ui, r.x + r.w / 2, r.y + r.h / 2);
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_dashboard(ui, "/tmp/no-such-socket", &off);
                cui_end_frame(ui);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_dashboard(ui, "/tmp/no-such-socket", &off);
                cui_end_frame(ui);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_dashboard(ui, "/tmp/no-such-socket", &off);
                cui_end_frame(ui);
            }
            CHECK(off.service_start_failed == 0);
            CHECK(off.refresh_now == 1);
        }
        if (ui)
            cui_destroy(ui);
        if (sw)
            cui_sw_destroy(sw);
    }

    if (failed) {
        printf("dashboard UI: %d check(s) failed\n", failed);
        return 1;
    }
    printf("dashboard UI: all checks passed\n");
    return 0;
}
