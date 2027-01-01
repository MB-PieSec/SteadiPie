#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
/* The Settings page's Apply gating (task R7a): a clean form must not save,
 * and a failed save must stay inline so the user can retry. Drives the real
 * drawing code with synthetic mouse input. */
#define main ui_main_unused
#include "../src/ui/strings.c"
#include "../src/ui/daemon_client.c"
/* Capture every cui_text line page_settings draws so the D4 override notes
 * can be asserted by exact text and tab placement. */
static char captured_text[128][1024];
static int captured_text_count;
static void capture_text(const char *line)
{
    if (captured_text_count < (int)(sizeof captured_text /
                                    sizeof captured_text[0]))
        (void)snprintf(captured_text[captured_text_count],
                       sizeof captured_text[0], "%s", line ? line : "");
    captured_text_count++;
}
static int captured_has(const char *needle)
{
    int i;

    for (i = 0; i < captured_text_count &&
                i < (int)(sizeof captured_text / sizeof captured_text[0]); i++)
        if (strstr(captured_text[i], needle) != NULL)
            return 1;
    return 0;
}
static void capture_text_opts(cui_ctx *ui, const char *line,
                              const cui_text_opts *opts)
{
    (void)ui;
    (void)opts;
    capture_text(line);
}
#undef cui_text
#define cui_text(ui, line, ...) \
    capture_text_opts((ui), (line), CUI__OPTS(cui_text_opts, __VA_ARGS__))
#include "../src/ui/page_settings.c"
#undef cui_text
#include <cui/cui.h>
#undef main

#include <cui/cui_render.h>
#include "ui_fake_daemon.h"
#include "ui_test_ids.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>

static int failed;

#define CHECK(cond) do { \
    if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        failed++; } \
} while (0)

static void frames(cui_ctx *ui, dashboard_state *d, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        cui_begin_frame(ui, 1.0f / 60.0f);
        draw_settings(ui, "/tmp/no-such-socket", d);
        cui_end_frame(ui);
    }
}

static void wait_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static void click_id(cui_ctx *ui, dashboard_state *d, cui_id id)
{
    cui_rect r = cui_get_rect(ui, id);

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

static void click_switch(cui_ctx *ui, dashboard_state *d, const char *label)
{
    click_id(ui, d, ui_switch_id(label));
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

    memset(&d, 0, sizeof d);
    d.settings.ok = 1;
    d.settings.loaded = 1;
    d.settings.interval = 30;
    d.kill_switch.ok = 1;
    d.kill_switch.loaded = 1;
    d.kill_switch.enabled = 1;
    /* A valid form value: with an empty expected IP the write is rejected
     * locally before it ever reaches the daemon. */
    (void)snprintf(d.kill_switch.expected, sizeof d.kill_switch.expected,
                   "%s", "203.0.113.42");
    d.dns.ok = 1;
    d.dns.loaded = 1;
    d.geo.ok = 1;
    d.geo.loaded = 1;
    /* Tall enough that every control is on screen, so clicks hit them. */
    cui_set_viewport(ui, 900, 1600, 1);
    cui_set_reduced_motion(ui, true);
    frames(ui, &d, 3); /* first read: the loading card, no crash */
    d.settings_checked = 1;
    frames(ui, &d, 3);

    /* Clean form: Apply is disabled, so a click must not try to save. */
    click(ui, &d, text.ks_save);
    CHECK(d.kill_switch.notice == NULL);

    /* Merely focusing a field is not an edit (focus/blur flags are not
     * changes), so the form must still be clean and Apply disabled. */
    click(ui, &d, "kill-switch-expected");
    CHECK(d.kill_switch.dirty == 0);
    cui_input_text(ui, "9"); /* typing, however, is an edit */
    frames(ui, &d, 2);
    CHECK(d.kill_switch.dirty == 1);
    (void)snprintf(d.kill_switch.expected, sizeof d.kill_switch.expected,
                   "%s", "203.0.113.42");
    d.kill_switch.dirty = 0;
    frames(ui, &d, 2);

    /* Edited form: the same click reaches the daemon, which is not there;
     * the failure stays inline and the edit stays marked for retry. */
    click_switch(ui, &d, text.ks_allow_lan);
    frames(ui, &d, 2);
    CHECK(d.kill_switch.dirty == 1);
    click(ui, &d, text.ks_save);
    CHECK(d.kill_switch.notice == text.ks_unavailable);
    CHECK(d.kill_switch.notice_tone == CUI_TONE_DANGER);
    CHECK(d.kill_switch.dirty == 1);

    /* Panic hotkey helper (M11.5): Start launches the fake helper and the
     * running pid is tracked; Stop asks it to quit and the next frames
     * reap it. The fake ignores its arguments and then exits on SIGTERM. */
    CHECK(d.hotkey_pid == 0);
    click(ui, &d, text.hotkey_start);
    CHECK(d.hotkey_pid > 0);
    frames(ui, &d, 2);
    CHECK(d.hotkey_pid > 0);
    click(ui, &d, text.hotkey_stop);
    for (int k = 0; k < 200 && d.hotkey_pid > 0; k++) {
        wait_ms(5);
        frames(ui, &d, 1);
    }
    CHECK(d.hotkey_pid == 0);

    /* The Appearance tab is gated the same way: a clean form saves nothing,
     * a dirty one reports the unreachable daemon inline. The local desktop
     * card writes/removes the per-user autostart entry immediately. */
    d.appearance.ok = 1;
    d.appearance.loaded = 1;
    d.desktop.checked = 1;
    d.desktop.available = 1;
    d.desktop.autostart = 0;
    d.settings.section = 3;
    frames(ui, &d, 3);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "desktop-settings")).w > 0);
    click(ui, &d, text.appearance_save);
    CHECK(d.appearance.notice == NULL);
    click_switch(ui, &d, text.appearance_motion);
    frames(ui, &d, 2);
    CHECK(d.appearance.dirty == 1);
    click(ui, &d, text.appearance_save);
    CHECK(d.appearance.notice == text.appearance_unavailable);
    CHECK(d.appearance.dirty == 1);
    d.appearance.dirty = 0;
    d.appearance.notice = NULL;
    frames(ui, &d, 2);
    {
        char autostart_dir[] = MW_TEST_TMP_DIR "/settings-desktop-XXXXXX";

        CHECK(mkdtemp(autostart_dir) != NULL);
        CHECK(setenv("XDG_CONFIG_HOME", autostart_dir, 1) == 0);
        click_id(ui, &d, ui_switch_id(text.autostart_launch));
        CHECK(d.desktop.autostart == 1);
        CHECK(ui_autostart_enabled() == 1);
        click_id(ui, &d, ui_switch_id(text.autostart_launch));
        CHECK(d.desktop.autostart == 0);
        CHECK(ui_autostart_enabled() == 0);
        CHECK(d.desktop.notice == NULL);
        (void)unsetenv("XDG_CONFIG_HOME");
    }

    /* Each tab renders (no crash, no state change of its own). */
    d.settings.section = 1;
    frames(ui, &d, 3);
    click(ui, &d, text.dns_save);
    CHECK(d.dns.notice == NULL); /* clean DNS form must not save either */
    /* Partial/rollback DNS status renders the component state, last error
     * and active listener snapshot without touching the form. */
    d.dns.requested_takeover = 1;
    d.dns.listening = 1;
    d.dns.resolvconf_state = 2;
    d.dns.nm_state = 3;
    d.dns.resolved_state = 2;
    (void)snprintf(d.dns.takeover_state, sizeof d.dns.takeover_state, "%s",
                   "rollback_failed");
    (void)snprintf(d.dns.active_config, sizeof d.dns.active_config, "%s",
                   "0\n127.0.0.1:53\n10.0.0.2:53\n\n");
    (void)snprintf(d.dns.last_error, sizeof d.dns.last_error, "%s",
                   "NetworkManager restore incomplete");
    frames(ui, &d, 3);
    CHECK(ui_draw_nonempty(ui));
    CHECK(d.dns.notice == NULL && d.dns.dirty == 0);
    (void)snprintf(d.dns.takeover_state, sizeof d.dns.takeover_state, "%s",
                   "ok");
    d.dns.last_error[0] = '\0';
    d.dns.active_config[0] = '\0';

    /* Network tab: one Apply covers IP checks and the geo source. A clean
     * form saves nothing; each dirty group reports its own failure inline. */
    d.settings.section = 2;
    d.settings.endpoint_count = 3;
    frames(ui, &d, 3);
    CHECK(ui_draw_nonempty(ui));
    click(ui, &d, text.settings_save);
    CHECK(d.settings.notice == NULL);
    CHECK(d.geo.notice == NULL);
    /* Check my IP reaches the daemon and reports failure inline when it is
     * unreachable; it is disabled while the endpoint form has unsaved edits. */
    click(ui, &d, text.settings_check_ip);
    CHECK(d.settings.notice == text.settings_check_ip_failed);
    CHECK(d.settings.notice_tone == CUI_TONE_DANGER);
    d.settings.notice = NULL;
    frames(ui, &d, 2);
    click(ui, &d, text.settings_endpoint_defaults);
    frames(ui, &d, 2);
    CHECK(d.settings.dirty == 1);
    click(ui, &d, text.settings_check_ip);
    CHECK(d.settings.notice == NULL);
    click(ui, &d, text.settings_save);
    CHECK(d.settings.notice == text.settings_unavailable);
    CHECK(d.settings.dirty == 1);
    CHECK(d.geo.notice == NULL);
    d.settings.dirty = 0;
    d.settings.notice = NULL;
    d.geo.mode = 1;
    frames(ui, &d, 2);
    click(ui, &d, "geo-url");
    cui_input_text(ui, "x");
    frames(ui, &d, 2);
    CHECK(d.geo.dirty == 1);
    click(ui, &d, text.settings_save);
    CHECK(d.geo.notice == text.geo_unavailable);
    CHECK(d.geo.dirty == 1);
    d.geo.dirty = 0;
    d.geo.notice = NULL;
    frames(ui, &d, 2);

    /* Reputation group on the same tab (M11.4): same gating as the others.
     * A clean form saves nothing; an edit reaches the missing daemon and
     * stays inline. Check now is disabled while the form is dirty. */
    d.reputation.ok = 1;
    d.reputation.loaded = 1;
    d.reputation.enabled = 1;
    (void)snprintf(d.reputation.sources, sizeof d.reputation.sources, "%s",
                   "https://ipfighter.com/ip-lookup/{ip}\n"
                   "https://scamalytics.com/ip/{ip}");
    frames(ui, &d, 3);
    click(ui, &d, text.settings_save);
    CHECK(d.reputation.notice == NULL);
    click(ui, &d, text.reputation_check_now); /* no daemon: inline failure */
    CHECK(d.reputation.notice == text.reputation_run_unavailable);
    d.reputation.notice = NULL;
    click_switch(ui, &d, text.reputation_enable);
    frames(ui, &d, 2);
    click_switch(ui, &d, text.reputation_enable);
    frames(ui, &d, 2);
    CHECK(d.reputation.enabled == 1 && d.reputation.dirty == 1);
    click(ui, &d, text.reputation_check_now); /* dirty: must not act */
    CHECK(d.reputation.notice == NULL);
    click(ui, &d, text.settings_save);
    CHECK(d.reputation.notice == text.reputation_unavailable);
    CHECK(d.reputation.dirty == 1);
    d.reputation.dirty = 0;
    d.reputation.notice = NULL;
    frames(ui, &d, 2);

    /* Timezone tab (M8.4): actions act immediately and report the missing
     * daemon inline; an empty or invalid zone disables Set zone. */
    d.settings.section = 4;
    d.tz.ok = 1;
    d.tz.loaded = 1;
    d.tz.readable = 1;
    d.tz.changed = 1;
    d.tz.revert_on_exit = 1;
    d.tz.follow_profile = 0;
    (void)snprintf(d.tz.original, sizeof d.tz.original, "Asia/Tehran");
    (void)snprintf(d.tz.applied, sizeof d.tz.applied, "Europe/Berlin");
    (void)snprintf(d.tz.current, sizeof d.tz.current, "Europe/Berlin");
    frames(ui, &d, 3);

    click(ui, &d, text.tz_apply); /* empty zone: disabled, must not act */
    CHECK(d.tz.notice == NULL);

    click(ui, &d, text.tz_revert); /* no daemon: inline failure */
    CHECK(d.tz.notice == text.action_failed);
    CHECK(d.tz.notice_tone == CUI_TONE_DANGER);

    d.tz.ok = 1;
    d.tz.loaded = 1;
    d.tz.notice = NULL;
    d.tz.zone[0] = '\0';
    (void)snprintf(d.tz.zone, sizeof d.tz.zone, "Europe/Berlin");
    frames(ui, &d, 2);
    click(ui, &d, text.tz_apply);
    CHECK(d.tz.notice == text.action_failed);

    d.tz.ok = 1;
    d.tz.loaded = 1;
    d.tz.notice = NULL;
    frames(ui, &d, 2);
    /* A switch's widget id is its label id xored with CUI's switch salt. */
    click_id(ui, &d, ui_switch_id(text.tz_follow_profile));
    CHECK(d.tz.notice == text.action_failed);

    /* An unreadable zone renders its warning instead of crashing. */
    d.tz.ok = 1;
    d.tz.readable = 0;
    d.tz.changed = 0;
    frames(ui, &d, 2);

    /* A successful revert turns profile following off in the UI at once. */
    {
        dashboard_state tzd;
        tz_action_ctx act;

        memset(&tzd, 0, sizeof tzd);
        memset(&act, 0, sizeof act);
        act.kind = TZ_ACT_RESTORE;
        tzd.tz.follow_profile = 1;
        tz_action_done(ui, &tzd, 1, &act, "/tmp/no-such-socket");
        CHECK(tzd.tz.follow_profile == 0);
        CHECK(tzd.tz.notice == text.tz_restored_toast);
        CHECK(tzd.tz.notice_tone == CUI_TONE_SUCCESS);
    }

    /* Reconnect tab (M11.3): a clean form saves nothing; an edit reaches the
     * missing daemon and stays inline. The switch flips the stored choice. */
    d.settings.section = 5;
    d.reconnect.ok = 1;
    d.reconnect.loaded = 1;
    (void)snprintf(d.reconnect.command, sizeof d.reconnect.command, "%s",
                   "/bin/true\nwg0");
    frames(ui, &d, 3);
    click(ui, &d, text.rc_save);
    CHECK(d.reconnect.notice == NULL);
    click_id(ui, &d, ui_switch_id(text.rc_enable));
    CHECK(d.reconnect.dirty == 1 && d.reconnect.enabled == 1);
    click(ui, &d, text.rc_save);
    CHECK(d.reconnect.notice == text.rc_unavailable);
    CHECK(d.reconnect.dirty == 1);
    d.reconnect.notice = NULL;

    /* Run now runs the saved command, so it is disabled while the form has
     * unsaved edits, while reconnect is disabled, and with no command. */
    click(ui, &d, text.rc_run);
    CHECK(d.reconnect.notice == NULL);
    d.reconnect.dirty = 0;
    frames(ui, &d, 2);
    click(ui, &d, text.rc_run);
    CHECK(d.reconnect.notice == text.rc_run_unavailable);
    d.reconnect.notice = NULL;
    d.reconnect.enabled = 0;
    frames(ui, &d, 2);
    click(ui, &d, text.rc_run);
    CHECK(d.reconnect.notice == NULL);
    d.reconnect.enabled = 1;
    frames(ui, &d, 2);
    d.reconnect.command[0] = '\0';
    frames(ui, &d, 2);
    click(ui, &d, text.rc_run);
    CHECK(d.reconnect.notice == NULL);

    /* A successful save clears the inline failure from an earlier rejected
     * or unavailable attempt instead of leaving the red alert beside the
     * success toast. A successful reconnect run does the same. */
    {
        dashboard_state nd;
        int dirty = 1;
        const char *notice = text.ks_unavailable;
        cui_tone tone = CUI_TONE_DANGER;

        memset(&nd, 0, sizeof nd);
        save_done(ui, 1, text.ks_saved, text.ks_invalid, text.ks_unavailable,
                  &dirty, &notice, &tone, nd.kill_switch.error_notice,
                  sizeof nd.kill_switch.error_notice);
        CHECK(notice == NULL && dirty == 0 &&
              tone == CUI_TONE_NEUTRAL);
        nd.reconnect.notice = text.rc_run_unavailable;
        nd.reconnect.notice_tone = CUI_TONE_DANGER;
        reconnect_run_done(ui, &nd, 1, NULL, "/tmp/no-such-socket");
        CHECK(nd.reconnect.notice == NULL);
        nd.reconnect.notice = text.rc_run_unavailable;
        nd.reconnect.notice_tone = CUI_TONE_DANGER;
        reconnect_run_done(ui, &nd, 0, NULL, "/tmp/no-such-socket");
        CHECK(nd.reconnect.notice == NULL);
    }

    /* BUG-190: a successful Check now clears the old "no public IP" red
     * alert; a settings save that only fixed IP-check endpoints also clears
     * it, while a failed reputation save keeps its own alert. */
    {
        dashboard_state rd;
        network_save_ctx save;

        memset(&rd, 0, sizeof rd);
        rd.reputation.notice = text.reputation_unavailable;
        rd.reputation.notice_tone = CUI_TONE_DANGER;
        rd.reputation.at = 7;
        reputation_run_done(ui, &rd, 1, NULL, "/tmp/no-such-socket");
        CHECK(rd.reputation.notice == NULL);
        CHECK(rd.reputation.checking == 1);
        CHECK(rd.reputation.check_from_at == 7);
        CHECK(rd.reputation.running == 1);

        memset(&save, 0, sizeof save);
        save.had_settings = 1;
        save.settings_rc = 1;
        rd.reputation.notice = text.reputation_unavailable;
        rd.reputation.notice_tone = CUI_TONE_DANGER;
        network_save_done(ui, &rd, 1, &save, "/tmp/no-such-socket");
        CHECK(rd.reputation.notice == NULL);
        CHECK(rd.reputation.checking == 1); /* wait for daemon running=0 */

        save.had_reputation = 1;
        save.reputation_rc = 0;
        rd.reputation.checking = 1;
        rd.reputation.notice = text.reputation_unavailable;
        rd.reputation.notice_tone = CUI_TONE_DANGER;
        rd.reputation.dirty = 1;
        network_save_done(ui, &rd, 1, &save, "/tmp/no-such-socket");
        CHECK(rd.reputation.notice == text.reputation_unavailable);
        CHECK(rd.reputation.checking == 1);
        save.reputation_rc = 1;
        rd.reputation.dirty = 1;
        network_save_done(ui, &rd, 1, &save, "/tmp/no-such-socket");
        CHECK(rd.reputation.checking == 0);
    }

    /* BUG-090: load the settings groups from the shared fake daemon and
     * draw every tab with the parsed state. */
    {
        ui_fake_daemon fd;
        dashboard_state loaded;
        int sec;
        int fi;

        memset(&loaded, 0, sizeof loaded);
        CHECK(ui_fake_start(&fd, "settings"));
        if (fd.pid > 0) {
            CHECK(ui_fake_load_all(&loaded, fd.path));
            CHECK(loaded.settings.ok && loaded.settings.interval == 30);
            CHECK(loaded.settings.endpoint_count == 1);
            CHECK(strcmp(loaded.settings.endpoints[0],
                         "https://ip.example/check") == 0);
            CHECK(strcmp(loaded.settings.interfaces,
                         "eth0 0\nwg0 1\n") == 0);
            CHECK(loaded.kill_switch.ok &&
                  loaded.kill_switch.enabled == 1 &&
                  loaded.kill_switch.arm_at_startup == 0 &&
                  loaded.kill_switch.pin_count == 1 &&
                  loaded.kill_switch.exempt_count == 1 &&
                  strcmp(loaded.kill_switch.exempt[0], "wg0") == 0);
            CHECK(loaded.reconnect.ok &&
                  strcmp(loaded.reconnect.command, "/bin/true\nwg0") == 0);
            CHECK(loaded.dns.ok && loaded.dns.mode == 1 &&
                  strcmp(loaded.dns.listen, "127.0.0.1:53") == 0);
            CHECK(loaded.geo.ok && loaded.geo.mode == 1);
            CHECK(loaded.reputation.ok &&
                  loaded.reputation.result == MW_REPUTATION_OFF);
            /* BUG-191: a background refresh updates result/checked/ip even
             * when unsaved form fields are not reloaded. */
            {
                reputation_settings_state *rs = &loaded.reputation;

                rs->enabled = 1;
                (void)snprintf(rs->sources, sizeof rs->sources,
                               "https://keep.example/{ip}");
                rs->checked = 1;
                rs->result = MW_REPUTATION_CLEAN;
                rs->running = 1;
                (void)snprintf(rs->ip, sizeof rs->ip, "203.0.113.9");
                CHECK(read_reputation_settings(fd.path, rs, 0));
                CHECK(rs->enabled == 1 &&
                      strcmp(rs->sources, "https://keep.example/{ip}") == 0);
                CHECK(rs->checked == 0 && rs->running == 0 &&
                      rs->result == MW_REPUTATION_OFF && rs->ip[0] == '\0');
            }
            CHECK(loaded.tz.ok && strcmp(loaded.tz.current, "UTC") == 0);
            CHECK(loaded.appearance.ok && loaded.appearance.theme == 1);
            /* BUG-191: a spinner started before the daemon clears the verdict
             * stops when the daemon reports no queued/running check. */
            loaded.settings.section = 2;
            loaded.reputation.enabled = 1;
            loaded.reputation.ok = 1;
            loaded.reputation.loaded = 1;
            loaded.reputation.checking = 1;
            loaded.reputation.running = 0;
            loaded.reputation.at = 0;
            loaded.reputation.check_from_at = 0;
            frames(ui, &loaded, 2);
            CHECK(loaded.reputation.checking == 0);
            loaded.desktop.checked = 1;
            loaded.desktop.available = 1;
            cui_set_viewport(ui, 900, 1600, 1);
            for (sec = 0; sec < 6; sec++) {
                loaded.settings.section = sec;
                for (fi = 0; fi < 2; fi++) {
                    cui_begin_frame(ui, 1.0f / 60.0f);
                    draw_settings(ui, fd.path, &loaded);
                    cui_end_frame(ui);
                }
                CHECK(ui_draw_nonempty(ui));
            }
            /* D4: every CLI override note renders on its settings tab with
             * the exact formatted wording; tabs without such flags stay
             * silent. */
            {
                static const char notes[] =
                    "{\"flag_overrides\":\"--interval,--endpoint,"
                    "--geo-url,--geo-db,--dns-listen,--dns-upstream,"
                    "--dns-doh,--dns-dot,--dns-takeover,--expect-ip,--pin,"
                    "--allow-lan,--allow-ipv6-tunnel,--auto-resume,"
                    "--block-on-stop\"}";
                static const char *const tab_flags[6][7] = {
                    { "--expect-ip", "--pin", "--allow-lan",
                      "--allow-ipv6-tunnel", "--auto-resume",
                      "--block-on-stop", NULL },
                    { "--dns-listen", "--dns-upstream", "--dns-doh",
                      "--dns-dot", "--dns-takeover", NULL, NULL },
                    { "--interval", "--endpoint", "--geo-url", "--geo-db",
                      NULL, NULL, NULL },
                    { NULL, NULL, NULL, NULL, NULL, NULL, NULL },
                    { NULL, NULL, NULL, NULL, NULL, NULL, NULL },
                    { NULL, NULL, NULL, NULL, NULL, NULL, NULL },
                };
                mw_json_obj ov;
                int ti;

                CHECK(mw_json_parse(notes, strlen(notes), &ov) == MW_OK);
                loaded.status = ov;
                for (sec = 0; sec < 6; sec++) {
                    captured_text_count = 0;
                    loaded.settings.section = sec;
                    for (fi = 0; fi < 2; fi++) {
                        cui_begin_frame(ui, 1.0f / 60.0f);
                        draw_settings(ui, fd.path, &loaded);
                        cui_end_frame(ui);
                    }
                    CHECK(ui_draw_nonempty(ui));
                    for (ti = 0; ti < 7; ti++) {
                        char want[256];

                        if (!tab_flags[sec][ti])
                            break;
                        (void)snprintf(want, sizeof want,
                                       text.override_note_format,
                                       tab_flags[sec][ti]);
                        if (!captured_has(want))
                            printf("FAIL %s:%d: tab %d missing note %s\n",
                                   __FILE__, __LINE__, sec, want);
                        CHECK(captured_has(want));
                    }
                    if (sec >= 3)
                        CHECK(!captured_has("Overridden at startup"));
                }
            }
            ui_fake_stop(&fd);
        }
    }

    cui_destroy(ui);
    cui_sw_destroy(sw);
    if (failed) {
        printf("settings UI: %d check(s) failed\n", failed);
        return 1;
    }
    printf("settings UI: all checks passed\n");
    return 0;
}
