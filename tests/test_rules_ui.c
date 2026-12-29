#define _DEFAULT_SOURCE
/* Drives the Rules screen's real drawing code with synthetic mouse input:
 * Add appends a card, Move up/down reorder the list (order is the rule's
 * meaning) and Delete removes the card that was clicked. */
#define main ui_main_unused
#include "../src/ui/strings.c"
#include "../src/ui/daemon_client.c"
#include "../src/ui/page_rules.c"
#undef main

#include <cui/cui_render.h>
#include "ui_fake_daemon.h"
#include <stdio.h>
#include <string.h>

static int failed;

#define CHECK(cond) do { \
    if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failed++; } \
} while (0)

static void frames(cui_ctx *ui, dashboard_state *d, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        cui_begin_frame(ui, 1.0f / 60.0f);
        draw_rules(ui, "/tmp/no-such-socket", d);
        cui_end_frame(ui);
    }
}

static void click(cui_ctx *ui, dashboard_state *d, const char *id, float dy)
{
    cui_rect r = cui_get_rect(ui, cui_make_id(ui, id));

    if (r.w <= 0 || r.h <= 0) {
        printf("FAIL %s:%d: click target has zero rect\n", __FILE__, __LINE__);
        failed++;
        return;
    }
    cui_input_mouse_move(ui, r.x + r.w / 2, r.y + r.h / 2 + dy);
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
    char up[64];
    char down[64];
    char del[64];

    /* Require-profile target options come from the loaded profiles; a stored
     * custom/dangling target is preserved, and zero/failed profiles fall back
     * to the text input path. */
    {
        rules_state opt;
        const char *items[MW_PROFILE_MAX + 1];
        int count;

        memset(&opt, 0, sizeof opt);
        opt.profiles_ok = 1;
        opt.profiles.set.count = 2;
        (void)snprintf(opt.profiles.set.items[0].name,
                       sizeof opt.profiles.set.items[0].name, "%s", "home");
        (void)snprintf(opt.profiles.set.items[1].name,
                       sizeof opt.profiles.set.items[1].name, "%s", "work");
        count = rule_profile_options(&opt, "home", items, MW_PROFILE_MAX + 1);
        CHECK(count == 2);
        CHECK(rule_profile_index(items, count, "home") == 0);
        CHECK(rule_profile_index(items, count, "work") == 1);
        CHECK(rule_profile_index(items, count, "missing") == -1);

        count = rule_profile_options(&opt, "custom-target", items,
                                     MW_PROFILE_MAX + 1);
        CHECK(count == 3);
        CHECK(strcmp(items[2], "custom-target") == 0);
        CHECK(rule_profile_index(items, count, "custom-target") == 2);

        opt.profiles.set.count = 0;
        CHECK(rule_profile_options(&opt, "home", items,
                                   MW_PROFILE_MAX + 1) == 1);
        CHECK(strcmp(items[0], "home") == 0);
        CHECK(rule_profile_options(&opt, "", items,
                                   MW_PROFILE_MAX + 1) == 0);
        opt.profiles_ok = 0;
        CHECK(rule_profile_options(&opt, "home", items,
                                   MW_PROFILE_MAX + 1) == 0);
    }

    memset(&d, 0, sizeof d);
    d.rules.ok = 1; /* pretend the daemon answered with an empty set */
    cui_set_viewport(ui, 480, 2400, 1);
    cui_set_reduced_motion(ui, true);
    frames(ui, &d, 3); /* first fetch: the loading card, no crash */
    d.rules.checked = 1;
    frames(ui, &d, 3);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "rules-empty")).h > 0);

    click(ui, &d, text.rules_add, 0);
    CHECK(d.rules.set.count == 1);
    click(ui, &d, text.rules_add, 0);
    CHECK(d.rules.set.count == 2);
    CHECK(d.rules.dirty == 1);
    CHECK(d.rules.row_id[0] == 0 && d.rules.row_id[1] == 1);
    frames(ui, &d, 3);
    CHECK(cui_get_rect(ui, cui_make_id(ui, text.rules_add)).y <
          cui_get_rect(ui, cui_make_id(ui, "rule-0")).y);
    CHECK(cui_get_rect(ui, cui_make_id(ui, text.rules_save)).y <
          cui_get_rect(ui, cui_make_id(ui, "rule-0")).y);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "rules-enforcement")).y >
          cui_get_rect(ui, cui_make_id(ui, "rule-0")).y);

    /* Give the two rules a distinguishable order. */
    (void)snprintf(d.rules.set.items[0].pattern,
                   sizeof d.rules.set.items[0].pattern, "%s", "a.example");
    (void)snprintf(d.rules.set.items[1].pattern,
                   sizeof d.rules.set.items[1].pattern, "%s", "b.example");
    frames(ui, &d, 3);

    /* Move up on the first card is disabled: nothing changes. */
    (void)snprintf(up, sizeof up, "%s###up-%u", text.rules_move_up,
                   d.rules.row_id[0]);
    click(ui, &d, up, 0);
    CHECK(strcmp(d.rules.set.items[0].pattern, "a.example") == 0);

    /* Move down on the first card swaps it with the second, ids included. */
    (void)snprintf(down, sizeof down, "%s###down-%u", text.rules_move_down,
                   d.rules.row_id[0]);
    click(ui, &d, down, 0);
    CHECK(strcmp(d.rules.set.items[0].pattern, "b.example") == 0);
    CHECK(strcmp(d.rules.set.items[1].pattern, "a.example") == 0);
    CHECK(d.rules.row_id[0] == 1 && d.rules.row_id[1] == 0);

    /* Move up on the second card puts it back. */
    (void)snprintf(up, sizeof up, "%s###up-%u", text.rules_move_up,
                   d.rules.row_id[1]);
    click(ui, &d, up, 0);
    CHECK(strcmp(d.rules.set.items[0].pattern, "a.example") == 0);
    CHECK(strcmp(d.rules.set.items[1].pattern, "b.example") == 0);

    /* Delete removes the clicked card, not the last one. */
    (void)snprintf(del, sizeof del, "%s###rule-%u", text.rules_remove,
                   d.rules.row_id[1]);
    frames(ui, &d, 3);
    click(ui, &d, del, 0);
    CHECK(d.rules.set.count == 1);
    CHECK(strcmp(d.rules.set.items[0].pattern, "a.example") == 0);
    CHECK(d.rules.row_id[0] == 0);

    /* One gated Apply: clean saves nothing, dirty reports the missing daemon
     * inline and keeps the edit marked for retry. */
    d.rules.notice = NULL;
    d.rules.dirty = 0;
    frames(ui, &d, 3);
    click(ui, &d, text.rules_save, 0);
    CHECK(d.rules.notice == NULL);
    click(ui, &d, "r0_pattern", 0);
    cui_input_text(ui, "x");
    frames(ui, &d, 2);
    CHECK(d.rules.dirty == 1);
    click(ui, &d, text.rules_save, 0);
    CHECK(d.rules.notice == text.rules_unavailable);
    CHECK(d.rules.notice_tone == CUI_TONE_DANGER);
    CHECK(d.rules.dirty == 1);

    /* App-match rules are rejected by the daemon/parser; the screen must
     * say so rather than suggesting they are waiting on the launcher. */
    CHECK(strstr(text.rules_enforced_hint, "App-match rules are not supported") !=
          NULL);
    CHECK(strstr(text.rules_invalid, "App-match rules are not supported") != NULL);

    /* The timezone hint (M8.4): a require-profile rule naming a loaded
     * profile renders that profile's timezone mode without crashing. */
    d.rules.profiles_ok = 1;
    d.rules.profiles.set.count = 1;
    (void)snprintf(d.rules.profiles.set.items[0].name,
                   sizeof d.rules.profiles.set.items[0].name, "%s", "work");
    d.rules.profiles.set.items[0].tz_mode = MW_TZ_CUSTOM;
    (void)snprintf(d.rules.profiles.set.items[0].tz,
                   sizeof d.rules.profiles.set.items[0].tz, "%s",
                   "Europe/Berlin");
    d.rules.set.count = 1;
    d.rules.set.items[0].match = MW_RULE_SITE;
    (void)snprintf(d.rules.set.items[0].pattern,
                   sizeof d.rules.set.items[0].pattern, "%s", "bank.example");
    d.rules.set.items[0].action = MW_RULE_REQUIRE_PROFILE;
    (void)snprintf(d.rules.set.items[0].target,
                   sizeof d.rules.set.items[0].target, "%s", "work");
    frames(ui, &d, 3); /* hint line renders */
    CHECK(ui_draw_nonempty(ui));
    CHECK(cui_get_rect(ui, cui_make_id(ui, "r0_pattern")).w > 0);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "r0_target")).w > 0);

    /* BUG-090: load the Rules and Profiles state from the shared fake daemon. */
    {
        ui_fake_daemon fd;
        dashboard_state loaded;
        int fi;

        memset(&loaded, 0, sizeof loaded);
        CHECK(ui_fake_start(&fd, "rules"));
        if (fd.pid > 0) {
            CHECK(ui_fake_load_all(&loaded, fd.path));
            CHECK(loaded.rules.ok && loaded.rules.set.count == 1);
            CHECK(strcmp(loaded.rules.set.items[0].pattern,
                         "bank.example") == 0);
            CHECK(loaded.rules.profiles_ok &&
                  loaded.rules.profiles.set.count == 2);
            cui_set_viewport(ui, 900, 1200, 1);
            for (fi = 0; fi < 2; fi++) {
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_rules(ui, fd.path, &loaded);
                cui_end_frame(ui);
            }
            CHECK(ui_draw_nonempty(ui));
            CHECK(cui_get_rect(ui, cui_make_id(ui, "rule-0")).w > 0);
            CHECK(cui_get_rect(ui, cui_make_id(ui, "r0_target")).w > 0);
            ui_fake_stop(&fd);
        }
    }

    /* No profiles: Require profile shows no selectable target and a hint
     * instead of a text field. */
    d.rules.profiles_ok = 1;
    d.rules.profiles.set.count = 0;
    d.rules.set.count = 1;
    d.rules.set.items[0].action = MW_RULE_REQUIRE_PROFILE;
    d.rules.set.items[0].target[0] = '\0';
    d.rules.row_id[0] = 0;
    frames(ui, &d, 3);
    CHECK(ui_draw_nonempty(ui));

    cui_destroy(ui);
    cui_sw_destroy(sw);
    if (failed) {
        printf("rules UI: %d check(s) failed\n", failed);
        return 1;
    }
    printf("rules UI: all checks passed\n");
    return 0;
}
