#include <stdio.h>
#include <string.h>

#include "daemon_client.h"
#include "palette.h"
#include "ui.h"

static void rules_add(rules_state *rules)
{
    mw_rule *r;

    if (rules->set.count >= MW_RULE_MAX)
        return;
    r = &rules->set.items[rules->set.count];
    memset(r, 0, sizeof *r);
    r->match = MW_RULE_SITE;
    r->action = MW_RULE_BLOCK;
    rules->row_id[rules->set.count] = rules->next_id++;
    rules->set.count++;
    rules->dirty = 1;
}

static void rules_remove(rules_state *rules, size_t index)
{
    size_t i;

    if (index >= rules->set.count)
        return;
    for (i = index; i + 1 < rules->set.count; i++) {
        rules->set.items[i] = rules->set.items[i + 1];
        rules->row_id[i] = rules->row_id[i + 1];
    }
    rules->set.count--;
    rules->dirty = 1;
}

/* Order is the rule's meaning (first match wins), so moving is a plain swap. */
static void rules_move(rules_state *rules, size_t index, int delta)
{
    size_t other;
    mw_rule tmp;
    unsigned id;

    if (delta < 0 ? index == 0 : index + 1 >= rules->set.count)
        return;
    other = delta < 0 ? index - 1 : index + 1;
    tmp = rules->set.items[index];
    rules->set.items[index] = rules->set.items[other];
    rules->set.items[other] = tmp;
    id = rules->row_id[index];
    rules->row_id[index] = rules->row_id[other];
    rules->row_id[other] = id;
    rules->dirty = 1;
}

/* First read of the rule list (DESIGN 7). */
static void rules_loading(cui_ctx *ui)
{
    cui_card(ui, .id = "rules-loading", .pad = MW_UI_SPACE_4,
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

/* D2: save runs off the frame loop. */
static int rules_same(const mw_rule_set *a, const mw_rule_set *b)
{
    size_t i;

    if (a->count != b->count)
        return 0;
    for (i = 0; i < a->count; i++) {
        const mw_rule *x = &a->items[i];
        const mw_rule *y = &b->items[i];

        if (x->match != y->match || x->action != y->action ||
            strcmp(x->pattern, y->pattern) != 0 ||
            strcmp(x->target, y->target) != 0)
            return 0;
    }
    return 1;
}

static int rules_save_worker(const char *socket_path, void *arg)
{
    return write_rules(socket_path, (const mw_rule_set *)arg);
}

static void rules_save_done(cui_ctx *ui, dashboard_state *dashboard, int rc,
                            void *arg, const char *socket_path)
{
    rules_state *rules = &dashboard->rules;

    if (rc == 1 && !rules_same(&rules->set, (const mw_rule_set *)arg)) {
        rules->notice = NULL;
        return;
    }
    if (rc == 1) {
        cui_toast(ui, text.rules_saved, .tone = CUI_TONE_SUCCESS);
        rules->notice = NULL;
        if (ui_action_async_enabled()) {
            rules->loaded = 0;
            dashboard->refresh_now = 1;
        } else {
            (void)read_rules(socket_path, rules);
        }
    } else {
        rules->notice = rc < 0
            ? daemon_client_error_into(rules->error_notice,
                                       sizeof rules->error_notice,
                                       text.rules_invalid)
            : text.rules_unavailable;
        rules->notice_tone = CUI_TONE_DANGER;
    }
}

/* RD-style QoL: Require-profile targets pick from the profiles the daemon
 * reported, without changing the rule format. A stored target that no longer
 * matches a loaded profile stays selectable so the form never hides it. */
static int rule_profile_options(const rules_state *rules, const char *current,
                                const char **items, int cap)
{
    size_t i;
    int count = 0;
    int found = 0;

    if (!rules || !items || cap <= 0 || !rules->profiles_ok)
        return 0;
    for (i = 0; i < rules->profiles.set.count && count < cap; i++) {
        items[count] = rules->profiles.set.items[i].name;
        if (current && strcmp(items[count], current) == 0)
            found = 1;
        count++;
    }
    if (!found && current && current[0] && count < cap)
        items[count++] = current;
    return count;
}

static int rule_profile_index(const char *const *items, int count,
                              const char *current)
{
    int i;

    if (!items || !current)
        return -1;
    for (i = 0; i < count; i++)
        if (items[i] && strcmp(items[i], current) == 0)
            return i;
    return -1;
}

void draw_rules(cui_ctx *ui, const char *socket_path,
                dashboard_state *dashboard)
{
    rules_state *rules = &dashboard->rules;
    const char *match_items[] = { text.rule_match_site,
                                  text.rule_match_domain,
                                  text.rule_match_cgroup };
    const char *action_items[] = { text.rule_action_profile,
                                   text.rule_action_ip,
                                   text.rule_action_block,
                                   text.rule_action_direct };
    size_t delete_at = SIZE_MAX;
    size_t move_at = SIZE_MAX;
    int move_delta = 0;
    int save_clicked = 0;
    size_t i;

    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_3,
                .align = CUI_ALIGN_CENTER, .wrap = true) {
            cui_heading(ui, text.rules, 2);
            if (rules->dirty)
                cui_badge(ui, text.unsaved, .tone = CUI_TONE_WARNING);
            cui_spacer(ui);
            if (rules->checked && rules->ok) {
                /* The empty state carries its own Add button; show the header
                 * button only once the list has a row (matches Profiles). */
                if (rules->set.count > 0) {
                    if (cui_button(ui, text.rules_add,
                                   .variant = CUI_BUTTON_SECONDARY,
                                   .disabled = rules->set.count >= MW_RULE_MAX))
                        rules_add(rules);
                }
                /* Keep Apply reachable above a long rule list, including
                 * after deleting the last rule (dirty with zero rows). */
                if (rules->set.count > 0 || rules->dirty) {
                    if (cui_button(ui, text.rules_save,
                                   .variant = CUI_BUTTON_PRIMARY,
                                   .disabled = !rules->dirty))
                        save_clicked = 1;
                }
            }
        }
        cui_secondary(ui, text.rules_description);

        if (!rules->checked) {
            rules_loading(ui);
        } else if (!rules->ok) {
            cui_alert(ui, text.rules_unavailable, .tone = CUI_TONE_DANGER);
        } else {
            if (rules->notice)
                cui_alert(ui, rules->notice, .tone = rules->notice_tone);

            if (rules->set.count == 0) {
                cui_card(ui, .id = "rules-empty", .pad = MW_UI_SPACE_4,
                         .width = CUI_FILL) {
                    if (cui_empty_state(ui, text.rules_empty,
                                        .icon = CUI_ICON_FILTER,
                                        .action = text.rules_add))
                        rules_add(rules);
                }
            }

            for (i = 0; i < rules->set.count; i++) {
                mw_rule *r = &rules->set.items[i];
                unsigned rid = rules->row_id[i];
                char card[24];
                char id[64];
                char title[32];
                int match = (int)r->match;
                int action = (int)r->action;

                (void)snprintf(card, sizeof card, "rule-%u", rid);
                (void)snprintf(title, sizeof title, text.rule_title_format,
                               (unsigned long long)(i + 1));
                cui_card(ui, .id = card, .pad = MW_UI_SPACE_4,
                         .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                    cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
                            .align = CUI_ALIGN_CENTER) {
                        cui_heading(ui, title, 3);
                        cui_spacer(ui);
                        (void)snprintf(id, sizeof id, "%s###up-%u",
                                       text.rules_move_up, rid);
                        if (cui_button(ui, id, .variant = CUI_BUTTON_OUTLINE,
                                       .disabled = i == 0)) {
                            move_at = i;
                            move_delta = -1;
                        }
                        (void)snprintf(id, sizeof id, "%s###down-%u",
                                       text.rules_move_down, rid);
                        if (cui_button(ui, id, .variant = CUI_BUTTON_OUTLINE,
                                       .disabled = i + 1 == rules->set.count)) {
                            move_at = i;
                            move_delta = 1;
                        }
                        (void)snprintf(id, sizeof id, "%s###rule-%u",
                                       text.rules_remove, rid);
                        if (cui_button(ui, id, .variant = CUI_BUTTON_OUTLINE))
                            delete_at = i;
                    }
                    cui_label(ui, text.rule_match);
                    (void)snprintf(id, sizeof id, "r%u_match", rid);
                    if (cui_segmented(ui, id, match_items, 3, &match,
                                      .full_width = true)) {
                        r->match = (mw_rule_match)match;
                        rules->dirty = 1;
                    }
                    (void)snprintf(id, sizeof id, "r%u_pattern", rid);
                    if (cui_input(ui, id, r->pattern, sizeof r->pattern,
                                  .label = text.rule_pattern,
                                  .placeholder = text.rule_pattern_hint) &
                        CUI_CHANGED)
                        rules->dirty = 1;
                    cui_separator(ui);
                    cui_label(ui, text.rule_action);
                    (void)snprintf(id, sizeof id, "r%u_action", rid);
                    if (cui_segmented(ui, id, action_items, 4, &action,
                                      .full_width = true)) {
                        r->action = (mw_rule_action)action;
                        rules->dirty = 1;
                    }
                    if (r->action == MW_RULE_REQUIRE_PROFILE) {
                        (void)snprintf(id, sizeof id, "r%u_target", rid);
                        if (rules->profiles_ok) {
                            const char *profile_items[MW_PROFILE_MAX + 1];
                            int profile_count =
                                rule_profile_options(rules, r->target,
                                                     profile_items,
                                                     MW_PROFILE_MAX + 1);
                            if (profile_count > 0) {
                                int selected =
                                    rule_profile_index(profile_items,
                                                       profile_count,
                                                       r->target);

                                if (cui_select(ui, id, profile_items,
                                               profile_count, &selected,
                                               .label = text.rule_target,
                                               .placeholder =
                                                   text.rule_target_profile_placeholder,
                                               .width = CUI_FILL) &&
                                    selected >= 0 &&
                                    selected < profile_count) {
                                    (void)snprintf(
                                        r->target, sizeof r->target, "%s",
                                        profile_items[selected]);
                                    rules->dirty = 1;
                                }
                            } else {
                                const char *none_items[1] = { NULL };
                                int none = -1;

                                (void)cui_select(
                                    ui, id, none_items, 0, &none,
                                    .label = text.rule_target,
                                    .placeholder = text.profiles_empty,
                                    .disabled = true,
                                    .width = CUI_FILL);
                                cui_secondary(ui, text.rule_no_profiles);
                            }
                        } else if (cui_input(ui, id, r->target,
                                             sizeof r->target,
                                             .label = text.rule_target,
                                             .placeholder =
                                                 text.rule_target_profile_hint) &
                                   CUI_CHANGED) {
                            rules->dirty = 1;
                        }
                    } else if (r->action == MW_RULE_REQUIRE_IP) {
                        (void)snprintf(id, sizeof id, "r%u_target", rid);
                        if (cui_input(ui, id, r->target, sizeof r->target,
                                      .label = text.rule_target,
                                      .placeholder =
                                          text.rule_target_ip_hint) &
                            CUI_CHANGED)
                            rules->dirty = 1;
                    }
                    /* The profile's timezone mode is this site's timezone
                     * setting (M8.4); per-site application is the browser
                     * extension's job (M10.3). Shown read-only here. */
                    if (r->action == MW_RULE_REQUIRE_PROFILE &&
                        rules->profiles_ok) {
                        size_t pi;

                        for (pi = 0; pi < rules->profiles.set.count; pi++) {
                            const mw_profile *p =
                                &rules->profiles.set.items[pi];

                            if (strcmp(p->name, r->target) == 0) {
                                char line[192];
                                const char *what =
                                    p->tz_mode == MW_TZ_CUSTOM
                                        ? p->tz
                                        : p->tz_mode == MW_TZ_SYSTEM
                                              ? text.tz_system
                                              : text.tz_follow_ip;

                                (void)snprintf(line, sizeof line,
                                               text.rule_tz_format, what);
                                cui_secondary(ui, line);
                                break;
                            }
                        }
                    }
                }
            }

            cui_card(ui, .id = "rules-enforcement", .pad = MW_UI_SPACE_4,
                     .gap = MW_UI_SPACE_1, .width = CUI_FILL) {
                cui_label(ui, text.rules_enforced_title);
                cui_secondary(ui, text.rules_enforced_hint);
            }
        }
    }

    if (save_clicked) {
        mw_rule_set snapshot = rules->set;

        rules->notice = NULL;
        if (!ui_action_submit(ui, dashboard, socket_path, rules_save_worker,
                              &snapshot, sizeof snapshot, rules_save_done)) {
            rules->notice = text.rules_unavailable;
            rules->notice_tone = CUI_TONE_DANGER;
        }
    }

    /* Outside the CUI blocks: changing the list mid-frame shifts widget ids. */
    if (move_at != SIZE_MAX)
        rules_move(rules, move_at, move_delta);
    if (delete_at != SIZE_MAX)
        rules_remove(rules, delete_at);
}
