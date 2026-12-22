#include <stdio.h>
#include <string.h>

#include "daemon_client.h"
#include "palette.h"
#include "ui.h"

static void profiles_add(profiles_state *profiles)
{
    mw_profile *p;
    unsigned n = 1;
    int i;

    if (profiles->set.count >= MW_PROFILE_MAX)
        return;
    p = &profiles->set.items[profiles->set.count];
    memset(p, 0, sizeof *p);
    /* A fresh row gets a unique name so it stays valid without editing. */
    for (;;) {
        (void)snprintf(p->name, sizeof p->name, "profile%u", n);
        for (i = 0; i < (int)profiles->set.count; i++) {
            if (strcmp(profiles->set.items[i].name, p->name) == 0)
                break;
        }
        if (i == (int)profiles->set.count)
            break;
        n++;
    }
    p->tz_mode = MW_TZ_FOLLOW_IP;
    profiles->row_id[profiles->set.count] = profiles->next_id++;
    profiles->set.count++;
    profiles->dirty = 1;
}

static void profiles_remove(profiles_state *profiles, size_t index)
{
    size_t i;

    if (index >= profiles->set.count)
        return;
    for (i = index; i + 1 < profiles->set.count; i++) {
        profiles->set.items[i] = profiles->set.items[i + 1];
        profiles->row_id[i] = profiles->row_id[i + 1];
    }
    profiles->set.count--;
    profiles->dirty = 1;
}

/* First read of the profile list (DESIGN 7). */
static void profiles_loading(cui_ctx *ui)
{
    cui_card(ui, .id = "profiles-loading", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
        cui_skeleton_group(ui, .dither = true) {
            cui_skeleton(ui, CUI_PCT(30), 20);
            cui_skeleton(ui, CUI_FILL, 12);
            cui_skeleton(ui, CUI_FILL, 36);
            cui_skeleton(ui, CUI_FILL, 36);
        }
        cui_secondary(ui, text.loading);
    }
}

/* D2: save runs off the frame loop. */
static int profiles_same(const mw_profile_set *a, const mw_profile_set *b)
{
    size_t i;

    if (a->count != b->count)
        return 0;
    for (i = 0; i < a->count; i++) {
        const mw_profile *x = &a->items[i];
        const mw_profile *y = &b->items[i];

        if (x->tz_mode != y->tz_mode ||
            strcmp(x->name, y->name) != 0 ||
            strcmp(x->expect_ip, y->expect_ip) != 0 ||
            strcmp(x->country, y->country) != 0 ||
            strcmp(x->tz, y->tz) != 0 ||
            strcmp(x->locale, y->locale) != 0)
            return 0;
    }
    return 1;
}

static int profiles_save_worker(const char *socket_path, void *arg)
{
    return write_profiles(socket_path, (const mw_profile_set *)arg);
}

static void profiles_save_done(cui_ctx *ui, dashboard_state *dashboard,
                               int rc, void *arg, const char *socket_path)
{
    profiles_state *profiles = &dashboard->profiles;

    if (rc == 1 &&
        !profiles_same(&profiles->set, (const mw_profile_set *)arg)) {
        profiles->notice = NULL;
        return;
    }
    if (rc == 1) {
        cui_toast(ui, text.profiles_saved, .tone = CUI_TONE_SUCCESS);
        profiles->dirty = 0;
        profiles->notice = NULL;
        if (ui_action_async_enabled()) {
            profiles->loaded = 0;
            dashboard->refresh_now = 1;
        } else {
            (void)read_profiles(socket_path, profiles);
        }
    } else {
        profiles->notice = rc < 0
            ? daemon_client_error_into(profiles->error_notice,
                                       sizeof profiles->error_notice,
                                       text.profiles_invalid)
            : text.profiles_unavailable;
        profiles->notice_tone = CUI_TONE_DANGER;
    }
}

void draw_profiles(cui_ctx *ui, const char *socket_path,
                   dashboard_state *dashboard)
{
    profiles_state *profiles = &dashboard->profiles;
    const char *tz_items[] = { text.tz_follow_ip, text.tz_system,
                               text.tz_custom };
    size_t delete_at = SIZE_MAX; /* SIZE_MAX means "none" */
    size_t i;

    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_3,
                .align = CUI_ALIGN_CENTER) {
            cui_heading(ui, text.profiles, 2);
            if (profiles->dirty)
                cui_badge(ui, text.unsaved, .tone = CUI_TONE_WARNING);
            cui_spacer(ui);
            if (profiles->ok && profiles->set.count > 0) {
                bool can_add = profiles->set.count < MW_PROFILE_MAX;

                if (cui_button(ui, text.profiles_add,
                               .variant = CUI_BUTTON_SECONDARY,
                               .disabled = !can_add))
                    profiles_add(profiles);
            }
        }
        cui_secondary(ui, text.profiles_description);

        if (!profiles->checked) {
            profiles_loading(ui);
        } else if (!profiles->ok) {
            cui_alert(ui, text.profiles_unavailable,
                      .tone = CUI_TONE_DANGER);
        } else {
            if (profiles->set.count == 0 &&
                cui_empty_state(ui, text.profiles_empty,
                                .icon = CUI_ICON_USERS,
                                .action = text.profiles_add))
                profiles_add(profiles);

            for (i = 0; i < profiles->set.count; i++) {
                mw_profile *p = &profiles->set.items[i];
                unsigned rid = profiles->row_id[i];
                char card[24];
                char id[48];
                int mode = (int)p->tz_mode;

                (void)snprintf(card, sizeof card, "profile-%u", rid);
                cui_card(ui, .id = card, .pad = MW_UI_SPACE_4,
                         .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                    cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_3,
                            .align = CUI_ALIGN_CENTER) {
                        cui_heading(ui, p->name[0] ? p->name
                                                   : text.profiles_unnamed,
                                    3);
                        cui_spacer(ui);
                        (void)snprintf(id, sizeof id, "%s###profile-%u",
                                       text.profiles_remove, rid);
                        if (cui_button(ui, id,
                                       .variant = CUI_BUTTON_OUTLINE))
                            delete_at = i;
                    }
                    /* Two fields per row, but never squeezed: below the
                     * desktop window minimum the grid simply drops to one
                     * column (the min column width here is only a guard; the
                     * real stacking breakpoint is the window minimum). */
                    cui_box(ui, .dir = CUI_GRID, .columns = 2,
                            .min_column_width = 300, .gap = MW_UI_SPACE_3,
                            .width = CUI_FILL) {
                        (void)snprintf(id, sizeof id, "p%u_name", rid);
                        if (cui_input(ui, id, p->name, sizeof p->name,
                                      .label = text.profile_name) &
                            CUI_CHANGED)
                            profiles->dirty = 1;
                        (void)snprintf(id, sizeof id, "p%u_ip", rid);
                        if (cui_input(ui, id, p->expect_ip,
                                      sizeof p->expect_ip,
                                      .label = text.profile_expect_ip,
                                      .placeholder = "203.0.113.7") &
                            CUI_CHANGED)
                            profiles->dirty = 1;
                        (void)snprintf(id, sizeof id, "p%u_cc", rid);
                        if (cui_input(ui, id, p->country,
                                      sizeof p->country,
                                      .label = text.profile_country,
                                      .placeholder = "DE") & CUI_CHANGED)
                            profiles->dirty = 1;
                        (void)snprintf(id, sizeof id, "p%u_locale", rid);
                        if (cui_input(ui, id, p->locale, sizeof p->locale,
                                      .label = text.profile_locale,
                                      .placeholder = "en_US.UTF-8") &
                            CUI_CHANGED)
                            profiles->dirty = 1;
                    }
                    cui_label(ui, text.profile_tz_mode);
                    (void)snprintf(id, sizeof id, "p%u_mode", rid);
                    if (cui_segmented(ui, id, tz_items, 3, &mode,
                                      .full_width = true)) {
                        p->tz_mode = (mw_tz_mode)mode;
                        profiles->dirty = 1;
                    }
                    cui_secondary(ui, text.profile_tz_hint);
                    if (p->tz_mode == MW_TZ_CUSTOM) {
                        (void)snprintf(id, sizeof id, "p%u_tz", rid);
                        if (cui_input(ui, id, p->tz, sizeof p->tz,
                                      .label = text.profile_tz,
                                      .placeholder = "Europe/Berlin") &
                            CUI_CHANGED)
                            profiles->dirty = 1;
                    }
                }
            }

            if (profiles->notice)
                cui_alert(ui, profiles->notice,
                          .tone = profiles->notice_tone);
            /* No Apply on an empty page, but keep it after deleting the last
             * profile: that change still needs saving. */
            if (profiles->set.count > 0 || profiles->dirty) {
                cui_row(ui, .justify = CUI_JUSTIFY_END) {
                    if (cui_button(ui, text.profiles_save,
                                   .variant = CUI_BUTTON_PRIMARY,
                                   .disabled = !profiles->dirty)) {
                        mw_profile_set snapshot = profiles->set;

                        if (!ui_action_submit(ui, dashboard, socket_path,
                                              profiles_save_worker,
                                              &snapshot, sizeof snapshot,
                                              profiles_save_done)) {
                            profiles->notice = text.profiles_unavailable;
                            profiles->notice_tone = CUI_TONE_DANGER;
                        }
                    }
                }
            }
        }
    }

    /* Outside the CUI blocks: removing mid-frame shifts the widget ids. */
    if (delete_at != SIZE_MAX)
        profiles_remove(profiles, delete_at);
}
