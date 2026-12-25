#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "daemon_client.h"
#include "palette.h"
#include "ui.h"

/* System locale names for the profile Locale dropdown (RD polish, owner
 * request). Read once from `locale -a`; normalized to canonical .UTF-8 and
 * limited to names the profile format can store. Fallback keeps the control
 * usable in minimal containers and on Windows. */
#define MW_LOCALE_CHOICES_MAX 1024
typedef struct locale_choices {
    int loaded;
    int count;
    char names[MW_LOCALE_CHOICES_MAX][MW_PROFILE_LOCALE_MAX];
} locale_choices;

static locale_choices g_locale_choices;

static int locale_name_normalize(const char *in, char *out, size_t cap)
{
    size_t o = 0;

    if (!in || !out || cap == 0)
        return 0;
    while (*in) {
        unsigned char c = (unsigned char)*in;

        if (strncmp(in, ".utf8", 5) == 0 &&
            (in[5] == '\0' || in[5] == '@')) {
            if (o + 6 >= cap)
                return 0;
            memcpy(out + o, ".UTF-8", 6);
            o += 6;
            in += 5;
            continue;
        }
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.' ||
              c == '@' || c == '-'))
            return 0;
        if (o + 1 >= cap)
            return 0;
        out[o++] = (char)c;
        in++;
    }
    out[o] = '\0';
    return o > 0 && o < MW_PROFILE_LOCALE_MAX;
}

static void locale_choices_add(const char *name)
{
    char norm[MW_PROFILE_LOCALE_MAX];
    int i;

    if (g_locale_choices.count >= MW_LOCALE_CHOICES_MAX ||
        !locale_name_normalize(name, norm, sizeof norm))
        return;
    for (i = 0; i < g_locale_choices.count; i++)
        if (strcmp(g_locale_choices.names[i], norm) == 0)
            return;
    memcpy(g_locale_choices.names[g_locale_choices.count], norm,
           strlen(norm) + 1);
    g_locale_choices.count++;
}

static int locale_name_cmp(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

static void locale_choices_load(void)
{
    int i;

    if (g_locale_choices.loaded)
        return;
    g_locale_choices.loaded = 1;
    g_locale_choices.count = 0;
#ifndef _WIN32
    {
        int fds[2];

        if (pipe(fds) == 0) {
            pid_t pid;

            fflush(NULL);
            pid = fork();
            if (pid == 0) {
                int devnull;

                /* fds[1] can be stdout itself when the parent closed stdout;
                 * closing it after dup2 would lose all `locale -a` output. */
                (void)close(fds[0]);
                if (dup2(fds[1], STDOUT_FILENO) < 0)
                    _exit(127);
                if (fds[1] != STDOUT_FILENO)
                    (void)close(fds[1]);
                devnull = open("/dev/null", O_WRONLY);
                if (devnull >= 0) {
                    if (devnull != STDERR_FILENO) {
                        (void)dup2(devnull, STDERR_FILENO);
                        (void)close(devnull);
                    }
                }
                execl("/usr/bin/locale", "locale", "-a", (char *)NULL);
                execl("/bin/locale", "locale", "-a", (char *)NULL);
                _exit(127);
            }
            if (pid > 0) {
                char buf[4096];
                size_t used = 0;
                int status;

                (void)close(fds[1]);
                for (;;) {
                    ssize_t n;

                    if (used >= sizeof buf - 1)
                        break;
                    n = read(fds[0], buf + used, sizeof buf - 1 - used);
                    if (n < 0) {
                        if (errno == EINTR)
                            continue;
                        break;
                    }
                    if (n == 0)
                        break;
                    used += (size_t)n;
                    {
                        char *start = buf;
                        char *nl;

                        while ((nl = memchr(start, '\n',
                                            buf + used - start)) != NULL) {
                            *nl = '\0';
                            if (nl > start && nl[-1] == '\r')
                                nl[-1] = '\0';
                            if (*start)
                                locale_choices_add(start);
                            start = nl + 1;
                        }
                        if (start > buf) {
                            used = (size_t)(buf + used - start);
                            memmove(buf, start, used);
                        }
                    }
                }
                (void)close(fds[0]);
                if (used > 0 && used < sizeof buf) {
                    buf[used] = '\0';
                    if (used > 1 && buf[used - 1] == '\r')
                        buf[used - 1] = '\0';
                    if (buf[0])
                        locale_choices_add(buf);
                }
                while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
                    ;
            } else {
                (void)close(fds[0]);
                (void)close(fds[1]);
            }
        }
    }
#endif
    if (g_locale_choices.count == 0) {
        static const char *const fallback[] = {
            "C", "C.UTF-8", "POSIX", "de_DE.UTF-8", "en_GB.UTF-8",
            "en_US.UTF-8", "es_ES.UTF-8", "fr_FR.UTF-8", "it_IT.UTF-8",
            "ja_JP.UTF-8", "pt_BR.UTF-8", "ru_RU.UTF-8", "zh_CN.UTF-8"
        };

        for (i = 0; i < (int)(sizeof fallback / sizeof fallback[0]); i++)
            locale_choices_add(fallback[i]);
    }
    qsort(g_locale_choices.names, (size_t)g_locale_choices.count,
          sizeof g_locale_choices.names[0], locale_name_cmp);
}

typedef struct locale_menu {
    const char *items[MW_LOCALE_CHOICES_MAX + 2];
    int count;
    int selected;
} locale_menu;

static void locale_menu_build(locale_menu *menu, const char *current)
{
    int j;

    menu->count = 1;
    menu->selected = 0;
    menu->items[0] = text.profile_locale_none;
    for (j = 0; j < g_locale_choices.count &&
                menu->count < MW_LOCALE_CHOICES_MAX + 1; j++)
        menu->items[menu->count++] = g_locale_choices.names[j];
    if (current && current[0]) {
        for (j = 1; j < menu->count; j++) {
            if (strcmp(menu->items[j], current) == 0) {
                menu->selected = j;
                return;
            }
        }
        if (menu->count < MW_LOCALE_CHOICES_MAX + 2) {
            menu->items[menu->count] = current;
            menu->selected = menu->count++;
        }
    }
}

static void locale_menu_apply(const locale_menu *menu, int selected,
                              char *out, size_t cap)
{
    if (!out || cap == 0)
        return;
    if (selected > 0 && selected < menu->count) {
        if (menu->items[selected] != out)
            (void)snprintf(out, cap, "%s", menu->items[selected]);
    } else {
        out[0] = '\0';
    }
}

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
    int save_clicked = 0;
    size_t i;

    locale_choices_load();
    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_3,
                .align = CUI_ALIGN_CENTER, .wrap = true) {
            cui_heading(ui, text.profiles, 2);
            if (profiles->dirty)
                cui_badge(ui, text.unsaved, .tone = CUI_TONE_WARNING);
            cui_spacer(ui);
            if (profiles->checked && profiles->ok) {
                if (profiles->set.count > 0) {
                    bool can_add = profiles->set.count < MW_PROFILE_MAX;

                    if (cui_button(ui, text.profiles_add,
                                   .variant = CUI_BUTTON_SECONDARY,
                                   .disabled = !can_add))
                        profiles_add(profiles);
                }
                /* Keep Apply reachable above a long profile list, including
                 * after deleting the last profile (dirty with zero rows). */
                if (profiles->set.count > 0 || profiles->dirty) {
                    if (cui_button(ui, text.profiles_save,
                                   .variant = CUI_BUTTON_PRIMARY,
                                   .disabled = !profiles->dirty))
                        save_clicked = 1;
                }
            }
        }
        cui_secondary(ui, text.profiles_description);

        if (!profiles->checked) {
            profiles_loading(ui);
        } else if (!profiles->ok) {
            cui_alert(ui, text.profiles_unavailable,
                      .tone = CUI_TONE_DANGER);
        } else {
            if (profiles->notice)
                cui_alert(ui, profiles->notice,
                          .tone = profiles->notice_tone);

            if (profiles->set.count == 0) {
                cui_card(ui, .id = "profiles-empty",
                         .pad = MW_UI_SPACE_4, .width = CUI_FILL) {
                    if (cui_empty_state(ui, text.profiles_empty,
                                        .icon = CUI_ICON_USERS,
                                        .action = text.profiles_add))
                        profiles_add(profiles);
                }
            }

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
                        {
                            locale_menu menu;

                            locale_menu_build(&menu, p->locale);
                            if (cui_select(ui, id, menu.items, menu.count,
                                           &menu.selected,
                                           .label = text.profile_locale,
                                           .searchable = true,
                                           .width = CUI_FILL)) {
                                locale_menu_apply(&menu, menu.selected,
                                                  p->locale,
                                                  sizeof p->locale);
                                profiles->dirty = 1;
                            }
                        }
                    }
                    cui_separator(ui);
                    cui_label(ui, text.profile_tz_mode);
                    (void)snprintf(id, sizeof id, "p%u_mode", rid);
                    if (cui_segmented(ui, id, tz_items, 3, &mode,
                                      .full_width = true)) {
                        p->tz_mode = (mw_tz_mode)mode;
                        profiles->dirty = 1;
                    }
                    cui_muted(ui, text.profile_tz_hint);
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
        }
    }

    if (save_clicked) {
        mw_profile_set snapshot = profiles->set;

        profiles->notice = NULL;
        if (!ui_action_submit(ui, dashboard, socket_path, profiles_save_worker,
                              &snapshot, sizeof snapshot,
                              profiles_save_done)) {
            profiles->notice = text.profiles_unavailable;
            profiles->notice_tone = CUI_TONE_DANGER;
        }
    }

    /* Outside the CUI blocks: removing mid-frame shifts the widget ids. */
    if (delete_at != SIZE_MAX)
        profiles_remove(profiles, delete_at);
}
