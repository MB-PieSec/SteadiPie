#include <mw/branding.h>
#ifndef _WIN32
#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#include <stdio.h>
#include <string.h>

#include "daemon_client.h"
#include "palette.h"
#include "ui.h"

/* The launcher is built next to this binary; the test can point at a stub. */
static const char *apps_run_binary(char *buf, size_t cap)
{
#ifdef MW_RUN_BINARY
    (void)buf;
    (void)cap;
    return MW_RUN_BINARY;
#elif defined(_WIN32)
    return ui_sibling_binary(MW_PRODUCT_SLUG "-win-run", buf, cap);
#else
    return ui_sibling_binary(MW_PRODUCT_SLUG "-run", buf, cap);
#endif
}

static void apps_add(apps_state *apps)
{
    mw_app *a;
    unsigned n = 1;
    int i;

    if (apps->set.count >= MW_APP_MAX)
        return;
    a = &apps->set.items[apps->set.count];
    memset(a, 0, sizeof *a);
    for (;;) {
        (void)snprintf(a->name, sizeof a->name, "app%u", n);
        for (i = 0; i < (int)apps->set.count; i++) {
            if (strcmp(apps->set.items[i].name, a->name) == 0)
                break;
        }
        if (i == (int)apps->set.count)
            break;
        n++;
    }
    apps->row_id[apps->set.count] = apps->next_id++;
    apps->pid[apps->set.count] = 0;
    apps->running[apps->set.count] = 0;
    apps->running_profile[apps->set.count][0] = '\0';
    apps->set.count++;
    apps->dirty = 1;
}

static void apps_remove(apps_state *apps, size_t index)
{
    size_t i;

    if (index >= apps->set.count || apps->running[index])
        return;
    for (i = index; i + 1 < apps->set.count; i++) {
        apps->set.items[i] = apps->set.items[i + 1];
        apps->row_id[i] = apps->row_id[i + 1];
        apps->pid[i] = apps->pid[i + 1];
        apps->running[i] = apps->running[i + 1];
        memcpy(apps->running_profile[i], apps->running_profile[i + 1],
               sizeof apps->running_profile[i]);
    }
    apps->set.count--;
    apps->pid[apps->set.count] = 0;
    apps->running[apps->set.count] = 0;
    apps->running_profile[apps->set.count][0] = '\0';
    apps->dirty = 1;
}

/* First read of the app list (DESIGN 7). */
static void apps_loading(cui_ctx *ui)
{
    cui_card(ui, .id = "apps-loading", .pad = MW_UI_SPACE_4,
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

/* Reaps finished launcher processes. The running flag is separate from the
 * pid so demo screenshots can show a running row without a real child. */
void apps_reap(apps_state *apps)
{
    size_t i;

    for (i = 0; i < MW_APP_MAX; i++) {
        if (!apps->running[i] || apps->pid[i] <= 0)
            continue;
#ifdef _WIN32
        if (!ui_process_running((int)apps->pid[i])) {
            apps->running[i] = 0;
            apps->pid[i] = 0;
            apps->running_profile[i][0] = '\0';
        }
#else
        {
            int status;
            pid_t r = waitpid(apps->pid[i], &status, WNOHANG);

            if (r == apps->pid[i] || (r < 0 && errno == ECHILD)) {
                apps->running[i] = 0;
                apps->pid[i] = 0;
                apps->running_profile[i][0] = '\0';
            }
        }
#endif
    }
}

/* Starts the launcher for one row: exec of the argument array only, never a
 * shell. The daemon gives the launcher the profile's environment and group. */
static void apps_launch(cui_ctx *ui, const char *socket_path,
                        dashboard_state *dashboard, size_t index)
{
    apps_state *apps = &dashboard->apps;
    mw_app *a;
    char argbuf[MW_APP_ARGS_MAX];
    char *argv[MW_APP_MAX_ARGS + 10];
    char line[128];
    char run_buf[MW_UI_HELPER_PATH_MAX];
    const char *run_bin = apps_run_binary(run_buf, sizeof run_buf);
    int argc = 0;
    size_t ntok;
#ifdef _WIN32
    int pid = 0;
#else
    pid_t pid;
#endif

    if (index >= apps->set.count || apps->running[index])
        return;
    apps->notice = NULL;
    a = &apps->set.items[index];
    if (!dashboard->connected) {
        apps->notice = text.apps_launch_unreachable;
        apps->notice_tone = CUI_TONE_DANGER;
        return;
    }
    if (!a->command[0] || !a->profile[0]) {
        apps->notice = text.apps_launch_invalid;
        apps->notice_tone = CUI_TONE_DANGER;
        return;
    }
#ifdef _WIN32
    if (a->netns) {
        apps->notice = text.apps_netns_unsupported;
        apps->notice_tone = CUI_TONE_DANGER;
        return;
    }
#endif
    (void)snprintf(argbuf, sizeof argbuf, "%s", a->args);
    argv[argc++] = (char *)run_bin;
    argv[argc++] = (char *)"--socket";
    argv[argc++] = (char *)socket_path;
    if (a->netns)
        argv[argc++] = (char *)"--netns";
    argv[argc++] = a->profile;
    argv[argc++] = (char *)"--";
    argv[argc++] = a->command;
    ntok = mw_app_split_args(argbuf, &argv[argc], MW_APP_MAX_ARGS);
    if (ntok == (size_t)-1) {
        apps->notice = text.apps_launch_invalid;
        apps->notice_tone = CUI_TONE_DANGER;
        return;
    }
    argc += (int)ntok;
    argv[argc] = NULL;
#ifdef _WIN32
    if (!run_bin[0] || !ui_process_start((const char *const *)argv,
                                          &pid)) {
        apps->notice = text.apps_launch_failed;
        apps->notice_tone = CUI_TONE_DANGER;
        return;
    }
#else
    if (access(run_bin, X_OK) != 0) {
        apps->notice = text.apps_launch_failed;
        apps->notice_tone = CUI_TONE_DANGER;
        return;
    }
    pid = fork();
    if (pid == 0) {
        execv(run_bin, argv);
        _exit(127);
    }
    if (pid < 0) {
        apps->notice = text.apps_launch_failed;
        apps->notice_tone = CUI_TONE_DANGER;
        return;
    }
#endif
    apps->pid[index] = pid;
    apps->running[index] = 1;
    {
        char name_copy[MW_APP_NAME_MAX];
        char profile_copy[MW_APP_PROFILE_MAX];

        memcpy(name_copy, a->name, sizeof name_copy);
        memcpy(profile_copy, a->profile, sizeof profile_copy);
        (void)snprintf(apps->running_profile[index],
                       sizeof apps->running_profile[index], "%s",
                       profile_copy);
        (void)snprintf(line, sizeof line, text.apps_launched_format,
                       name_copy, profile_copy);
    }
    cui_toast(ui, line, .tone = CUI_TONE_SUCCESS);
}

/* D2: save runs off the frame loop. */
static int apps_same(const mw_app_set *a, const mw_app_set *b)
{
    size_t i;

    if (a->count != b->count)
        return 0;
    for (i = 0; i < a->count; i++) {
        const mw_app *x = &a->items[i];
        const mw_app *y = &b->items[i];

        if (x->netns != y->netns || strcmp(x->name, y->name) != 0 ||
            strcmp(x->command, y->command) != 0 ||
            strcmp(x->args, y->args) != 0 ||
            strcmp(x->profile, y->profile) != 0)
            return 0;
    }
    return 1;
}

static int apps_save_worker(const char *socket_path, void *arg)
{
    return write_apps(socket_path, (const mw_app_set *)arg);
}

static void apps_save_done(cui_ctx *ui, dashboard_state *dashboard, int rc,
                           void *arg, const char *socket_path)
{
    apps_state *apps = &dashboard->apps;

    if (rc == 1 && !apps_same(&apps->set, (const mw_app_set *)arg)) {
        apps->notice = NULL;
        return;
    }
    if (rc == 1) {
        cui_toast(ui, text.apps_saved, .tone = CUI_TONE_SUCCESS);
        apps->dirty = 0;
        apps->notice = NULL;
        if (ui_action_async_enabled()) {
            apps->loaded = 0;
            dashboard->refresh_now = 1;
        } else {
            (void)read_apps(socket_path, apps);
        }
    } else {
        apps->notice = rc < 0
            ? daemon_client_error_into(apps->error_notice,
                                       sizeof apps->error_notice,
                                       text.apps_invalid)
            : text.apps_unavailable;
        apps->notice_tone = CUI_TONE_DANGER;
    }
}

void draw_apps(cui_ctx *ui, const char *socket_path,
               dashboard_state *dashboard)
{
    apps_state *apps = &dashboard->apps;
    size_t delete_at = SIZE_MAX;
    size_t launch_at = SIZE_MAX;
    int save_clicked = 0;
    size_t i;
#ifdef _WIN32
    const char *cmd_placeholder = "C:/Program Files/App/app.exe";
#else
    const char *cmd_placeholder = "/usr/bin/firefox";
#endif

    apps_reap(apps);

    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_3,
                .align = CUI_ALIGN_CENTER, .wrap = true) {
            cui_heading(ui, text.apps, 2);
            if (apps->dirty)
                cui_badge(ui, text.unsaved, .tone = CUI_TONE_WARNING);
            cui_spacer(ui);
            if (apps->checked && apps->ok) {
                /* The empty state carries its own Add button; hide this one
                 * so there are never two buttons with the same label. */
                if (apps->set.count > 0) {
                    if (cui_button(ui, text.apps_add,
                                   .variant = CUI_BUTTON_SECONDARY,
                                   .disabled = apps->set.count >= MW_APP_MAX))
                        apps_add(apps);
                }
                /* Keep Apply reachable above a long app list, including
                 * after deleting the last app (dirty with zero rows). */
                if (apps->set.count > 0 || apps->dirty) {
                    if (cui_button(ui, text.apps_save,
                                   .variant = CUI_BUTTON_PRIMARY,
                                   .disabled = !apps->dirty))
                        save_clicked = 1;
                }
            }
        }
        cui_secondary(ui, text.apps_description);

        if (!apps->checked) {
            apps_loading(ui);
        } else if (!apps->ok) {
            cui_alert(ui, text.apps_unavailable, .tone = CUI_TONE_DANGER);
        } else {
            if (apps->notice)
                cui_alert(ui, apps->notice, .tone = apps->notice_tone);

            if (apps->set.count == 0) {
                cui_card(ui, .id = "apps-empty", .pad = MW_UI_SPACE_4,
                         .width = CUI_FILL) {
                    if (cui_empty_state(ui, text.apps_empty,
                                        .icon = CUI_ICON_GRID_3X3,
                                        .action = text.apps_add))
                        apps_add(apps);
                }
            }

            for (i = 0; i < apps->set.count; i++) {
                mw_app *a = &apps->set.items[i];
                unsigned rid = apps->row_id[i];
                char card[24];
                char id[64];
                char badge[64];
                bool netns = a->netns != 0;

                (void)snprintf(card, sizeof card, "app-%u", rid);
                cui_card(ui, .id = card, .pad = MW_UI_SPACE_4,
                         .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                    cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
                            .align = CUI_ALIGN_CENTER) {
                        cui_heading(ui, a->name[0] ? a->name
                                                   : text.apps_unnamed,
                                    3);
                        if (apps->running[i]) {
                            (void)snprintf(badge, sizeof badge,
                                           text.apps_running_format,
                                           apps->running_profile[i]);
                            cui_badge(ui, badge, .tone = CUI_TONE_SUCCESS,
                                      .dot = true);
                        }
                        cui_spacer(ui);
                        (void)snprintf(id, sizeof id, "%s###launch-%u",
                                       text.apps_launch, rid);
                        if (cui_button(ui, id,
                                       .variant = CUI_BUTTON_SECONDARY,
                                       .disabled = apps->running[i]))
                            launch_at = i;
                        (void)snprintf(id, sizeof id, "%s###app-%u",
                                       text.apps_remove, rid);
                        if (cui_button(ui, id,
                                       .variant = CUI_BUTTON_OUTLINE,
                                       .disabled = apps->running[i]))
                            delete_at = i;
                    }
                    cui_box(ui, .dir = CUI_GRID, .columns = 2,
                            .min_column_width = 300, .gap = MW_UI_SPACE_3,
                            .width = CUI_FILL) {
                        (void)snprintf(id, sizeof id, "a%u_name", rid);
                        if (cui_input(ui, id, a->name, sizeof a->name,
                                      .label = text.apps_name) &
                            CUI_CHANGED)
                            apps->dirty = 1;
                        (void)snprintf(id, sizeof id, "a%u_profile", rid);
                        if (cui_input(ui, id, a->profile,
                                      sizeof a->profile,
                                      .label = text.apps_profile) &
                            CUI_CHANGED)
                            apps->dirty = 1;
                        (void)snprintf(id, sizeof id, "a%u_cmd", rid);
                        if (cui_input(ui, id, a->command,
                                      sizeof a->command,
                                      .label = text.apps_command,
                                      .placeholder = cmd_placeholder) &
                            CUI_CHANGED)
                            apps->dirty = 1;
                        (void)snprintf(id, sizeof id, "a%u_args", rid);
                        if (cui_input(ui, id, a->args, sizeof a->args,
                                      .label = text.apps_args,
                                      .placeholder = "--new-instance") &
                            CUI_CHANGED)
                            apps->dirty = 1;
                    }
                    cui_separator(ui);
                    (void)snprintf(id, sizeof id, "%s###apps-netns-%u",
                                   text.apps_netns, rid);
#ifdef _WIN32
                    if (cui_switch(ui, id, &netns,
                                   .description = text.apps_netns_hint,
                                   .disabled = !netns)) {
                        a->netns = netns ? 1 : 0;
                        apps->dirty = 1;
                    }
#else
                    if (cui_switch(ui, id, &netns,
                                   .description = text.apps_netns_hint)) {
                        a->netns = netns ? 1 : 0;
                        apps->dirty = 1;
                    }
#endif
                }
            }
        }
    }

    if (save_clicked) {
        mw_app_set snapshot = apps->set;

        apps->notice = NULL;
        if (!ui_action_submit(ui, dashboard, socket_path, apps_save_worker,
                              &snapshot, sizeof snapshot, apps_save_done)) {
            apps->notice = text.apps_unavailable;
            apps->notice_tone = CUI_TONE_DANGER;
        }
    }

    /* Outside the CUI blocks: launch and removal mutate the list mid-frame. */
    if (launch_at != SIZE_MAX)
        apps_launch(ui, socket_path, dashboard, launch_at);
    if (delete_at != SIZE_MAX)
        apps_remove(apps, delete_at);
}
