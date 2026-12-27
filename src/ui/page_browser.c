#include <mw/branding.h>
#ifndef _WIN32
#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "daemon_client.h"
#include "palette.h"
#include "ui.h"

/* The launcher is built next to this binary; the test can point at a stub. */
static const char *browser_run_binary(char *buf, size_t cap)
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

/* Reaps a finished hardened-browser launcher child. The running flag is
 * separate from the pid so demo screenshots can show the badge without a
 * real child. */
void browser_reap(browser_state *browser)
{
#ifdef _WIN32
    if (!browser || !browser->running || browser->pid <= 0)
        return;
    if (!ui_process_running((int)browser->pid)) {
        browser->running = 0;
        browser->pid = 0;
        browser->running_label[0] = '\0';
    }
#else
    int status;
    pid_t r;

    if (!browser || !browser->running || browser->pid <= 0)
        return;
    r = waitpid(browser->pid, &status, WNOHANG);
    if (r == browser->pid || (r < 0 && errno == ECHILD)) {
        browser->running = 0;
        browser->pid = 0;
        browser->running_label[0] = '\0';
    }
#endif
}

static int profile_exists(const browser_state *browser, const char *name)
{
    size_t i;

    if (!name[0])
        return 0;
    for (i = 0; i < browser->profiles.set.count; i++) {
        if (strcmp(browser->profiles.set.items[i].name, name) == 0)
            return 1;
    }
    return 0;
}

/* Starts the launcher in hardened-browser mode for the form's profile and
 * kind: exec of the argument array only, never a shell. The launcher owns
 * the per-profile browser directory, presets and environment. */
static void browser_launch(cui_ctx *ui, const char *socket_path,
                           dashboard_state *dashboard)
{
    browser_state *browser = &dashboard->browser;
    const char *kind = browser->launch_kind == 1 ? "chromium" : "firefox";
    char *argv[10];
    char run_buf[MW_UI_HELPER_PATH_MAX];
    const char *run_bin = browser_run_binary(run_buf, sizeof run_buf);
    int argc = 0;
#ifdef _WIN32
    int pid = 0;
#else
    pid_t pid;
#endif

    if (browser->running)
        return;
    browser->notice = NULL;
    if (!dashboard->connected) {
        browser->notice = text.apps_launch_unreachable;
        browser->notice_tone = CUI_TONE_DANGER;
        return;
    }
    if (!profile_exists(browser, browser->launch_profile)) {
        browser->notice = text.browser_launch_invalid;
        browser->notice_tone = CUI_TONE_DANGER;
        return;
    }
#ifndef _WIN32
    if (access(run_bin, X_OK) != 0) {
        browser->notice = text.apps_launch_failed;
        browser->notice_tone = CUI_TONE_DANGER;
        return;
    }
#endif
    argv[argc++] = (char *)run_bin;
    argv[argc++] = (char *)"--socket";
    argv[argc++] = (char *)socket_path;
    argv[argc++] = (char *)"--browser";
    argv[argc++] = (char *)kind;
    argv[argc++] = browser->launch_profile;
    if (browser->launch_url[0]) {
        argv[argc++] = (char *)"--";
        argv[argc++] = browser->launch_url;
    }
    argv[argc] = NULL;
#ifdef _WIN32
    if (!run_bin[0] || !ui_process_start((const char *const *)argv,
                                          &pid)) {
        browser->notice = text.apps_launch_failed;
        browser->notice_tone = CUI_TONE_DANGER;
        return;
    }
#else
    pid = fork();
    if (pid == 0) {
        execv(run_bin, argv);
        _exit(127);
    }
    if (pid < 0) {
        browser->notice = text.apps_launch_failed;
        browser->notice_tone = CUI_TONE_DANGER;
        return;
    }
#endif
    browser->pid = pid;
    browser->running = 1;
    (void)snprintf(browser->running_label, sizeof browser->running_label,
                   text.browser_running_format, kind,
                   browser->launch_profile);
    {
        char line[160];

        (void)snprintf(line, sizeof line, text.browser_launched_format,
                       kind, browser->launch_profile);
        cui_toast(ui, line, .tone = CUI_TONE_SUCCESS);
    }
}

/* First read of the browser status (loading skeleton, like other pages). */
static void browser_loading(cui_ctx *ui)
{
    cui_card(ui, .id = "browser-loading", .pad = MW_UI_SPACE_4,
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

/* D2: mode save runs off the frame loop. */
static int browser_mode_worker(const char *socket_path, void *arg)
{
    return write_browser_mode(socket_path, *(const int *)arg);
}

static void browser_mode_done(cui_ctx *ui, dashboard_state *dashboard,
                              int rc, void *arg, const char *socket_path)
{
    browser_state *browser = &dashboard->browser;

    if (rc == 1 && browser->form_mode != *(const int *)arg) {
        browser->notice = NULL;
        return;
    }
    if (rc == 1) {
        cui_toast(ui, text.browser_saved, .tone = CUI_TONE_SUCCESS);
        browser->dirty = 0;
        browser->notice = NULL;
        if (ui_action_async_enabled()) {
            browser->loaded = 0;
            dashboard->refresh_now = 1;
        } else {
            (void)read_browser_status(socket_path, browser);
        }
    } else {
        browser->notice = rc < 0
            ? daemon_client_error_into(browser->error_notice,
                                       sizeof browser->error_notice,
                                       text.browser_unavailable)
            : text.browser_unavailable;
        browser->notice_tone = CUI_TONE_DANGER;
    }
}

void draw_browser(cui_ctx *ui, const char *socket_path,
                  dashboard_state *dashboard)
{
    browser_state *browser = &dashboard->browser;
    const char *mode_items[] = { text.browser_mode_off, text.browser_mode_ext,
                                 text.browser_mode_hardened,
                                 text.browser_mode_both };
    const char *kind_items[] = { text.browser_firefox,
                                 text.browser_chromium };
    int launch_clicked = 0;
    int save_mode_clicked = 0;

    browser_reap(browser);

    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_3,
                .align = CUI_ALIGN_CENTER) {
            cui_heading(ui, text.browser, 2);
            if (browser->dirty)
                cui_badge(ui, text.unsaved, .tone = CUI_TONE_WARNING);
            cui_spacer(ui);
        }
        cui_secondary(ui, text.browser_description);
        if (browser->notice)
            cui_alert(ui, browser->notice, .tone = browser->notice_tone);

        if (!browser->checked) {
            browser_loading(ui);
        } else if (!browser->ok) {
            cui_alert(ui, text.browser_unavailable, .tone = CUI_TONE_DANGER);
        } else {
            cui_card(ui, .id = "browser-ext", .pad = MW_UI_SPACE_4,
                     .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                cui_heading(ui, text.browser_ext_title, 3);
                if (browser->last_seen == 0) {
                    cui_secondary(ui, text.browser_ext_none);
                } else {
                    char line[192];
                    long long now_ll = (long long)time(NULL);
                    unsigned long long ago =
                        now_ll > 0 &&
                        (unsigned long long)now_ll > browser->last_seen
                            ? (unsigned long long)now_ll -
                                  browser->last_seen
                            : 0;

                    (void)snprintf(line, sizeof line,
                                   text.browser_ext_format, ago,
                                   browser->contexts, browser->visits);
                    cui_label(ui, line);
                }
            }

            cui_card(ui, .id = "browser-mode", .pad = MW_UI_SPACE_4,
                     .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
                        .align = CUI_ALIGN_CENTER) {
                    cui_heading(ui, text.browser_mode_title, 3);
                    cui_spacer(ui);
                    if (cui_button(ui, text.browser_save,
                                   .variant = CUI_BUTTON_PRIMARY,
                                   .disabled = !browser->dirty))
                        save_mode_clicked = 1;
                }
                if (cui_segmented(ui, "b_mode", mode_items, 4,
                                  &browser->form_mode, .full_width = true))
                    browser->dirty = 1;
                cui_secondary(ui, text.browser_mode_hint);
                if (browser->form_mode == 0)
                    cui_alert(ui, text.browser_mode_off_warn,
                              .tone = CUI_TONE_DANGER);
            }

            cui_card(ui, .id = "browser-launch", .pad = MW_UI_SPACE_4,
                     .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
                        .align = CUI_ALIGN_CENTER, .wrap = true) {
                    cui_heading(ui, text.browser_launch_title, 3);
                    if (browser->running)
                        cui_badge(ui, browser->running_label,
                                  .tone = CUI_TONE_SUCCESS, .dot = true);
                    cui_spacer(ui);
                    if (cui_button(ui, text.browser_launch,
                                   .variant = CUI_BUTTON_PRIMARY,
                                   .disabled = browser->running))
                        launch_clicked = 1;
                }
                cui_box(ui, .dir = CUI_GRID, .columns = 2,
                        .min_column_width = 300, .gap = MW_UI_SPACE_3,
                        .width = CUI_FILL) {
                    (void)cui_input(ui, "b_profile", browser->launch_profile,
                                    sizeof browser->launch_profile,
                                    .label = text.browser_profile,
                                    .placeholder = "berlin");
                    (void)cui_input(ui, "b_url", browser->launch_url,
                                    sizeof browser->launch_url,
                                    .label = text.browser_url,
                                    .placeholder = "https://example.com");
                }
                cui_separator(ui);
                /* Full-width row, not a grid cell: inside a half-width
                 * cell the segmented highlight pill misaligns with its
                 * label in CUI (observed live). */
                cui_label(ui, text.browser_kind);
                (void)cui_segmented(ui, "b_kind", kind_items, 2,
                                    &browser->launch_kind,
                                    .full_width = true);
                if (browser->profiles.ok &&
                    browser->profiles.set.count > 0) {
                    char names[256] = "";
                    char line[320];
                    size_t i;

                    for (i = 0; i < browser->profiles.set.count; i++) {
                        if (i > 0)
                            (void)snprintf(names + strlen(names),
                                           sizeof names - strlen(names),
                                           ", ");
                        (void)snprintf(names + strlen(names),
                                       sizeof names - strlen(names), "%s",
                                       browser->profiles.set.items[i].name);
                    }
                    (void)snprintf(line, sizeof line,
                                   text.browser_profiles_hint, names);
                    cui_secondary(ui, line);
                } else {
                    cui_secondary(ui, text.browser_no_profiles);
                }
            }
        }
    }

    if (save_mode_clicked) {
        int mode = browser->form_mode;

        browser->notice = NULL;
        if (!ui_action_submit(ui, dashboard, socket_path, browser_mode_worker,
                              &mode, sizeof mode, browser_mode_done)) {
            browser->notice = text.browser_unavailable;
            browser->notice_tone = CUI_TONE_DANGER;
        }
    }

    /* Outside the CUI blocks: launching forks, which must not happen
     * mid-frame inside containers. */
    if (launch_clicked)
        browser_launch(ui, socket_path, dashboard);
}
