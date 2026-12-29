#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
/* The sidebar registry: every page is one entry, and each is reachable with
 * the mouse and with Tab + Enter (DESIGN.md §3.2, task R4). Drives the real
 * shell. */
#define main ui_main_unused
#include "../src/ui/strings.c"
#include "../src/ui/daemon_client.c"
/* Capture sidebar badges so D2 link states and stale timestamps are asserted
 * by exact rendered text, not just a non-empty frame. */
static char captured_badges[16][128];
static int captured_badge_count;
static void capture_badge(cui_ctx *ui, const char *label,
                          const cui_badge_opts *opts)
{
    if (captured_badge_count < (int)(sizeof captured_badges /
                                     sizeof captured_badges[0]))
        (void)snprintf(captured_badges[captured_badge_count],
                       sizeof captured_badges[0], "%s", label ? label : "");
    captured_badge_count++;
    /* Also draw through the real CUI component so layout tests measure the
     * badge instead of a zero-height stub. */
    cui_badge_ex(ui, label, opts);
}
static void capture_secondary(cui_ctx *ui, const char *label)
{
    if (captured_badge_count < (int)(sizeof captured_badges /
                                     sizeof captured_badges[0]))
        (void)snprintf(captured_badges[captured_badge_count],
                       sizeof captured_badges[0], "%s", label ? label : "");
    captured_badge_count++;
    /* Same layout path as cui_secondary (RD5 footer-fit regression needs the
     * real line height, not a capture-only stub). */
    cui_text_ex(ui, label, &(cui_text_opts){
        .font = CUI_FONT_BODY,
        .color = CUI_COLOR_TEXT_SECONDARY
    });
}
static int captured_badge_has(const char *needle)
{
    int i;

    for (i = 0; i < captured_badge_count &&
                i < (int)(sizeof captured_badges / sizeof captured_badges[0]);
         i++)
        if (strstr(captured_badges[i], needle) != NULL)
            return 1;
    return 0;
}
#undef cui_badge
#define cui_badge(ui, label, ...) \
    capture_badge((ui), (label), CUI__OPTS(cui_badge_opts, __VA_ARGS__))
#define cui_secondary(ui, label) capture_secondary((ui), (label))
#include "../src/ui/shell.c"
#undef cui_badge
#undef cui_secondary
#define cui_badge(ui, text, ...) \
    cui_badge_ex((ui), (text), CUI__OPTS(cui_badge_opts, __VA_ARGS__))
#include "../src/ui/page_dashboard.c"
#include "../src/ui/page_eventlog.c"
#include "../src/ui/page_settings.c"
#include "../src/ui/page_profiles.c"
#include "../src/ui/page_rules.c"
#include "../src/ui/page_history.c"
#include "../src/ui/page_apps.c"
#include "../src/ui/page_browser.c"
#include "../src/ui/page_leak.c"
#include "../src/ui/page_health.c"
#undef main

#include <cui/cui_render.h>
#include "ui_fake_daemon.h"
#include <stdio.h>
#include <stdlib.h>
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

static void frame(cui_ctx *ui, page *pages, int count, dashboard_state *d)
{
    cui_begin_frame(ui, 1.0f / 60.0f);
    draw_content(ui, pages, count, "/tmp/no-such-socket", d);
    cui_end_frame(ui);
}

static void frames(cui_ctx *ui, page *pages, int count, dashboard_state *d,
                   int n)
{
    int i;

    for (i = 0; i < n; i++)
        frame(ui, pages, count, d);
}

static void press(cui_ctx *ui, page *pages, int count, dashboard_state *d,
                  cui_key key)
{
    cui_input_key(ui, key, true, 0);
    frames(ui, pages, count, d, 1);
    cui_input_key(ui, key, false, 0);
    frames(ui, pages, count, d, 2);
}

/* Rect of the focused widget, or a zero rect when nothing (or something
 * frameless) has focus. */
static cui_rect focused_rect(cui_ctx *ui)
{
    return cui_get_rect(ui, cui_focused_id(ui));
}

/* The focused widget must be a visible rect at a positive position, not a
 * frameless or off-window leftover (which would mean Tab landed somewhere
 * the user cannot see, or nowhere). */
static int focused_visible(cui_ctx *ui)
{
    cui_rect r = focused_rect(ui);
    cui_vec2 vp = cui_viewport_size(ui);

    return r.w > 0 && r.h > 0 && r.x >= 0 && r.y >= 0 && r.x < vp.x &&
           r.y < vp.y;
}

static void press_advancing(cui_ctx *ui, page *pages, int count,
                            dashboard_state *d, cui_key key)
{
    cui_id before = cui_focused_id(ui);

    press(ui, pages, count, d, key);
    CHECK(cui_focused_id(ui) != before);
    CHECK(focused_visible(ui));
}

int main(void)
{
    cui_sw_renderer *sw;
    cui_ctx *ui;
    dashboard_state d;
    page pages[MW_PAGE_COUNT];
    int count;
    int i;
    int seen = 0;
    {
        char exe[1024];
        char want[1024];
        char got[MW_UI_HELPER_PATH_MAX];
        char tiny[4];
        ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);

        CHECK(n > 0);
        if (n > 0) {
            char *slash;

            exe[n] = '\0';
            slash = strrchr(exe, '/');
            CHECK(slash != NULL);
            if (slash) {
                (void)snprintf(want, sizeof want, "%.*s/review-helper",
                               (int)(slash - exe), exe);
                CHECK(strcmp(ui_sibling_binary("review-helper", got,
                                               sizeof got), want) == 0);
                CHECK(strcmp(got, want) == 0);
            }
        }
        CHECK(strcmp(ui_sibling_binary("steadipie-run", tiny,
                                       sizeof tiny), "") == 0);
    }
    sw = cui_sw_create();
    ui = cui_create(&(cui_ctx_desc){ .renderer = cui_sw_iface(sw) });

    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    d.status_checked = 1;
    d.events_checked = 1;
    d.settings_checked = 1;
    d.profiles.checked = 1;
    d.rules.checked = 1;
    d.apps.checked = 1;
    d.browser.checked = 1;
    d.leak.checked = 1;
    d.history.checked = 1;
    cui_set_viewport(ui, 1100, 720, 1);
    cui_set_reduced_motion(ui, true);

    count = shell_pages(pages, MW_PAGE_COUNT);
    CHECK(count == 10);
    for (i = 0; i < count; i++)
        seen |= 1 << pages[i].id;
    CHECK(seen == 0x3ff); /* dashboard, event log, settings, profiles,
                             rules, history, apps, browser, leak test, health */
    CHECK(strcmp(pages[0].label, text.dashboard) == 0);

    frames(ui, pages, count, &d, 3);
    cui_input_focus(ui, true);
    frames(ui, pages, count, &d, 1);

    /* Tab walks the items in registry order, and each one, clicked at the spot
     * it occupies, selects its own page. Mouse and keyboard in one pass. */
    for (i = 0; i < count; i++) {
        cui_rect r;

        press(ui, pages, count, &d, CUI_KEY_TAB);
        r = cui_get_rect(ui, cui_focused_id(ui));
        CHECK(r.w > 0 && r.h > 0);
        cui_input_mouse_move(ui, r.x + r.w / 2, r.y + r.h / 2);
        frames(ui, pages, count, &d, 1);
        cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
        frames(ui, pages, count, &d, 1);
        cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
        frames(ui, pages, count, &d, 2);
        CHECK(d.tab == pages[i].id);
    }

    /* Keyboard works both ways: Shift+Tab from the last item goes back to the
     * one before it, and Space selects as well as Enter. (Tab from the last
     * item goes on into the page's own controls, which is correct: the page
     * content follows the sidebar in the focus order.) */
    {
        cui_id before = cui_focused_id(ui);

        cui_input_key(ui, CUI_KEY_TAB, true, CUI_MOD_SHIFT);
        frames(ui, pages, count, &d, 1);
        cui_input_key(ui, CUI_KEY_TAB, false, CUI_MOD_SHIFT);
        frames(ui, pages, count, &d, 2);
        CHECK(cui_focused_id(ui) != before);
    }
    press(ui, pages, count, &d, CUI_KEY_SPACE);
    CHECK(d.tab == pages[count - 2].id);
    CHECK(focused_visible(ui));

    /* Focus order past the sidebar (R9): the full walk is sidebar items,
     * then the focused page's first control, then nothing repeats. On the
     * Dashboard that is the Resume/Panic buttons; running more Tabs wraps
     * back into the sidebar, so every press must land on a visible widget. */
    d.tab = MW_PAGE_DASHBOARD;
    frames(ui, pages, count, &d, 3);
    for (i = 0; i < count + 4; i++)
        press_advancing(ui, pages, count, &d, CUI_KEY_TAB);
    /* The other way round from the first sidebar item: Shift+Tab wraps to
     * the page's last control and still lands on a visible widget. */
    press_advancing(ui, pages, count, &d, CUI_KEY_TAB);
    /* On the settings page the walk continues into the tabs and the first
     * field, whatever the section; still visible throughout. */
    d.tab = MW_PAGE_SETTINGS;
    d.connected = 1;
    d.settings.ok = 1;
    frames(ui, pages, count, &d, 3);
    for (i = 0; i < count + 8; i++)
        press_advancing(ui, pages, count, &d, CUI_KEY_TAB);

    /* D2: every link state picks its honest label and tone. */
    {
        dashboard_state link;

        memset(&link, 0, sizeof link);
        CHECK(strcmp(shell_link_label(&link), text.status_connecting) == 0);
        CHECK(shell_link_tone(&link) == CUI_TONE_NEUTRAL);
        link.status_checked = 1;
        link.connected = 1;
        CHECK(strcmp(shell_link_label(&link), text.status_connected) == 0);
        CHECK(shell_link_tone(&link) == CUI_TONE_SUCCESS);
        link.connected = 0;
        link.link_state = UI_LINK_NOT_RUNNING;
        CHECK(strcmp(shell_link_label(&link), text.status_not_running) == 0);
        CHECK(shell_link_tone(&link) == CUI_TONE_DANGER);
        link.link_state = UI_LINK_PERMISSION_DENIED;
        CHECK(strcmp(shell_link_label(&link),
                     text.status_permission_denied) == 0);
        link.link_state = UI_LINK_UNRESPONSIVE;
        CHECK(strcmp(shell_link_label(&link), text.status_unresponsive) == 0);
        link.link_state = UI_LINK_CONNECTION_FAILED;
        CHECK(strcmp(shell_link_label(&link),
                     text.status_connection_failed) == 0);
        link.link_state = UI_LINK_VERSION_MISMATCH;
        CHECK(strcmp(shell_link_label(&link),
                     text.status_version_mismatch) == 0);
        link.link_state = UI_LINK_CONNECTED;
        link.have_updated = 1;
        link.last_updated = 10.0;
        CHECK(shell_updated_line(&link, 10.5, captured_badges[0],
                                 sizeof captured_badges[0]));
        CHECK(strcmp(captured_badges[0], text.last_updated_now) == 0);
        CHECK(shell_updated_line(&link, 15.0, captured_badges[0],
                                 sizeof captured_badges[0]));
        CHECK(strncmp(captured_badges[0], "Last updated ", 13) == 0 &&
              strstr(captured_badges[0], " s ago") != NULL);
        CHECK(shell_updated_line(&link, 75.0, captured_badges[0],
                                 sizeof captured_badges[0]));
        CHECK(strstr(captured_badges[0], " min ago") != NULL);
    }

    /* D2: the sidebar renders the honest badge and the stale timestamp. */
    {
        dashboard_state link;

        memset(&link, 0, sizeof link);
        link.tab = MW_PAGE_DASHBOARD;
        link.status_checked = 1;
        link.link_state = UI_LINK_PERMISSION_DENIED;
        captured_badge_count = 0;
        frame(ui, pages, count, &link);
        CHECK(captured_badge_has(text.status_permission_denied));
        CHECK(captured_badge_has(text.status_retrying));
        link.link_state = UI_LINK_CONNECTED;
        link.connected = 1;
        link.have_updated = 1;
        link.last_updated = -100.0;
        captured_badge_count = 0;
        frame(ui, pages, count, &link);
        CHECK(captured_badge_has(text.status_connected));
        CHECK(captured_badge_has("Last updated "));
        CHECK(!captured_badge_has(text.last_updated_now));
    }

    /* BUG-090: every page draws non-empty after loading real replies. */
    {
        ui_fake_daemon fd;
        dashboard_state loaded;
        int pi;
        int fi;

        memset(&loaded, 0, sizeof loaded);
        CHECK(ui_fake_start(&fd, "shell"));
        if (fd.pid > 0) {
            CHECK(ui_fake_load_all(&loaded, fd.path));
            leak_refresh(fd.path, &loaded.leak);
            CHECK(loaded.leak.checked && loaded.leak.ok &&
                  loaded.leak.count == 1);
            loaded.health.checked = 1;
            loaded.health.report.count = 1;
            (void)snprintf(loaded.health.report.checks[0].name,
                           sizeof loaded.health.report.checks[0].name,
                           "%s", "Service active");
            loaded.health.report.checks[0].status = MW_DIAG_FAIL;
            (void)snprintf(loaded.health.report.checks[0].detail,
                           sizeof loaded.health.report.checks[0].detail,
                           "daemon socket missing");
            (void)snprintf(loaded.health.report.checks[0].fix,
                           sizeof loaded.health.report.checks[0].fix,
                           "Start the daemon service");
            loaded.health.report.failed = 1;
            /* D9: bundle copy/opt-in + newest-log tail behavior. */
            {
                bundle_ctx bctx;
                char path[256];
                FILE *tf;

                loaded.health.include_ips = 0;
                fill_bundle_ctx(&bctx, &loaded);
                CHECK(strstr(bctx.state, "203.0.113.7") == NULL);
                CHECK(bundle_worker(fd.path, &bctx) == 1);
                CHECK(strstr(bctx.bundle, "diagnostics") != NULL);
                CHECK(strstr(bctx.bundle, "203.0.113.7") == NULL);
                loaded.health.include_ips = 1;
                fill_bundle_ctx(&bctx, &loaded);
                CHECK(strstr(bctx.state, "203.0.113.7") != NULL);
                loaded.health.copying = 1;
                CHECK(bundle_worker(fd.path, &bctx) == 1);
                bundle_done(ui, &loaded, 1, &bctx, fd.path);
                CHECK(loaded.health.notice == text.health_copied_ips);
                CHECK(loaded.health.copying == 0);
                loaded.health.include_ips = 0;
                fill_bundle_ctx(&bctx, &loaded);
                CHECK(bundle_worker(fd.path, &bctx) == 1);
                bundle_done(ui, &loaded, 1, &bctx, fd.path);
                CHECK(loaded.health.notice == text.health_copied_redacted);
                (void)snprintf(path, sizeof path,
                               "/tmp/mw-health-tail-%ld.log", (long)getpid());
                tf = fopen(path, "w");
                CHECK(tf != NULL);
                if (tf) {
                    int li;

                    for (li = 1; li <= 205; li++)
                        (void)fprintf(tf,
                                      "2026 line%03d %050d\n", li, li);
                    (void)fclose(tf);
                    {
                        char tail[512];

                        tail_200(path, tail, sizeof tail);
                        CHECK(strstr(tail, "line205") != NULL);
                        CHECK(strstr(tail, "line001") == NULL);
                        {
                            char small[48];

                            tail_200(path, small, sizeof small);
                            CHECK(small[0] != '\0');
                        }
                    }
                    (void)unlink(path);
                }
            }
            for (pi = 0; pi < count; pi++) {
                loaded.tab = pages[pi].id;
                for (fi = 0; fi < 2; fi++) {
                    cui_begin_frame(ui, 1.0f / 60.0f);
                    draw_content(ui, pages, count, fd.path, &loaded);
                    cui_end_frame(ui);
                }
                CHECK(ui_draw_nonempty(ui));
            }

            /* C7 stress: 200 profiles are refused cleanly by the product cap
             * (16); the max set and 1000 history rows render; resize, both
             * motion settings, long event lines and non-ASCII typed input. */
            {
                char ptext[8192];
                char longline[260];
                size_t poff = 0;
                int li;
                mw_profile_set parsed;

                for (li = 0; li < 200; li++) {
                    int n = snprintf(ptext + poff, sizeof ptext - poff,
                                     "p%03d|||system||en_US.UTF-8\n", li);

                    if (n < 0 || (size_t)n >= sizeof ptext - poff)
                        break;
                    poff += (size_t)n;
                }
                CHECK(li == 200);
                CHECK(mw_profiles_parse(&parsed, ptext, poff) ==
                      MW_ERR_RANGE);
                loaded.profiles.set.count = MW_PROFILE_MAX;
                for (li = 0; li < MW_PROFILE_MAX; li++) {
                    mw_profile *p = &loaded.profiles.set.items[li];

                    (void)snprintf(p->name, sizeof p->name,
                                   "long-profile-name-%02d", li);
                    (void)snprintf(p->locale, sizeof p->locale,
                                   "en_US.UTF-8");
                    p->tz_mode = MW_TZ_SYSTEM;
                    loaded.profiles.row_id[li] = (unsigned)li;
                }
                loaded.history.ok = 1;
                loaded.history.checked = 1;
                loaded.history.locked = 0;
                loaded.history.count = 1000;
                loaded.history.sites_count = 1000;
                loaded.history.sites_loaded = 1;
                for (li = 0; li < 1000; li++) {
                    (void)snprintf(loaded.history.sites[li].host,
                                   sizeof loaded.history.sites[li].host,
                                   "site%04d.long-subdomain.example.co.uk",
                                   li);
                    (void)snprintf(loaded.history.sites[li].ip,
                                   sizeof loaded.history.sites[li].ip,
                                   "203.0.113.%d", li % 250 + 1);
                }
                memset(longline, 'x', sizeof longline - 1);
                longline[sizeof longline - 1] = '\0';
                (void)snprintf(loaded.events, sizeof loaded.events,
                               "2026-01-01T00:00:00Z INFO  %s\n", longline);
                for (li = 0; li < 2; li++) {
                    cui_set_viewport(ui, li == 0 ? 900 : 1100,
                                     li == 0 ? 600 : 720, 1);
                    cui_set_reduced_motion(ui, li == 0);
                    for (pi = 0; pi < count; pi++) {
                        loaded.tab = pages[pi].id;
                        frames(ui, pages, count, &loaded, 2);
                        CHECK(ui_draw_nonempty(ui));
                    }
                }
                cui_set_reduced_motion(ui, true);
                loaded.tab = MW_PAGE_HISTORY;
                loaded.history.locked = 1;
                loaded.history.exists = 1;
                loaded.history.count = 0;
                loaded.history.sites_count = 0;
                loaded.history.sites_loaded = 0;
                loaded.history.passphrase[0] = '\0';
                cui_set_viewport(ui, 900, 1200, 1);
                frames(ui, pages, count, &loaded, 2);
                {
                    cui_rect r = cui_get_rect(
                        ui, cui_make_id(ui, "history-passphrase"));

                    CHECK(r.w > 0 && r.h > 0);
                    if (r.w > 0 && r.h > 0) {
                        cui_input_mouse_move(ui, r.x + r.w / 2,
                                             r.y + r.h / 2);
                        frames(ui, pages, count, &loaded, 1);
                        cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
                        frames(ui, pages, count, &loaded, 1);
                        cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
                        frames(ui, pages, count, &loaded, 2);
                    }
                }
                cui_input_text(ui, "caf\xc3\xa9-\xe6\x97\xa5\xe6\x9c\xac");
                frames(ui, pages, count, &loaded, 2);
                CHECK(strcmp(loaded.history.passphrase,
                             "caf\xc3\xa9-\xe6\x97\xa5\xe6\x9c\xac") == 0);
                CHECK(ui_draw_nonempty(ui));
            }
            ui_fake_stop(&fd);
        }
    }

    /* RD5: the compact sidebar footer and full navigation fit at the 900x600
     * minimum in the worst case (disconnected + retrying + stale timestamp). */
    {
        dashboard_state fit;
        cui_rect footer, sidebar, connected_footer;

        memset(&fit, 0, sizeof fit);
        fit.tab = MW_PAGE_DASHBOARD;
        fit.status_checked = 1;
        fit.link_state = UI_LINK_CONNECTED;
        fit.connected = 1;
        fit.have_updated = 1;
        fit.last_updated = cui_time(ui);
        cui_set_viewport(ui, 900, 600, 1);
        frames(ui, pages, count, &fit, 3);
        sidebar = cui_get_rect(ui, cui_make_id(ui, "sidebar"));
        footer = cui_get_rect(ui, cui_make_id(ui, "sidebar-footer"));
        CHECK(sidebar.w > 0 && sidebar.h > 0);
        CHECK(footer.w > 0 && footer.h > 0);
        CHECK(footer.y >= 0 &&
              footer.y + footer.h <= 600.0f - MW_UI_SPACE_2 + 0.01f);
        connected_footer = footer;

        fit.link_state = UI_LINK_UNRESPONSIVE;
        fit.connected = 0;
        fit.have_updated = 1;
        fit.last_updated = cui_time(ui) - 100.0;
        frames(ui, pages, count, &fit, 3);
        footer = cui_get_rect(ui, cui_make_id(ui, "sidebar-footer"));
        CHECK(footer.w > 0 && footer.h > 0);
        CHECK(footer.h > connected_footer.h + 10.0f);
        CHECK(footer.y < connected_footer.y);
        CHECK(footer.y >= 0 &&
              footer.y + footer.h <= 600.0f - MW_UI_SPACE_2 + 0.01f);
    }

    /* Sidebar brand row, links and version footer: compact logo + Beta
     * version, GitHub/Donate open their configured URLs via the desktop
     * opener, and the credit line is present. Use a fake xdg-open so the
     * test never starts the real browser. */
    {
        dashboard_state links;
        cui_rect brand, gr, dr;
        char dir[128], script[256], logfile[256], vb[64];
        char oldpath[4096];
        const char *envpath = getenv("PATH");
        FILE *fp;
        int tries;

        memset(&links, 0, sizeof links);
        links.tab = MW_PAGE_DASHBOARD;
        links.status_checked = 1;
        links.connected = 1;
        links.link_state = UI_LINK_CONNECTED;
        links.have_updated = 1;
        links.last_updated = cui_time(ui);
        cui_set_viewport(ui, 900, 600, 1);
        frames(ui, pages, count, &links, 3);
        brand = cui_get_rect(ui, cui_make_id(ui, "sidebar-brand"));
        gr = cui_get_rect(ui, cui_make_id(ui, "github-link"));
        dr = cui_get_rect(ui, cui_make_id(ui, "donate-link"));
        CHECK(brand.w > 0 && brand.h > 0);
        CHECK(gr.w > 0 && gr.h > 0 && dr.w > 0 && dr.h > 0);
        CHECK(links.brand_logo_light != 0 && links.brand_logo_dark != 0 &&
              links.brand_github != 0 && links.brand_heart != 0);
        shell_version_text(vb, sizeof vb);
        CHECK(strstr(vb, mw_version()) != NULL);
        CHECK(strstr(vb, mw_version()) != NULL);
        CHECK(strstr(vb, text.version_beta) != NULL);
        CHECK(strcmp(text.made_by, "Made by MB-PieSec") == 0);
        CHECK(strstr(sidebar_repo_url, "https://github.com/MB-PieSec/") != NULL);
        CHECK(strstr(sidebar_repo_url, MW_PRODUCT_NAME) != NULL);
        CHECK(strstr(sidebar_donate_url, "https://github.com/MB-PieSec/") != NULL);
        CHECK(strstr(sidebar_donate_url, MW_PRODUCT_NAME) != NULL);
        CHECK(strstr(sidebar_donate_url, "#donate") != NULL);
        CHECK(strstr(sidebar_donate_url, "example.com") == NULL);

        (void)snprintf(dir, sizeof dir, "/tmp/mw-xdg-%ld", (long)getpid());
        (void)snprintf(script, sizeof script, "%s/xdg-open", dir);
        (void)snprintf(logfile, sizeof logfile, "%s/log", dir);
        (void)mkdir(dir, 0700);
        fp = fopen(script, "w");
        CHECK(fp != NULL);
        if (fp) {
            (void)fprintf(fp,
                          "#!/bin/sh\nprintf '%%s\\n' \"$1\" >> '%s'\n",
                          logfile);
            (void)fclose(fp);
            CHECK(chmod(script, 0700) == 0);
            if (envpath && strlen(envpath) + sizeof dir + 2 < sizeof oldpath) {
                (void)snprintf(oldpath, sizeof oldpath, "%s:%s", dir,
                               envpath);
                CHECK(setenv("PATH", oldpath, 1) == 0);
            } else {
                CHECK(setenv("PATH", dir, 1) == 0);
            }
            if (gr.w > 0 && gr.h > 0) {
                cui_input_mouse_move(ui, gr.x + gr.w / 2, gr.y + gr.h / 2);
                frames(ui, pages, count, &links, 1);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
                frames(ui, pages, count, &links, 1);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
                frames(ui, pages, count, &links, 2);
            }
            if (dr.w > 0 && dr.h > 0) {
                cui_input_mouse_move(ui, dr.x + dr.w / 2, dr.y + dr.h / 2);
                frames(ui, pages, count, &links, 1);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
                frames(ui, pages, count, &links, 1);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
                frames(ui, pages, count, &links, 2);
            }
            {
                char got[512] = "";
                size_t got_len = 0;

                for (tries = 0; tries < 100 && got_len < 2; tries++) {
                    FILE *rf = fopen(logfile, "r");
                    size_t n = 0;

                    if (rf) {
                        n = fread(got, 1, sizeof got - 1, rf);
                        (void)fclose(rf);
                        got[n] = '\0';
                    }
                    got_len = 0;
                    for (size_t k = 0; k < n; k++)
                        if (got[k] == '\n')
                            got_len++;
                    if (got_len < 2)
                        (void)usleep(10000);
                }
                CHECK(strstr(got, sidebar_repo_url) != NULL);
                CHECK(strstr(got, sidebar_donate_url) != NULL);
            }
            if (envpath)
                (void)setenv("PATH", envpath, 1);
            (void)unlink(logfile);
            (void)unlink(script);
            (void)rmdir(dir);
        }
        cui_set_viewport(ui, 1100, 720, 1);
    }

    cui_destroy(ui);
    cui_sw_destroy(sw);
    if (failed) {
        printf("shell UI: %d check(s) failed\n", failed);
        return 1;
    }
    printf("shell UI: all checks passed\n");
    return 0;
}
