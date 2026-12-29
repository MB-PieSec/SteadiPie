#define _DEFAULT_SOURCE
/* Drives the Profiles screen's real drawing code with synthetic mouse input:
 * Add must add a card every time, and Delete must remove the card that was
 * clicked, not the last one (both were broken once, see reports.md M6.1b). */
#define main ui_main_unused
#include "../src/ui/strings.c"
#include "../src/ui/daemon_client.c"
#include "../src/ui/page_profiles.c"
#undef main

#include <cui/cui_render.h>
#include "ui_fake_daemon.h"
#include <mw/ipc.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MW_TEST_TMP_DIR
#error MW_TEST_TMP_DIR must name a writable test directory
#endif

static int failed;
static const char *g_socket = "/tmp/no-such-socket";

#define CHECK(cond) do { \
    if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failed++; } \
} while (0)

static void frames(cui_ctx *ui, dashboard_state *d, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        cui_begin_frame(ui, 1.0f / 60.0f);
        draw_profiles(ui, g_socket, d);
        cui_end_frame(ui);
    }
}

/* One-request fake daemon that refuses set-profiles with the BUG-035
 * message, so the Profiles screen's rejection alert is exercised. */
static void fake_reject(const char *path, int ready_fd)
{
    mw_ipc_server *server = NULL;
    mw_ipc_conn *conn = NULL;
    const void *body = NULL;
    static const char reply[] =
        "{\"id\":28,\"ok\":0,\"error\":\"profile is still used by a rule or app\"}";
    size_t len = 0;
    char ready = '1';

    if (mw_ipc_server_open(path, &server) != MW_OK)
        _exit(1);
    if (write(ready_fd, &ready, 1) != 1)
        _exit(1);
    (void)close(ready_fd);
    if (mw_ipc_server_accept(server, &conn) != MW_OK)
        _exit(2);
    if (mw_ipc_conn_recv(conn, &body, &len) != MW_OK)
        _exit(3);
    if (mw_ipc_conn_send(conn, reply, sizeof reply - 1) != MW_OK)
        _exit(4);
    mw_ipc_conn_close(conn);
    mw_ipc_server_close(server);
    _exit(0);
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
    char del[64];

    /* Locale list: canonical .utf8 normalization, charset/length limits, and
     * a non-empty loaded list for the profile dropdown. */
    {
        char norm[MW_PROFILE_LOCALE_MAX];
        int i;

        CHECK(locale_name_normalize("en_US.utf8", norm, sizeof norm) == 1);
        CHECK(strcmp(norm, "en_US.UTF-8") == 0);
        CHECK(locale_name_normalize("C.utf8", norm, sizeof norm) == 1);
        CHECK(strcmp(norm, "C.UTF-8") == 0);
        CHECK(locale_name_normalize("sr_RS.utf8@latin", norm,
                                    sizeof norm) == 0); /* > field limit */
        CHECK(locale_name_normalize("de_DE.utf8", norm, sizeof norm) == 1);
        CHECK(strcmp(norm, "de_DE.UTF-8") == 0);
        CHECK(locale_name_normalize("bad locale", norm, sizeof norm) == 0);
        CHECK(locale_name_normalize("0123456789abcdef", norm,
                                    sizeof norm) == 0);
        locale_choices_load();
        CHECK(g_locale_choices.loaded);
        CHECK(g_locale_choices.count > 0);
        CHECK(g_locale_choices.count <= MW_LOCALE_CHOICES_MAX);
        for (i = 0; i < g_locale_choices.count; i++) {
            CHECK(g_locale_choices.names[i][0] != '\0');
            CHECK(strlen(g_locale_choices.names[i]) < MW_PROFILE_LOCALE_MAX);
        }
        /* Dropdown option build/apply: empty, known locale, custom appended,
         * and clearing back to "No locale override". */
        {
            locale_menu menu;
            char pick[MW_PROFILE_LOCALE_MAX];

            locale_menu_build(&menu, "");
            CHECK(menu.count > 1 && menu.selected == 0);
            CHECK(strcmp(menu.items[0], text.profile_locale_none) == 0);
            locale_menu_apply(&menu, 0, pick, sizeof pick);
            CHECK(pick[0] == '\0');

            locale_menu_build(&menu, "C.UTF-8");
            CHECK(menu.selected > 0);
            CHECK(strcmp(menu.items[menu.selected], "C.UTF-8") == 0);
            locale_menu_apply(&menu, menu.selected, pick, sizeof pick);
            CHECK(strcmp(pick, "C.UTF-8") == 0);

            locale_menu_build(&menu, "custom_LOCALE.UTF-8");
            CHECK(menu.selected == menu.count - 1);
            CHECK(strcmp(menu.items[menu.selected],
                         "custom_LOCALE.UTF-8") == 0);
            locale_menu_apply(&menu, 0, pick, sizeof pick);
            CHECK(pick[0] == '\0');
            locale_menu_build(&menu, "C");
            CHECK(menu.selected > 0);
            locale_menu_apply(&menu, menu.selected, pick, sizeof pick);
            CHECK(strcmp(pick, "C") == 0);
        }
    }

    memset(&d, 0, sizeof d);
    d.profiles.ok = 1; /* pretend the daemon answered with an empty set */
    cui_set_viewport(ui, 480, 1600, 1);
    cui_set_reduced_motion(ui, true);
    frames(ui, &d, 3); /* first fetch: the loading card, no crash */
    d.profiles.checked = 1;
    frames(ui, &d, 3);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "profiles-empty")).h > 0);

    click(ui, &d, text.profiles_add, 0);
    CHECK(d.profiles.set.count == 1);
    click(ui, &d, text.profiles_add, 0);
    CHECK(d.profiles.set.count == 2);
    CHECK(strcmp(d.profiles.set.items[1].name, "profile2") == 0);

    /* Header actions stay above a long profile list. */
    frames(ui, &d, 3);
    CHECK(cui_get_rect(ui, cui_make_id(ui, text.profiles_save)).y <
          cui_get_rect(ui, cui_make_id(ui, "profile-0")).y);
    CHECK(cui_get_rect(ui, cui_make_id(ui, text.profiles_add)).y <
          cui_get_rect(ui, cui_make_id(ui, "profile-0")).y);

    /* Adding marks the form dirty and gives each card its own stable id. */
    CHECK(d.profiles.dirty == 1);
    CHECK(d.profiles.row_id[0] == 0 && d.profiles.row_id[1] == 1);

    (void)snprintf(del, sizeof del, "%s###profile-0", text.profiles_remove);
    frames(ui, &d, 3);
    click(ui, &d, del, 0);
    CHECK(d.profiles.set.count == 1);
    CHECK(strcmp(d.profiles.set.items[0].name, "profile2") == 0);
    /* The surviving card keeps its own id; the deleted one is not reused. */
    CHECK(d.profiles.row_id[0] == 1);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "p1_name")).w > 0);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "p1_locale")).w > 0);

    /* One gated Apply: clean saves nothing, dirty reports the missing daemon
     * inline and keeps the edit marked for retry. */
    d.profiles.notice = NULL;
    d.profiles.dirty = 0;
    frames(ui, &d, 3);
    click(ui, &d, text.profiles_save, 0);
    CHECK(d.profiles.notice == NULL);
    click(ui, &d, "p1_name", 0);
    cui_input_text(ui, "x");
    frames(ui, &d, 2);
    CHECK(d.profiles.dirty == 1);
    click(ui, &d, text.profiles_save, 0);
    CHECK(d.profiles.notice == text.profiles_unavailable);
    CHECK(d.profiles.notice_tone == CUI_TONE_DANGER);
    CHECK(d.profiles.dirty == 1);

    /* A daemon rejection (for example a still-referenced profile) shows the
     * specific invalid notice and keeps the edit dirty for retry. */
    {
        char path[512];
        int ready[2];

        (void)snprintf(path, sizeof path, "%s/profiles-reject-%ld.sock",
                       MW_TEST_TMP_DIR, (long)getpid());
        (void)unlink(path);
        if (pipe(ready) == 0) {
            pid_t child;
            char ch = 0;

            child = fork();
            if (child == 0) {
                (void)close(ready[0]);
                fake_reject(path, ready[1]);
            }
            (void)close(ready[1]);
            if (child > 0) {
                if (read(ready[0], &ch, 1) == 1 && ch == '1') {
                    g_socket = path;
                    d.profiles.notice = NULL;
                    frames(ui, &d, 2);
                    click(ui, &d, text.profiles_save, 0);
                    CHECK(d.profiles.notice != NULL &&
                          strstr(d.profiles.notice,
                                 "still used by a rule or an app") != NULL &&
                          strstr(d.profiles.notice, "Fix:") != NULL);
                    CHECK(d.profiles.notice_tone == CUI_TONE_DANGER);
                    CHECK(d.profiles.dirty == 1);
                    g_socket = "/tmp/no-such-socket";
                }
                {
                    int st = 0;

                    while (waitpid(child, &st, 0) < 0 && errno == EINTR)
                        ;
                    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
                }
            }
            (void)close(ready[0]);
        }
        (void)unlink(path);
    }

    /* Minimum-size columns (R9): at the 900x600 window minimum the two
     * columns of a profile card never squeeze below a usable field width;
     * they stack instead. Checked by comparing the field widths at a wide
     * and at the narrow viewport. */
    {
        cui_rect wide1, wide2, narrow1, narrow2;

        /* 1100 wide: both fields on one row. */
        cui_set_viewport(ui, 1100, 720, 1);
        frames(ui, &d, 3);
        wide1 = cui_get_rect(ui, cui_make_id(ui, "p1_name"));
        wide2 = cui_get_rect(ui, cui_make_id(ui, "p1_ip"));
        CHECK(wide1.y == wide2.y);
        CHECK(wide1.w > 0 && wide2.w > 0);

        /* 676 is the content width of the 900x600 window minimum (sidebar
         * and page padding removed): two 292pt columns would be too narrow,
         * so the grid stacks them and each field gets the full width. */
        cui_set_viewport(ui, 676, 600, 1);
        frames(ui, &d, 6);
        narrow1 = cui_get_rect(ui, cui_make_id(ui, "p1_name"));
        narrow2 = cui_get_rect(ui, cui_make_id(ui, "p1_ip"));
        CHECK(narrow1.y != narrow2.y);
        CHECK(narrow1.w > wide1.w && narrow2.w > wide2.w);
    }

    /* BUG-090: load the Profiles state from the shared fake daemon. */
    {
        ui_fake_daemon fd;
        dashboard_state loaded;
        int fi;

        memset(&loaded, 0, sizeof loaded);
        CHECK(ui_fake_start(&fd, "profiles"));
        if (fd.pid > 0) {
            CHECK(ui_fake_load_all(&loaded, fd.path));
            CHECK(loaded.profiles.ok && loaded.profiles.set.count == 2);
            CHECK(strcmp(loaded.profiles.set.items[0].name, "home") == 0);
            CHECK(strcmp(loaded.profiles.set.items[1].name, "work") == 0);
            cui_set_viewport(ui, 900, 1200, 1);
            for (fi = 0; fi < 2; fi++) {
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_profiles(ui, fd.path, &loaded);
                cui_end_frame(ui);
            }
            CHECK(ui_draw_nonempty(ui));
            CHECK(cui_get_rect(ui, cui_make_id(ui, "profile-0")).w > 0);
            ui_fake_stop(&fd);
        }
    }

    cui_destroy(ui);
    cui_sw_destroy(sw);
    if (failed) {
        printf("profiles UI: %d check(s) failed\n", failed);
        return 1;
    }
    printf("profiles UI: all checks passed\n");
    return 0;
}
