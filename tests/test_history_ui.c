#define _DEFAULT_SOURCE
/* Drives the Site history screen with synthetic input (M7.1): the lock/unlock
 * and create forms, the passphrase buffer, and what a missing daemon does. */
#define main ui_main_unused
#include "../src/ui/strings.c"
#include "../src/ui/daemon_client.c"
#include "../src/ui/page_history.c"
#undef main

#include <cui/cui_render.h>
#include "ui_fake_daemon.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failed;

#define CHECK(cond) do { \
    if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failed++; } \
} while (0)

static void frames(cui_ctx *ui, dashboard_state *d, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        cui_begin_frame(ui, 1.0f / 60.0f);
        draw_history(ui, "/tmp/no-such-socket", d);
        draw_mismatch_dialog(ui, "/tmp/no-such-socket", d);
        cui_end_frame(ui);
    }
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

static void click(cui_ctx *ui, dashboard_state *d, const char *id)
{
    click_id(ui, d, cui_make_id(ui, id));
}

/* A dialog's children are built inside its id scope, so finding one by label
 * means reproducing that scope first. */
static cui_id dialog_child(cui_ctx *ui, const char *title, const char *label)
{
    cui_id id;

    cui_push_id_int(ui, (int)(cui_make_id(ui, title) ^ 0xD1A106u));
    id = cui_make_id(ui, label);
    cui_pop_id(ui);
    return id;
}

int main(void)
{
    cui_sw_renderer *sw = cui_sw_create();
    cui_ctx *ui = cui_create(&(cui_ctx_desc){ .renderer = cui_sw_iface(sw) });
    dashboard_state d;

    memset(&d, 0, sizeof d);
    cui_set_viewport(ui, 900, 1200, 1);
    cui_set_reduced_motion(ui, true);
    frames(ui, &d, 3); /* first read: the loading card, no crash */

    /* Locked with an existing file: type a passphrase, then unlock. The daemon
     * is not there, so the failure is reported and the buffer is wiped. */
    d.history.ok = 1;
    d.history.checked = 1;
    d.history.locked = 1;
    d.history.exists = 1;
    frames(ui, &d, 2);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "history-summary")).h > 0);
    click(ui, &d, "history-passphrase");
    cui_input_text(ui, "correct horse");
    frames(ui, &d, 2);
    CHECK(strcmp(d.history.passphrase, "correct horse") == 0);
    click(ui, &d, text.history_unlock);
    CHECK(d.history.notice == text.history_unavailable);
    CHECK(d.history.notice_tone == CUI_TONE_DANGER);
    CHECK(d.history.passphrase[0] == '\0');

    /* With a saved auto-unlock key, Unlock works without a typed passphrase. */
    d.history.ok = 1;
    d.history.checked = 1;
    d.history.locked = 1;
    d.history.exists = 1;
    d.history.has_key = 1;
    d.history.checks_on = 1;
    d.history.notice = NULL;
    frames(ui, &d, 2);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "history-summary")).h > 0);
    click(ui, &d, text.history_unlock);
    CHECK(d.history.notice == text.history_unavailable);
    CHECK(d.history.notice_tone == CUI_TONE_DANGER);
    d.history.has_key = 0;
    d.history.checks_on = 0;
    d.history.notice = NULL;

    /* No file yet: Create is disabled under the minimum length. */
    d.history.exists = 0;
    d.history.notice = NULL;
    frames(ui, &d, 2);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "history-summary")).h > 0);
    click(ui, &d, "history-passphrase");
    cui_input_text(ui, "short");
    frames(ui, &d, 2);
    click(ui, &d, text.history_create);
    CHECK(d.history.notice == NULL);
    CHECK(strcmp(d.history.passphrase, "short") == 0);

    /* Long enough: the click reaches the daemon client, which cannot connect. */
    click(ui, &d, "history-passphrase");
    cui_input_text(ui, "er!!");
    frames(ui, &d, 2);
    click(ui, &d, text.history_create);
    CHECK(d.history.notice == text.history_unavailable);
    CHECK(d.history.passphrase[0] == '\0');

    /* Unlocked: Lock now reports the same missing daemon. */
    d.history.ok = 1;
    d.history.locked = 0;
    d.history.exists = 1;
    d.history.count = 3;
    d.history.notice = NULL;
    frames(ui, &d, 2);
    {
        cui_rect summary = cui_get_rect(ui, cui_make_id(ui, "history-summary"));
        cui_rect actions = cui_get_rect(ui, cui_make_id(ui, "history-actions"));
        cui_rect sites = cui_get_rect(ui, cui_make_id(ui, "history-sites-card"));

        CHECK(summary.h > 0 && actions.h > 0 && sites.h > 0);
        CHECK(summary.y < actions.y);
        CHECK(actions.y < sites.y);
    }
    click(ui, &d, text.history_lock);
    CHECK(d.history.notice == text.history_unavailable);
    CHECK(d.history.notice_tone == CUI_TONE_DANGER);

    /* The site list (M7.4): each row has its own Forget button, and a missing
     * daemon reports the failure instead of pretending it worked. */
    d.history.notice = NULL;
    d.history.count = 2;
    d.history.sites_count = 2;
    d.history.sites_loaded = 1;
    (void)snprintf(d.history.sites[0].host, sizeof d.history.sites[0].host,
                   "bank.example");
    (void)snprintf(d.history.sites[0].ip, sizeof d.history.sites[0].ip,
                   "203.0.113.7");
    (void)snprintf(d.history.sites[1].host, sizeof d.history.sites[1].host,
                   "shop.example.co.uk");
    (void)snprintf(d.history.sites[1].ip, sizeof d.history.sites[1].ip,
                   "198.51.100.4");
    frames(ui, &d, 3);
    {
        char forget_id[64];

        (void)snprintf(forget_id, sizeof forget_id,
                       "%s###forget-bank.example", text.history_forget);
        click(ui, &d, forget_id);
    }
    CHECK(d.history.notice == text.action_failed);
    CHECK(d.history.notice_tone == CUI_TONE_DANGER);
    CHECK(!d.history.sites_loaded); /* the next poll re-reads the list */
    d.history.sites_loaded = 1;
    d.history.notice = NULL;
    d.history.sites_count = 0;
    frames(ui, &d, 2);
    CHECK(cui_get_rect(ui, cui_make_id(ui, "history-sites-card")).h > 0);
    d.history.count = 2;
    d.history.sites_count = 2;
    frames(ui, &d, 2);

    /* Wipe asks first; confirming needs the daemon and reports the failure. */
    d.history.notice = NULL;
    frames(ui, &d, 2);
    click(ui, &d, text.history_wipe);
    frames(ui, &d, 2);
    click_id(ui, &d, dialog_child(ui, text.history_wipe_title,
                                  text.history_wipe_confirm));
    CHECK(d.history.notice == text.action_failed);
    CHECK(d.history.notice_tone == CUI_TONE_DANGER);

    /* The mismatch dialog (M7.3) shows the remembered and current identity and
     * closes on its button without reopening for the same sequence number. */
    d.history.ok = 1;
    d.history.locked = 0;
    d.history.exists = 1;
    d.history.notice = NULL;
    d.history.mismatch.seq = 2;
    (void)snprintf(d.history.mismatch.site,
                   sizeof d.history.mismatch.site, "shop.example.co.uk");
    (void)snprintf(d.history.mismatch.seen_ip,
                   sizeof d.history.mismatch.seen_ip, "203.0.113.9");
    (void)snprintf(d.history.mismatch.seen_where,
                   sizeof d.history.mismatch.seen_where, "Amsterdam, NL");
    (void)snprintf(d.history.mismatch.now_ip,
                   sizeof d.history.mismatch.now_ip, "198.51.100.7");
    (void)snprintf(d.history.mismatch.now_where,
                   sizeof d.history.mismatch.now_where, "Paris, FR");
    d.history.mismatch_seen = 1;
    d.history.mismatch_dialog = true;
    frames(ui, &d, 3);
    click_id(ui, &d, dialog_child(ui, text.mismatch_title, text.mismatch_close));
    CHECK(!d.history.mismatch_dialog);

    /* Each of the three actions (M7.4) goes to the daemon; with no daemon the
     * dialog still closes and the failure is reported. */
    d.history.mismatch_dialog = true;
    d.history.notice = NULL;
    frames(ui, &d, 2);
    click_id(ui, &d, dialog_child(ui, text.mismatch_title, text.mismatch_allow_once));
    CHECK(!d.history.mismatch_dialog);
    CHECK(d.history.notice == text.action_failed);

    d.history.mismatch_dialog = true;
    d.history.notice = NULL;
    frames(ui, &d, 2);
    click_id(ui, &d, dialog_child(ui, text.mismatch_title, text.mismatch_remember));
    CHECK(!d.history.mismatch_dialog);
    CHECK(d.history.notice == text.action_failed);

    d.history.mismatch_dialog = true;
    d.history.notice = NULL;
    frames(ui, &d, 2);
    click_id(ui, &d, dialog_child(ui, text.mismatch_title, text.mismatch_block));
    CHECK(!d.history.mismatch_dialog);
    CHECK(d.history.notice == text.action_failed);

    /* A dialog flag with no site (the daemon locked the history) draws
     * nothing and must not crash. */
    d.history.mismatch.site[0] = '\0';
    d.history.mismatch_dialog = true;
    frames(ui, &d, 2);
    CHECK(d.history.mismatch_dialog); /* untouched: nothing to close */

    /* The site list parser and the export (M7.4): a broken chunk must not be
     * half-accepted, and the names the actions send must be plain. */
    {
        history_state parsed;
        char file[256];
        char body[128];
        struct stat st;
        FILE *fp;
        size_t n;

        memset(&parsed, 0, sizeof parsed);
        CHECK(add_sites_chunk("bank.example\t203.0.113.7\n"
                              "shop.example.co.uk\t198.51.100.4\n",
                              parsed.sites, &parsed.sites_count));
        CHECK(parsed.sites_count == 2);
        CHECK(strcmp(parsed.sites[1].host, "shop.example.co.uk") == 0);
        CHECK(strcmp(parsed.sites[1].ip, "198.51.100.4") == 0);
        CHECK(!add_sites_chunk("no-tab.example\n", parsed.sites,
                               &parsed.sites_count));
        CHECK(!add_sites_chunk("\t203.0.113.7\n", parsed.sites,
                               &parsed.sites_count));

        CHECK(name_ok("bank.example"));
        CHECK(name_ok("shop-1.example.co.uk"));
        CHECK(!name_ok("bad\"name"));
        CHECK(!name_ok("bad name"));
        CHECK(!name_ok(""));

        (void)snprintf(file, sizeof file, "%s/history-sites.txt",
                       MW_TEST_TMP_DIR);
        (void)unlink(file);
        CHECK(export_sites(&parsed, file));
        CHECK(stat(file, &st) == 0 && (st.st_mode & 0777) == 0600);
        fp = fopen(file, "r");
        CHECK(fp != NULL);
        if (fp) {
            n = fread(body, 1, sizeof body - 1, fp);
            body[n] = '\0';
            (void)fclose(fp);
            CHECK(strcmp(body, "bank.example\t203.0.113.7\n"
                               "shop.example.co.uk\t198.51.100.4\n") == 0);
        }
        (void)unlink(file);
    }

    /* Unreachable daemon: the page says so instead of showing stale state. */
    d.history.ok = 0;
    frames(ui, &d, 2);

    /* BUG-090: load history status and paged sites from the fake daemon. */
    {
        ui_fake_daemon fd;
        dashboard_state loaded;
        int fi;

        memset(&loaded, 0, sizeof loaded);
        CHECK(ui_fake_start(&fd, "history"));
        if (fd.pid > 0) {
            CHECK(ui_fake_load_all(&loaded, fd.path));
            CHECK(loaded.history.ok && !loaded.history.locked);
            CHECK(loaded.history.count == 2);
            CHECK(loaded.history.sites_loaded && loaded.history.sites_count == 2);
            CHECK(strcmp(loaded.history.sites[0].host, "bank.example") == 0);
            CHECK(strcmp(loaded.history.sites[1].ip, "198.51.100.4") == 0);
            cui_set_viewport(ui, 900, 1200, 1);
            for (fi = 0; fi < 2; fi++) {
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_history(ui, fd.path, &loaded);
                cui_end_frame(ui);
            }
            CHECK(ui_draw_nonempty(ui));
            CHECK(cui_get_rect(ui, cui_make_id(ui,
                                               text.history_lock)).w > 0);
            ui_fake_stop(&fd);
        }
    }

    /* Long list: the virtual list's overlay scrollbar must not cover the
     * Forget button at the right edge. */
    {
        dashboard_state many;
        cui_rect list, forget;
        char id[256];
        int i;

        memset(&many, 0, sizeof many);
        many.history.ok = 1;
        many.history.checked = 1;
        many.history.exists = 1;
        many.history.locked = 0;
        many.history.count = 10;
        many.history.sites_count = 10;
        many.history.sites_loaded = 1;
        for (i = 0; i < 10; i++) {
            (void)snprintf(many.history.sites[i].host,
                           sizeof many.history.sites[i].host,
                           "site%02d.example", i);
            (void)snprintf(many.history.sites[i].ip,
                           sizeof many.history.sites[i].ip,
                           "203.0.113.%d", i + 1);
        }
        cui_set_viewport(ui, 1100, 720, 1);
        frames(ui, &many, 3);
        list = cui_get_rect(ui, cui_make_id(ui, "history-sites"));
        (void)snprintf(id, sizeof id, "%s###forget-%s",
                       text.history_forget, many.history.sites[0].host);
        forget = cui_get_rect(ui, cui_make_id(ui, id));
        CHECK(list.w > 0 && list.h > 0);
        CHECK(forget.w > 0 && forget.h > 0);
        CHECK(forget.x + forget.w <= list.x + list.w - 12.0f + 0.01f);
    }

    cui_destroy(ui);
    cui_sw_destroy(sw);
    if (failed) {
        printf("history UI: %d check(s) failed\n", failed);
        return 1;
    }
    printf("history UI: all checks passed\n");
    return 0;
}
