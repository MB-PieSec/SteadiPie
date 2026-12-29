#define _DEFAULT_SOURCE
/* Kill switch interface exemptions (M5.6): the list is a set with a hard cap,
 * kept in sync when a Protect switch is toggled, and the real settings page
 * draws the loaded state and toggles a switch through the page (BUG-090). */
#define _POSIX_C_SOURCE 200809L
#define main ui_main_unused
#include "../src/ui/strings.c"
#include "../src/ui/daemon_client.c"
#include "../src/ui/page_settings.c"
#undef main

#include <cui/cui_render.h>
#include "ui_fake_daemon.h"
#include "ui_test_ids.h"
#include <stdio.h>
#include <string.h>

static int failed;

#define CHECK(cond) do { \
    if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failed++; } \
} while (0)

static void frames(cui_ctx *ui, dashboard_state *d, const char *path, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        cui_begin_frame(ui, 1.0f / 60.0f);
        draw_settings(ui, path, d);
        cui_end_frame(ui);
    }
}

int main(void)
{
    kill_switch_settings_state k;
    int i;

    memset(&k, 0, sizeof k);
    set_exempt(&k, "eth0", 1);
    set_exempt(&k, "wg0", 1);
    set_exempt(&k, "eth0", 1); /* duplicate must not add a second entry */
    CHECK(k.exempt_count == 2);
    CHECK(exempted(&k, "eth0") && exempted(&k, "wg0"));
    set_exempt(&k, "eth0", 0);
    CHECK(k.exempt_count == 1 && !exempted(&k, "eth0"));
    CHECK(exempted(&k, "wg0"));

    for (i = 0; i < MW_NFT_MAX_EXEMPT; i++) {
        char name[MW_NFT_IFNAME_MAX];

        (void)snprintf(name, sizeof name, "if%d", i);
        set_exempt(&k, name, 1);
    }
    CHECK(k.exempt_count == MW_NFT_MAX_EXEMPT);
    set_exempt(&k, "overflow", 1); /* over the cap: ignored, never overflows */
    CHECK(k.exempt_count == MW_NFT_MAX_EXEMPT);

    /* BUG-090: the Kill switch tab draws loaded daemon state and a Protect
     * toggle reaches set_exempt through the real page. */
    {
        cui_sw_renderer *sw = cui_sw_create();
        cui_ctx *ui = cui_create(&(cui_ctx_desc){
            .renderer = cui_sw_iface(sw) });
        ui_fake_daemon fd;
        dashboard_state loaded;
        char label[64];
        cui_rect r;

        CHECK(sw != NULL && ui != NULL);
        if (ui) {
            memset(&loaded, 0, sizeof loaded);
            cui_set_viewport(ui, 1100, 1400, 1);
            cui_set_reduced_motion(ui, true);
            CHECK(ui_fake_start(&fd, "killswitch"));
            if (fd.pid > 0) {
                CHECK(ui_fake_load_all(&loaded, fd.path));
                CHECK(loaded.kill_switch.ok &&
                      loaded.kill_switch.enabled == 1);
                CHECK(strcmp(loaded.kill_switch.expected,
                             "203.0.113.7") == 0);
                CHECK(loaded.kill_switch.pin_count == 1 &&
                      strcmp(loaded.kill_switch.pins[0],
                             "203.0.113.5:51820") == 0);
                CHECK(loaded.kill_switch.exempt_count == 1 &&
                      exempted(&loaded.kill_switch, "wg0"));
                CHECK(loaded.kill_switch.block_on_stop == 1);
                CHECK(strstr(loaded.settings.interfaces, "eth0 0") != NULL);
                loaded.settings.section = 0;
                frames(ui, &loaded, fd.path, 2);
                CHECK(ui_draw_nonempty(ui));
                CHECK(cui_get_rect(ui, cui_make_id(
                      ui, "kill-switch-settings")).w > 0);
                (void)snprintf(label, sizeof label, text.ks_iface_format,
                               "eth0");
                r = cui_get_rect(ui, ui_switch_id(label));
                CHECK(r.w > 0 && r.h > 0);
                cui_input_mouse_move(ui, r.x + r.w / 2, r.y + r.h / 2);
                frames(ui, &loaded, fd.path, 1);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
                frames(ui, &loaded, fd.path, 1);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
                frames(ui, &loaded, fd.path, 2);
                CHECK(loaded.kill_switch.dirty == 1);
                CHECK(exempted(&loaded.kill_switch, "eth0"));
                /* D7: arm-at-startup switch defaults off and toggles. */
                CHECK(loaded.kill_switch.arm_at_startup == 0);
                r = cui_get_rect(ui, ui_switch_id(text.ks_arm_at_startup));
                CHECK(r.w > 0 && r.h > 0);
                cui_input_mouse_move(ui, r.x + r.w / 2, r.y + r.h / 2);
                frames(ui, &loaded, fd.path, 1);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
                frames(ui, &loaded, fd.path, 1);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
                frames(ui, &loaded, fd.path, 2);
                CHECK(loaded.kill_switch.arm_at_startup == 1);
                CHECK(loaded.kill_switch.dirty == 1);
                /* D8: block-on-stop switch is drawn and toggles its state. */
                r = cui_get_rect(ui, ui_switch_id(text.ks_block_on_stop));
                CHECK(r.w > 0 && r.h > 0);
                cui_input_mouse_move(ui, r.x + r.w / 2, r.y + r.h / 2);
                frames(ui, &loaded, fd.path, 1);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, true);
                frames(ui, &loaded, fd.path, 1);
                cui_input_mouse_button(ui, CUI_MOUSE_LEFT, false);
                frames(ui, &loaded, fd.path, 2);
                CHECK(loaded.kill_switch.block_on_stop == 0);
                CHECK(loaded.kill_switch.dirty == 1);
                ui_fake_stop(&fd);
            }
        }
        if (ui)
            cui_destroy(ui);
        if (sw)
            cui_sw_destroy(sw);
    }

    if (failed) {
        printf("kill switch UI: %d check(s) failed\n", failed);
        return 1;
    }
    printf("kill switch UI: all checks passed\n");
    return 0;
}
