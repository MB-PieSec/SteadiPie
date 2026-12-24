/* The navigation shell: registry, sidebar and the content area. The frame
 * loop and the refreshing live in main.c. */
#include <cui/cui_app.h>
#include <mw/branding.h>
#include <mw/version.h>
#include <stdio.h>
#include <string.h>

#include "brand_assets.h"
#include "daemon_client.h"
#include "palette.h"
#include "shell.h"
#include "ui.h"

int shell_pages(page *out, int max)
{
    const page all[MW_PAGE_COUNT] = {
        { text.dashboard, CUI_ICON_LAYOUT_DASHBOARD, text.section_protection,
          MW_PAGE_DASHBOARD, draw_dashboard },
        { text.profiles, CUI_ICON_USERS, text.section_protection,
          MW_PAGE_PROFILES, draw_profiles },
        { text.rules, CUI_ICON_FILTER, text.section_protection,
          MW_PAGE_RULES, draw_rules },
        { text.history, CUI_ICON_HISTORY, text.section_protection,
          MW_PAGE_HISTORY, draw_history },
        { text.apps, CUI_ICON_GRID_3X3, text.section_tools,
          MW_PAGE_APPS, draw_apps },
        { text.browser, CUI_ICON_GLOBE, text.section_tools,
          MW_PAGE_BROWSER, draw_browser },
        { text.leak_test, CUI_ICON_SHIELD, text.section_tools,
          MW_PAGE_LEAK, draw_leak },
        { text.event_log, CUI_ICON_LIST, text.section_tools,
          MW_PAGE_EVENT_LOG, draw_event_log },
        { text.health_title, CUI_ICON_SHIELD, text.section_system,
          MW_PAGE_HEALTH, draw_health },
        { text.settings, CUI_ICON_SETTINGS, text.section_system,
          MW_PAGE_SETTINGS, draw_settings },
    };
    int count = MW_PAGE_COUNT < max ? MW_PAGE_COUNT : max;

    memcpy(out, all, (size_t)count * sizeof all[0]);
    return count;
}

static const char *shell_link_label(const dashboard_state *d)
{
    switch (ui_link_state_of(d)) {
    case UI_LINK_CHECKING:
    case UI_LINK_CONNECTING:
        return text.status_connecting;
    case UI_LINK_CONNECTED:
        return text.status_connected;
    case UI_LINK_VERSION_MISMATCH:
        return text.status_version_mismatch;
    case UI_LINK_PERMISSION_DENIED:
        return text.status_permission_denied;
    case UI_LINK_UNRESPONSIVE:
        return text.status_unresponsive;
    case UI_LINK_CONNECTION_FAILED:
        return text.status_connection_failed;
    case UI_LINK_NOT_RUNNING:
    default:
        return text.status_not_running;
    }
}

static cui_tone shell_link_tone(const dashboard_state *d)
{
    switch (ui_link_state_of(d)) {
    case UI_LINK_CHECKING:
    case UI_LINK_CONNECTING:
        return CUI_TONE_NEUTRAL;
    case UI_LINK_CONNECTED:
        return CUI_TONE_SUCCESS;
    default:
        return CUI_TONE_DANGER;
    }
}

/* Formats the age of the last successful refresh. Returns 0 when no refresh
 * has ever succeeded. */
static int shell_updated_line(const dashboard_state *d, double now,
                              char *out, size_t cap)
{
    double age;

    if (!out || cap == 0)
        return 0;
    out[0] = '\0';
    if (!d->have_updated)
        return 0;
    age = ui_updated_age(d, now);
    if (age < 1.0)
        (void)snprintf(out, cap, "%s", text.last_updated_now);
    else if (age < 60.0)
        (void)snprintf(out, cap, text.last_updated_seconds_format,
                       (unsigned long long)age);
    else if (age < 3600.0)
        (void)snprintf(out, cap, text.last_updated_minutes_format,
                       (unsigned long long)(age / 60.0));
    else
        (void)snprintf(out, cap, text.last_updated_hours_format,
                       (unsigned long long)(age / 3600.0));
    return 1;
}

/* Sidebar links. The repository URL uses the branded product name so the
 * source has no product-name literal; the donation link opens the verified
 * Ethereum Mainnet address on Etherscan rather than relying on a custom
 * ethereum: URL handler being installed. */
static const char sidebar_repo_url[] =
    "https://github.com/MB-PieSec/" MW_PRODUCT_NAME;
static const char sidebar_donate_url[] =
    "https://etherscan.io/address/" \
    "0x185d943F4E9964038F656578412710212b8b4B29";

static void shell_version_text(char *out, size_t cap)
{
    if (!out || cap == 0)
        return;
    (void)snprintf(out, cap, "%s %s", mw_version(), text.version_beta);
}

static void sidebar_assets(cui_ctx *ui, dashboard_state *d)
{
    if (d->brand_ui == ui)
        return;
    d->brand_ui = ui;
    d->brand_logo_light = cui_image_create(ui, MW_UI_LOGO_PX, MW_UI_LOGO_PX,
                                           mw_ui_logo_light_rgba());
    d->brand_logo_dark = cui_image_create(ui, MW_UI_LOGO_PX, MW_UI_LOGO_PX,
                                          mw_ui_logo_dark_rgba());
    d->brand_github = cui_image_create(ui, MW_UI_GITHUB_PX,
                                       MW_UI_GITHUB_PX, mw_ui_github_rgba());
    d->brand_heart = cui_image_create(ui, MW_UI_HEART_PX,
                                      MW_UI_HEART_PX, mw_ui_heart_rgba());
}

typedef struct sidebar_icon_paint {
    cui_texture tex;
    cui_id id;
} sidebar_icon_paint;

typedef struct sidebar_donate_paint {
    cui_texture heart;
    cui_id id;
} sidebar_donate_paint;

static bool pointer_over(cui_ctx *ui, cui_rect r)
{
    cui_vec2 m = cui_mouse_pos(ui);

    return m.x >= r.x && m.x <= r.x + r.w && m.y >= r.y &&
           m.y <= r.y + r.h;
}

static void sidebar_focus_paint(cui_ctx *ui, cui_rect r, cui_id id)
{
    if (cui_focus_visible(ui, id))
        cui_draw_rect_border(ui, r, CUI_CORNERS(7), (cui_color){ 0 },
                             cui_color_of(ui, CUI_TOKEN_COLOR(
                                                   CUI_TOKEN_FOCUS_RING)),
                             2.0f);
}

static void paint_github_link(cui_ctx *ui, cui_rect r, void *user)
{
    const sidebar_icon_paint *p = user;
    bool hover = pointer_over(ui, r);

    if (hover)
        cui_draw_rect(ui, r, CUI_CORNERS(7),
                      cui_color_of(ui, CUI_COLOR_HOVER));
    sidebar_focus_paint(ui, r, p->id);
    if (p->tex) {
        float side = 16.0f;
        cui_rect ir = { r.x + (r.w - side) * 0.5f,
                        r.y + (r.h - side) * 0.5f, side, side };
        cui_color tint = hover ? cui_color_of(ui, CUI_COLOR_FOREGROUND)
                               : cui_color_of(ui, CUI_COLOR_TEXT_SECONDARY);

        cui_draw_image(ui, p->tex, ir, (cui_rect){ 0, 0, 1, 1 },
                       CUI_CORNERS(0), tint);
    }
}

static void paint_donate_link(cui_ctx *ui, cui_rect r, void *user)
{
    const sidebar_donate_paint *p = user;
    cui_theme *theme = cui_theme_get(ui);
    bool hover = pointer_over(ui, r);
    float emoji = 15.0f;
    cui_rect er = { r.x + 5.0f, r.y + (r.h - emoji) * 0.5f, emoji, emoji };
    float ts = theme->text_sm * theme->font_scale;
    cui_color fg = hover ? cui_color_of(ui, CUI_COLOR_FOREGROUND)
                         : cui_color_of(ui, CUI_COLOR_TEXT_SECONDARY);

    if (hover)
        cui_draw_rect(ui, r, CUI_CORNERS(7),
                      cui_color_of(ui, CUI_COLOR_HOVER));
    sidebar_focus_paint(ui, r, p->id);
    if (p->heart)
        cui_draw_image(ui, p->heart, er, (cui_rect){ 0, 0, 1, 1 },
                       CUI_CORNERS(0), (cui_color){ 255, 255, 255, 255 });
    cui_draw_text(ui, CUI_FONT_MEDIUM, ts,
                  (cui_vec2){ r.x + 5.0f + emoji + 5.0f,
                              r.y + (r.h - ts) * 0.5f },
                  fg, text.donate, -1);
}

static void sidebar_github_link(cui_ctx *ui, dashboard_state *d)
{
    cui_id id = cui_make_id(ui, "github-link");
    sidebar_icon_paint paint = { d->brand_github, id };
    cui_canvas_result r = cui_canvas_ex(
        ui, "github-link", CUI_PX(24), CUI_PX(24), paint_github_link,
        &paint, sizeof paint,
        &(cui_canvas_opts){ .focusable = true });

    if (r.hovered)
        cui_set_cursor(ui, CUI_CURSOR_HAND);
    cui_tooltip(ui, text.github_tooltip);
    if (r.clicked)
        (void)cui_app_open_url(sidebar_repo_url);
}

static void sidebar_donate_link(cui_ctx *ui, dashboard_state *d)
{
    cui_id id = cui_make_id(ui, "donate-link");
    sidebar_donate_paint paint = { d->brand_heart, id };
    cui_theme *theme = cui_theme_get(ui);
    float ts = theme->text_sm * theme->font_scale;
    float width = 5.0f + 15.0f + 5.0f +
                  cui_measure_text(ui, CUI_FONT_MEDIUM, ts, text.donate,
                                   -1).width +
                  6.0f;
    cui_canvas_result r = cui_canvas_ex(
        ui, "donate-link", CUI_PX(width), CUI_PX(24), paint_donate_link,
        &paint, sizeof paint,
        &(cui_canvas_opts){ .focusable = true });

    if (r.hovered)
        cui_set_cursor(ui, CUI_CURSOR_HAND);
    if (r.clicked)
        (void)cui_app_open_url(sidebar_donate_url);
}

static void draw_sidebar(cui_ctx *ui, const page *pages, int count,
                         dashboard_state *d)
{
    int light_theme = cui_get_theme_mode(ui) == CUI_THEME_LIGHT;
    mw_ui_gradient brand = mw_ui_gradient_of(MW_UI_BRAND, light_theme);
    cui_theme *theme = cui_theme_get(ui);
    cui_texture logo;
    char version[64];
    int i;

    sidebar_assets(ui, d);
    logo = light_theme ? d->brand_logo_dark : d->brand_logo_light;
    shell_version_text(version, sizeof version);
    cui_column(ui, .id = "sidebar", .width = CUI_PX(224),
               .height = CUI_FILL, .pad_x = MW_UI_SPACE_2,
               .pad_y = MW_UI_SPACE_2) {
        cui_row(ui, .id = "sidebar-brand", .width = CUI_FILL,
                .gap = MW_UI_SPACE_2, .align = CUI_ALIGN_CENTER) {
            cui_image(ui, logo, .width = CUI_PX(30), .height = CUI_PX(30));
            cui_gradient_text(ui, MW_PRODUCT_NAME, .font = CUI_FONT_MEDIUM,
                              .size = 18, .from = brand.from,
                              .to = brand.to);
        }
        for (i = 0; i < count; i++) {
            if (i == 0 || strcmp(pages[i].section, pages[i - 1].section) != 0)
                cui_nav_section(ui, pages[i].section);
            /* One group for every item, so the highlight glides across
             * sections instead of jumping. */
            if (cui_nav_item(ui, pages[i].label, .icon = pages[i].icon,
                             .selected = d->tab == pages[i].id))
                d->tab = pages[i].id;
        }
        cui_spacer(ui);
        cui_gap(ui, MW_UI_SPACE_1);
        cui_row(ui, .id = "sidebar-links", .width = CUI_FILL,
                .gap = MW_UI_SPACE_2, .align = CUI_ALIGN_CENTER) {
            sidebar_github_link(ui, d);
            sidebar_donate_link(ui, d);
            cui_spacer(ui);
            cui_text(ui, version, .font = CUI_FONT_BODY,
                     .size = theme->text_sm,
                     .color = CUI_COLOR_TEXT_MUTED, .nowrap = true);
        }
        cui_gap(ui, MW_UI_SPACE_1);
        /* Compact footer card (RD5): keeps the status, version and metadata
         * together with a clear boundary without stealing height from the
         * navigation at the 600px minimum. */
        cui_column(ui, .id = "sidebar-footer", .width = CUI_FILL,
                   .pad_x = MW_UI_SPACE_2, .pad_y = MW_UI_SPACE_1,
                   .gap = MW_UI_SPACE_1,
                   .bg = cui_color_of(ui, CUI_COLOR_SURFACE),
                   .border = 1, .radius = theme->radius_control) {
            cui_badge(ui, shell_link_label(d), .dot = true,
                      .tone = shell_link_tone(d));
            if (ui_link_state_of(d) != UI_LINK_CONNECTED &&
                ui_link_state_of(d) != UI_LINK_CHECKING &&
                ui_link_state_of(d) != UI_LINK_CONNECTING)
                cui_secondary(ui, text.status_retrying);
            {
                char updated[96];

                if (shell_updated_line(d, cui_time(ui), updated,
                                       sizeof updated)) {
                    if (ui_data_stale(d, cui_time(ui)))
                        cui_badge(ui, updated, .tone = CUI_TONE_WARNING,
                                  .size = CUI_SIZE_SM);
                    else
                        cui_secondary(ui, updated);
                }
            }
        }
        cui_gap(ui, MW_UI_SPACE_1);
        cui_text(ui, text.made_by, .font = CUI_FONT_BODY,
                 .size = theme->text_xs, .color = CUI_COLOR_TEXT_SECONDARY,
                 .align = CUI_TEXT_CENTER, .width = CUI_FILL);
    }
}

void draw_content(cui_ctx *ui, const page *pages, int count,
                  const char *socket_path, dashboard_state *d)
{
    int i;
    int current = 0;

    for (i = 0; i < count; i++)
        if (pages[i].id == d->tab)
            current = i;

    cui_row(ui, .width = CUI_FILL, .height = CUI_FILL,
            .align = CUI_ALIGN_STRETCH) {
        draw_sidebar(ui, pages, count, d);
        cui_separator(ui);
        cui_scroll(ui, .id = "content", .width = CUI_FILL,
                   .height = CUI_FILL) {
            pages[current].draw(ui, socket_path, d);
        }
    }
    /* Last, so it is on top of whichever page is open. */
    draw_mismatch_dialog(ui, socket_path, d);
}
