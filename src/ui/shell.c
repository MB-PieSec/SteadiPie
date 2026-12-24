/* The navigation shell: registry, sidebar and the content area. The frame
 * loop and the refreshing live in main.c. */
#include <mw/branding.h>
#include <mw/version.h>
#include <stdio.h>
#include <string.h>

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

static void draw_sidebar(cui_ctx *ui, const page *pages, int count,
                         dashboard_state *d)
{
    mw_ui_gradient brand =
        mw_ui_gradient_of(MW_UI_BRAND,
                          cui_get_theme_mode(ui) == CUI_THEME_LIGHT);
    cui_theme *theme = cui_theme_get(ui);
    int i;

    cui_column(ui, .id = "sidebar", .width = CUI_PX(224),
               .height = CUI_FILL, .pad_x = MW_UI_SPACE_2,
               .pad_y = MW_UI_SPACE_2, .gap = MW_UI_SPACE_1) {
        cui_gradient_text(ui, MW_PRODUCT_NAME, .font = CUI_FONT_MEDIUM,
                          .size = 18, .from = brand.from, .to = brand.to);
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
        /* Compact footer card (RD5): keeps the status, version and metadata
         * together with a clear boundary without stealing height from the
         * navigation at the 600px minimum. */
        cui_column(ui, .id = "sidebar-footer", .width = CUI_FILL,
                   .pad_x = MW_UI_SPACE_2, .pad_y = MW_UI_SPACE_1,
                   .gap = MW_UI_SPACE_1,
                   .bg = cui_color_of(ui, CUI_COLOR_SURFACE),
                   .border = 1, .radius = theme->radius_control) {
            cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_2,
                    .align = CUI_ALIGN_CENTER) {
                cui_badge(ui, shell_link_label(d), .dot = true,
                          .tone = shell_link_tone(d));
                cui_spacer(ui);
                cui_muted(ui, mw_version());
            }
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
