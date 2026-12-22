/* The navigation shell: registry, sidebar and the content area. The frame
 * loop and the refreshing live in main.c. */
#include <mw/branding.h>
#include <mw/version.h>
#include <string.h>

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
        { text.settings, CUI_ICON_SETTINGS, text.section_system,
          MW_PAGE_SETTINGS, draw_settings },
    };
    int count = MW_PAGE_COUNT < max ? MW_PAGE_COUNT : max;

    memcpy(out, all, (size_t)count * sizeof all[0]);
    return count;
}

static void draw_sidebar(cui_ctx *ui, const page *pages, int count,
                         dashboard_state *d)
{
    mw_ui_gradient brand =
        mw_ui_gradient_of(MW_UI_BRAND,
                          cui_get_theme_mode(ui) == CUI_THEME_LIGHT);
    int i;

    cui_column(ui, .width = CUI_PX(224), .height = CUI_FILL,
               .pad_x = MW_UI_SPACE_2, .pad_y = MW_UI_SPACE_4,
               .gap = MW_UI_SPACE_2) {
        cui_gradient_text(ui, MW_PRODUCT_NAME, .font = CUI_FONT_MEDIUM,
                          .size = 18, .from = brand.from, .to = brand.to);
        cui_spacer(ui);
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
        if (!d->status_checked)
            cui_badge(ui, text.status_checking, .dot = true,
                      .tone = CUI_TONE_NEUTRAL);
        else if (d->version_mismatch)
            cui_badge(ui, text.status_version_mismatch, .dot = true,
                      .tone = CUI_TONE_DANGER);
        else
            cui_badge(ui, d->connected ? text.status_connected
                                       : text.status_unreachable,
                      .dot = true,
                      .tone = d->connected ? CUI_TONE_SUCCESS
                                           : CUI_TONE_DANGER);
        cui_secondary(ui, mw_version());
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
