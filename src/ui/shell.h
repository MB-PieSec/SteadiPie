#ifndef MW_UI_SHELL_H
#define MW_UI_SHELL_H

#include <cui/cui.h>

#include "state.h"

/* The navigation has no page logic of its own: a page is one entry here plus
 * its module (DESIGN.md §3.2). */
typedef struct page {
    const char *label;
    const char *icon;
    const char *section;
    int id;
    void (*draw)(cui_ctx *ui, const char *socket_path, dashboard_state *d);
} page;

/* Page ids are also the tab numbers the one-second refresh tests (settings 2,
 * profiles 3); the sidebar order below is different. */
enum {
    MW_PAGE_DASHBOARD = 0,
    MW_PAGE_EVENT_LOG = 1,
    MW_PAGE_SETTINGS = 2,
    MW_PAGE_PROFILES = 3,
    MW_PAGE_RULES = 4,
    MW_PAGE_HISTORY = 5,
    MW_PAGE_APPS = 6,
    MW_PAGE_BROWSER = 7,
    MW_PAGE_LEAK = 8,
    MW_PAGE_HEALTH = 9,
    MW_PAGE_COUNT = 10
};

/* Fills out with the pages in navigation order; returns how many. */
int shell_pages(page *out, int max);
/* The sidebar and the selected page in its own scroll area. Clicks on a
 * navigation item set d->tab. */
void draw_content(cui_ctx *ui, const page *pages, int count,
                  const char *socket_path, dashboard_state *d);

#endif /* MW_UI_SHELL_H */
