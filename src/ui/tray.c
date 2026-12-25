#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "tray.h"

typedef void (*tray_callback)(void);
typedef void (*tray_item_callback)(void *item, void *user);

typedef struct tray_gtk {
    int (*init_check)(int *argc, char ***argv);
    void *(*menu_new)(void);
    void *(*menu_item_new_with_label)(const char *label);
    void (*menu_shell_append)(void *shell, void *child);
    void (*widget_show_all)(void *widget);
    int (*main_iteration_do)(int blocking);
    unsigned long (*signal_connect_data)(void *instance, const char *signal,
                                         tray_callback callback,
                                         void *data, void *destroy_data,
                                         unsigned int flags);
} tray_gtk;

typedef struct tray_indicator_api {
    void *(*new_indicator)(const char *id, const char *icon_name,
                           int category);
    void (*set_status)(void *indicator, int status);
    void (*set_menu)(void *indicator, void *menu);
    void (*set_title)(void *indicator, const char *title);
    void (*set_icon_full)(void *indicator, const char *icon_name,
                          const char *icon_desc);
    void (*set_secondary_activate_target)(void *indicator, void *item);
} tray_indicator_api;

struct ui_tray {
    tray_gtk gtk;
    tray_indicator_api api;
    void *indicator;
    void *menu;
    void *open_item;
    int action;
};

typedef struct tray_item_ctx {
    ui_tray *tray;
    int action;
} tray_item_ctx;

static int load_symbol(void *lib, const char *name, void *out, size_t size)
{
    void *sym = dlsym(lib, name);

    if (!sym || size != sizeof sym)
        return 0;
    memcpy(out, &sym, sizeof sym);
    return 1;
}

#define LOAD_SYM(lib, object, field, name) \
    load_symbol((lib), (name), &(object).field, sizeof (object).field)

static int load_gtk(tray_gtk *g)
{
    void *gtk = dlopen("libgtk-3.so.0", RTLD_NOW | RTLD_GLOBAL);
    void *gobj = dlopen("libgobject-2.0.so.0", RTLD_NOW | RTLD_GLOBAL);

    if (!gtk || !gobj)
        return 0;
    if (!LOAD_SYM(gtk, *g, init_check, "gtk_init_check") ||
        !LOAD_SYM(gtk, *g, menu_new, "gtk_menu_new") ||
        !LOAD_SYM(gtk, *g, menu_item_new_with_label,
                  "gtk_menu_item_new_with_label") ||
        !LOAD_SYM(gtk, *g, menu_shell_append, "gtk_menu_shell_append") ||
        !LOAD_SYM(gtk, *g, widget_show_all, "gtk_widget_show_all") ||
        !LOAD_SYM(gtk, *g, main_iteration_do, "gtk_main_iteration_do") ||
        !LOAD_SYM(gobj, *g, signal_connect_data, "g_signal_connect_data"))
        return 0;
    return 1;
}

static int load_indicator(tray_indicator_api *a)
{
    void *lib = dlopen("libayatana-appindicator3.so.1",
                       RTLD_NOW | RTLD_GLOBAL);

    if (!lib)
        lib = dlopen("libappindicator3.so.1", RTLD_NOW | RTLD_GLOBAL);
    if (!lib)
        return 0;
    if (!LOAD_SYM(lib, *a, new_indicator, "app_indicator_new") ||
        !LOAD_SYM(lib, *a, set_status, "app_indicator_set_status") ||
        !LOAD_SYM(lib, *a, set_menu, "app_indicator_set_menu") ||
        !LOAD_SYM(lib, *a, set_title, "app_indicator_set_title") ||
        !LOAD_SYM(lib, *a, set_icon_full, "app_indicator_set_icon_full"))
        return 0;
    /* Optional in older libappindicator releases. */
    (void)LOAD_SYM(lib, *a, set_secondary_activate_target,
                   "app_indicator_set_secondary_activate_target");
    return 1;
}

static tray_callback callback_pointer(tray_item_callback fn)
{
    tray_callback out;

    if (sizeof out != sizeof fn)
        return NULL;
    memcpy(&out, &fn, sizeof out);
    return out;
}

static void tray_item_activate(void *item, void *user)
{
    tray_item_ctx *ctx = user;

    (void)item;
    if (ctx && ctx->tray)
        ctx->tray->action = ctx->action;
}

/* The menu item context array lives right after ui_tray so one allocation
 * keeps its lifetime tied to the tray. */
static void free_tray(ui_tray *tray)
{
    free(tray);
}

ui_tray *ui_tray_create(const char *app_id, const char *icon_name,
                        const char *title, const ui_tray_labels *labels)
{
    ui_tray *tray;
    tray_item_ctx *ctxs;
    static const int actions[] = {
        UI_TRAY_OPEN, UI_TRAY_SETTINGS, UI_TRAY_EVENT_LOG, UI_TRAY_QUIT
    };
    const char *items[4];
    int argc = 0;
    char *argv_storage[1] = { NULL };
    char **argv = argv_storage;
    int i;

    if (!app_id || !icon_name || !title || !labels)
        return NULL;
    items[0] = labels->open;
    items[1] = labels->settings;
    items[2] = labels->event_log;
    items[3] = labels->quit;
    for (i = 0; i < 4; i++)
        if (!items[i])
            return NULL;
    tray = calloc(1, sizeof *tray + 4 * sizeof(tray_item_ctx));
    if (!tray)
        return NULL;
    if (!load_gtk(&tray->gtk) || !load_indicator(&tray->api)) {
        free_tray(tray);
        return NULL;
    }
    if (!tray->gtk.init_check(&argc, &argv)) {
        free_tray(tray);
        return NULL;
    }
    tray->menu = tray->gtk.menu_new();
    if (!tray->menu) {
        free_tray(tray);
        return NULL;
    }
    ctxs = (tray_item_ctx *)(tray + 1);
    for (i = 0; i < 4; i++) {
        void *item = tray->gtk.menu_item_new_with_label(items[i]);

        if (!item)
            break;
        ctxs[i].tray = tray;
        ctxs[i].action = actions[i];
        if (tray->gtk.signal_connect_data(
                item, "activate", callback_pointer(tray_item_activate),
                &ctxs[i], NULL, 0) == 0)
            break;
        tray->gtk.menu_shell_append(tray->menu, item);
        if (i == 0)
            tray->open_item = item;
    }
    if (i != 4) {
        free_tray(tray);
        return NULL;
    }
    tray->gtk.widget_show_all(tray->menu);
    tray->indicator = tray->api.new_indicator(app_id, icon_name, 0);
    if (!tray->indicator) {
        free_tray(tray);
        return NULL;
    }
    tray->api.set_title(tray->indicator, title);
    tray->api.set_icon_full(tray->indicator, icon_name, title);
    tray->api.set_menu(tray->indicator, tray->menu);
    if (tray->api.set_secondary_activate_target)
        tray->api.set_secondary_activate_target(tray->indicator,
                                               tray->open_item);
    tray->api.set_status(tray->indicator, 1);
    return tray;
}

void ui_tray_poll(ui_tray *tray)
{
    int i;

    if (!tray || !tray->gtk.main_iteration_do)
        return;
    for (i = 0; i < 64; i++)
        if (!tray->gtk.main_iteration_do(0))
            break;
}

ui_tray_action ui_tray_take_action(ui_tray *tray)
{
    ui_tray_action action;

    if (!tray)
        return UI_TRAY_NONE;
    action = (ui_tray_action)tray->action;
    tray->action = UI_TRAY_NONE;
    return action;
}

void ui_tray_destroy(ui_tray *tray)
{
    if (!tray)
        return;
    if (tray->api.set_status && tray->indicator)
        tray->api.set_status(tray->indicator, 0);
    free_tray(tray);
}
