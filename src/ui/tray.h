#ifndef MW_UI_TRAY_H
#define MW_UI_TRAY_H

/* System tray indicator, loaded at runtime from the desktop's Ayatana
 * AppIndicator library. It stays optional: if the library or session bus is
 * missing, ui_tray_create returns NULL and the app keeps its old behavior. */
typedef enum ui_tray_action {
    UI_TRAY_NONE = 0,
    UI_TRAY_OPEN,
    UI_TRAY_SETTINGS,
    UI_TRAY_EVENT_LOG,
    UI_TRAY_QUIT
} ui_tray_action;

typedef struct ui_tray_labels {
    const char *open;
    const char *settings;
    const char *event_log;
    const char *quit;
} ui_tray_labels;

typedef struct ui_tray ui_tray;

ui_tray *ui_tray_create(const char *app_id, const char *icon_name,
                        const char *title, const ui_tray_labels *labels);
void ui_tray_poll(ui_tray *tray);
ui_tray_action ui_tray_take_action(ui_tray *tray);
void ui_tray_destroy(ui_tray *tray);

#endif /* MW_UI_TRAY_H */
