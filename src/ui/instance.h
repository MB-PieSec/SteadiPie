#ifndef MW_UI_INSTANCE_H
#define MW_UI_INSTANCE_H

/* Single-instance guard for the desktop UI. The first instance listens on a
 * per-user Unix socket in XDG_RUNTIME_DIR; a second launch asks it to come
 * forward and exits. Returns 0 when this process should exit, 1 when it owns
 * the instance, and -1 when the runtime directory is unavailable (continue
 * without the guard). */
typedef struct ui_instance ui_instance;

int ui_instance_acquire(ui_instance **instance);
/* True when another launch asked the running window to come forward. May be
 * called from the frame loop or the tray wait loop. */
int ui_instance_poll(ui_instance *instance);
void ui_instance_close(ui_instance *instance);

#endif /* MW_UI_INSTANCE_H */
