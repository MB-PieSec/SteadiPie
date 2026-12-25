#ifndef MW_UI_DESKTOP_H
#define MW_UI_DESKTOP_H

#include <mw/err.h>

/* Per-user desktop session integration (XDG autostart). These functions only
 * touch the current user's config folder; they never talk to the daemon. */
int ui_autostart_available(void);
int ui_autostart_enabled(void);
mw_err ui_autostart_set(int enabled);

#endif /* MW_UI_DESKTOP_H */
