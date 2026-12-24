#ifndef MW_UI_WINDOW_H
#define MW_UI_WINDOW_H

#include <cui/cui_app.h>

/* Brings the dashboard window forward on X11, unminimizing it first if
 * needed. Other CUI backends only unminimize (the compositor controls focus). */
void ui_window_bring_to_front(cui_app *app);

#endif
