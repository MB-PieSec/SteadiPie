/* Window activation for the site-mismatch warning. CUI has no raise call:
 * restore unminimizes, then the X11 backend gets the same EWMH active-window
 * request a taskbar click sends so a background window comes to the front.
 * On the optional Wayland/sdl2 backend only restore runs; Wayland compositors
 * control focus and do not let a client raise itself. */
#include <cui/cui_app.h>
#include "window.h"

#ifdef __linux__
#include <stdint.h>
#include <string.h>
#include <X11/Xlib.h>
#endif

void ui_window_bring_to_front(cui_app *app)
{
    if (!app)
        return;
    if (cui_app_window_state(app) == CUI_WINDOW_MINIMIZED)
        cui_app_restore(app);
#ifdef __linux__
    if (strcmp(cui_app_backend(app), "x11") == 0) {
        Display *dpy = XOpenDisplay(NULL);
        Window win = (Window)(uintptr_t)cui_app_native_window(app);

        if (dpy && win) {
            XWindowAttributes attr;

            if (XGetWindowAttributes(dpy, win, &attr)) {
                XEvent ev;

                memset(&ev, 0, sizeof ev);
                ev.xclient.type = ClientMessage;
                ev.xclient.window = win;
                ev.xclient.message_type =
                    XInternAtom(dpy, "_NET_ACTIVE_WINDOW", False);
                ev.xclient.format = 32;
                ev.xclient.data.l[0] = 2; /* pager: raise despite focus stealing policy */
                ev.xclient.data.l[1] = CurrentTime;
                ev.xclient.data.l[2] = 0;
                XSendEvent(dpy, attr.root, False,
                           SubstructureRedirectMask | SubstructureNotifyMask,
                           &ev);
                XRaiseWindow(dpy, win);
                XFlush(dpy);
            }
        }
        if (dpy)
            XCloseDisplay(dpy);
    }
#endif
}
