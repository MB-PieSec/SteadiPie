#ifndef MW_UI_REFRESH_H
#define MW_UI_REFRESH_H

#include "state.h"

/* D2: UI connection lifecycle and the one-second refresh. */
#define MW_UI_IPC_TIMEOUT_MS     250
#define MW_UI_REFRESH_BUDGET_MS  400
#define MW_UI_BACKOFF_MIN_MS     1000u
#define MW_UI_BACKOFF_MAX_MS     8000u

/* Runs one bounded refresh pass: hello/status, re-reads all pages, clears
 * stale daemon data on failure/restart, and updates the backoff schedule. */
void dashboard_refresh(const char *socket_path, dashboard_state *d, double now);

#endif /* MW_UI_REFRESH_H */
