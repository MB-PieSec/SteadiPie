#ifndef MW_TZ_H
#define MW_TZ_H

#include <mw/err.h>
#include <mw/ipc_proto.h>
#include <stddef.h>

/* Timezone management (F5, task M8.1). The OS has one clock, so this module
 * only changes which zone the system reports: the clock and NTP are never
 * touched, and true per-site system timezones stay impossible.
 *
 * All OS access sits behind mw_tz_backend so Windows can use the same state
 * logic. Linux reads /etc/localtime and writes through timedatectl (execve with
 * an argument vector, never a shell), the same choice D7 made for resolvectl.
 * Windows uses the registry and SetDynamicTimeZoneInformation; its ids are
 * native Windows time-zone key names (e.g. "Central Standard Time"), not IANA.
 *
 * mw_tz_state stores the zone that was in effect before the first change and
 * can put it back. It refuses to change anything while it cannot tell what the
 * original is: a change that cannot be undone is not offered. The state is
 * memory only; M8.2 saves it with the settings and reverts on shutdown. */

#define MW_TZ_ID_MAX MW_IPC_TZ_ID_MAX

typedef struct mw_tz_backend {
    const char *name;
    /* The zone the system is set to, as an IANA id in id. MW_ERR_NOTFOUND when
     * it cannot be told (no /etc/localtime and no /etc/timezone). */
    mw_err (*get)(char *id, size_t cap);
    /* Sets the zone. Refuses anything mw_tz_validate rejects, so a backend is
     * never handed a string that could name a path. */
    mw_err (*set)(const char *id);
} mw_tz_backend;

/* Linux: /etc/localtime (readlink/realpath, with /etc/timezone as fallback)
 * and the timedatectl CLI. Needs root, which the daemon has. */
#ifndef _WIN32
extern const mw_tz_backend mw_tz_backend_linux;
#endif
/* Windows: Get/SetDynamicTimeZoneInformation and the Time Zones registry key.
 * Needs SeTimeZonePrivilege (the service runs as LocalSystem). */
#ifdef _WIN32
extern const mw_tz_backend mw_tz_backend_win32;
#endif
/* Mock (D5c): file-backed get/set driven by MW_TZ_MOCK_FILE/
 * MW_TZ_MOCK_FAIL_FILE, so a test can change the "live" zone (or make it
 * unreadable) without ever touching the real system clock, /etc/localtime
 * or timedatectl. Test-only; selected only via an explicit --tz-backend
 * mock flag, never the default. */
extern const mw_tz_backend mw_tz_backend_mock;

/* Linux: a zone id is 1..MW_TZ_ID_MAX-1 bytes from [A-Za-z0-9_+/-], with no
 * leading, trailing or doubled slash, no "." at all (a dot would allow leaving
 * the zoneinfo tree), and it must exist under /usr/share/zoneinfo.
 * Windows: a printable ASCII Windows time-zone key name (no backslash, quote
 * or pipe) that exists under the Time Zones registry key.
 * Returns MW_ERR_INVALID for the shape and MW_ERR_NOTFOUND for an unknown but
 * well-formed id. */
mw_err mw_tz_validate(const char *id);

typedef struct mw_tz_state {
    const mw_tz_backend *backend;
    char original[MW_TZ_ID_MAX]; /* empty until captured */
    char applied[MW_TZ_ID_MAX];  /* empty = this process changed nothing */
} mw_tz_state;

void mw_tz_state_init(mw_tz_state *state, const mw_tz_backend *backend);

/* Remembers the zone in effect now. Later calls keep the first one, so the
 * original survives any number of profile changes. */
mw_err mw_tz_capture(mw_tz_state *state);

/* Captures if needed, then sets the zone. Nothing is set when the id is
 * invalid or the original cannot be read. */
mw_err mw_tz_apply(mw_tz_state *state, const char *id);

/* Sets the original zone back. A no-op when this process changed nothing, so
 * a manual change made outside the app is never overwritten. */
mw_err mw_tz_restore(mw_tz_state *state);

/* 1 while a zone applied by mw_tz_apply is in effect. */
int mw_tz_changed(const mw_tz_state *state);

#endif /* MW_TZ_H */
