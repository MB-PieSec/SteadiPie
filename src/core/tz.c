/* Timezone state and validation (F5, task M8.1). The OS-specific half lives in
 * tz_linux.c; nothing here runs a command. */
#define _POSIX_C_SOURCE 200809L

#include <mw/tz.h>
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#ifndef _WIN32
#define MW_TZ_ZONEINFO "/usr/share/zoneinfo/"

/* The shape check, without touching the disk: this is what keeps a zone id
 * from ever becoming a path ("..", a leading slash, a newline for a CLI). */
static int id_shape_ok(const char *id)
{
    size_t i, len;

    if (!id || !id[0] || id[0] == '/')
        return 0;
    len = strlen(id);
    if (len >= MW_TZ_ID_MAX || id[len - 1] == '/')
        return 0;
    for (i = 0; i < len; i++) {
        char c = id[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '+' || c == '-' ||
              c == '/'))
            return 0;
        if (c == '/' && id[i + 1] == '/')
            return 0;
    }
    return 1;
}

mw_err mw_tz_validate(const char *id)
{
    char path[sizeof MW_TZ_ZONEINFO + MW_TZ_ID_MAX];
    int n;

    if (!id_shape_ok(id))
        return MW_ERR_INVALID;
    n = snprintf(path, sizeof path, "%s%s", MW_TZ_ZONEINFO, id);
    if (n < 0 || (size_t)n >= sizeof path)
        return MW_ERR_INVALID;
    /* R_OK, not F_OK: a zoneinfo entry that cannot be read cannot be used. */
    return access(path, R_OK) == 0 ? MW_OK : MW_ERR_NOTFOUND;
}
#endif /* !_WIN32 */

void mw_tz_state_init(mw_tz_state *state, const mw_tz_backend *backend)
{
    if (!state)
        return;
    memset(state, 0, sizeof *state);
    state->backend = backend;
}

mw_err mw_tz_capture(mw_tz_state *state)
{
    char id[MW_TZ_ID_MAX];
    mw_err rc;

    if (!state || !state->backend || !state->backend->get)
        return MW_ERR_INVALID;
    if (state->original[0])
        return MW_OK;
    rc = state->backend->get(id, sizeof id);
    if (rc != MW_OK)
        return rc;
    rc = mw_tz_validate(id);
    if (rc != MW_OK)
        return rc;
    (void)snprintf(state->original, sizeof state->original, "%s", id);
    return MW_OK;
}

mw_err mw_tz_apply(mw_tz_state *state, const char *id)
{
    mw_err rc;

    if (!state || !state->backend || !state->backend->set || !id)
        return MW_ERR_INVALID;
    rc = mw_tz_validate(id);
    if (rc != MW_OK)
        return rc;
    /* After a successful restore, 'original' is kept only for display. A
     * later apply must capture the system's current zone again so an external
     * zone change between restore and reapply is never overwritten. */
    if (!state->applied[0])
        state->original[0] = '\0';
    rc = mw_tz_capture(state);
    if (rc != MW_OK)
        return rc;
    rc = state->backend->set(id);
    if (rc != MW_OK)
        return rc;
    (void)snprintf(state->applied, sizeof state->applied, "%s", id);
    return MW_OK;
}

mw_err mw_tz_restore(mw_tz_state *state)
{
    mw_err rc;

    if (!state || !state->backend || !state->backend->set)
        return MW_ERR_INVALID;
    if (!state->applied[0])
        return MW_OK;
    rc = mw_tz_validate(state->original);
    if (rc != MW_OK)
        return rc;
    rc = state->backend->set(state->original);
    if (rc != MW_OK)
        return rc;
    state->applied[0] = '\0';
    return MW_OK;
}

int mw_tz_changed(const mw_tz_state *state)
{
    return state && state->applied[0] != '\0';
}
