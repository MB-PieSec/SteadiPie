/* Mock timezone backend (D5c): exercises mw_tz_state's apply/capture/
 * restore logic and the daemon's independent-live-read truth check without
 * ever touching the real system clock, /etc/localtime or timedatectl. Like
 * fw_mock.c, it never touches the host; unlike fw_mock.c it has no per-call
 * ctx (mw_tz_backend's get/set take none), so its state -- the "live" zone
 * and an optional read failure -- lives in files named by environment
 * variables, set before the daemon using this backend is exec()'d. A test
 * can then change the "live" zone out from under an already-running daemon
 * (simulating the zone being changed by something outside the app) by
 * writing straight to MW_TZ_MOCK_FILE, the same way a real external change
 * would rewrite /etc/localtime. */
#include <mw/tz.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Test fault injection, mirroring fw_mock.c's MW_FW_MOCK_FAIL_FILE: while
 * the named file exists, get() fails as if the live zone could not be read
 * (no /etc/localtime, no /etc/timezone), independent of whatever was set. */
static int mock_fail_requested(void)
{
    const char *path = getenv("MW_TZ_MOCK_FAIL_FILE");

    return path && path[0] != '\0' && access(path, F_OK) == 0;
}

/* The file standing in for /etc/localtime: its content is the "live" zone
 * id, exactly as far as get() is concerned. Never configured -> get() fails
 * closed (MW_ERR_NOTFOUND) rather than inventing a zone, and set() refuses
 * (MW_ERR_IO) rather than writing to some unconfigured, possibly-real
 * path. */
static const char *mock_file_path(void)
{
    const char *path = getenv("MW_TZ_MOCK_FILE");

    return (path && path[0] != '\0') ? path : NULL;
}

static mw_err tz_mock_get(char *id, size_t cap)
{
    const char *path = mock_file_path();
    FILE *fp;
    size_t used;
    size_t i;

    if (!id || cap == 0)
        return MW_ERR_INVALID;
    id[0] = '\0';
    if (!path || mock_fail_requested())
        return path ? MW_ERR_IO : MW_ERR_NOTFOUND;
    fp = fopen(path, "r");
    if (!fp)
        return MW_ERR_NOTFOUND;
    used = fread(id, 1, cap - 1, fp);
    (void)fclose(fp);
    id[used] = '\0';
    for (i = 0; i < used; i++) {
        if (id[i] == '\n' || id[i] == '\r') {
            id[i] = '\0';
            break;
        }
    }
    return id[0] != '\0' ? MW_OK : MW_ERR_NOTFOUND;
}

static mw_err tz_mock_set(const char *id)
{
    const char *path = mock_file_path();
    FILE *fp;

    if (!id)
        return MW_ERR_INVALID;
    if (!path || mock_fail_requested())
        return MW_ERR_IO;
    fp = fopen(path, "w");
    if (!fp)
        return MW_ERR_IO;
    if (fputs(id, fp) < 0) {
        (void)fclose(fp);
        return MW_ERR_IO;
    }
    return fclose(fp) == 0 ? MW_OK : MW_ERR_IO;
}

const mw_tz_backend mw_tz_backend_mock = {
    .name = "mock",
    .get = tz_mock_get,
    .set = tz_mock_set,
};
