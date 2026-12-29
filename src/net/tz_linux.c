/* Linux timezone backend (F5, M8.1): reads the zone from /etc/localtime (the
 * /usr/share/zoneinfo/<id> symlink) and writes through timedatectl.
 *
 * timedatectl is a CLI, not the D-Bus API F5 prefers, because this build host
 * has no sd-bus headers (decision D7, same reasoning as resolvectl). The call
 * goes through fork + execvp with an argument vector, never a shell, and the
 * id is validated by mw_tz_validate before it gets here, so it cannot smuggle
 * an option ("--help") or a path. */
#define _GNU_SOURCE

#include <mw/tz.h>
#include <mw/exec.h>
#include <mw/mem.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define MW_TZ_TIMEDATECTL "timedatectl"
#define MW_TZ_ZONEINFO    "/usr/share/zoneinfo/"
#define MW_TZ_LOCALTIME   "/etc/localtime"
#define MW_TZ_ZONE_FILE   "/etc/timezone"
#define MW_TZ_BUF         4096

/* Runs argv without a shell, like the resolvectl and nft backends. A missing
 * binary shows up as exit 127 from the child.
 * Bounded by the shared exec helper's timeout. */
static mw_err run(const char *const argv[])
{
    pid_t pid;
    int status;

    pid = fork();
    if (pid < 0)
        return MW_ERR_IO;
    if (pid == 0) {
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    if (mw_exec_finish(pid, -1, NULL, 0, NULL,
                       MW_EXEC_DEFAULT_TIMEOUT_MS, &status) != MW_OK)
        return MW_ERR_IO;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? MW_OK : MW_ERR_IO;
}

static mw_err tz_set(const char *id)
{
    /* --no-ask-password: the daemon has no terminal to answer a prompt. */
    const char *argv[5];
    mw_err rc;

    rc = mw_tz_validate(id);
    if (rc != MW_OK)
        return rc;
    argv[0] = MW_TZ_TIMEDATECTL;
    argv[1] = "--no-ask-password";
    argv[2] = "set-timezone";
    argv[3] = id;
    argv[4] = NULL;
    return run(argv);
}

/* "Asia/Tehran" out of a /usr/share/zoneinfo/<id> path. The zoneinfo root is
 * stripped first, so a symlinked /etc/localtime of any shape still resolves to
 * the zone it names. */
static int id_from_zoneinfo_path(const char *path, char *id, size_t cap)
{
    const char *p = strstr(path, MW_TZ_ZONEINFO);
    size_t len;

    if (!p)
        return 0;
    p += strlen(MW_TZ_ZONEINFO);
    if (!p[0])
        return 0;
    len = strlen(p);
    while (len > 0 && p[len - 1] == '/')
        len--;
    if (len == 0 || len >= cap)
        return 0;
    memcpy(id, p, len);
    id[len] = '\0';
    return 1;
}

static mw_err tz_get(char *id, size_t cap)
{
    char target[PATH_MAX];
    char zoneinfo[PATH_MAX];
    ssize_t n;
    size_t i;

    if (!id || cap == 0)
        return MW_ERR_INVALID;
    id[0] = '\0';

    /* Stub resolver (systemd-nss-myhostname): /etc/localtime resolves to a
     * file whose name carries no zone. */
    n = readlink(MW_TZ_LOCALTIME, target, sizeof target - 1);
    if (n >= 0) {
        target[n] = '\0';
        if (target[0] != '/') {
            char relative[PATH_MAX];

            if (snprintf(relative, sizeof relative, "/etc/%s", target) <
                    (int)sizeof relative &&
                realpath(relative, zoneinfo) &&
                id_from_zoneinfo_path(zoneinfo, id, cap))
                return MW_OK;
        } else if (realpath(target, zoneinfo) &&
                   id_from_zoneinfo_path(zoneinfo, id, cap)) {
            return MW_OK;
        }
    } else {
        (void)snprintf(target, sizeof target, "%s", MW_TZ_LOCALTIME);
        if (realpath(target, zoneinfo) &&
            id_from_zoneinfo_path(zoneinfo, id, cap))
            return MW_OK;
    }

    /* A copied file, or a "TZif" without a name: fall back to the file Debian
     * and friends keep. */
    {
        char buf[MW_TZ_BUF];
        FILE *fp = fopen(MW_TZ_ZONE_FILE, "r");
        size_t used;

        if (!fp)
            return MW_ERR_NOTFOUND;
        used = fread(buf, 1, sizeof buf - 1, fp);
        (void)fclose(fp);
        buf[used] = '\0';
        for (i = 0; i < used; i++) {
            if (buf[i] == '\n' || buf[i] == '\r') {
                buf[i] = '\0';
                break;
            }
        }
        if (buf[0] == '\0' || strlen(buf) >= cap)
            return MW_ERR_NOTFOUND;
        {
            mw_err rc = mw_tz_validate(buf);

            if (rc != MW_OK)
                return rc;
        }
        (void)snprintf(id, cap, "%s", buf);
        return MW_OK;
    }
}

const mw_tz_backend mw_tz_backend_linux = {
    .name = "linux",
    .get = tz_get,
    .set = tz_set,
};
