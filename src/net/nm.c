/* NetworkManager DNS suppression (M4.2c): one drop-in file plus a reload, the
 * same shape as the resolved takeover. Nothing is parsed out of nmcli output;
 * exit status is the whole interface. */

#define _GNU_SOURCE

#include <mw/nm.h>
#include <mw/branding.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define MW_NMCLI     "nmcli"
#define MW_NM_TEXT   256
#define MW_NM_MARKER "reload pending\n"

mw_err mw_nm_default_path(char *out, size_t cap)
{
    int n;

    if (!out || cap == 0)
        return MW_ERR_INVALID;
    n = snprintf(out, cap, MW_NM_DEFAULT_DIR "/90-%s-dns.conf",
                 MW_PRODUCT_SLUG);
    if (n < 0 || (size_t)n >= cap)
        return MW_ERR_RANGE;
    return MW_OK;
}

/* Runs "nmcli general reload" without a shell, like the nft and resolvectl
 * backends. Exit 127 means execvp could not find nmcli (absent); any other
 * non-zero exit or wait/fork failure is a refusal/error, not absence.
 * shortcut: no timeout — a wedged NetworkManager blocks the daemon until it
 * answers; add a reap timer if that is ever observed in the field. */
static mw_err run_nmcli(void)
{
    static const char *const argv[] = { MW_NMCLI, "general", "reload", NULL };
    pid_t pid;
    int status;

    pid = fork();
    if (pid < 0)
        return MW_ERR_IO;
    if (pid == 0) {
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return MW_ERR_IO;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
        return MW_OK;
    /* nmcli(1) exit 8 is "NetworkManager is not running", 127 is execvp not
     * finding nmcli: both mean there is no manager to suppress. */
    if (WIFEXITED(status) &&
        (WEXITSTATUS(status) == 127 || WEXITSTATUS(status) == 8))
        return MW_ERR_NOTFOUND;
    return MW_ERR_IO;
}

static mw_err build_marker_path(mw_nm *nm)
{
    int n;

    if (!nm->path[0])
        return MW_ERR_INVALID;
    n = snprintf(nm->marker_path, sizeof nm->marker_path, "%s.%s-reload-pending",
                 nm->path, MW_PRODUCT_SLUG);
    return n > 0 && (size_t)n < sizeof nm->marker_path ? MW_OK : MW_ERR_RANGE;
}

static int path_present(const char *path)
{
    struct stat st;

    return lstat(path, &st) == 0;
}

/* Runs the reload left pending by a previous process and clears the durable
 * marker only after the reload succeeds. */
static mw_err recover_pending_reload(mw_nm *nm)
{
    char backup[MW_RC_PATH_MAX];
    int n;
    int pending;
    mw_resolvconf marker;
    mw_err err;

    if (!nm->marker_path[0])
        return MW_OK;
    n = snprintf(backup, sizeof backup, "%s.%s-backup", nm->marker_path,
                 MW_PRODUCT_SLUG);
    if (n < 0 || (size_t)n >= sizeof backup)
        return MW_ERR_RANGE;
    pending = path_present(nm->marker_path) || path_present(backup);
    if (!pending)
        return MW_OK;
    err = run_nmcli();
    if (err != MW_OK)
        return err;
    memset(&marker, 0, sizeof marker);
    err = mw_rc_capture(&marker, nm->marker_path);
    if (err == MW_OK && marker.kind != MW_RC_MISSING) {
        /* A marker without its original-absence backup is corrupt/unexpected;
         * refuse rather than leave stale state. */
        err = MW_ERR_IO;
    }
    mw_rc_free(&marker);
    return err;
}

/* Writes the durable marker protecting a reload-only retry across process
 * exit. Its own resolvconf backup records that the marker did not exist. */
static mw_err create_pending_marker(mw_nm *nm)
{
    mw_err err;

    if (nm->marker_active)
        return MW_OK;
    memset(&nm->marker, 0, sizeof nm->marker);
    err = mw_rc_capture(&nm->marker, nm->marker_path);
    if (err != MW_OK)
        return err;
    err = mw_rc_write(&nm->marker, MW_NM_MARKER);
    if (err != MW_OK) {
        mw_rc_free(&nm->marker);
        return err;
    }
    nm->marker_active = 1;
    return MW_OK;
}

static mw_err clear_pending_marker(mw_nm *nm)
{
    mw_err err;

    if (!nm->marker_active)
        return MW_OK;
    err = mw_rc_restore(&nm->marker);
    if (err != MW_OK)
        return err;
    mw_rc_free(&nm->marker);
    nm->marker_active = 0;
    return MW_OK;
}

mw_err mw_nm_apply(mw_nm *nm)
{
    char text[MW_NM_TEXT];
    int n;
    mw_err err;
    mw_err reload = MW_ERR_INVALID;

    if (!nm || nm->path[0] == '\0')
        return MW_ERR_INVALID;
    if (nm->active)
        return MW_OK;
    err = build_marker_path(nm);
    if (err != MW_OK)
        return err;
    err = recover_pending_reload(nm);
    if (err != MW_OK)
        return err;
    err = mw_rc_capture(&nm->conf, nm->path);
    if (err != MW_OK)
        return err == MW_ERR_NOTFOUND ? MW_ERR_NOTFOUND : err;
    nm->file_restored = 0;
    n = snprintf(text, sizeof text,
                 "# " MW_PRODUCT_SLUG ": DNS takeover active; removed when the"
                 " daemon stops\n[main]\ndns=none\n");
    if (n < 0 || (size_t)n >= sizeof text) {
        mw_rc_free(&nm->conf);
        return MW_ERR_RANGE;
    }
    err = mw_rc_write(&nm->conf, text);
    if (err == MW_OK) {
        reload = run_nmcli();
        if (reload == MW_OK) {
            nm->active = 1;
            nm->file_restored = 0;
            return MW_OK;
        }
    }
    /* The drop-in or its backup may still be in place: put the original back
     * before reporting. If even that fails, keep everything so a later
     * mw_nm_restore() can finish the job instead of losing the backup state. */
    if (mw_rc_restore(&nm->conf) == MW_OK) {
        mw_rc_free(&nm->conf);
        if (err != MW_OK)
            return err;
        return reload == MW_ERR_NOTFOUND ? MW_ERR_NOTFOUND : MW_ERR_IO;
    }
    nm->active = 1;
    nm->file_restored = 0;
    return MW_ERR_IO;
}

mw_err mw_nm_restore(mw_nm *nm)
{
    mw_err err = MW_OK;
    mw_err reload;
    mw_err marker_err = MW_OK;

    if (!nm)
        return MW_ERR_INVALID;
    if (!nm->active)
        return MW_OK;
    if (!nm->file_restored) {
        err = mw_rc_restore(&nm->conf);
        if (err == MW_OK)
            nm->file_restored = 1;
    }
    /* Reload even when the file restore failed: a half-restored file and a
     * reload is closer to the original than the drop-in staying live. */
    reload = run_nmcli();
    if (reload != MW_OK && nm->file_restored)
        marker_err = create_pending_marker(nm);
    /* Keep the state unless both steps worked, so a retry can finish the job
     * without rewriting a file that was already restored. */
    if (err != MW_OK || reload != MW_OK || marker_err != MW_OK)
        return MW_ERR_IO;
    if (clear_pending_marker(nm) != MW_OK)
        return MW_ERR_IO;
    mw_rc_free(&nm->conf);
    nm->active = 0;
    nm->file_restored = 0;
    return MW_OK;
}

void mw_nm_free(mw_nm *nm)
{
    if (!nm)
        return;
    mw_rc_free(&nm->conf);
    mw_rc_free(&nm->marker);
    nm->path[0] = '\0';
    nm->marker_path[0] = '\0';
    nm->active = 0;
    nm->file_restored = 0;
    nm->marker_active = 0;
}
