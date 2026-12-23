/* NetworkManager drop-in handling against a temporary directory and a fake
 * nmcli: no root and no real NetworkManager is touched. */

#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
#include <mw/nm.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char dir[256];
static char log_path[300];
static char saved_path[512];

static void path_of(char *out, size_t cap, const char *name)
{
    (void)snprintf(out, cap, "%s/%s", dir, name);
}

static mw_err write_text(const char *path, const char *text, unsigned mode)
{
    size_t len = strlen(text);
    ssize_t n;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);

    if (fd < 0)
        return MW_ERR_IO;
    n = write(fd, text, len);
    if (fchmod(fd, (mode_t)mode) != 0)
        n = -1;
    close(fd);
    return n == (ssize_t)len ? MW_OK : MW_ERR_IO;
}

static char *read_text(const char *path)
{
    char *buf = malloc(4096);
    size_t got = 0;
    int fd = open(path, O_RDONLY);

    if (!buf)
        return NULL;
    if (fd < 0) {
        free(buf);
        return NULL;
    }
    while (got < 4095) {
        ssize_t n = read(fd, buf + got, 4095 - got);

        if (n <= 0)
            break;
        got += (size_t)n;
    }
    close(fd);
    buf[got] = '\0';
    return buf;
}

static int contains(const char *path, const char *needle)
{
    char *text = read_text(path);
    int found = text && strstr(text, needle) != NULL;

    free(text);
    return found;
}

static size_t count_lines(const char *path)
{
    char *text = read_text(path);
    size_t lines = 0;
    const char *p;

    if (!text)
        return 0;
    for (p = text; *p; p++)
        lines += *p == '\n';
    free(text);
    return lines;
}

static void setup(void)
{
    static const char script[] =
        "#!/bin/sh\n"
        "printf '%s\\n' \"$*\" >> \"$MW_NM_LOG\"\n"
        "[ -n \"$MW_NM_NOT_RUNNING\" ] && exit 8\n"
        "[ -n \"$MW_NM_FAIL\" ] && exit 1\n"
        "if [ -n \"$MW_NM_FAIL_ONCE\" ] && [ ! -e \"$MW_NM_FAIL_ONCE\" ]; then\n"
        "    : > \"$MW_NM_FAIL_ONCE\"\n"
        "    if [ -n \"$MW_NM_CHMOD\" ]; then chmod \"$MW_NM_CHMOD\" \"$MW_NM_CONF\"; fi\n"
        "    exit 1\n"
        "fi\n"
        "exit 0\n";
    char exe[300];

    (void)snprintf(dir, sizeof dir, "/tmp/mw-nm-XXXXXX");
    MW_CHECK(mkdtemp(dir) != NULL);
    (void)snprintf(log_path, sizeof log_path, "%s/calls", dir);
    path_of(exe, sizeof exe, "nmcli");
    MW_CHECK(write_text(exe, script, 0755) == MW_OK);
    {
        char path_env[512];

        MW_CHECK(snprintf(path_env, sizeof path_env, "%s:/usr/bin:/bin",
                          dir) > 0);
        MW_CHECK(snprintf(saved_path, sizeof saved_path, "%s", path_env) > 0);
        MW_CHECK(setenv("PATH", path_env, 1) == 0);
    }
    MW_CHECK(setenv("MW_NM_LOG", log_path, 1) == 0);
    MW_CHECK(unsetenv("MW_NM_FAIL") == 0);
    MW_CHECK(unsetenv("MW_NM_NOT_RUNNING") == 0);
    MW_CHECK(unsetenv("MW_NM_FAIL_ONCE") == 0);
    MW_CHECK(unsetenv("MW_NM_CHMOD") == 0);
    MW_CHECK(unsetenv("MW_NM_CONF") == 0);
}

static void reset(mw_nm *nm)
{
    mw_nm_free(nm);
    memset(nm, 0, sizeof *nm);
}

static void test_default_path(void)
{
    char path[MW_RC_PATH_MAX];
    const char *slash;

    MW_CHECK(mw_nm_default_path(path, sizeof path) == MW_OK);
    MW_CHECK(strstr(path, MW_NM_DEFAULT_DIR) == path);
    slash = strstr(path, "/90-");
    MW_CHECK(slash != NULL);
    MW_CHECK(strstr(path, MW_PRODUCT_SLUG) != NULL);
    MW_CHECK(strlen(path) > 5 && strcmp(path + strlen(path) - 5, ".conf") == 0);
    MW_CHECK(mw_nm_default_path(path, 4) == MW_ERR_RANGE);
    MW_CHECK(mw_nm_default_path(NULL, 4) == MW_ERR_INVALID);
}

static void test_absent_dropin(void)
{
    char conf[300], backup[400];
    mw_nm nm;

    path_of(conf, sizeof conf, "absent.conf");
    (void)snprintf(backup, sizeof backup, "%s.%s-backup", conf, MW_PRODUCT_SLUG);
    (void)unlink(conf);
    (void)unlink(backup);
    (void)unlink(log_path);

    memset(&nm, 0, sizeof nm);
    (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
    MW_CHECK(mw_nm_apply(&nm) == MW_OK);
    MW_CHECK(nm.active == 1);
    MW_CHECK(contains(conf, "[main]"));
    MW_CHECK(contains(conf, "dns=none"));
    MW_CHECK(contains(conf, "DNS takeover"));
    MW_CHECK(access(backup, F_OK) == 0);
    MW_CHECK(count_lines(log_path) == 1);
    MW_CHECK(contains(log_path, "general reload"));

    /* Applying twice must not write a second drop-in or reload again. */
    MW_CHECK(mw_nm_apply(&nm) == MW_OK);
    MW_CHECK(count_lines(log_path) == 1);

    MW_CHECK(mw_nm_restore(&nm) == MW_OK);
    MW_CHECK(nm.active == 0);
    MW_CHECK(access(conf, F_OK) != 0);
    MW_CHECK(access(backup, F_OK) != 0);
    MW_CHECK(count_lines(log_path) == 2);
    /* Restoring again is a no-op, not another reload. */
    MW_CHECK(mw_nm_restore(&nm) == MW_OK);
    MW_CHECK(count_lines(log_path) == 2);
    reset(&nm);
}

static void test_existing_dropin_restored(void)
{
    static const char original[] = "[main]\n# the user's own file\n";
    char conf[300];
    mw_nm nm;

    path_of(conf, sizeof conf, "existing.conf");
    (void)unlink(conf);
    MW_CHECK(write_text(conf, original, 0640) == MW_OK);
    (void)unlink(log_path);

    memset(&nm, 0, sizeof nm);
    (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
    MW_CHECK(mw_nm_apply(&nm) == MW_OK);
    MW_CHECK(!contains(conf, "the user's own file"));
    MW_CHECK(contains(conf, "dns=none"));
    MW_CHECK(mw_nm_restore(&nm) == MW_OK);
    MW_CHECK(contains(conf, "the user's own file"));
    MW_CHECK(!contains(conf, "dns=none"));
    MW_CHECK(access(conf, F_OK) == 0);
    reset(&nm);
}

static void test_no_networkmanager(void)
{
    char conf[300], backup[400];
    mw_nm nm;

    path_of(conf, sizeof conf, "offline.conf");
    (void)snprintf(backup, sizeof backup, "%s.%s-backup", conf, MW_PRODUCT_SLUG);
    (void)unlink(conf);
    (void)unlink(backup);

    /* Missing nmcli (exec exit 127) is the clean absent case. */
    MW_CHECK(setenv("PATH", "/nonexistent", 1) == 0);
    memset(&nm, 0, sizeof nm);
    (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
    MW_CHECK(mw_nm_apply(&nm) == MW_ERR_NOTFOUND);
    MW_CHECK(nm.active == 0);
    MW_CHECK(access(conf, F_OK) != 0);
    MW_CHECK(access(backup, F_OK) != 0);
    MW_CHECK(mw_nm_restore(&nm) == MW_OK);
    reset(&nm);
    MW_CHECK(setenv("PATH", saved_path, 1) == 0);

    /* nmcli exit 8 means NetworkManager itself is not running yet (normal
     * at boot before network-pre.target). Keep the drop-in installed so
     * NetworkManager reads it on its next start, and restore it cleanly even
     * if the manager is still not running. */
    MW_CHECK(setenv("MW_NM_NOT_RUNNING", "1", 1) == 0);
    memset(&nm, 0, sizeof nm);
    (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
    MW_CHECK(mw_nm_apply(&nm) == MW_OK);
    MW_CHECK(nm.active == 1);
    MW_CHECK(contains(conf, "dns=none"));
    MW_CHECK(access(backup, F_OK) == 0);
    MW_CHECK(mw_nm_apply(&nm) == MW_OK);
    MW_CHECK(mw_nm_restore(&nm) == MW_OK);
    MW_CHECK(nm.active == 0);
    MW_CHECK(access(conf, F_OK) != 0);
    MW_CHECK(access(backup, F_OK) != 0);
    reset(&nm);
    MW_CHECK(unsetenv("MW_NM_NOT_RUNNING") == 0);

    /* A present nmcli refusing reload is an error, not absent/skipped, and
     * must not leave its drop-in behind. */
    MW_CHECK(setenv("MW_NM_FAIL", "1", 1) == 0);
    memset(&nm, 0, sizeof nm);
    (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
    MW_CHECK(mw_nm_apply(&nm) == MW_ERR_IO);
    MW_CHECK(nm.active == 0);
    MW_CHECK(access(conf, F_OK) != 0);
    MW_CHECK(access(backup, F_OK) != 0);
    MW_CHECK(mw_nm_restore(&nm) == MW_OK);
    reset(&nm);
    MW_CHECK(unsetenv("MW_NM_FAIL") == 0);
}

/* A restore that could not reload nmcli keeps active set, so a later call can
 * finish the job instead of believing the drop-in is already gone. */
static void test_restore_retry(void)
{
    static const char original[] = "[main]\n# the user's own file\n";
    char conf[300];
    mw_nm nm;

    path_of(conf, sizeof conf, "retry.conf");
    (void)unlink(conf);
    MW_CHECK(write_text(conf, original, 0640) == MW_OK);

    memset(&nm, 0, sizeof nm);
    (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
    MW_CHECK(mw_nm_apply(&nm) == MW_OK);
    MW_CHECK(nm.active == 1);

    MW_CHECK(setenv("MW_NM_FAIL", "1", 1) == 0);
    MW_CHECK(mw_nm_restore(&nm) != MW_OK);
    MW_CHECK(nm.active == 1);

    MW_CHECK(unsetenv("MW_NM_FAIL") == 0);
    MW_CHECK(mw_nm_restore(&nm) == MW_OK);
    MW_CHECK(nm.active == 0);
    MW_CHECK(contains(conf, "the user's own file"));
    MW_CHECK(!contains(conf, "dns=none"));
    reset(&nm);
}

/* A reload-only failure leaves a durable marker across process exit; the next
 * apply retries the reload before touching the drop-in again. */
static void test_reload_only_marker_survives_exit(void)
{
    static const char original[] = "[main]\n# the user's own file\n";
    char conf[300], marker[400];
    mw_nm nm, next;
    FILE *f;

    path_of(conf, sizeof conf, "marker.conf");
    (void)snprintf(marker, sizeof marker, "%s.%s-reload-pending", conf,
                   MW_PRODUCT_SLUG);
    (void)unlink(conf);
    (void)unlink(marker);
    MW_CHECK(write_text(conf, original, 0640) == MW_OK);
    memset(&nm, 0, sizeof nm);
    (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
    MW_CHECK(mw_nm_apply(&nm) == MW_OK);
    MW_CHECK(setenv("MW_NM_FAIL", "1", 1) == 0);
    MW_CHECK(mw_nm_restore(&nm) == MW_ERR_IO);
    MW_CHECK(nm.active == 1 && nm.file_restored == 1 && nm.marker_active == 1);
    MW_CHECK(contains(conf, "the user's own file"));
    MW_CHECK(access(marker, F_OK) == 0);
    f = fopen(marker, "r");
    MW_CHECK(f != NULL);
    if (f) {
        char line[64];

        MW_CHECK(fgets(line, sizeof line, f) != NULL &&
                 strstr(line, "reload pending") != NULL);
        (void)fclose(f);
    }
    /* Process exit frees memory but leaves the durable marker/backup. */
    reset(&nm);
    MW_CHECK(access(marker, F_OK) == 0);
    MW_CHECK(access(conf, F_OK) == 0);

    /* A still-refusing reload on next start keeps the marker and fails. */
    memset(&next, 0, sizeof next);
    (void)snprintf(next.path, sizeof next.path, "%s", conf);
    MW_CHECK(mw_nm_apply(&next) == MW_ERR_IO);
    MW_CHECK(access(marker, F_OK) == 0);
    reset(&next);
    MW_CHECK(unsetenv("MW_NM_FAIL") == 0);

    /* Once reload works, next apply clears the marker and takes over. */
    memset(&next, 0, sizeof next);
    (void)snprintf(next.path, sizeof next.path, "%s", conf);
    MW_CHECK(mw_nm_apply(&next) == MW_OK);
    MW_CHECK(next.active == 1);
    MW_CHECK(access(marker, F_OK) != 0);
    MW_CHECK(contains(conf, "dns=none"));
    MW_CHECK(mw_nm_restore(&next) == MW_OK);
    MW_CHECK(contains(conf, "the user's own file"));
    reset(&next);
}

/* Offline crash recovery: leftover drop-in backup is restored and the
 * manager reloaded; a second call is a no-op. */
static void test_recover_leftovers(void)
{
    static const char original[] = "[main]\n# the user's own file\n";
    char conf[300], backup[400];
    mw_nm nm;
    int recovered = 0;

    path_of(conf, sizeof conf, "recover.conf");
    (void)snprintf(backup, sizeof backup, "%s.%s-backup", conf,
                   MW_PRODUCT_SLUG);
    (void)unlink(conf);
    (void)unlink(backup);
    MW_CHECK(write_text(conf, original, 0640) == MW_OK);
    (void)unlink(log_path);
    memset(&nm, 0, sizeof nm);
    (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
    MW_CHECK(mw_nm_apply(&nm) == MW_OK);
    reset(&nm); /* crash/exit without restoring */
    MW_CHECK(access(backup, F_OK) == 0);
    MW_CHECK(contains(conf, "dns=none"));
    MW_CHECK(mw_nm_recover(conf, &recovered) == MW_OK);
    MW_CHECK(recovered == 1);
    MW_CHECK(contains(conf, "the user's own file"));
    MW_CHECK(access(backup, F_OK) != 0);
    MW_CHECK(count_lines(log_path) == 2);
    recovered = 0;
    MW_CHECK(mw_nm_recover(conf, &recovered) == MW_OK);
    MW_CHECK(recovered == 0);
    MW_CHECK(count_lines(log_path) == 2);

    /* Reload refusal after file recovery keeps/creates a retry marker; the
     * next recovery retries the reload and clears it. */
    (void)unlink(conf);
    (void)unlink(backup);
    MW_CHECK(write_text(conf, original, 0640) == MW_OK);
    memset(&nm, 0, sizeof nm);
    (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
    MW_CHECK(mw_nm_apply(&nm) == MW_OK);
    reset(&nm);
    MW_CHECK(contains(conf, "dns=none"));
    MW_CHECK(setenv("MW_NM_FAIL", "1", 1) == 0);
    recovered = 0;
    MW_CHECK(mw_nm_recover(conf, &recovered) == MW_ERR_IO);
    MW_CHECK(recovered == 1);
    MW_CHECK(contains(conf, "the user's own file"));
    MW_CHECK(access(backup, F_OK) != 0);
    {
        char marker[400];

        (void)snprintf(marker, sizeof marker, "%s.%s-reload-pending", conf,
                       MW_PRODUCT_SLUG);
        MW_CHECK(access(marker, F_OK) == 0);
    }
    MW_CHECK(unsetenv("MW_NM_FAIL") == 0);
    recovered = 0;
    MW_CHECK(mw_nm_recover(conf, &recovered) == MW_OK);
    MW_CHECK(recovered == 1);
    {
        char marker[400];

        (void)snprintf(marker, sizeof marker, "%s.%s-reload-pending", conf,
                       MW_PRODUCT_SLUG);
        MW_CHECK(access(marker, F_OK) != 0);
    }

    /* Product-lock contention blocks recovery before touching files. */
    (void)unlink(conf);
    (void)unlink(backup);
    MW_CHECK(write_text(conf, original, 0640) == MW_OK);
    memset(&nm, 0, sizeof nm);
    (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
    MW_CHECK(mw_nm_apply(&nm) == MW_OK);
    reset(&nm);
    {
        int lock_fd = -1;

        MW_CHECK(mw_rc_lock_acquire(&lock_fd) == MW_OK);
        recovered = 0;
        MW_CHECK(mw_nm_recover(conf, &recovered) == MW_ERR_BUSY);
        MW_CHECK(recovered == 0);
        MW_CHECK(contains(conf, "dns=none"));
        mw_rc_lock_release(lock_fd);
    }
    recovered = 0;
    MW_CHECK(mw_nm_recover(conf, &recovered) == MW_OK);
    MW_CHECK(recovered == 1);
    MW_CHECK(contains(conf, "the user's own file"));
}

static void test_invalid(void)
{
    mw_nm nm;

    MW_CHECK(mw_nm_apply(NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_nm_restore(NULL) == MW_ERR_INVALID);
    mw_nm_free(NULL);
    memset(&nm, 0, sizeof nm);
    MW_CHECK(mw_nm_apply(&nm) == MW_ERR_INVALID);
    MW_CHECK(mw_nm_restore(&nm) == MW_OK);
    reset(&nm);
}

/* Reload refused, but the drop-in was put back cleanly: IO error and no
 * retry state, and a later apply can still succeed. */
static void test_apply_reload_fail_rollback(void)
{
    static const char original[] = "[main]\n# the user's own file\n";
    char conf[300], backup[400], marker[400];
    mw_nm nm;

    path_of(conf, sizeof conf, "reloadfail.conf");
    path_of(marker, sizeof marker, "reloadfail.once");
    (void)snprintf(backup, sizeof backup, "%s.%s-backup", conf, MW_PRODUCT_SLUG);
    (void)unlink(conf);
    (void)unlink(backup);
    (void)unlink(marker);
    MW_CHECK(write_text(conf, original, 0644) == MW_OK);
    (void)unlink(log_path);

    memset(&nm, 0, sizeof nm);
    (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
    MW_CHECK(setenv("MW_NM_FAIL_ONCE", marker, 1) == 0);
    MW_CHECK(mw_nm_apply(&nm) == MW_ERR_IO);
    MW_CHECK(nm.active == 0);
    MW_CHECK(contains(conf, "the user's own file"));
    MW_CHECK(!contains(conf, "dns=none"));
    MW_CHECK(access(backup, F_OK) != 0);
    MW_CHECK(count_lines(log_path) == 1);
    MW_CHECK(mw_nm_restore(&nm) == MW_OK);
    MW_CHECK(count_lines(log_path) == 1);

    MW_CHECK(unsetenv("MW_NM_FAIL_ONCE") == 0);
    MW_CHECK(mw_nm_apply(&nm) == MW_OK);
    MW_CHECK(nm.active == 1);
    MW_CHECK(contains(conf, "dns=none"));
    MW_CHECK(mw_nm_restore(&nm) == MW_OK);
    MW_CHECK(contains(conf, "the user's own file"));
    reset(&nm);
}

/* Reload failed and the rollback could not write the original back: the
 * captured state and backup stay in the handle so a later restore retries. */
static void test_apply_unresolved_retry(void)
{
    static const char original[] = "[main]\n# the user's own file\n";
    char conf[300], backup[400], marker[400];
    mw_nm nm;

    if (geteuid() == 0)
        return; /* root ignores the read-only mode used to force rollback failure */

    path_of(conf, sizeof conf, "unresolved.conf");
    path_of(marker, sizeof marker, "unresolved.once");
    (void)snprintf(backup, sizeof backup, "%s.%s-backup", conf, MW_PRODUCT_SLUG);
    (void)unlink(conf);
    (void)unlink(backup);
    (void)unlink(marker);
    MW_CHECK(write_text(conf, original, 0644) == MW_OK);
    (void)unlink(log_path);

    memset(&nm, 0, sizeof nm);
    (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
    MW_CHECK(setenv("MW_NM_FAIL_ONCE", marker, 1) == 0);
    MW_CHECK(setenv("MW_NM_CHMOD", "0444", 1) == 0);
    MW_CHECK(setenv("MW_NM_CONF", conf, 1) == 0);

    MW_CHECK(mw_nm_apply(&nm) == MW_ERR_IO);
    MW_CHECK(nm.active == 1);
    MW_CHECK(contains(conf, "dns=none"));
    MW_CHECK(access(backup, F_OK) == 0);
    MW_CHECK(count_lines(log_path) == 1);

    MW_CHECK(unsetenv("MW_NM_FAIL_ONCE") == 0);
    MW_CHECK(unsetenv("MW_NM_CHMOD") == 0);
    MW_CHECK(unsetenv("MW_NM_CONF") == 0);
    MW_CHECK(chmod(conf, 0644) == 0);
    MW_CHECK(mw_nm_restore(&nm) == MW_OK);
    MW_CHECK(nm.active == 0);
    MW_CHECK(access(backup, F_OK) != 0);
    MW_CHECK(contains(conf, "the user's own file"));
    MW_CHECK(!contains(conf, "dns=none"));
    MW_CHECK(count_lines(log_path) == 2);
    /* Fully restored, so another restore is a no-op. */
    MW_CHECK(mw_nm_restore(&nm) == MW_OK);
    MW_CHECK(count_lines(log_path) == 2);
    reset(&nm);
}


static void test_missing_parent_directory(void)
{
    char conf[300];

    path_of(conf, sizeof conf, "absent-dir/90-test.conf");
    (void)snprintf(conf, sizeof conf, "%s/absent-dir/90-test.conf", dir);
    MW_CHECK(access(conf, F_OK) != 0);
    {
        mw_nm nm;

        memset(&nm, 0, sizeof nm);
        (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
        MW_CHECK(mw_nm_apply(&nm) == MW_ERR_NOTFOUND);
        MW_CHECK(nm.active == 0);
        MW_CHECK(nm.conf.dir_open == 0);
        MW_CHECK(mw_nm_restore(&nm) == MW_OK);
        reset(&nm);
    }
    MW_CHECK(access(conf, F_OK) != 0);
}

static void test_reload_only_retry_does_not_rewrite(void)
{
    static const char original[] = "[main]\n# the user's own file\n";
    static const char changed[] = "[main]\n# changed after restore\n";
    char conf[300];
    mw_nm nm;
    FILE *f;

    path_of(conf, sizeof conf, "reload-only.conf");
    (void)unlink(conf);
    MW_CHECK(write_text(conf, original, 0640) == MW_OK);
    memset(&nm, 0, sizeof nm);
    (void)snprintf(nm.path, sizeof nm.path, "%s", conf);
    MW_CHECK(mw_nm_apply(&nm) == MW_OK);
    MW_CHECK(setenv("MW_NM_FAIL", "1", 1) == 0);
    MW_CHECK(mw_nm_restore(&nm) == MW_ERR_IO);
    MW_CHECK(nm.active == 1 && nm.file_restored == 1);
    MW_CHECK(contains(conf, "the user's own file"));
    /* Replace the restored file before the reload-only retry. */
    f = fopen(conf, "w");
    MW_CHECK(f != NULL);
    if (f) {
        MW_CHECK(fputs(changed, f) >= 0 && fclose(f) == 0);
    }
    MW_CHECK(unsetenv("MW_NM_FAIL") == 0);
    MW_CHECK(mw_nm_restore(&nm) == MW_OK);
    MW_CHECK(nm.active == 0 && nm.file_restored == 0);
    MW_CHECK(contains(conf, "changed after restore"));
    reset(&nm);
}

int main(int argc, char **argv)
{
    mw_test_sandbox_enter(argc, argv);
    setup();
    test_default_path();
    test_absent_dropin();
    test_existing_dropin_restored();
    test_no_networkmanager();
    test_restore_retry();
    test_apply_reload_fail_rollback();
    test_apply_unresolved_retry();
    test_missing_parent_directory();
    test_reload_only_retry_does_not_rewrite();
    test_reload_only_marker_survives_exit();
    test_recover_leftovers();
    test_invalid();
    printf("nm: %d failure(s)\n", mw_test_failures);
    return mw_test_failures == 0 ? 0 : 1;
}
