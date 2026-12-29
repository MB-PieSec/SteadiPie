/* resolv.conf takeover, against files in a temporary directory: no root and
 * no system file is touched. Every case works on its own path. */

#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
#include <mw/resolvconf.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static char dir[256];
static const char *fail_unlink_suffix;
static int fail_unlink_once;
static int fail_fsync_next;
static int arm_fsync_after_backup_unlink;
static int fail_fsync_dir_now;
static int fail_rename_next;
static int fail_rename_skip;
static const char *race_target;
static const char *race_source;
static dev_t race_dev;
static ino_t race_ino;
static int race_armed;

int __real_unlinkat(int dirfd, const char *path, int flags);
int __wrap_unlinkat(int dirfd, const char *path, int flags)
{
    int rc;

    if (fail_unlink_once && path &&
        strstr(path, fail_unlink_suffix ? fail_unlink_suffix : "") != NULL) {
        fail_unlink_once = 0;
        errno = EIO;
        return -1;
    }
    rc = __real_unlinkat(dirfd, path, flags);
    if (rc == 0 && arm_fsync_after_backup_unlink && path &&
        strstr(path, MW_PRODUCT_SLUG "-backup") != NULL) {
        arm_fsync_after_backup_unlink = 0;
        fail_fsync_dir_now = 1;
    }
    return rc;
}

int __real_renameat(int olddirfd, const char *oldpath, int newdirfd,
                    const char *newpath);
int __wrap_renameat(int olddirfd, const char *oldpath, int newdirfd,
                    const char *newpath)
{
    if (fail_rename_next) {
        if (fail_rename_skip > 0) {
            fail_rename_skip--;
            return __real_renameat(olddirfd, oldpath, newdirfd, newpath);
        }
        fail_rename_next = 0;
        errno = EIO;
        return -1;
    }
    return __real_renameat(olddirfd, oldpath, newdirfd, newpath);
}

int __real_fsync(int fd);
int __wrap_fsync(int fd)
{
    if (fail_fsync_next) {
        fail_fsync_next = 0;
        errno = EIO;
        return -1;
    }
    if (fail_fsync_dir_now) {
        struct stat st;

        if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
            fail_fsync_dir_now = 0;
            errno = EIO;
            return -1;
        }
    }
    if (race_armed) {
        struct stat st;

        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
            st.st_dev == race_dev && st.st_ino == race_ino &&
            race_target && race_source) {
            race_armed = 0;
            (void)rename(race_source, race_target);
        }
    }
    return __real_fsync(fd);
}

static void path_of(char *out, size_t cap, const char *name)
{
    (void)snprintf(out, cap, "%s/%s", dir, name);
}

static int count_product_temps(void)
{
    char prefix[64];
    DIR *d = opendir(dir);
    struct dirent *ent;
    int count = 0;

    if (!d)
        return -1;
    (void)snprintf(prefix, sizeof prefix, ".%s-tmp-", MW_PRODUCT_SLUG);
    while ((ent = readdir(d)) != NULL) {
        if (strncmp(ent->d_name, prefix, strlen(prefix)) == 0)
            count++;
    }
    (void)closedir(d);
    return count;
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

/* Content of a file, or NULL when it cannot be read. */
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

static size_t file_size(const char *path)
{
    struct stat st;

    return stat(path, &st) == 0 ? (size_t)st.st_size : (size_t)-1;
}

static void backup_name(char *out, size_t cap, const char *path)
{
    (void)snprintf(out, cap, "%s.%s-backup", path, MW_PRODUCT_SLUG);
}

static void test_regular_file(void)
{
    static const char original[] =
        "nameserver 192.0.2.53\nsearch example.test\n";
    char path[300], backup[400];
    mw_resolvconf rc;

    path_of(path, sizeof path, "regular.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0640) == MW_OK);

    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(rc.kind == MW_RC_FILE);
    MW_CHECK(rc.len == strlen(original));
    MW_CHECK(rc.recovered == 0);
    /* Capturing must not touch the file. */
    MW_CHECK(file_size(path) == strlen(original));
    {
        struct stat before;

        MW_CHECK(stat(path, &before) == 0);

        MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
        MW_CHECK(contains(path, "nameserver 127.0.0.1"));
        MW_CHECK(contains(path, "DNS takeover"));
        MW_CHECK(access(backup, F_OK) == 0);
        {
            struct stat during;

            MW_CHECK(stat(path, &during) == 0 && during.st_ino == before.st_ino);
        }

        MW_CHECK(mw_rc_restore(&rc) == MW_OK);
        MW_CHECK(file_size(path) == strlen(original));
        {
            struct stat after;

            MW_CHECK(stat(path, &after) == 0 && after.st_ino == before.st_ino &&
                     (after.st_mode & 07777) == 0640);
        }
    }
    {
        char *got = read_text(path);

        MW_CHECK_STR(got, original);
        free(got);
    }
    MW_CHECK(access(backup, F_OK) != 0);
    mw_rc_free(&rc);
}

static void test_symlink(void)
{
    static const char target[] = "/run/systemd/resolve/stub-resolv.conf";
    char path[300], backup[400];
    char link[300];
    struct stat st;
    mw_resolvconf rc;
    ssize_t n;

    path_of(path, sizeof path, "link.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(symlink(target, path) == 0);

    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(rc.kind == MW_RC_SYMLINK);

    /* Pointing must replace the link, never write through it. */
    MW_CHECK(mw_rc_point(&rc, "::1") == MW_OK);
    MW_CHECK(lstat(path, &st) == 0 && S_ISREG(st.st_mode));
    MW_CHECK(contains(path, "nameserver ::1"));

    MW_CHECK(mw_rc_restore(&rc) == MW_OK);
    MW_CHECK(lstat(path, &st) == 0 && S_ISLNK(st.st_mode));
    n = readlink(path, link, sizeof link - 1);
    MW_CHECK(n > 0);
    if (n > 0) {
        link[n] = '\0';
        MW_CHECK_STR(link, target);
    }
    MW_CHECK(access(backup, F_OK) != 0);
    mw_rc_free(&rc);
}

static void test_missing(void)
{
    char path[300], backup[400];
    mw_resolvconf rc;

    path_of(path, sizeof path, "absent.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);

    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(rc.kind == MW_RC_MISSING);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    MW_CHECK(access(path, F_OK) == 0);
    MW_CHECK(mw_rc_restore(&rc) == MW_OK);
    MW_CHECK(access(path, F_OK) != 0);
    mw_rc_free(&rc);
}

/* A daemon killed between point and restore leaves the backup behind. The next
 * start must put the original back before capturing, or it would adopt its own
 * takeover as the real file. */
static void test_crash_recovery(void)
{
    static const char original[] = "nameserver 192.0.2.1\n";
    char path[300], backup[400];
    mw_resolvconf first, second;

    path_of(path, sizeof path, "crash.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);

    memset(&first, 0, sizeof first);
    MW_CHECK(mw_rc_capture(&first, path) == MW_OK);
    MW_CHECK(mw_rc_point(&first, "127.0.0.1") == MW_OK);
    mw_rc_free(&first); /* as if the process died here */
    MW_CHECK(access(backup, F_OK) == 0);

    memset(&second, 0, sizeof second);
    MW_CHECK(mw_rc_capture(&second, path) == MW_OK);
    MW_CHECK(second.recovered == 1);
    MW_CHECK(second.kind == MW_RC_FILE);
    MW_CHECK(file_size(path) == strlen(original));
    MW_CHECK(access(backup, F_OK) != 0);

    /* And a takeover can start again from the recovered state. */
    MW_CHECK(mw_rc_point(&second, "127.0.0.1") == MW_OK);
    MW_CHECK(mw_rc_restore(&second) == MW_OK);
    MW_CHECK(file_size(path) == strlen(original));
    mw_rc_free(&second);
}

static void test_refusals(void)
{
    static const char original[] = "nameserver 192.0.2.1\n";
    char path[300], backup[400];
    mw_resolvconf rc;

    path_of(path, sizeof path, "refuse.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);

    /* Not a literal address: a newline or space would add resolv.conf lines. */
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(mw_rc_point(&rc, "8.8.8.8\nnameserver 6.6.6.6") != MW_OK);
    MW_CHECK(mw_rc_point(&rc, "dns.google") != MW_OK);
    MW_CHECK(mw_rc_point(&rc, "") != MW_OK);
    MW_CHECK(mw_rc_point(&rc, ".") != MW_OK);
    MW_CHECK(mw_rc_point(&rc, ":::") != MW_OK);
    MW_CHECK(mw_rc_point(&rc, "1.2.3.4.5") != MW_OK);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1%lo") != MW_OK);
    MW_CHECK(file_size(path) == strlen(original));

    /* A second takeover over an active one is refused, not stacked. */
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.2") != MW_OK);
    MW_CHECK(contains(path, "nameserver 127.0.0.1"));

    /* Our marker without a backup: the original is gone, so refuse to take
     * over again rather than save our own file as the original. */
    MW_CHECK(unlink(backup) == 0);
    mw_rc_free(&rc);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.3") != MW_OK);

    /* A corrupt backup must stop the takeover, not be overwritten. */
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);
    MW_CHECK(write_text(backup, "not a backup", 0600) == MW_OK);
    mw_rc_free(&rc);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_ERR_PARSE);
    MW_CHECK(file_size(path) == strlen(original));
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") != MW_OK);
    mw_rc_free(&rc);

    /* A directory is not a resolv.conf. */
    path_of(path, sizeof path, "adir");
    (void)rmdir(path);
    MW_CHECK(mkdir(path, 0700) == 0);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_ERR_INVALID);
    mw_rc_free(&rc);
}

/* A restore that cannot write leaves the backup alone, so the next start (or a
 * retry) can still put the original back. */
static void test_restore_failure_retry(void)
{
    static const char original[] = "nameserver 192.0.2.53\n";
    char path[300], backup[400];
    mw_resolvconf rc;

    path_of(path, sizeof path, "retry.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);

    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    MW_CHECK(access(backup, F_OK) == 0);

    if (geteuid() == 0) {
        /* root ignores the mode, so the write cannot be made to fail */
        MW_CHECK(mw_rc_restore(&rc) == MW_OK);
        mw_rc_free(&rc);
        return;
    }

    MW_CHECK(chmod(path, 0444) == 0);
    MW_CHECK(mw_rc_restore(&rc) != MW_OK);
    MW_CHECK(access(backup, F_OK) == 0);
    MW_CHECK(contains(path, "DNS takeover"));

    MW_CHECK(chmod(path, 0644) == 0);
    MW_CHECK(mw_rc_restore(&rc) == MW_OK);
    {
        char *got = read_text(path);

        MW_CHECK_STR(got, original);
        free(got);
    }
    MW_CHECK(access(backup, F_OK) != 0);
    mw_rc_free(&rc);
}

/* A marker write that fails must put the captured original back and only then
 * drop the backup; if even that restore fails, the backup stays. */
static void test_point_failure(void)
{
    static const char original[] = "nameserver 192.0.2.53\n";
    char path[300], backup[400];
    mw_resolvconf rc;

    path_of(path, sizeof path, "pointfail.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);

    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    if (geteuid() == 0) {
        mw_rc_free(&rc);
        return; /* root ignores the mode */
    }

    MW_CHECK(chmod(path, 0444) == 0);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") != MW_OK);
    /* Restore could not run either, so the backup is kept for recovery. */
    MW_CHECK(access(backup, F_OK) == 0);
    MW_CHECK(contains(path, "192.0.2.53"));

    MW_CHECK(chmod(path, 0644) == 0);
    MW_CHECK(mw_rc_restore(&rc) == MW_OK);
    MW_CHECK(access(backup, F_OK) != 0);
    {
        char *got = read_text(path);

        MW_CHECK_STR(got, original);
        free(got);
    }
    mw_rc_free(&rc);
}

/* A marker write that fails after the backup is saved, while putting the
 * original back still succeeds, must restore the original and drop the
 * backup. An empty original needs no bytes back, and RLIMIT_FSIZE lets the
 * 24-byte backup through while failing the longer marker write. */
static void test_point_failure_restored(void)
{
    char path[300], backup[400];
    struct rlimit old, lim;
    void (*old_handler)(int);
    mw_resolvconf rc;
    mw_err err;

    path_of(path, sizeof path, "partial.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, "", 0644) == MW_OK);

    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(rc.kind == MW_RC_FILE);
    MW_CHECK(rc.len == 0);

    MW_CHECK(getrlimit(RLIMIT_FSIZE, &old) == 0);
    lim = old;
    lim.rlim_cur = 32;
    if (lim.rlim_max != RLIM_INFINITY && lim.rlim_cur > lim.rlim_max)
        lim.rlim_cur = lim.rlim_max;
    if (lim.rlim_cur < 32) {
        mw_rc_free(&rc);
        return; /* cannot make the limit small enough on this host */
    }
    old_handler = signal(SIGXFSZ, SIG_IGN);
    MW_CHECK(setrlimit(RLIMIT_FSIZE, &lim) == 0);
    err = mw_rc_point(&rc, "127.0.0.1");
    MW_CHECK(setrlimit(RLIMIT_FSIZE, &old) == 0);
    (void)signal(SIGXFSZ, old_handler);

    MW_CHECK(err != MW_OK);
    MW_CHECK(access(backup, F_OK) != 0);
    MW_CHECK(file_size(path) == 0);
    mw_rc_free(&rc);
}


static void test_symlink_swaps_and_victim(void)
{
    static const char victim_text[] = "VICTIM-DO-NOT-TOUCH\n";
    char path[300], backup[400], victim[300], linkdir[300], realdir[300];
    char temp[400], longtarget[700];
    struct stat st;
    mw_resolvconf rc;
    char *got;

    path_of(victim, sizeof victim, "victim.txt");
    MW_CHECK(write_text(victim, victim_text, 0600) == MW_OK);
    path_of(path, sizeof path, "victimlink.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(symlink(victim, path) == 0);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(rc.kind == MW_RC_SYMLINK);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    MW_CHECK(lstat(path, &st) == 0 && S_ISREG(st.st_mode));
    got = read_text(victim);
    MW_CHECK_STR(got, victim_text);
    free(got);
    MW_CHECK(mw_rc_restore(&rc) == MW_OK);
    MW_CHECK(lstat(path, &st) == 0 && S_ISLNK(st.st_mode));
    got = read_text(victim);
    MW_CHECK_STR(got, victim_text);
    free(got);
    mw_rc_free(&rc);

    /* A backup symlink (dangling or live) is rejected, never followed. */
    path_of(path, sizeof path, "attacks.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, "original\n", 0644) == MW_OK);
    MW_CHECK(symlink(victim, backup) == 0);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_ERR_INVALID);
    got = read_text(victim);
    MW_CHECK_STR(got, victim_text);
    free(got);
    MW_CHECK(unlink(backup) == 0);
    path_of(victim, sizeof victim, "missing-victim");
    (void)unlink(victim);
    MW_CHECK(symlink(victim, backup) == 0);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_ERR_INVALID);
    MW_CHECK(access(victim, F_OK) != 0);
    MW_CHECK(access(backup, F_OK) != 0 && lstat(backup, &st) == 0 &&
             S_ISLNK(st.st_mode));
    MW_CHECK(unlink(backup) == 0);

    /* A pre-created temp symlink does not redirect the marker/victim write. */
    (void)unlink(path);
    (void)unlink(backup);
    path_of(victim, sizeof victim, "temp-victim.txt");
    MW_CHECK(write_text(victim, victim_text, 0600) == MW_OK);
    path_of(path, sizeof path, "tmpswap.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(symlink(victim, path) == 0);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    (void)snprintf(temp, sizeof temp, "%s/.%s-tmp-%ld-0", dir,
                   MW_PRODUCT_SLUG, (long)getpid());
    (void)unlink(temp);
    MW_CHECK(symlink(victim, temp) == 0);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    got = read_text(victim);
    MW_CHECK_STR(got, victim_text);
    free(got);
    MW_CHECK(mw_rc_restore(&rc) == MW_OK);
    MW_CHECK(unlink(temp) == 0);
    mw_rc_free(&rc);

    /* A symlinked parent directory is rejected by the component walk. */
    path_of(linkdir, sizeof linkdir, "linkdir");
    path_of(realdir, sizeof realdir, "realdir");
    (void)unlink(linkdir);
    (void)rmdir(realdir);
    MW_CHECK(mkdir(realdir, 0700) == 0);
    MW_CHECK(symlink(realdir, linkdir) == 0);
    path_of(path, sizeof path, "linkdir/resolv.conf");
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) != MW_OK);
    MW_CHECK(unlink(linkdir) == 0 && rmdir(realdir) == 0);

    /* An over-long symlink target is rejected rather than truncated. */
    memset(longtarget, 'a', sizeof longtarget - 1);
    longtarget[sizeof longtarget - 1] = '\0';
    path_of(path, sizeof path, "longlink.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(symlink(longtarget, path) == 0);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) != MW_OK);
    MW_CHECK(lstat(path, &st) == 0 && S_ISLNK(st.st_mode));
    (void)unlink(path);
}

static void test_invalid_backup_metadata(void)
{
    static const char original[] = "nameserver 192.0.2.53\n";
    char path[300], backup[400], extra[300], victim[300];
    struct stat st;
    mw_resolvconf rc, second;
    char *got;

    /* Wrong permissions on a valid backup are refused; fixing them recovers. */
    path_of(path, sizeof path, "meta.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    MW_CHECK(chmod(backup, 0644) == 0);
    memset(&second, 0, sizeof second);
    MW_CHECK(mw_rc_capture(&second, path) == MW_ERR_INVALID);
    MW_CHECK(chmod(backup, 0600) == 0);
    MW_CHECK(mw_rc_capture(&second, path) == MW_OK);
    MW_CHECK(second.recovered == 1);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);
    mw_rc_free(&second);
    mw_rc_free(&rc);

    /* A hardlinked backup (nlink > 1) is refused. */
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    path_of(extra, sizeof extra, "meta-extra");
    (void)unlink(extra);
    MW_CHECK(link(backup, extra) == 0);
    memset(&second, 0, sizeof second);
    MW_CHECK(mw_rc_capture(&second, path) == MW_ERR_INVALID);
    MW_CHECK(unlink(extra) == 0);
    MW_CHECK(mw_rc_capture(&second, path) == MW_OK);
    MW_CHECK(second.recovered == 1);
    mw_rc_free(&second);
    mw_rc_free(&rc);

    /* A FIFO backup must be rejected without blocking. */
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    MW_CHECK(unlink(backup) == 0);
    MW_CHECK(mkfifo(backup, 0600) == 0);
    memset(&second, 0, sizeof second);
    MW_CHECK(mw_rc_capture(&second, path) == MW_ERR_INVALID);
    MW_CHECK(unlink(backup) == 0);
    MW_CHECK(mw_rc_restore(&rc) == MW_OK);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);
    mw_rc_free(&rc);

    /* A backup symlink pointing at a victim file is never followed. */
    (void)unlink(path);
    (void)unlink(backup);
    path_of(victim, sizeof victim, "meta-victim");
    MW_CHECK(write_text(victim, "keep\n", 0600) == MW_OK);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);
    MW_CHECK(symlink(victim, backup) == 0);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_ERR_INVALID);
    got = read_text(victim);
    MW_CHECK_STR(got, "keep\n");
    free(got);
    MW_CHECK(lstat(backup, &st) == 0 && S_ISLNK(st.st_mode));
    (void)unlink(backup);
    (void)unlink(victim);

    /* Wrong owner is refused when the test can change ownership. */
    if (geteuid() == 0) {
        (void)unlink(path);
        (void)unlink(backup);
        MW_CHECK(write_text(path, original, 0644) == MW_OK);
        memset(&rc, 0, sizeof rc);
        MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
        MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
        MW_CHECK(chown(backup, 1, getegid()) == 0);
        memset(&second, 0, sizeof second);
        MW_CHECK(mw_rc_capture(&second, path) == MW_ERR_INVALID);
        MW_CHECK(chown(backup, geteuid(), getegid()) == 0);
        MW_CHECK(mw_rc_capture(&second, path) == MW_OK);
        mw_rc_free(&second);
        mw_rc_free(&rc);
    }
}

static void test_cleanup_failures(void)
{
    static const char original[] = "nameserver 192.0.2.53\n";
    char path[300], backup[400];
    mw_resolvconf first, second, again;
    char *got;

    /* Backup unlink failure during crash recovery returns an error and keeps
     * the backup; retry finishes recovery. */
    path_of(path, sizeof path, "cleanup.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);
    memset(&first, 0, sizeof first);
    MW_CHECK(mw_rc_capture(&first, path) == MW_OK);
    MW_CHECK(mw_rc_point(&first, "127.0.0.1") == MW_OK);
    mw_rc_free(&first);
    fail_unlink_suffix = MW_PRODUCT_SLUG "-backup";
    fail_unlink_once = 1;
    memset(&second, 0, sizeof second);
    MW_CHECK(mw_rc_capture(&second, path) == MW_ERR_IO);
    MW_CHECK(access(backup, F_OK) == 0);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);
    MW_CHECK(fail_unlink_once == 0);
    fail_unlink_suffix = NULL;
    MW_CHECK(mw_rc_capture(&second, path) == MW_OK);
    MW_CHECK(second.recovered == 1);
    MW_CHECK(access(backup, F_OK) != 0);
    mw_rc_free(&second);

    /* Backup unlink failure during restore returns an error and keeps the
     * backup; retry succeeds. */
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);
    memset(&first, 0, sizeof first);
    MW_CHECK(mw_rc_capture(&first, path) == MW_OK);
    MW_CHECK(mw_rc_point(&first, "127.0.0.1") == MW_OK);
    fail_unlink_suffix = MW_PRODUCT_SLUG "-backup";
    fail_unlink_once = 1;
    MW_CHECK(mw_rc_restore(&first) == MW_ERR_IO);
    MW_CHECK(access(backup, F_OK) == 0);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);
    MW_CHECK(fail_unlink_once == 0);
    fail_unlink_suffix = NULL;
    MW_CHECK(mw_rc_restore(&first) == MW_OK);
    MW_CHECK(access(backup, F_OK) != 0);
    mw_rc_free(&first);

    /* fsync failure while creating the backup aborts the takeover cleanly. */
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);
    memset(&again, 0, sizeof again);
    MW_CHECK(mw_rc_capture(&again, path) == MW_OK);
    fail_fsync_next = 1;
    MW_CHECK(mw_rc_point(&again, "127.0.0.1") != MW_OK);
    MW_CHECK(fail_fsync_next == 0);
    MW_CHECK(access(backup, F_OK) != 0);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);
    MW_CHECK(mw_rc_point(&again, "127.0.0.1") == MW_OK);
    MW_CHECK(mw_rc_restore(&again) == MW_OK);
    mw_rc_free(&again);
}

static void test_recover_api(void)
{
    static const char original[] = "nameserver 192.0.2.53\n";
    char path[300], backup[400];
    struct stat before, after;
    mw_resolvconf rc;
    mw_err err;
    int recovered = 99;
    char *got;

    /* No backup: no-op, target inode and content untouched. */
    path_of(path, sizeof path, "recover.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0640) == MW_OK);
    MW_CHECK(stat(path, &before) == 0);
    err = mw_rc_recover(path, &recovered);
    MW_CHECK(err == MW_OK && recovered == 0);
    MW_CHECK(stat(path, &after) == 0 && after.st_ino == before.st_ino &&
             (after.st_mode & 07777) == 0640);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);

    /* Valid backup restored once; a second call is a no-op. */
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    mw_rc_free(&rc);
    recovered = 0;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_OK && recovered == 1);
    MW_CHECK(access(backup, F_OK) != 0);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);
    got = NULL;
    MW_CHECK(stat(path, &after) == 0 && after.st_ino == before.st_ino);
    recovered = 99;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_OK && recovered == 0);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);

    /* Corrupt backup leaves target and backup untouched. */
    MW_CHECK(write_text(backup, "bad", 0600) == MW_OK);
    recovered = 99;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_ERR_PARSE);
    MW_CHECK(recovered == 0);
    MW_CHECK(access(backup, F_OK) == 0);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);
    (void)unlink(backup);

    /* Missing target with no backup stays missing. */
    (void)unlink(path);
    recovered = 99;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_OK && recovered == 0);
    MW_CHECK(access(path, F_OK) != 0);
}

static void rm_tree(const char *path)
{
    struct stat st;

    if (lstat(path, &st) != 0)
        return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        struct dirent *ent;

        if (d) {
            while ((ent = readdir(d)) != NULL) {
                char child[1024];
                int n;

                if (strcmp(ent->d_name, ".") == 0 ||
                    strcmp(ent->d_name, "..") == 0)
                    continue;
                n = snprintf(child, sizeof child, "%s/%s", path, ent->d_name);
                if (n > 0 && (size_t)n < sizeof child)
                    rm_tree(child);
            }
            (void)closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void put32_test(unsigned char *p, unsigned v)
{
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

static int write_bytes(const char *path, const unsigned char *buf, size_t len)
{
    size_t off = 0;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);

    if (fd < 0)
        return 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            (void)close(fd);
            return 0;
        }
        off += (size_t)n;
    }
    if (fchmod(fd, 0600) != 0) {
        (void)close(fd);
        return 0;
    }
    return close(fd) == 0;
}

static void make_backup_buf(unsigned char *buf, unsigned kind, unsigned mode,
                            const void *payload, size_t len)
{
    memset(buf, 0, 24 + len);
    memcpy(buf, "MWRB1", 5);
    buf[5] = (unsigned char)kind;
    put32_test(buf + 8, mode);
    put32_test(buf + 12, (unsigned)geteuid());
    put32_test(buf + 16, (unsigned)getegid());
    put32_test(buf + 20, (unsigned)len);
    if (len && payload)
        memcpy(buf + 24, payload, len);
}

static void test_crafted_backup_headers(void)
{
    static const char original[] = "nameserver 192.0.2.53\n";
    char path[300], backup[400];
    unsigned char buf[700];
    unsigned char big[24 + 65536];
    struct {
        const char *name;
        unsigned kind, mode;
        const char *payload;
        size_t len;
        int corrupt_reserved;
        int corrupt_magic;
        mw_err want;
    } cases[] = {
        { "magic", MW_RC_MISSING, 0644, NULL, 0, 0, 1, MW_ERR_PARSE },
        { "reserved", MW_RC_MISSING, 0644, NULL, 0, 1, 0, MW_ERR_PARSE },
        { "kind", 9, 0644, NULL, 0, 0, 0, MW_ERR_PARSE },
        { "mode", MW_RC_FILE, 010000, "x", 1, 0, 0, MW_ERR_PARSE },
        { "filesize", MW_RC_FILE, 0644, "x", 1, 0, 0, MW_ERR_PARSE },
        { "longvalue", MW_RC_FILE, 0644, "x", 1, 0, 0, MW_ERR_PARSE },
        { "emptylink", MW_RC_SYMLINK, 0644, "", 0, 0, 0, MW_ERR_PARSE },
        { "nulllink", MW_RC_SYMLINK, 0644, "a\0b", 3, 0, 0, MW_ERR_PARSE },
        { "overlink", MW_RC_SYMLINK, 0644, NULL, MW_RC_PATH_MAX, 0, 0,
          MW_ERR_PARSE },
    };
    size_t i;
    int recovered;
    mw_resolvconf rc;

    path_of(path, sizeof path, "crafted.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);

    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        size_t plen = cases[i].len;
        const char *payload = cases[i].payload;

        if (cases[i].kind == MW_RC_SYMLINK && plen == MW_RC_PATH_MAX) {
            make_backup_buf(buf, MW_RC_SYMLINK, 0644, NULL, 0);
            put32_test(buf + 20, (unsigned)plen);
            memset(buf + 24, 'a', plen);
        } else {
            if (strcmp(cases[i].name, "filesize") == 0) {
                /* header declares more payload bytes than the file has */
                make_backup_buf(buf, MW_RC_FILE, 0644, "x", 1);
                put32_test(buf + 20, 9);
                plen = 1;
            } else if (strcmp(cases[i].name, "longvalue") == 0) {
                make_backup_buf(buf, MW_RC_FILE, 0644, "x", 1);
                put32_test(buf + 20, 0xffffffffu);
                plen = 1;
            } else {
                make_backup_buf(buf, cases[i].kind, cases[i].mode, payload,
                                plen);
            }
        }
        if (cases[i].corrupt_reserved)
            buf[6] = 1;
        if (cases[i].corrupt_magic)
            memcpy(buf, "XXXXX", 5);
        MW_CHECK(write_bytes(backup, buf, 24 + plen));
        recovered = 99;
        MW_CHECK(mw_rc_recover(path, &recovered) == cases[i].want);
        MW_CHECK(recovered == 0);
        MW_CHECK(access(backup, F_OK) == 0);
        {
            char *got = read_text(path);

            MW_CHECK_STR(got, original);
            free(got);
        }
    }

    /* A newer backup magic is rejected like any unknown magic. */
    make_backup_buf(buf, MW_RC_FILE, 0644, "x", 1);
    memcpy(buf, "MWRB2", 5);
    MW_CHECK(write_bytes(backup, buf, 25));
    recovered = 99;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_ERR_PARSE);
    MW_CHECK(recovered == 0);
    MW_CHECK(access(backup, F_OK) == 0);
    {
        char *got = read_text(path);

        MW_CHECK_STR(got, original);
        free(got);
    }

    /* Oversized backup payload is rejected as range without reading it all. */
    memset(big, 0, sizeof big);
    make_backup_buf(big, MW_RC_FILE, 0644, NULL, 0);
    put32_test(big + 20, 65535);
    MW_CHECK(write_bytes(backup, big, sizeof big));
    recovered = 99;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_ERR_RANGE);
    MW_CHECK(recovered == 0);
    MW_CHECK(access(backup, F_OK) == 0);
    (void)unlink(backup);

    /* A directory in place of the backup is invalid, not silently absent. */
    MW_CHECK(mkdir(backup, 0700) == 0);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_ERR_INVALID);
    mw_rc_free(&rc);
    MW_CHECK(rmdir(backup) == 0);
}

static void test_swaps_hardlinks_and_temps(void)
{
    static const char victim_text[] = "VICTIM-KEEP\n";
    char path[300], backup[400], victim[300], stale[400];
    struct stat st;
    mw_resolvconf rc;
    char *got;
    int recovered;

    path_of(victim, sizeof victim, "swap-victim");
    MW_CHECK(write_text(victim, victim_text, 0600) == MW_OK);

    /* After capture a symlink swap must not cause a write through the new
     * target; restore still puts the originally captured target back. */
    path_of(path, sizeof path, "symswap.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(symlink("/original/resolv-target", path) == 0);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK && rc.kind == MW_RC_SYMLINK);
    MW_CHECK(unlink(path) == 0);
    MW_CHECK(symlink(victim, path) == 0);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    got = read_text(victim);
    MW_CHECK_STR(got, victim_text);
    free(got);
    MW_CHECK(lstat(path, &st) == 0 && S_ISREG(st.st_mode));
    MW_CHECK(mw_rc_restore(&rc) == MW_OK);
    {
        char target[256];
        ssize_t n = readlink(path, target, sizeof target - 1);

        MW_CHECK(n > 0);
        if (n > 0) {
            target[n] = '\0';
            MW_CHECK_STR(target, "/original/resolv-target");
        }
    }
    mw_rc_free(&rc);

    /* After point, a swapped backup symlink must be refused by recovery. */
    path_of(path, sizeof path, "backupswap.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, "original-backup-swap\n", 0644) == MW_OK);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    mw_rc_free(&rc);
    MW_CHECK(unlink(backup) == 0);
    MW_CHECK(symlink(victim, backup) == 0);
    recovered = 99;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_ERR_INVALID);
    MW_CHECK(recovered == 0);
    got = read_text(victim);
    MW_CHECK_STR(got, victim_text);
    free(got);
    MW_CHECK(lstat(backup, &st) == 0 && S_ISLNK(st.st_mode));
    (void)unlink(backup);
    (void)unlink(path);

    /* A hardlinked resolver target is rejected at capture. */
    path_of(path, sizeof path, "hardlink.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(link(victim, path) == 0);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_ERR_INVALID);
    mw_rc_free(&rc);
    got = read_text(victim);
    MW_CHECK_STR(got, victim_text);
    free(got);
    (void)unlink(path);

    /* Swapping the regular target to a hardlink after capture is rejected
     * before truncation, leaving the victim and backup intact. */
    MW_CHECK(write_text(path, "original-hardlink\n", 0644) == MW_OK);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(unlink(path) == 0);
    MW_CHECK(link(victim, path) == 0);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") != MW_OK);
    got = read_text(victim);
    MW_CHECK_STR(got, victim_text);
    free(got);
    MW_CHECK(access(backup, F_OK) == 0);
    mw_rc_free(&rc);
    (void)unlink(path);
    (void)unlink(backup);

    /* Stale temp files from another pid are swept on the next operation. */
    (void)snprintf(stale, sizeof stale, "%s/.%s-tmp-999999-deadbeef", dir,
                   MW_PRODUCT_SLUG);
    (void)unlink(stale);
    MW_CHECK(write_text(stale, "stale", 0600) == MW_OK);
    MW_CHECK(write_text(path, "original-temp\n", 0644) == MW_OK);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    MW_CHECK(mw_rc_restore(&rc) == MW_OK);
    MW_CHECK(access(stale, F_OK) != 0);
    mw_rc_free(&rc);
}

static void test_fsync_failure_after_unlink(void)
{
    static const char original[] = "nameserver 192.0.2.53\n";
    char path[300], backup[400];
    mw_resolvconf first, second;
    int recovered;
    char *got;

    path_of(path, sizeof path, "unlinksync.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);

    /* Restore: dir fsync after unlink fails -> backup is recreated, IO
     * returned, and a retry succeeds. */
    memset(&first, 0, sizeof first);
    MW_CHECK(mw_rc_capture(&first, path) == MW_OK);
    MW_CHECK(mw_rc_point(&first, "127.0.0.1") == MW_OK);
    arm_fsync_after_backup_unlink = 1;
    MW_CHECK(mw_rc_restore(&first) == MW_ERR_IO);
    MW_CHECK(access(backup, F_OK) == 0);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);
    MW_CHECK(mw_rc_restore(&first) == MW_OK);
    MW_CHECK(access(backup, F_OK) != 0);
    mw_rc_free(&first);

    /* Capture crash recovery: same failure keeps/recreates backup for retry. */
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);
    memset(&first, 0, sizeof first);
    MW_CHECK(mw_rc_capture(&first, path) == MW_OK);
    MW_CHECK(mw_rc_point(&first, "127.0.0.1") == MW_OK);
    mw_rc_free(&first);
    arm_fsync_after_backup_unlink = 1;
    memset(&second, 0, sizeof second);
    MW_CHECK(mw_rc_capture(&second, path) == MW_ERR_IO);
    MW_CHECK(access(backup, F_OK) == 0);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);
    MW_CHECK(mw_rc_capture(&second, path) == MW_OK);
    MW_CHECK(second.recovered == 1);
    MW_CHECK(access(backup, F_OK) != 0);
    mw_rc_free(&second);

    /* Standalone recover: same failure keeps/recreates backup for retry. */
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);
    memset(&first, 0, sizeof first);
    MW_CHECK(mw_rc_capture(&first, path) == MW_OK);
    MW_CHECK(mw_rc_point(&first, "127.0.0.1") == MW_OK);
    mw_rc_free(&first);
    arm_fsync_after_backup_unlink = 1;
    recovered = 99;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_ERR_IO);
    MW_CHECK(recovered == 0);
    MW_CHECK(access(backup, F_OK) == 0);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);
    recovered = 0;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_OK && recovered == 1);
    MW_CHECK(access(backup, F_OK) != 0);
}

/* renameat failure while creating the backup removes the temp file, leaves
 * no backup and leaves the original untouched; retry succeeds. */
static void test_rename_failure_cleanup(void)
{
    static const char original[] = "nameserver 192.0.2.53\n";
    char path[300], backup[400];
    mw_resolvconf rc;
    char *got;

    path_of(path, sizeof path, "renamefail.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    fail_rename_next = 1;
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_ERR_IO);
    MW_CHECK(count_product_temps() == 0);
    MW_CHECK(access(backup, F_OK) != 0);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    MW_CHECK(count_product_temps() == 0);
    MW_CHECK(mw_rc_restore(&rc) == MW_OK);
    MW_CHECK(count_product_temps() == 0);
    MW_CHECK(access(backup, F_OK) != 0);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);
    mw_rc_free(&rc);

    /* Marker temp-file rename failure for a missing target: backup creation
     * rename succeeds, marker rename fails, cleanup restores absence. */
    path_of(path, sizeof path, "renamemark.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK && rc.kind == MW_RC_MISSING);
    fail_rename_skip = 1;
    fail_rename_next = 1;
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_ERR_IO);
    MW_CHECK(count_product_temps() == 0);
    MW_CHECK(access(path, F_OK) != 0);
    MW_CHECK(access(backup, F_OK) != 0);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    MW_CHECK(count_product_temps() == 0);
    MW_CHECK(mw_rc_restore(&rc) == MW_OK);
    MW_CHECK(count_product_temps() == 0);
    MW_CHECK(access(path, F_OK) != 0);
    MW_CHECK(access(backup, F_OK) != 0);
    mw_rc_free(&rc);

    /* A concurrent atomic replacement during the in-place write must not be
     * reported as success: the path no longer names the written inode, so the
     * operation fails and restores the original. */
    path_of(path, sizeof path, "replace.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    {
        char replacement[320];
        struct stat st;

        (void)snprintf(replacement, sizeof replacement, "%s.replace", path);
        (void)unlink(replacement);
        MW_CHECK(write_text(path, original, 0644) == MW_OK);
        MW_CHECK(write_text(replacement, "foreign replacement\n", 0644) ==
                 MW_OK);
        memset(&rc, 0, sizeof rc);
        MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
        MW_CHECK(stat(path, &st) == 0);
        race_target = path;
        race_source = replacement;
        race_dev = st.st_dev;
        race_ino = st.st_ino;
        race_armed = 1;
        MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_ERR_IO);
        MW_CHECK(race_armed == 0);
        MW_CHECK(access(backup, F_OK) != 0);
        MW_CHECK(count_product_temps() == 0);
        got = read_text(path);
        MW_CHECK_STR(got, original);
        free(got);
        race_target = race_source = NULL;
        mw_rc_free(&rc);
        (void)unlink(replacement);
    }

    /* A missing original restored after another manager created a foreign
     * replacement must preserve that file and only remove the backup. */
    path_of(path, sizeof path, "missingforeign.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK && rc.kind == MW_RC_MISSING);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    MW_CHECK(write_text(path, "nameserver 203.0.113.53\n", 0644) == MW_OK);
    MW_CHECK(mw_rc_restore(&rc) == MW_OK);
    MW_CHECK(access(backup, F_OK) != 0);
    got = read_text(path);
    MW_CHECK_STR(got, "nameserver 203.0.113.53\n");
    free(got);
    mw_rc_free(&rc);

    /* Symlink restore rename failure keeps the backup and removes the temp
     * symlink; retry restores the original link. */
    path_of(path, sizeof path, "renamelink.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(symlink("/original/rename-target", path) == 0);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    fail_rename_next = 1;
    MW_CHECK(mw_rc_restore(&rc) == MW_ERR_IO);
    MW_CHECK(count_product_temps() == 0);
    MW_CHECK(access(backup, F_OK) == 0);
    got = read_text(path);
    MW_CHECK(got && strstr(got, "DNS takeover") != NULL);
    free(got);
    MW_CHECK(mw_rc_restore(&rc) == MW_OK);
    MW_CHECK(count_product_temps() == 0);
    MW_CHECK(access(backup, F_OK) != 0);
    {
        char target[256];
        ssize_t n = readlink(path, target, sizeof target - 1);

        MW_CHECK(n > 0);
        if (n > 0) {
            target[n] = '\0';
            MW_CHECK_STR(target, "/original/rename-target");
        }
    }
    mw_rc_free(&rc);

    /* Stale temp sweep removes other-pid temps but keeps the current pid's
     * own temp names. */
    {
        char own[400];

        path_of(path, sizeof path, "tempown.conf");
        backup_name(backup, sizeof backup, path);
        (void)unlink(path);
        (void)unlink(backup);
        MW_CHECK(write_text(path, original, 0644) == MW_OK);
        (void)snprintf(own, sizeof own, "%s/.%s-tmp-%ld-ownskip", dir,
                       MW_PRODUCT_SLUG, (long)getpid());
        (void)unlink(own);
        MW_CHECK(write_text(own, "keep", 0600) == MW_OK);
        memset(&rc, 0, sizeof rc);
        MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
        MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
        MW_CHECK(access(own, F_OK) == 0);
        MW_CHECK(mw_rc_restore(&rc) == MW_OK);
        MW_CHECK(access(own, F_OK) == 0);
        (void)unlink(own);
        mw_rc_free(&rc);
    }
}

/* Recovery must fail closed when the product lock/runtime directory cannot
 * be acquired; it must not touch resolver state unlocked. */
static void test_recovery_lock_fail_closed(void)
{
    static const char original[] = "nameserver 192.0.2.53\n";
    char path[300], backup[400], rundir[128], lockpath[160];
    mw_resolvconf rc;
    int recovered = 99;
    char *got;
    int fd;

    (void)snprintf(rundir, sizeof rundir, "/run/%s", MW_PRODUCT_SLUG);
    (void)snprintf(lockpath, sizeof lockpath, "%s/daemon.lock", rundir);
    path_of(path, sizeof path, "lockfail.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(write_text(path, original, 0644) == MW_OK);
    memset(&rc, 0, sizeof rc);
    MW_CHECK(mw_rc_capture(&rc, path) == MW_OK);
    MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
    mw_rc_free(&rc);

    /* Inaccessible existing runtime directory (non-root cannot open it). */
    if (geteuid() != 0 && chmod(rundir, 0000) == 0) {
        recovered = 99;
        MW_CHECK(mw_rc_recover(path, &recovered) == MW_ERR_IO);
        MW_CHECK(recovered == 0);
        MW_CHECK(access(backup, F_OK) == 0);
        got = read_text(path);
        MW_CHECK(got && strstr(got, "DNS takeover") != NULL);
        free(got);
        MW_CHECK(chmod(rundir, 0755) == 0);
    }

    /* A non-directory runtime path also fails closed for every uid. */
    (void)unlink(lockpath);
    (void)rmdir(rundir);
    fd = open(rundir, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    MW_CHECK(fd >= 0);
    if (fd >= 0)
        (void)close(fd);
    recovered = 99;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_ERR_IO);
    MW_CHECK(recovered == 0);
    MW_CHECK(access(backup, F_OK) == 0);
    (void)unlink(rundir);
    MW_CHECK(mkdir(rundir, 0755) == 0);
    MW_CHECK(chmod(rundir, 0755) == 0);

    /* With the runtime directory usable again recovery completes. */
    recovered = 0;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_OK && recovered == 1);
    MW_CHECK(access(backup, F_OK) != 0);
    got = read_text(path);
    MW_CHECK_STR(got, original);
    free(got);

#define PREPARE_TAKEOVER() do { \
        struct stat bs; \
        (void)unlink(backup); \
        MW_CHECK(stat(path, &bs) == 0); \
        if (S_ISREG(bs.st_mode) || S_ISLNK(bs.st_mode)) { \
            memset(&rc, 0, sizeof rc); \
            MW_CHECK(mw_rc_capture(&rc, path) == MW_OK); \
            MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK); \
            mw_rc_free(&rc); \
        } \
    } while (0)

    /* Legacy group-gated 0750 runtime dir migrates to 0755 during recovery. */
    PREPARE_TAKEOVER();
    MW_CHECK(chmod(rundir, 0750) == 0);
    recovered = 0;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_OK && recovered == 1);
    {
        struct stat ds;

        MW_CHECK(stat(rundir, &ds) == 0 && (ds.st_mode & 0777) == 0755);
    }

    /* Non-0755 runtime dir modes fail closed. */
    PREPARE_TAKEOVER();
    MW_CHECK(chmod(rundir, 0777) == 0);
    recovered = 0;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_ERR_IO);
    MW_CHECK(recovered == 0 && access(backup, F_OK) == 0);
    MW_CHECK(chmod(rundir, 0755) == 0);
    recovered = 0;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_OK && recovered == 1);
    MW_CHECK(access(backup, F_OK) != 0);

    /* Permissive lock mode is rejected without touching resolver state. */
    PREPARE_TAKEOVER();
    MW_CHECK(chmod(lockpath, 0666) == 0);
    recovered = 0;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_ERR_IO);
    MW_CHECK(recovered == 0 && access(backup, F_OK) == 0);
    MW_CHECK(chmod(lockpath, 0600) == 0);
    recovered = 0;
    MW_CHECK(mw_rc_recover(path, &recovered) == MW_OK && recovered == 1);
    MW_CHECK(access(backup, F_OK) != 0);

    /* Legacy 0640 and restrictive 0400 locks migrate to 0600. */
    {
        static const mode_t old_modes[] = { 0640, 0400 };
        size_t mi;

        for (mi = 0; mi < sizeof old_modes / sizeof old_modes[0]; mi++) {
            struct stat ls;

            PREPARE_TAKEOVER();
            MW_CHECK(chmod(lockpath, old_modes[mi]) == 0);
            recovered = 0;
            MW_CHECK(mw_rc_recover(path, &recovered) == MW_OK &&
                     recovered == 1);
            MW_CHECK(stat(lockpath, &ls) == 0 &&
                     (ls.st_mode & 0777) == 0600);
            MW_CHECK(access(backup, F_OK) != 0);
        }
    }
#undef PREPARE_TAKEOVER
}

static void test_has_backup(void)
{
    char path[300], backup[400];
    int present = 99;

    path_of(path, sizeof path, "hasbackup.conf");
    backup_name(backup, sizeof backup, path);
    (void)unlink(path);
    (void)unlink(backup);
    MW_CHECK(mw_rc_has_backup(path, &present) == MW_OK && present == 0);
    MW_CHECK(write_text(backup, "backup", 0600) == MW_OK);
    present = 99;
    MW_CHECK(mw_rc_has_backup(path, &present) == MW_OK && present == 1);
    (void)unlink(backup);
    MW_CHECK(mw_rc_has_backup("no-such-parent-dir-xyz/resolv.conf", &present) ==
             MW_ERR_NOTFOUND);
    MW_CHECK(mw_rc_has_backup(NULL, &present) == MW_ERR_INVALID);
    MW_CHECK(mw_rc_has_backup(path, NULL) == MW_ERR_INVALID);
}

int main(int argc, char **argv)
{
    char tmpl[] = "/tmp/mw-rc-XXXXXX";

    mw_test_sandbox_enter(argc, argv);
    if (!mkdtemp(tmpl)) {
        perror("mkdtemp");
        return 1;
    }
    (void)snprintf(dir, sizeof dir, "%s", tmpl);
    test_regular_file();
    test_symlink();
    test_missing();
    test_crash_recovery();
    test_restore_failure_retry();
    test_point_failure();
    test_point_failure_restored();
    test_refusals();
    test_symlink_swaps_and_victim();
    test_invalid_backup_metadata();
    test_cleanup_failures();
    test_recover_api();
    test_has_backup();
    test_crafted_backup_headers();
    test_swaps_hardlinks_and_temps();
    test_fsync_failure_after_unlink();
    test_rename_failure_cleanup();
    test_recovery_lock_fail_closed();
    if (mw_test_failures != 0) {
        fprintf(stderr, "left %s for inspection\n", dir);
    } else {
        rm_tree(dir);
    }
    printf("resolvconf: %d failure(s)\n", mw_test_failures);
    return mw_test_failures == 0 ? 0 : 1;
}
