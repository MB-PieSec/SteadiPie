/* Timezone state and validation (M8.1): the id rules, capturing and restoring
 * the original zone through a fake backend (no root, no timedated), and that
 * an invalid id never reaches the backend. */
#define _GNU_SOURCE
#include "mw_test.h"
#include <mw/tz.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MW_TEST_TMP_DIR
#error MW_TEST_TMP_DIR must name a writable test directory
#endif

static int write_proc_text(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    size_t len = strlen(text), off = 0;

    if (fd < 0)
        return 0;
    while (off < len) {
        ssize_t n = write(fd, text + off, len - off);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            (void)close(fd);
            return 0;
        }
        off += (size_t)n;
    }
    return close(fd) == 0;
}

static int write_tz_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    size_t len = strlen(text), off = 0;

    if (fd < 0)
        return 0;
    while (off < len) {
        ssize_t n = write(fd, text + off, len - off);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            (void)close(fd);
            return 0;
        }
        off += (size_t)n;
    }
    return close(fd) == 0;
}

/* Child after unshare: bind fake /etc in a private mount namespace and check
 * the Linux /etc/timezone fallback validates the id it reads (BUG-053).
 * Returns 0 on pass, 1 on failure, 77 when user namespaces are unavailable
 * (for example under TSan's runtime). */
static int linux_fallback_child(const char *fakeetc, const char *fakecwd)
{
    char map[64], id[MW_TZ_ID_MAX];
    uid_t uid = getuid();
    gid_t gid = getgid();
    int n;

    if (unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) {
        if (errno == EPERM || errno == EINVAL || errno == ENOSYS)
            return 77;
        return 1;
    }
    if (!write_proc_text("/proc/self/setgroups", "deny") &&
        errno != ENOENT)
        return 1;
    n = snprintf(map, sizeof map, "%lu %lu 1\n", (unsigned long)uid,
                 (unsigned long)uid);
    if (n < 0 || (size_t)n >= sizeof map ||
        !write_proc_text("/proc/self/uid_map", map))
        return 1;
    n = snprintf(map, sizeof map, "%lu %lu 1\n", (unsigned long)gid,
                 (unsigned long)gid);
    if (n < 0 || (size_t)n >= sizeof map ||
        !write_proc_text("/proc/self/gid_map", map))
        return 1;
    if (mount(NULL, "/", "none", MS_REC | MS_PRIVATE, NULL) != 0)
        return 1;
    if (mount(fakeetc, "/etc", "none", MS_BIND | MS_REC, NULL) != 0)
        return 1;

    id[0] = 'x';
    if (mw_tz_backend_linux.get(id, sizeof id) != MW_ERR_INVALID ||
        id[0] != '\0')
        return 1;
    if (!write_tz_file("/etc/timezone", "No/SuchZone\n"))
        return 1;
    id[0] = 'x';
    if (mw_tz_backend_linux.get(id, sizeof id) != MW_ERR_NOTFOUND ||
        id[0] != '\0')
        return 1;
    if (!write_tz_file("/etc/timezone", "UTC\n"))
        return 1;
    if (mw_tz_backend_linux.get(id, sizeof id) != MW_OK ||
        strcmp(id, "UTC") != 0)
        return 1;
    /* Relative /etc/localtime target must resolve against /etc, never the
     * daemon's current working directory. */
    if (unlink("/etc/timezone") != 0 ||
        unlink("/etc/localtime") != 0 ||
        symlink("../usr/share/zoneinfo/Europe/Berlin", "/etc/localtime") != 0 ||
        chdir(fakecwd) != 0)
        return 1;
    id[0] = 'x';
    if (mw_tz_backend_linux.get(id, sizeof id) != MW_OK ||
        strcmp(id, "Europe/Berlin") != 0)
        return 1;
    return 0;
}

static char fake_current[MW_TZ_ID_MAX];
static char fake_last_set[MW_TZ_ID_MAX];
static int fake_set_calls;
static mw_err fake_get_fail;
static mw_err fake_set_fail;

static mw_err fake_get(char *id, size_t cap)
{
    if (fake_get_fail != MW_OK)
        return fake_get_fail;
    (void)snprintf(id, cap, "%s", fake_current);
    return MW_OK;
}

static mw_err fake_set(const char *id)
{
    if (fake_set_fail != MW_OK)
        return fake_set_fail;
    fake_set_calls++;
    (void)snprintf(fake_last_set, sizeof fake_last_set, "%s", id);
    (void)snprintf(fake_current, sizeof fake_current, "%s", id);
    return MW_OK;
}

static const mw_tz_backend fake_backend = {
    .name = "fake",
    .get = fake_get,
    .set = fake_set,
};

static void fake_reset(const char *current)
{
    memset(fake_current, 0, sizeof fake_current);
    memset(fake_last_set, 0, sizeof fake_last_set);
    (void)snprintf(fake_current, sizeof fake_current, "%s", current);
    fake_set_calls = 0;
    fake_get_fail = MW_OK;
    fake_set_fail = MW_OK;
}

int main(void)
{
    mw_tz_state state;
    char id[MW_TZ_ID_MAX];
    mw_err rc;

    /* Validation: shape first, then existence on disk. */
    MW_CHECK(mw_tz_validate("Asia/Tehran") == MW_OK);
    MW_CHECK(mw_tz_validate("UTC") == MW_OK);
    MW_CHECK(mw_tz_validate("America/New_York") == MW_OK);
    MW_CHECK(mw_tz_validate("") == MW_ERR_INVALID);
    MW_CHECK(mw_tz_validate(NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_tz_validate("/Asia/Tehran") == MW_ERR_INVALID);
    MW_CHECK(mw_tz_validate("../etc/passwd") == MW_ERR_INVALID);
    MW_CHECK(mw_tz_validate("Asia//Tehran") == MW_ERR_INVALID);
    MW_CHECK(mw_tz_validate("Asia/Tehran/") == MW_ERR_INVALID);
    MW_CHECK(mw_tz_validate("Asia.Tehran") == MW_ERR_INVALID);
    MW_CHECK(mw_tz_validate("Bad Zone") == MW_ERR_INVALID);
    MW_CHECK(mw_tz_validate("Asia/Tehran\n") == MW_ERR_INVALID);
    MW_CHECK(mw_tz_validate("No/SuchZone") == MW_ERR_NOTFOUND);

    /* Apply captures the original, then sets; restore puts it back. */
    fake_reset("Asia/Tehran");
    mw_tz_state_init(&state, &fake_backend);
    MW_CHECK(!mw_tz_changed(&state));
    MW_CHECK(mw_tz_apply(&state, "Europe/Berlin") == MW_OK);
    MW_CHECK(fake_set_calls == 1);
    MW_CHECK_STR(fake_last_set, "Europe/Berlin");
    MW_CHECK(mw_tz_changed(&state));
    MW_CHECK_STR(state.original, "Asia/Tehran");

    /* A second apply keeps the first original. */
    MW_CHECK(mw_tz_apply(&state, "America/New_York") == MW_OK);
    MW_CHECK_STR(state.original, "Asia/Tehran");
    MW_CHECK_STR(state.applied, "America/New_York");

    /* Restore goes back to the original, and only once. */
    MW_CHECK(mw_tz_restore(&state) == MW_OK);
    MW_CHECK(fake_set_calls == 3);
    MW_CHECK_STR(fake_last_set, "Asia/Tehran");
    MW_CHECK(!mw_tz_changed(&state));
    MW_CHECK(mw_tz_restore(&state) == MW_OK);
    MW_CHECK(fake_set_calls == 3); /* nothing left to undo: no call */

    /* After a restore, a new apply recaptures the system's current zone;
     * an external change between restore and reapply must not be overwritten
     * by the stale first original. */
    fake_reset("America/New_York");
    MW_CHECK(mw_tz_apply(&state, "Asia/Tokyo") == MW_OK);
    MW_CHECK_STR(state.original, "America/New_York");
    MW_CHECK(mw_tz_restore(&state) == MW_OK);
    MW_CHECK_STR(fake_last_set, "America/New_York");

    /* Capture on its own is idempotent, even if the zone moves under us. */
    fake_reset("UTC");
    mw_tz_state_init(&state, &fake_backend);
    MW_CHECK(mw_tz_capture(&state) == MW_OK);
    (void)snprintf(fake_current, sizeof fake_current, "Europe/Berlin");
    MW_CHECK(mw_tz_capture(&state) == MW_OK);
    MW_CHECK_STR(state.original, "UTC");
    MW_CHECK(!mw_tz_changed(&state));

    /* An invalid id is refused before the backend is touched. */
    fake_reset("Asia/Tehran");
    mw_tz_state_init(&state, &fake_backend);
    MW_CHECK(mw_tz_apply(&state, "../etc/passwd") == MW_ERR_INVALID);
    MW_CHECK(mw_tz_apply(&state, "No/SuchZone") == MW_ERR_NOTFOUND);
    MW_CHECK(fake_set_calls == 0);
    MW_CHECK(state.original[0] == '\0'); /* not even captured */

    /* If the original cannot be read, nothing is changed. */
    fake_reset("Asia/Tehran");
    fake_get_fail = MW_ERR_NOTFOUND;
    mw_tz_state_init(&state, &fake_backend);
    rc = mw_tz_apply(&state, "Europe/Berlin");
    MW_CHECK(rc == MW_ERR_NOTFOUND);
    MW_CHECK(fake_set_calls == 0);
    MW_CHECK(!mw_tz_changed(&state));

    /* A failed set leaves the state unchanged. */
    fake_reset("Asia/Tehran");
    mw_tz_state_init(&state, &fake_backend);
    fake_set_fail = MW_ERR_IO;
    MW_CHECK(mw_tz_apply(&state, "Europe/Berlin") == MW_ERR_IO);
    MW_CHECK(!mw_tz_changed(&state));
    MW_CHECK(mw_tz_restore(&state) == MW_OK); /* still nothing to undo */

    /* A failed restore keeps the applied flag, so a retry is possible. */
    fake_reset("Asia/Tehran");
    mw_tz_state_init(&state, &fake_backend);
    MW_CHECK(mw_tz_apply(&state, "Europe/Berlin") == MW_OK);
    fake_set_fail = MW_ERR_IO;
    MW_CHECK(mw_tz_restore(&state) == MW_ERR_IO);
    MW_CHECK(mw_tz_changed(&state));
    fake_set_fail = MW_OK;
    MW_CHECK(mw_tz_restore(&state) == MW_OK);
    MW_CHECK(!mw_tz_changed(&state));

    /* BUG-053: invalid backend capture/restore answers are refused instead
     * of being stored or passed back to set. */
    fake_reset("Bad Zone");
    mw_tz_state_init(&state, &fake_backend);
    MW_CHECK(mw_tz_capture(&state) == MW_ERR_INVALID);
    MW_CHECK(state.original[0] == '\0');
    fake_reset("No/SuchZone");
    mw_tz_state_init(&state, &fake_backend);
    MW_CHECK(mw_tz_capture(&state) == MW_ERR_NOTFOUND);
    MW_CHECK(state.original[0] == '\0');

    fake_reset("Europe/Berlin");
    mw_tz_state_init(&state, &fake_backend);
    (void)snprintf(state.original, sizeof state.original, "%s", "Bad Zone");
    (void)snprintf(state.applied, sizeof state.applied, "%s",
                   "Europe/Berlin");
    MW_CHECK(mw_tz_restore(&state) == MW_ERR_INVALID);
    MW_CHECK(fake_set_calls == 0);
    MW_CHECK(mw_tz_changed(&state));
    (void)snprintf(state.original, sizeof state.original, "%s",
                   "No/SuchZone");
    MW_CHECK(mw_tz_restore(&state) == MW_ERR_NOTFOUND);
    MW_CHECK(fake_set_calls == 0);
    MW_CHECK(mw_tz_changed(&state));

    /* The Linux backend set refuses invalid ids before running timedatectl. */
    MW_CHECK(mw_tz_backend_linux.set("Bad Zone --help") == MW_ERR_INVALID);
    MW_CHECK(mw_tz_backend_linux.set("../etc/passwd") == MW_ERR_INVALID);
    MW_CHECK(mw_tz_backend_linux.set("No/SuchZone") == MW_ERR_NOTFOUND);

    /* /etc/timezone fallback rejects malformed/unknown text and accepts a
     * valid id, tested under a private user+mount namespace (BUG-053). */
    {
        char dir[] = MW_TEST_TMP_DIR "/tzlinux-XXXXXX";
        char fakeetc[PATH_MAX + 16], localtime_path[PATH_MAX + 32];
        char zone_path[PATH_MAX + 32], fakecwd[PATH_MAX + 16];
        pid_t pid;
        int status = 0;

        MW_CHECK(mkdtemp(dir) != NULL);
        (void)snprintf(fakeetc, sizeof fakeetc, "%s/etc", dir);
        (void)snprintf(localtime_path, sizeof localtime_path,
                       "%s/localtime", fakeetc);
        (void)snprintf(zone_path, sizeof zone_path, "%s/timezone", fakeetc);
        (void)snprintf(fakecwd, sizeof fakecwd, "%s/cwd", dir);
        MW_CHECK(mkdir(fakeetc, 0700) == 0);
        MW_CHECK(mkdir(fakecwd, 0700) == 0);
        MW_CHECK(write_tz_file(localtime_path, "") != 0);
        MW_CHECK(write_tz_file(zone_path, "Bad Zone --help\n") != 0);
        pid = fork();
        if (pid == 0)
            _exit(linux_fallback_child(fakeetc, fakecwd));
        MW_CHECK(pid > 0);
        if (pid > 0) {
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
                ;
            if (WIFEXITED(status) && WEXITSTATUS(status) == 77)
                printf("tz: private mount namespace unavailable, "
                       "/etc/timezone fallback mount test skipped\n");
            else
                MW_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        }
        (void)unlink(zone_path);
        (void)unlink(localtime_path);
        (void)rmdir(fakeetc);
        (void)rmdir(fakecwd);
        (void)rmdir(dir);
    }

    /* NULL safety. */
    MW_CHECK(mw_tz_apply(NULL, "UTC") == MW_ERR_INVALID);
    MW_CHECK(mw_tz_apply(&state, NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_tz_restore(NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_tz_capture(NULL) == MW_ERR_INVALID);
    MW_CHECK(!mw_tz_changed(NULL));

    /* The zoneinfo tree is what mw_tz_validate checks; require it readable
     * instead of assuming it, then make the host's real-backend outcome
     * follow the actual /etc files rather than accepting either result. */
    MW_CHECK(access("/usr/share/zoneinfo", R_OK | X_OK) == 0);
    rc = mw_tz_backend_linux.get(id, sizeof id);
    if (access("/etc/localtime", F_OK) == 0 ||
        access("/etc/timezone", F_OK) == 0) {
        MW_CHECK(rc == MW_OK);
        if (rc == MW_OK)
            MW_CHECK(mw_tz_validate(id) == MW_OK);
    } else {
        MW_CHECK(rc == MW_ERR_NOTFOUND);
    }

    if (mw_test_failures) {
        fprintf(stderr, "tz: %d check(s) failed\n", mw_test_failures);
        return 1;
    }
    printf("tz: all checks passed\n");
    return 0;
}
