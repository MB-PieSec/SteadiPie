#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
#include <mw/diagnostics.h>
#include <mw/geo.h>
#include <mw/history.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <mw/nft_rules.h>
#include <mw/resolvconf.h>
#include <mw/rules.h>
#include <mw/tz.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MW_DAEMON_PATH
#error MW_DAEMON_PATH must name the daemon executable
#endif
#ifndef MW_CTL_PATH
#error MW_CTL_PATH must name the CLI executable
#endif
#ifndef MW_TEST_TMP_DIR
#error MW_TEST_TMP_DIR must name a writable test directory
#endif

static void wait_ms(long ms)
{
    struct timespec delay;

    delay.tv_sec = ms / 1000;
    delay.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&delay, &delay) != 0 && errno == EINTR)
        ;
}

/* Waits until a client can actually connect (bind alone is not enough:
 * the path exists before listen() — Batch A re-review F1). One probe
 * connection is consumed; harmless for authorized and rejected alike. */
static int wait_listen(const char *socket_path)
{
    int i;

    for (i = 0; i < 500; i++) {
        mw_ipc_conn *probe = NULL;

        if (mw_ipc_client_connect(socket_path, &probe) == MW_OK) {
            mw_ipc_conn_close(probe);
            return 1;
        }
        wait_ms(10);
    }
    return 0;
}

/* Returns 1 if the child exited within the timeout; kills it on timeout. */
static int wait_child_exit(pid_t pid, int *wstatus)
{
    int i;

    for (i = 0; i < 300; i++) {
        pid_t r = waitpid(pid, wstatus, WNOHANG);

        if (r == pid)
            return 1;
        if (r < 0 && errno != EINTR)
            return 0;
        wait_ms(10);
    }
    (void)kill(pid, SIGKILL);
    (void)waitpid(pid, wstatus, 0);
    return 0;
}

static pid_t start_daemon_with_config(const char *socket_path,
                                      const char *log_path,
                                      const char *profiles_path,
                                      const char *rules_path,
                                      const char *apps_path,
                                      const char *history_path,
                                      const char *config_path)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    if (config_path)
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path, "--log",
              log_path, "--profiles", profiles_path, "--rules", rules_path,
              "--apps", apps_path, "--history", history_path, "--config",
              config_path, "--kill-switch", "--expect-ip", "198.51.100.7",
              "--auto-resume", "30", "--fw-backend", "mock", (char *)NULL);
    else
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path, "--log",
              log_path, "--profiles", profiles_path, "--rules", rules_path,
              "--apps", apps_path, "--history", history_path, "--kill-switch",
              "--expect-ip", "198.51.100.7", "--auto-resume", "30",
              "--fw-backend", "mock", (char *)NULL);
    _exit(127);
}

static int env_append(const char *name, const char *value)
{
    const char *old = getenv(name);
    char buf[4096];
    int n;

    if (!old || old[0] == '\0')
        return setenv(name, value, 1);
    n = snprintf(buf, sizeof buf, "%s:%s", old, value);
    if (n < 0 || (size_t)n >= sizeof buf)
        return -1;
    return setenv(name, buf, 1);
}

static int count_substr(const char *hay, const char *needle)
{
    size_t n = strlen(needle);
    int count = 0;

    if (n == 0)
        return 0;
    while ((hay = strstr(hay, needle)) != NULL) {
        count++;
        hay += n;
    }
    return count;
}

static pid_t start_daemon_common(const char *socket_path,
                                 const char *log_path,
                                 const char *profiles_path,
                                 const char *rules_path,
                                 const char *apps_path,
                                 const char *history_path,
                                 const char *config_path,
                                 const char *stderr_path, int set_umask,
                                 mode_t umask_value, int fail_dir_fsync)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    if (stderr_path) {
        int fd = open(stderr_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                      0600);

        if (fd < 0)
            _exit(127);
        if (dup2(fd, STDERR_FILENO) < 0)
            _exit(127);
        (void)close(fd);
    }
    if (set_umask)
        (void)umask(umask_value);
    if (fail_dir_fsync) {
        if (env_append("LD_PRELOAD", MW_TEST_FAIL_FSYNC_SO) != 0 ||
            setenv("MW_TEST_FAIL_DIR_FSYNC", "1", 1) != 0 ||
            env_append("ASAN_OPTIONS", "verify_asan_link_order=0") != 0)
            _exit(127);
    }
    execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path, "--log",
          log_path, "--profiles", profiles_path, "--rules", rules_path,
          "--apps", apps_path, "--history", history_path, "--config",
          config_path, "--kill-switch", "--expect-ip", "198.51.100.7",
          "--auto-resume", "30", "--fw-backend", "mock", (char *)NULL);
    _exit(127);
}

static pid_t start_daemon_extra(const char *socket_path, const char *log_path,
                                const char *profiles_path,
                                const char *rules_path, const char *apps_path,
                                const char *history_path,
                                const char *config_path,
                                const char *stderr_path, int set_umask,
                                mode_t umask_value)
{
    return start_daemon_common(socket_path, log_path, profiles_path,
                               rules_path, apps_path, history_path,
                               config_path, stderr_path, set_umask,
                               umask_value, 0);
}

static pid_t start_daemon_fail_fsync(const char *socket_path,
                                     const char *log_path,
                                     const char *profiles_path,
                                     const char *rules_path,
                                     const char *apps_path,
                                     const char *history_path,
                                     const char *config_path,
                                     const char *stderr_path)
{
    return start_daemon_common(socket_path, log_path, profiles_path,
                               rules_path, apps_path, history_path,
                               config_path, stderr_path, 0, 0, 1);
}

static int send_json(const char *socket_path, const char *request,
                     uint64_t expected_id, mw_json_obj *reply)
{
    mw_ipc_conn *conn = NULL;
    const void *body = NULL;
    size_t len = 0;
    uint64_t id, ok;
    mw_err rc;
    int valid;

    rc = mw_ipc_client_connect(socket_path, &conn);
    if (rc != MW_OK)
        return 0;
    rc = mw_ipc_conn_send(conn, request, strlen(request));
    if (rc == MW_OK)
        rc = mw_ipc_conn_recv(conn, &body, &len);
    if (rc == MW_OK)
        rc = mw_json_parse(body, len, reply);
    mw_ipc_conn_close(conn);
    if (rc != MW_OK || !mw_json_uint(reply, "id", &id) || id != expected_id ||
        !mw_json_uint(reply, "ok", &ok))
        return 0;
    valid = ok == 1;
    return valid ? 1 : -1;
}

static int status(const char *socket_path, mw_json_obj *reply)
{
    return send_json(socket_path, "{\"id\":1,\"cmd\":\"status\"}", 1,
                     reply);
}

static void unlink_history_key(const char *history_path)
{
    char key_path[600];

    if (snprintf(key_path, sizeof key_path, "%s.key", history_path) > 0)
        (void)unlink(key_path);
}

static int wait_ks_state(const char *socket_path, const char *want)
{
    int i;

    for (i = 0; i < 100; i++) {
        mw_json_obj reply;
        const char *state;

        if (status(socket_path, &reply) == 1 &&
            (state = mw_json_str(&reply, "killswitch")) != NULL &&
            strcmp(state, want) == 0)
            return 1;
        wait_ms(100);
    }
    return 0;
}

static int read_events_reply(const char *socket_path, mw_json_obj *reply)
{
    static const char request[] = "{\"id\":3,\"cmd\":\"events\"}";
    mw_ipc_conn *conn = NULL;
    const void *body = NULL;
    size_t len = 0;
    uint64_t id, ok;
    mw_err rc;

    rc = mw_ipc_client_connect(socket_path, &conn);
    if (rc != MW_OK)
        return 0;
    rc = mw_ipc_conn_send(conn, request, sizeof request - 1);
    if (rc == MW_OK)
        rc = mw_ipc_conn_recv(conn, &body, &len);
    if (rc == MW_OK)
        rc = mw_json_parse(body, len, reply);
    mw_ipc_conn_close(conn);
    if (rc != MW_OK || !mw_json_uint(reply, "id", &id) || id != 3 ||
        !mw_json_uint(reply, "ok", &ok) || ok != 1)
        return 0;
    return mw_json_str(reply, "events") != NULL &&
           mw_json_str(reply, "events")[0] != '\0';
}

static const char *ks_state(const mw_json_obj *reply)
{
    return mw_json_str(reply, "killswitch");
}

static int settings(const char *socket_path, mw_json_obj *reply)
{
    return send_json(socket_path, "{\"id\":4,\"cmd\":\"settings\"}", 4,
                     reply);
}

static int profiles(const char *socket_path, mw_json_obj *reply)
{
    return send_json(socket_path, "{\"id\":27,\"cmd\":\"profiles\"}", 27,
                     reply);
}

static int rules(const char *socket_path, mw_json_obj *reply)
{
    return send_json(socket_path, "{\"id\":12,\"cmd\":\"rules\"}", 12,
                     reply);
}

static int history_status(const char *socket_path, mw_json_obj *reply)
{
    return send_json(socket_path,
                     "{\"id\":13,\"cmd\":\"history-status\"}", 13, reply);
}

/* Reads a whole small file; returns its length or -1. */
static long read_file(const char *path, char *buf, size_t cap)
{
    FILE *fp = fopen(path, "r");
    size_t len;

    if (!fp)
        return -1;
    len = fread(buf, 1, cap - 1, fp);
    fclose(fp);
    buf[len] = '\0';
    return (long)len;
}

static int write_text_file(const char *path, const char *text, mode_t mode)
{
    FILE *fp = fopen(path, "w");

    if (!fp)
        return 0;
    if (fputs(text, fp) < 0) {
        (void)fclose(fp);
        return 0;
    }
    if (fclose(fp) != 0)
        return 0;
    return chmod(path, mode) == 0;
}

static void expect_daemon_start_failure(const char *socket_path,
                                        const char *log_path,
                                        const char *profiles_path,
                                        const char *rules_path,
                                        const char *apps_path,
                                        const char *history_path,
                                        const char *config_path,
                                        const char *err_path,
                                        const char *expected_stderr)
{
    pid_t pid;
    int wst = 0;
    int exited;
    char errtxt[4096];
    long elen;

    (void)unlink(err_path);
    pid = start_daemon_extra(socket_path, log_path, profiles_path,
                             rules_path, apps_path, history_path, config_path,
                             err_path, 0, 0);
    MW_CHECK(pid > 0);
    if (pid <= 0)
        return;
    exited = wait_child_exit(pid, &wst);
    MW_CHECK(exited);
    if (exited)
        MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) != 0);
    elen = read_file(err_path, errtxt, sizeof errtxt);
    MW_CHECK(elen > 0);
    if (elen > 0 && expected_stderr)
        MW_CHECK(strstr(errtxt, expected_stderr) != NULL);
    (void)unlink(err_path);
}

static size_t put_frame(unsigned char *out, size_t cap, const char *body)
{
    size_t len = strlen(body);

    if (len > MW_IPC_MAX_BODY || cap < 6 + len)
        return 0;
    out[0] = 0;
    out[1] = MW_IPC_FRAME_VERSION;
    out[2] = (unsigned char)(len >> 24);
    out[3] = (unsigned char)(len >> 16);
    out[4] = (unsigned char)(len >> 8);
    out[5] = (unsigned char)len;
    memcpy(out + 6, body, len);
    return 6 + len;
}

static int write_all_fd(int fd, const void *data, size_t len)
{
    const unsigned char *p = data;

    while (len > 0) {
        ssize_t n = write(fd, p, len);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return 0;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 1;
}

int main(int argc, char **argv)
{
    char dir[] = MW_TEST_TMP_DIR "/daemon-controls-XXXXXX";
    char socket_path[256], log_path[256], profiles_path[256];
    char rules_path[256];
    char apps_path[256];
    char history_path[256];
    char config_path[256];
    char saved[1024];
    mw_json_obj reply;
    uint64_t remaining, panic;
    pid_t pid;
    int status_code = 0;
    int i, n;

    mw_test_sandbox_enter(argc, argv);

    if (!mkdtemp(dir))
        return 1;
    n = snprintf(socket_path, sizeof socket_path, "%s/daemon.sock", dir);
    if (n < 0 || (size_t)n >= sizeof socket_path)
        return 1;
    n = snprintf(log_path, sizeof log_path, "%s/events.log", dir);
    if (n < 0 || (size_t)n >= sizeof log_path)
        return 1;
    n = snprintf(profiles_path, sizeof profiles_path, "%s/profiles.conf", dir);
    if (n < 0 || (size_t)n >= sizeof profiles_path)
        return 1;
    n = snprintf(rules_path, sizeof rules_path, "%s/rules.conf", dir);
    if (n < 0 || (size_t)n >= sizeof rules_path)
        return 1;
    n = snprintf(apps_path, sizeof apps_path, "%s/apps.conf", dir);
    if (n < 0 || (size_t)n >= sizeof apps_path)
        return 1;
    n = snprintf(history_path, sizeof history_path, "%s/history.bin", dir);
    if (n < 0 || (size_t)n >= sizeof history_path)
        return 1;
    n = snprintf(config_path, sizeof config_path, "%s/settings.conf", dir);
    if (n < 0 || (size_t)n >= sizeof config_path)
        return 1;

    /* Seed fixed 32-byte lines so the first export window (MW_JSON_STR_MAX/4
     * bytes) ends exactly on a newline at the 4096-byte boundary; 160 lines
     * also require a second page. */
    {
        FILE *fp = fopen(log_path, "w");
        int k;

        MW_CHECK(fp != NULL);
        if (fp) {
            for (k = 0; k < 160; k++)
                (void)fprintf(fp, "2026-03-14T09:12:04Z INFO  L%03d\n", k);
            fclose(fp);
        }
    }

    /* Direct/manual startup must create and validate /run/<slug> itself
     * instead of requiring systemd's RuntimeDirectory. Start from no dir. */
    {
        char run_dir[64], lock_file[96];

        (void)snprintf(run_dir, sizeof run_dir, "/run/%s", MW_PRODUCT_SLUG);
        (void)snprintf(lock_file, sizeof lock_file, "/run/%s/daemon.lock",
                       MW_PRODUCT_SLUG);
        (void)unlink(lock_file);
        MW_CHECK(rmdir(run_dir) == 0);
    }

    /* Runtime-dir and instance-lock validation. Runs before the main daemon
     * so it can shape /run/<slug> in the private sandbox /run namespace. */
    {
        char run_dir[64], lock_file[96];
        char rt_sock[256], rt_log[256], rt_prof[256], rt_rules[256];
        char rt_apps[256], rt_hist[256], rt_cfg[256], rt_err[256];
        char *rt_paths[8] = { rt_sock, rt_log, rt_prof, rt_rules,
                              rt_apps, rt_hist, rt_cfg, rt_err };
        const char *rt_names[8] = { "/rt.sock", "/rt.log", "/rt-profiles.conf",
                                    "/rt-rules.conf", "/rt-apps.conf",
                                    "/rt-history.bin", "/rt-settings.conf",
                                    "/rt.err" };
        struct stat st;
        pid_t pid2;
        int wst = 0;

        (void)snprintf(run_dir, sizeof run_dir, "/run/%s", MW_PRODUCT_SLUG);
        (void)snprintf(lock_file, sizeof lock_file, "/run/%s/daemon.lock",
                       MW_PRODUCT_SLUG);
        for (i = 0; i < 8; i++) {
            MW_CHECK(snprintf(rt_paths[i], 256, "%s%s", dir, rt_names[i]) > 0);
        }

        /* Restrictive umask direct startup still creates 0755 and works,
         * with a 0600 lock that a clean exit leaves behind for reuse. */
        MW_CHECK(access(run_dir, F_OK) != 0);
        pid2 = start_daemon_extra(rt_sock, rt_log, rt_prof, rt_rules, rt_apps,
                                  rt_hist, rt_cfg, NULL, 1, 0077);
        MW_CHECK(pid2 > 0);
        if (pid2 > 0) {
            MW_CHECK(wait_listen(rt_sock));
            MW_CHECK(status(rt_sock, &reply) == 1);
            MW_CHECK(stat(run_dir, &st) == 0 && S_ISDIR(st.st_mode));
            MW_CHECK((st.st_mode & 0777) == 0755);
            MW_CHECK(stat(lock_file, &st) == 0 && S_ISREG(st.st_mode));
            MW_CHECK((st.st_mode & 0777) == 0600 && st.st_nlink == 1);
            (void)kill(pid2, SIGTERM);
            MW_CHECK(waitpid(pid2, &wst, 0) == pid2);
            MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
        }
        MW_CHECK(lstat(lock_file, &st) == 0 && S_ISREG(st.st_mode));
        MW_CHECK((st.st_mode & 0777) == 0600);
        pid2 = start_daemon_extra(rt_sock, rt_log, rt_prof, rt_rules, rt_apps,
                                  rt_hist, rt_cfg, NULL, 0, 0);
        MW_CHECK(pid2 > 0);
        if (pid2 > 0) {
            MW_CHECK(wait_listen(rt_sock));
            MW_CHECK(status(rt_sock, &reply) == 1);
            (void)kill(pid2, SIGTERM);
            MW_CHECK(waitpid(pid2, &wst, 0) == pid2);
            MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
        }
        (void)unlink(lock_file);
        MW_CHECK(rmdir(run_dir) == 0);

        /* Symlink runtime dir is rejected. */
        MW_CHECK(symlink(dir, run_dir) == 0);
        expect_daemon_start_failure(rt_sock, rt_log, rt_prof, rt_rules,
                                    rt_apps, rt_hist, rt_cfg, rt_err,
                                    "cannot prepare runtime directory");
        MW_CHECK(unlink(run_dir) == 0);

        /* Non-directory runtime path is rejected. */
        {
            int fd = open(run_dir, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                          0600);

            MW_CHECK(fd >= 0);
            if (fd >= 0)
                (void)close(fd);
        }
        expect_daemon_start_failure(rt_sock, rt_log, rt_prof, rt_rules,
                                    rt_apps, rt_hist, rt_cfg, rt_err,
                                    "cannot prepare runtime directory");
        MW_CHECK(unlink(run_dir) == 0);

        /* Non-0755 runtime dirs (group/lockdown/world-writable) are rejected. */
        MW_CHECK(mkdir(run_dir, 0755) == 0);
        {
            static const mode_t bad_modes[] = { 0700, 0770, 0705, 0777 };
            size_t mi;

            for (mi = 0; mi < sizeof bad_modes / sizeof bad_modes[0]; mi++) {
                MW_CHECK(chmod(run_dir, bad_modes[mi]) == 0);
                expect_daemon_start_failure(
                    rt_sock, rt_log, rt_prof, rt_rules, rt_apps, rt_hist,
                    rt_cfg, rt_err, "cannot prepare runtime directory");
            }
        }
        MW_CHECK(chmod(run_dir, 0755) == 0);

        /* Lock path symlink, FIFO and directory are rejected without hang. */
        {
            char target[256];
            int target_fd;

            MW_CHECK(snprintf(target, sizeof target, "%s/lock-target", dir) >
                     0);
            target_fd = open(target, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                             0600);
            MW_CHECK(target_fd >= 0);
            if (target_fd >= 0)
                (void)close(target_fd);
            MW_CHECK(symlink(target, lock_file) == 0);
            expect_daemon_start_failure(rt_sock, rt_log, rt_prof, rt_rules,
                                        rt_apps, rt_hist, rt_cfg, rt_err,
                                        "cannot open lock file");
            MW_CHECK(unlink(lock_file) == 0);
            MW_CHECK(unlink(target) == 0);
        }
        MW_CHECK(mkfifo(lock_file, 0600) == 0);
        expect_daemon_start_failure(rt_sock, rt_log, rt_prof, rt_rules,
                                    rt_apps, rt_hist, rt_cfg, rt_err,
                                    "must be a regular 0600 file");
        MW_CHECK(unlink(lock_file) == 0);
        MW_CHECK(mkdir(lock_file, 0750) == 0);
        expect_daemon_start_failure(rt_sock, rt_log, rt_prof, rt_rules,
                                    rt_apps, rt_hist, rt_cfg, rt_err,
                                    "cannot open lock file");
        MW_CHECK(rmdir(lock_file) == 0);

        /* Pre-existing lock with wrong mode or owner is rejected. */
        {
            int fd = open(lock_file, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC,
                          0600);

            MW_CHECK(fd >= 0);
            if (fd >= 0)
                (void)close(fd);
            MW_CHECK(chmod(lock_file, 0664) == 0);
        }
        expect_daemon_start_failure(rt_sock, rt_log, rt_prof, rt_rules,
                                    rt_apps, rt_hist, rt_cfg, rt_err,
                                    "must be a regular 0600 file");
        MW_CHECK(unlink(lock_file) == 0);

        /* A hardlinked lock file is rejected without truncating/using it. */
        {
            char extra[300];
            int fd = open(lock_file, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC,
                          0600);

            MW_CHECK(fd >= 0);
            if (fd >= 0)
                (void)close(fd);
            /* Hard links must share the runtime directory's filesystem. */
            (void)snprintf(extra, sizeof extra, "/run/%s/lock-extra",
                           MW_PRODUCT_SLUG);
            (void)unlink(extra);
            MW_CHECK(link(lock_file, extra) == 0);
            expect_daemon_start_failure(rt_sock, rt_log, rt_prof, rt_rules,
                                        rt_apps, rt_hist, rt_cfg, rt_err,
                                        "must be a regular 0600 file");
            MW_CHECK(unlink(extra) == 0);
            MW_CHECK(unlink(lock_file) == 0);
        }

        {
            int fd = open(lock_file, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC,
                          0600);
            uid_t other = geteuid() == 0 ? (uid_t)1 : (uid_t)0;

            MW_CHECK(fd >= 0);
            if (fd >= 0)
                (void)close(fd);
            /* In a single-uid user namespace this chown is normally refused;
             * only exercise the wrong-owner rejection when it is permitted. */
            if (chown(lock_file, other, (gid_t)-1) == 0) {
                expect_daemon_start_failure(
                    rt_sock, rt_log, rt_prof, rt_rules, rt_apps, rt_hist,
                    rt_cfg, rt_err, "must be a regular 0600 file");
            }
            MW_CHECK(unlink(lock_file) == 0);
        }

        MW_CHECK(rmdir(run_dir) == 0);
        for (i = 0; i < 8; i++)
            (void)unlink(rt_paths[i]);
        unlink_history_key(rt_hist);
    }

    /* Upgrade/migration and restrictive-umask checks for the runtime dir and
     * lock. Older builds left 0640/0660 locks. */
    {
        char run_dir[64], lock_file[96];
        char mig_sock[256], mig_log[256], mig_prof[256], mig_rules[256];
        char mig_apps[256], mig_hist[256], mig_cfg[256];
        struct stat st;
        static const mode_t old_lock_modes[] = { 0640, 0660, 0400, 0200 };
        size_t mi;

        (void)snprintf(mig_sock, sizeof mig_sock, "%s/mig.sock", dir);
        (void)snprintf(mig_log, sizeof mig_log, "%s/mig.log", dir);
        (void)snprintf(mig_prof, sizeof mig_prof, "%s/mig-profiles.conf", dir);
        (void)snprintf(mig_rules, sizeof mig_rules, "%s/mig-rules.conf", dir);
        (void)snprintf(mig_apps, sizeof mig_apps, "%s/mig-apps.conf", dir);
        (void)snprintf(mig_hist, sizeof mig_hist, "%s/mig-history.bin", dir);
        (void)snprintf(mig_cfg, sizeof mig_cfg, "%s/mig-settings.conf", dir);
        (void)snprintf(run_dir, sizeof run_dir, "/run/%s", MW_PRODUCT_SLUG);
        (void)snprintf(lock_file, sizeof lock_file, "/run/%s/daemon.lock",
                       MW_PRODUCT_SLUG);
        for (mi = 0;
             mi < sizeof old_lock_modes / sizeof old_lock_modes[0]; mi++) {
            int fd;
            pid_t pid2;
            int wst = 0;

            (void)unlink(lock_file);
            (void)rmdir(run_dir);
            MW_CHECK(mkdir(run_dir, 0755) == 0);
            MW_CHECK(chmod(run_dir, 0755) == 0);
            fd = open(lock_file, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            MW_CHECK(fd >= 0);
            if (fd < 0)
                continue;
            MW_CHECK(fchmod(fd, old_lock_modes[mi]) == 0);
            (void)close(fd);
            pid2 = start_daemon_extra(mig_sock, mig_log, mig_prof, mig_rules,
                                      mig_apps, mig_hist, mig_cfg, NULL, 0, 0);
            MW_CHECK(pid2 > 0);
            if (pid2 > 0) {
                MW_CHECK(wait_listen(mig_sock));
                MW_CHECK(status(mig_sock, &reply) == 1);
                MW_CHECK(stat(lock_file, &st) == 0 && S_ISREG(st.st_mode) &&
                         (st.st_mode & 0777) == 0600);
                (void)kill(pid2, SIGTERM);
                MW_CHECK(waitpid(pid2, &wst, 0) == pid2);
                MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
            }
            MW_CHECK(unlink(lock_file) == 0);
            MW_CHECK(rmdir(run_dir) == 0);
        }

        /* Fresh creation under a restrictive umask still yields 0755 + 0600. */
        MW_CHECK(access(run_dir, F_OK) != 0);
        {
            pid_t pid2 = start_daemon_extra(mig_sock, mig_log, mig_prof, mig_rules,
                                            mig_apps, mig_hist, mig_cfg, NULL, 1,
                                            0200);
            int wst = 0;

            MW_CHECK(pid2 > 0);
            if (pid2 > 0) {
                MW_CHECK(wait_listen(mig_sock));
                MW_CHECK(status(mig_sock, &reply) == 1);
                MW_CHECK(stat(run_dir, &st) == 0 && S_ISDIR(st.st_mode) &&
                         (st.st_mode & 0777) == 0755);
                MW_CHECK(stat(lock_file, &st) == 0 && S_ISREG(st.st_mode) &&
                         (st.st_mode & 0777) == 0600);
                (void)kill(pid2, SIGTERM);
                MW_CHECK(waitpid(pid2, &wst, 0) == pid2);
                MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
            }
        }
        MW_CHECK(unlink(lock_file) == 0);
        MW_CHECK(rmdir(run_dir) == 0);

        /* A previous group-gated 0750 runtime dir migrates to 0755. */
        MW_CHECK(mkdir(run_dir, 0750) == 0);
        MW_CHECK(chmod(run_dir, 0750) == 0);
        {
            pid_t pid2 = start_daemon_extra(mig_sock, mig_log, mig_prof, mig_rules,
                                            mig_apps, mig_hist, mig_cfg, NULL, 0,
                                            0);
            int wst = 0;

            MW_CHECK(pid2 > 0);
            if (pid2 > 0) {
                MW_CHECK(wait_listen(mig_sock));
                MW_CHECK(status(mig_sock, &reply) == 1);
                MW_CHECK(stat(run_dir, &st) == 0 && S_ISDIR(st.st_mode) &&
                         (st.st_mode & 0777) == 0755);
                (void)kill(pid2, SIGTERM);
                MW_CHECK(waitpid(pid2, &wst, 0) == pid2);
                MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
            }
        }
        MW_CHECK(unlink(lock_file) == 0);
        MW_CHECK(rmdir(run_dir) == 0);
        (void)unlink(mig_sock);
        (void)unlink(mig_log);
        (void)unlink(mig_prof);
        (void)unlink(mig_rules);
        (void)unlink(mig_apps);
        (void)unlink(mig_hist);
        unlink_history_key(mig_hist);
        (void)unlink(mig_cfg);
    }

    /* dns-restore refuses while the product lock is held and its --help is a
     * successful help request (exit 0), not a pathname or usage error. */
    {
        char run_dir[64], lock_file[96], recpath[512], backup[600];
        mw_resolvconf rc;
        int lock_fd, recovered = 99, wst = 0;
        pid_t pid2;

        (void)snprintf(run_dir, sizeof run_dir, "/run/%s", MW_PRODUCT_SLUG);
        (void)snprintf(lock_file, sizeof lock_file, "/run/%s/daemon.lock",
                       MW_PRODUCT_SLUG);
        if (mkdir(run_dir, 0755) != 0 && errno != EEXIST)
            MW_CHECK(0);
        lock_fd = open(lock_file, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        MW_CHECK(lock_fd >= 0);
        if (lock_fd >= 0) {
            MW_CHECK(flock(lock_fd, LOCK_EX | LOCK_NB) == 0);
            (void)snprintf(recpath, sizeof recpath, "%s/recbusy.conf", dir);
            (void)snprintf(backup, sizeof backup, "%s.%s-backup", recpath,
                           MW_PRODUCT_SLUG);
            (void)unlink(recpath);
            (void)unlink(backup);
            MW_CHECK(write_text_file(recpath, "nameserver 192.0.2.53\n",
                                     0644));
            memset(&rc, 0, sizeof rc);
            MW_CHECK(mw_rc_capture(&rc, recpath) == MW_OK);
            MW_CHECK(mw_rc_point(&rc, "127.0.0.1") == MW_OK);
            mw_rc_free(&rc);
            MW_CHECK(mw_rc_recover(recpath, &recovered) == MW_ERR_BUSY);
            MW_CHECK(recovered == 0);
            MW_CHECK(access(backup, F_OK) == 0);
            (void)close(lock_fd);
            MW_CHECK(unlink(lock_file) == 0);
            MW_CHECK(rmdir(run_dir) == 0);
            recovered = 0;
            MW_CHECK(mw_rc_recover(recpath, &recovered) == MW_OK &&
                     recovered == 1);
            MW_CHECK(access(backup, F_OK) != 0);
            /* Recovery recreated and locked the missing run dir/lock, then
             * released it; clean up for the later default-socket test. */
            (void)unlink(lock_file);
            (void)rmdir(run_dir);
            (void)unlink(recpath);
        }

        {
            static const char *const help_args[] = { "--help", "-h" };
            size_t hi;

            for (hi = 0; hi < 2; hi++) {
                pid2 = fork();
                if (pid2 == 0) {
                    int nul = open("/dev/null", O_WRONLY);

                    if (nul >= 0) {
                        (void)dup2(nul, STDOUT_FILENO);
                        (void)dup2(nul, STDERR_FILENO);
                        (void)close(nul);
                    }
                    execl(MW_CTL_PATH, MW_CTL_PATH, "dns-restore",
                          help_args[hi], (char *)NULL);
                    _exit(127);
                }
                MW_CHECK(pid2 > 0);
                if (pid2 > 0) {
                    MW_CHECK(wait_child_exit(pid2, &wst));
                    MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
                }
            }
        }
    }

    /* Default socket path uses the validated runtime-directory fd (open_at):
     * bind creates /run/<slug>/daemon.sock, clients connect by path, and
     * close removes it without pathname unlink races. */
    {
        char run_dir[64], lock_file[96], def_sock[128];
        char def_log[256], def_prof[256], def_rules[256], def_apps[256];
        char def_hist[256], def_cfg[256];
        pid_t pid2;
        int wst = 0;

        (void)snprintf(run_dir, sizeof run_dir, "/run/%s", MW_PRODUCT_SLUG);
        (void)snprintf(lock_file, sizeof lock_file, "/run/%s/daemon.lock",
                       MW_PRODUCT_SLUG);
        (void)snprintf(def_sock, sizeof def_sock, "/run/%s/daemon.sock",
                       MW_PRODUCT_SLUG);
        (void)snprintf(def_log, sizeof def_log, "%s/def.log", dir);
        (void)snprintf(def_prof, sizeof def_prof, "%s/def-profiles.conf", dir);
        (void)snprintf(def_rules, sizeof def_rules, "%s/def-rules.conf", dir);
        (void)snprintf(def_apps, sizeof def_apps, "%s/def-apps.conf", dir);
        (void)snprintf(def_hist, sizeof def_hist, "%s/def-history.bin", dir);
        (void)snprintf(def_cfg, sizeof def_cfg, "%s/def-settings.conf", dir);
        pid2 = fork();
        if (pid2 == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--log", def_log,
                  "--profiles", def_prof, "--rules", def_rules, "--apps",
                  def_apps, "--history", def_hist, "--config", def_cfg,
                  "--kill-switch", "--expect-ip", "198.51.100.7",
                  "--fw-backend", "mock", (char *)NULL);
            _exit(127);
        }
        MW_CHECK(pid2 > 0);
        if (pid2 > 0) {
            MW_CHECK(wait_listen(def_sock));
            MW_CHECK(status(def_sock, &reply) == 1);
            (void)kill(pid2, SIGTERM);
            MW_CHECK(waitpid(pid2, &wst, 0) == pid2);
            MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
        }
        MW_CHECK(access(def_sock, F_OK) != 0);
        (void)unlink(lock_file);
        (void)rmdir(run_dir);
        (void)unlink(def_log);
        (void)unlink(def_prof);
        (void)unlink(def_rules);
        (void)unlink(def_apps);
        (void)unlink(def_hist);
        unlink_history_key(def_hist);
        (void)unlink(def_cfg);
    }

    /* The settings file starts absent, so the daemon keeps its defaults. */
    pid = start_daemon_with_config(socket_path, log_path, profiles_path,
                                   rules_path, apps_path, history_path,
                                   config_path);
    MW_CHECK(pid > 0);
    if (pid <= 0)
        return 1;
    if (!wait_listen(socket_path)) {
        (void)kill(pid, SIGTERM);
        (void)waitpid(pid, &status_code, 0);
        MW_CHECK(0);
        return 1;
    }
    MW_CHECK(status(socket_path, &reply) == 1);
    if (mw_test_failures) {
        (void)kill(pid, SIGTERM);
        (void)waitpid(pid, &status_code, 0);
        return 1;
    }
    MW_CHECK_STR(ks_state(&reply), "init");
    {
        char run_dir[64];
        struct stat st;

        (void)snprintf(run_dir, sizeof run_dir, "/run/%s", MW_PRODUCT_SLUG);
        MW_CHECK(stat(run_dir, &st) == 0 && S_ISDIR(st.st_mode));
        MW_CHECK((st.st_mode & 0777) == 0755);
    }

    /* Health diagnostics run in the privileged daemon and round-trip. */
    {
        mw_diag_report dr;

        memset(&dr, 0, sizeof dr);
        MW_CHECK(mw_diag_fetch_ipc(socket_path, &dr) == 1);
        MW_CHECK(dr.count > 0 && dr.count <= MW_DIAG_MAX_CHECKS);
        MW_CHECK(dr.passed + dr.warned + dr.failed == dr.count);
        MW_CHECK(dr.checks[0].name[0] != '\0');
    }

    /* A subscribed connection remains owned by the poll loop after its ack;
     * another client must still be served while the subscriber is open.
     * Subscribers are push-only after subscribe: an extra frame is rejected
     * by closing the connection rather than ignored or parsed. */
    {
        mw_ipc_conn *subscriber = NULL;
        const void *body = NULL;
        size_t body_len = 0;
        uint64_t id = 0;
        uint64_t subscribed = 0;

        MW_CHECK(mw_ipc_client_connect(socket_path, &subscriber) == MW_OK);
        if (subscriber) {
            struct pollfd pfd;
            mw_err extra_rc;

            MW_CHECK(mw_ipc_conn_send(
                         subscriber, "{\"id\":50,\"cmd\":\"subscribe\"}",
                         strlen("{\"id\":50,\"cmd\":\"subscribe\"}")) == MW_OK);
            MW_CHECK(mw_ipc_conn_recv(subscriber, &body, &body_len) == MW_OK);
            if (body && mw_json_parse(body, body_len, &reply) == MW_OK) {
                MW_CHECK(mw_json_uint(&reply, "id", &id) && id == 50);
                MW_CHECK(mw_json_uint(&reply, "subscribed", &subscribed) &&
                         subscribed == 1);
            } else {
                MW_CHECK(0);
            }
            {
                /* The daemon may close as soon as it sees the extra frame;
                 * sending can then legitimately report EPIPE/IO on a loaded
                 * host. Either outcome followed by poll/recv failure proves
                 * the subscriber connection was rejected. */
                mw_err send_rc = mw_ipc_conn_send(
                    subscriber, "{\"id\":1,\"cmd\":\"status\"}",
                    strlen("{\"id\":1,\"cmd\":\"status\"}"));

                MW_CHECK(send_rc == MW_OK || send_rc == MW_ERR_IO);
            }
            pfd.fd = mw_ipc_conn_fd(subscriber);
            pfd.events = POLLIN;
            pfd.revents = 0;
            MW_CHECK(poll(&pfd, 1, 1000) > 0);
            MW_CHECK((pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0);
            extra_rc = mw_ipc_conn_recv(subscriber, &body, &body_len);
            MW_CHECK(extra_rc != MW_OK && extra_rc != MW_ERR_TIMEOUT);
            MW_CHECK(status(socket_path, &reply) == 1);
            mw_ipc_conn_close(subscriber);
        }
    }

    /* BUG-DRAFT-C2: a client that trickles an incomplete frame must not
     * prevent a second client from receiving status promptly. */
    {
        mw_ipc_conn *slow = NULL;
        uint8_t header[6] = { 0, 1, 0, 0, 0, 10 };
        struct timespec t0, t1;
        long elapsed_ms;

        MW_CHECK(mw_ipc_client_connect(socket_path, &slow) == MW_OK);
        if (slow) {
            (void)signal(SIGPIPE, SIG_IGN);
            MW_CHECK(write(mw_ipc_conn_fd(slow), header, sizeof header) ==
                     (ssize_t)sizeof header);
            (void)clock_gettime(CLOCK_MONOTONIC, &t0);
            MW_CHECK(status(socket_path, &reply) == 1);
            (void)clock_gettime(CLOCK_MONOTONIC, &t1);
            elapsed_ms = (long)(t1.tv_sec - t0.tv_sec) * 1000L +
                         (t1.tv_nsec - t0.tv_nsec) / 1000000L;
            MW_CHECK(elapsed_ms < 500);
            mw_ipc_conn_close(slow);
        }
    }

    /* A client that never reads its bounded reply must not delay another
     * request. The daemon-side accepted socket is nonblocking for output. */
    {
        mw_ipc_conn *silent = NULL;
        struct timespec t0, t1;
        long elapsed_ms;

        MW_CHECK(mw_ipc_client_connect(socket_path, &silent) == MW_OK);
        if (silent) {
            MW_CHECK(mw_ipc_conn_send(silent, "{\"id\":3,\"cmd\":\"events\"}",
                                      strlen("{\"id\":3,\"cmd\":\"events\"}")) ==
                     MW_OK);
            (void)clock_gettime(CLOCK_MONOTONIC, &t0);
            MW_CHECK(status(socket_path, &reply) == 1);
            (void)clock_gettime(CLOCK_MONOTONIC, &t1);
            elapsed_ms = (long)(t1.tv_sec - t0.tv_sec) * 1000L +
                         (t1.tv_nsec - t0.tv_nsec) / 1000000L;
            MW_CHECK(elapsed_ms < 500);
            mw_ipc_conn_close(silent);
        }
    }
    /* BUG-DRAFT-C7 / D3: idle/incomplete clients must be expired at their
     * 2 s deadline even when poll() only times out. Fill this uid's 16
     * pending slots, prove the next connection is rejected by the per-uid
     * cap, then prove the reaper frees them without another fd event. */
    {
        mw_ipc_conn *idle[16];
        uint8_t header[6] = { 0, 1, 0, 0, 0, 10 };
        size_t k;

        (void)signal(SIGPIPE, SIG_IGN);
        for (k = 0; k < 16; k++) {
            idle[k] = NULL;
            MW_CHECK(mw_ipc_client_connect(socket_path, &idle[k]) == MW_OK);
            if (idle[k])
                MW_CHECK(write(mw_ipc_conn_fd(idle[k]), header,
                               sizeof header) == (ssize_t)sizeof header);
        }
        wait_ms(300);
        MW_CHECK(status(socket_path, &reply) == 0);
        wait_ms(2500);
        MW_CHECK(status(socket_path, &reply) == 1);
        for (k = 0; k < 16; k++)
            if (idle[k])
                mw_ipc_conn_close(idle[k]);
    }
    MW_CHECK(read_events_reply(socket_path, &reply) == 1);

    /* Export paging (M5.10): walk events-export to EOF; the pages must
     * concatenate to the whole log file (the daemon is idle here, so the
     * file cannot grow mid-walk), including lines the tail view hides. */
    {
        static char joined[16384];
        static char req[128];
        size_t total = 0;
        uint64_t off = 0;
        int guard = 0;

        while (guard++ < 100) {
            const char *chunk;
            uint64_t next;
            size_t clen;
            int n = snprintf(req, sizeof req,
                             "{\"id\":10,\"cmd\":\"events-export\","
                             "\"offset\":%llu}",
                             (unsigned long long)off);

            MW_CHECK(n > 0 && (size_t)n < sizeof req);
            if (n < 0 || (size_t)n >= sizeof req)
                break;
            MW_CHECK(send_json(socket_path, req, 10, &reply) == 1);
            chunk = mw_json_str(&reply, "chunk");
            MW_CHECK(chunk != NULL);
            MW_CHECK(mw_json_uint(&reply, "next", &next));
            if (!chunk || !mw_json_uint(&reply, "next", &next))
                break;
            clen = strlen(chunk);
            MW_CHECK(next == off + clen);
            if (off == 0)
                MW_CHECK(clen == (size_t)(MW_JSON_STR_MAX / 4) &&
                         next == (uint64_t)(MW_JSON_STR_MAX / 4));
            if (total + clen >= sizeof joined)
                break;
            memcpy(joined + total, chunk, clen);
            total += clen;
            joined[total] = '\0';
            off = next;
            if (clen == 0)
                break; /* empty page: end of log */
        }
        MW_CHECK(guard <= 100);
        MW_CHECK(total > MW_JSON_STR_MAX / 4); /* second page was needed */
        {
            static char expected[16384];
            long elen = read_file(log_path, expected, sizeof expected);

            MW_CHECK(elen > 0 && (size_t)elen == total);
            if (elen > 0 && (size_t)elen == total)
                MW_CHECK(memcmp(joined, expected, total) == 0);
            MW_CHECK(strstr(joined, "L000\n") != NULL);
            MW_CHECK(strstr(joined, "L159\n") != NULL);
        }

        /* A missing or non-numeric offset is rejected, not treated as 0. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":10,\"cmd\":\"events-export\"}",
                           10, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":10,\"cmd\":\"events-export\","
                           "\"offset\":\"5\"}",
                           10, &reply) == -1);
    }

    {
        uint64_t value;
        const char *ifaces;

        MW_CHECK(settings(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "endpoint_count", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "interval", &value) && value == 5);
        ifaces = mw_json_str(&reply, "interfaces");
        MW_CHECK(ifaces != NULL && strstr(ifaces, "lo ") != NULL);

        MW_CHECK(send_json(socket_path,
                           "{\"id\":40,\"cmd\":\"set-settings\","
                           "\"interval\":7,\"endpoint_count\":1,"
                           "\"endpoint0\":\"https://127.0.0.1:1/ip\"}",
                           40, &reply) == 1);
        MW_CHECK(settings(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "interval", &value) && value == 7);
        MW_CHECK(mw_json_uint(&reply, "endpoint_count", &value) && value == 1);
        MW_CHECK_STR(mw_json_str(&reply, "endpoint0"),
                     "https://127.0.0.1:1/ip");

        /* A rejected change must leave the old settings in place. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":40,\"cmd\":\"set-settings\","
                           "\"interval\":7,\"endpoint_count\":1,"
                           "\"endpoint0\":\"http://127.0.0.1:1/ip\"}",
                           40, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":40,\"cmd\":\"set-settings\","
                           "\"interval\":0,\"endpoint_count\":0}",
                           40, &reply) == -1);
        MW_CHECK(settings(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "interval", &value) && value == 7);
        MW_CHECK(mw_json_uint(&reply, "endpoint_count", &value) && value == 1);

        /* Clearing the endpoints turns checks off. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":40,\"cmd\":\"set-settings\","
                           "\"interval\":5,\"endpoint_count\":0}",
                           40, &reply) == 1);
        MW_CHECK(settings(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "endpoint_count", &value) && value == 0);
    }

    {
        uint64_t value;
        const char *stored;
        long len;

        MW_CHECK(profiles(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 0);
        MW_CHECK_STR(mw_json_str(&reply, "profiles"), "");

        MW_CHECK(send_json(socket_path,
                           "{\"id\":28,\"cmd\":\"set-profiles\",\"profiles\":"
                           "\"home|203.0.113.7|DE|follow-ip||de_DE.UTF-8\\n"
                           "work||US|custom|America/New_York|en_US.UTF-8\\n\"}",
                           28, &reply) == 1);
        MW_CHECK(profiles(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 2);
        stored = mw_json_str(&reply, "profiles");
        MW_CHECK(stored != NULL);
        if (stored)
            MW_CHECK_STR(stored,
                         "home|203.0.113.7|DE|follow-ip||de_DE.UTF-8\n"
                         "work||US|custom|America/New_York|en_US.UTF-8\n");

        /* The set is written to the file the daemon was given. */
        len = read_file(profiles_path, saved, sizeof saved);
        MW_CHECK(len > 0);
        if (len > 0)
            MW_CHECK(strstr(saved, "work||US|custom|America/New_York") != NULL);

        /* A rejected list changes nothing. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":28,\"cmd\":\"set-profiles\","
                           "\"profiles\":\"broken\\n\"}",
                           28, &reply) == -1);
        MW_CHECK(profiles(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 2);
    }

    {
        uint64_t value;
        struct stat st;
        long len;

        /* Apps (M9.4): stored as the line format, validates the profile
         * exists, persists to the file, and refuses bad sets unchanged. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":26,\"cmd\":\"apps\"}",
                           26, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 0);
        MW_CHECK_STR(mw_json_str(&reply, "apps"), "");

        MW_CHECK(send_json(socket_path,
                           "{\"id\":30,\"cmd\":\"set-apps\",\"apps\":"
                           "\"browser|/usr/bin/firefox|--new-instance|home|0\\n"
                           "terminal|/bin/sh||work|1\\n\"}",
                           30, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":26,\"cmd\":\"apps\"}",
                           26, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 2);
        MW_CHECK_STR(mw_json_str(&reply, "apps"),
                     "browser|/usr/bin/firefox|--new-instance|home|0\n"
                     "terminal|/bin/sh||work|1\n");
        MW_CHECK(stat(apps_path, &st) == 0 && (st.st_mode & 0777) == 0600);
        len = read_file(apps_path, saved, sizeof saved);
        MW_CHECK(len > 0);
        if (len > 0)
            MW_CHECK(strstr(saved, "terminal|/bin/sh||work|1") != NULL);

        MW_CHECK(send_json(socket_path,
                           "{\"id\":30,\"cmd\":\"set-apps\",\"apps\":"
                           "\"x|/bin/true||no-such-profile|0\\n\"}",
                           30, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":30,\"cmd\":\"set-apps\",\"apps\":"
                           "\"broken\\n\"}",
                           30, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":30,\"cmd\":\"set-apps\"}",
                           30, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":26,\"cmd\":\"apps\"}",
                           26, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 2);
    }

    {
        uint64_t value;
        const char *stored;
        long len;

        MW_CHECK(rules(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 0);
        MW_CHECK_STR(mw_json_str(&reply, "rules"), "");

        /* A rule that names a profile needs that profile to exist (home was
         * created by the block above). */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":48,\"cmd\":\"set-rules\",\"rules\":"
                           "\"site|example.com|profile|missing\\n\"}",
                           48, &reply) == -1);

        MW_CHECK(send_json(socket_path,
                           "{\"id\":48,\"cmd\":\"set-rules\",\"rules\":"
                           "\"site|example.com|profile|home\\n"
                           "cgroup|user.slice/app.scope|block|\\n\"}",
                           48, &reply) == 1);
        MW_CHECK(rules(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 2);
        stored = mw_json_str(&reply, "rules");
        MW_CHECK(stored != NULL);
        if (stored)
            MW_CHECK_STR(stored,
                         "site|example.com|profile|home\n"
                         "cgroup|user.slice/app.scope|block|\n");

        /* The set is written to the file the daemon was given. */
        len = read_file(rules_path, saved, sizeof saved);
        MW_CHECK(len > 0);
        if (len > 0)
            MW_CHECK(strstr(saved, "cgroup|user.slice/app.scope|block|") !=
                     NULL);

        /* App-match rules are refused with a clear message, not saved as
         * active-looking no-ops (BUG-054). */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":48,\"cmd\":\"set-rules\","
                           "\"rules\":\"app|firefox|block|\\n\"}",
                           48, &reply) == -1);
        MW_CHECK(mw_json_str(&reply, "error") != NULL &&
                 strcmp(mw_json_str(&reply, "error"),
                        "app match rules are not supported") == 0);

        /* A rejected list changes nothing. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":48,\"cmd\":\"set-rules\","
                           "\"rules\":\"broken\\n\"}",
                           48, &reply) == -1);
        MW_CHECK(rules(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 2);
    }

    {
        uint64_t value;
        const char *stored;

        /* BUG-035: a profile referenced by a rule or app cannot be removed or
         * renamed through set-profiles. Both rejection paths leave all state
         * unchanged; an unreferenced profile can still be removed. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":28,\"cmd\":\"set-profiles\","
                           "\"profiles\":\"work||US|custom|America/New_York|"
                           "en_US.UTF-8\\n\"}",
                           28, &reply) == -1);
        MW_CHECK(mw_json_str(&reply, "error") != NULL &&
                 strcmp(mw_json_str(&reply, "error"),
                        "profile is still used by a rule or app") == 0);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":28,\"cmd\":\"set-profiles\","
                           "\"profiles\":\"home2|203.0.113.7|DE|follow-ip||"
                           "de_DE.UTF-8\\nwork||US|custom|America/New_York|"
                           "en_US.UTF-8\\n\"}",
                           28, &reply) == -1);
        /* work is referenced only by an app (terminal). */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":28,\"cmd\":\"set-profiles\","
                           "\"profiles\":\"home|203.0.113.7|DE|follow-ip||"
                           "de_DE.UTF-8\\n\"}",
                           28, &reply) == -1);
        MW_CHECK(profiles(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 2);
        stored = mw_json_str(&reply, "profiles");
        MW_CHECK(stored != NULL);
        if (stored)
            MW_CHECK_STR(stored,
                         "home|203.0.113.7|DE|follow-ip||de_DE.UTF-8\n"
                         "work||US|custom|America/New_York|en_US.UTF-8\n");
        MW_CHECK(rules(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 2);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":26,\"cmd\":\"apps\"}",
                           26, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 2);

        /* Adding and then removing an unreferenced profile is allowed. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":28,\"cmd\":\"set-profiles\","
                           "\"profiles\":\"home|203.0.113.7|DE|follow-ip||"
                           "de_DE.UTF-8\\nwork||US|custom|America/New_York|"
                           "en_US.UTF-8\\ntemp||US|follow-ip||\\n\"}",
                           28, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":28,\"cmd\":\"set-profiles\","
                           "\"profiles\":\"home|203.0.113.7|DE|follow-ip||"
                           "de_DE.UTF-8\\nwork||US|custom|America/New_York|"
                           "en_US.UTF-8\\n\"}",
                           28, &reply) == 1);
        MW_CHECK(profiles(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 2);
    }

    {
        uint64_t value;
        struct stat st;
        char key_path[300];
        /* The two passphrases below are "test passphrase" and a
         * one-letter-different variant, hex-encoded. */

        MW_CHECK(snprintf(key_path, sizeof key_path, "%s.key",
                          history_path) > 0);
        /* Fresh startup auto-creates history and the private auto-unlock key. */
        MW_CHECK(history_status(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "locked", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "exists", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "has_key", &value) && value == 1);
        MW_CHECK(stat(history_path, &st) == 0 &&
                 (st.st_mode & 0777) == 0600);
        MW_CHECK(stat(key_path, &st) == 0 &&
                 (st.st_mode & 0777) == 0600);

        /* Creating a second time is refused; the file stays as it is. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":15,\"cmd\":\"create-history\","
                           "\"passphrase_hex\":\"746573742070617373706872617365\"}",
                           15, &reply) == -1);

        MW_CHECK(send_json(socket_path,
                           "{\"id\":16,\"cmd\":\"lock-history\"}",
                           16, &reply) == 1);
        MW_CHECK(history_status(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "locked", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "exists", &value) && value == 1);

        /* A wrong passphrase is rejected and leaves the store locked. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":14,\"cmd\":\"unlock-history\","
                           "\"passphrase_hex\":\"746573742070617373706872617366\"}",
                           14, &reply) == -1);
        MW_CHECK(history_status(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "locked", &value) && value == 1);

        /* Malformed hex is rejected before any decryption; non-text bytes
         * (DEL and high bytes) are refused by decode_passphrase too. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":14,\"cmd\":\"unlock-history\","
                           "\"passphrase_hex\":\"abc\"}",
                           14, &reply) == -1);
        {
            const char *err = mw_json_str(&reply, "error");

            MW_CHECK(err && strcmp(err, "bad passphrase encoding") == 0);
        }
        MW_CHECK(send_json(socket_path,
                           "{\"id\":14,\"cmd\":\"unlock-history\","
                           "\"passphrase_hex\":\"7465737420706173737068726173657f\"}",
                           14, &reply) == -1);
        {
            const char *err = mw_json_str(&reply, "error");

            MW_CHECK(err && strcmp(err, "bad passphrase encoding") == 0);
        }
        MW_CHECK(send_json(socket_path,
                           "{\"id\":15,\"cmd\":\"create-history\","
                           "\"passphrase_hex\":\"74657374207061737370687261736580\"}",
                           15, &reply) == -1);
        {
            const char *err = mw_json_str(&reply, "error");

            MW_CHECK(err && strcmp(err, "bad passphrase encoding") == 0);
        }
        MW_CHECK(send_json(socket_path,
                           "{\"id\":14,\"cmd\":\"unlock-history\"}",
                           14, &reply) == -1);

        /* The failed attempts did not overwrite the saved key. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":14,\"cmd\":\"unlock-history\","
                           "\"use_key\":1}",
                           14, &reply) == 1);
        MW_CHECK(history_status(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "locked", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 0);

        /* No mismatch yet: seq 0 and an empty site (M7.3). */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                           17, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == 0);
        {
            const char *site = mw_json_str(&reply, "site");

            MW_CHECK(site && site[0] == '\0');
        }

        /* Site list and the M7.4 actions. The store is empty, so the list has
         * no records and its chunk is empty; acting on a site the daemon did
         * not just report and forgetting an unknown host are refused. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":18,\"cmd\":\"history-sites\","
                           "\"offset\":0}", 18, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "total", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "next", &value) && value == 0);
        {
            const char *chunk = mw_json_str(&reply, "chunk");

            MW_CHECK(chunk && chunk[0] == '\0');
        }
        MW_CHECK(send_json(socket_path,
                           "{\"id\":19,\"cmd\":\"forget-site\","
                           "\"host\":\"unknown.example\"}", 19, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":20,\"cmd\":\"wipe-history\"}",
                           20, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":21,\"cmd\":\"site-action\","
                           "\"site\":\"unknown.example\",\"mode\":1}",
                           21, &reply) == -1);

        /* Timezone (M8.1): the startup capture is readable on a normal host,
         * nothing has been changed, and original matches the live zone. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":22,\"cmd\":\"tz-status\"}",
                           22, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "readable", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "changed", &value) && value == 0);
        {
            const char *original = mw_json_str(&reply, "original");
            const char *current = mw_json_str(&reply, "current");

            MW_CHECK(original && original[0] != '\0');
            MW_CHECK(original && current &&
                     strcmp(original, current) == 0);
        }

        /* The toggle (M8.2): set the zone already in effect (accepted
         * unprivileged as a no-op by timedated, and host-independent), see it
         * applied, turn revert-on-exit off and on, then restore. */
        {
            char zone_now[MW_TZ_ID_MAX];
            char request[256];
            const char *current = mw_json_str(&reply, "current");

            MW_CHECK(current != NULL);
            if (current)
                (void)snprintf(zone_now, sizeof zone_now, "%s", current);
            else
                zone_now[0] = '\0';

            MW_CHECK(send_json(socket_path,
                               "{\"id\":23,\"cmd\":\"tz-set\","
                               "\"zone\":\"../etc/passwd\"}",
                               23, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":23,\"cmd\":\"tz-set\"}",
                               23, &reply) == -1);

            (void)snprintf(request, sizeof request,
                           "{\"id\":23,\"cmd\":\"tz-set\",\"zone\":\"%s\"}",
                           zone_now);
            MW_CHECK(send_json(socket_path, request, 23, &reply) == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":22,\"cmd\":\"tz-status\"}",
                               22, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "changed", &value) && value == 1);
            MW_CHECK_STR(mw_json_str(&reply, "applied"), zone_now);
            MW_CHECK(mw_json_uint(&reply, "revert_on_exit", &value) &&
                     value == 1);

            MW_CHECK(send_json(socket_path,
                               "{\"id\":25,\"cmd\":\"tz-settings\","
                               "\"revert_on_exit\":0}",
                               25, &reply) == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":22,\"cmd\":\"tz-status\"}",
                               22, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "revert_on_exit", &value) &&
                     value == 0);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":25,\"cmd\":\"tz-settings\","
                               "\"revert_on_exit\":2}",
                               25, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":25,\"cmd\":\"tz-settings\","
                               "\"revert_on_exit\":1}",
                               25, &reply) == 1);

            MW_CHECK(send_json(socket_path,
                               "{\"id\":24,\"cmd\":\"tz-restore\"}",
                               24, &reply) == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":22,\"cmd\":\"tz-status\"}",
                               22, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "changed", &value) && value == 0);

            /* The setting reached the file (save_config rewrites it). */
            {
                char saved_tz[2048];
                size_t len = read_file(config_path, saved_tz,
                                       sizeof saved_tz);

                MW_CHECK(len > 0);
                if (len > 0) {
                    MW_CHECK(strstr(saved_tz, "tz_revert_on_exit = 1") !=
                             NULL);
                    MW_CHECK(strstr(saved_tz, "tz_original = ") != NULL);
                }
            }
        }

    {
        /* Browser context (M10.3): the site rule above (example.com ->
         * home) names the profile; home follows the IP for its zone and
         * this daemon has no geo source, so tz/coords stay empty while the
         * locale still comes from the profile. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":32,\"cmd\":\"browser-context\","
                           "\"host\":\"example.com\"}",
                           32, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "profile"), "home");
        MW_CHECK_STR(mw_json_str(&reply, "locale"), "de_DE.UTF-8");
        MW_CHECK_STR(mw_json_str(&reply, "tz"), "");
        MW_CHECK_STR(mw_json_str(&reply, "lat"), "");
        MW_CHECK_STR(mw_json_str(&reply, "lon"), "");
        {
            uint64_t seed1 = 0, seed2 = 0, seed_other = 0;

            /* Fingerprint seed (M10.6): present, stable for the same
             * profile across calls, different for another identity. */
            MW_CHECK(mw_json_uint(&reply, "seed", &seed1) && seed1 > 0);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":32,\"cmd\":\"browser-context\","
                               "\"host\":\"example.com\"}",
                               32, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "seed", &seed2) &&
                     seed2 == seed1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":32,\"cmd\":\"browser-context\","
                               "\"host\":\"other.example\"}",
                               32, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "seed", &seed_other) &&
                     seed_other > 0 && seed_other != seed1);
        }

        /* Case and a trailing dot do not change the answer. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":32,\"cmd\":\"browser-context\","
                           "\"host\":\"EXAMPLE.COM.\"}",
                           32, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "profile"), "home");

        /* No matching rule and no identity profile (unknown IP/country):
         * empty means the extension applies no overrides. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":32,\"cmd\":\"browser-context\","
                           "\"host\":\"other.example\"}",
                           32, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "profile"), "");
        MW_CHECK_STR(mw_json_str(&reply, "tz"), "");
        MW_CHECK_STR(mw_json_str(&reply, "locale"), "");

        MW_CHECK(send_json(socket_path,
                           "{\"id\":32,\"cmd\":\"browser-context\","
                           "\"host\":\"bad_host!\"}",
                           32, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":32,\"cmd\":\"browser-context\"}",
                           32, &reply) == -1);
    }

    {
        /* Site visit reports (M10.4): this daemon has no answering IP
         * endpoint, so visits are unchecked (blocked 0, checked 0) and
         * nothing is recorded; malformed hosts are refused. The checked
         * mismatch path shares on_site() with the resolver case covered
         * by test_dns. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":33,\"cmd\":\"site-visit\","
                           "\"host\":\"example.com\"}",
                           33, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 0);
        MW_CHECK_STR(mw_json_str(&reply, "site"), "");
        MW_CHECK(send_json(socket_path,
                           "{\"id\":33,\"cmd\":\"site-visit\","
                           "\"host\":\"bad_host!\"}",
                           33, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":33,\"cmd\":\"site-visit\"}",
                           33, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":33,\"cmd\":\"site-visit\","
                           "\"host\":\"EXAMPLE.COM.\"}",
                           33, &reply) == 1);
    }

    {
        /* Browser panel (M10.7): status counters + mode set/get. The
         * browser-context block above already fed the counters. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":34,\"cmd\":\"browser-status\"}",
                           34, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 3);
        MW_CHECK(mw_json_uint(&reply, "last_seen", &value) && value > 0);
        MW_CHECK(mw_json_uint(&reply, "contexts", &value) && value >= 1);
        /* Read-only identity snapshot: no endpoint/geo/profile here, so
         * these stay empty/false while version is still reported. */
        MW_CHECK_STR(mw_json_str(&reply, MW_IPC_F_IP), "");
        MW_CHECK(mw_json_uint(&reply, MW_IPC_F_FAMILY, &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, MW_IPC_F_TUNNEL, &value) && value == 0);
        MW_CHECK_STR(mw_json_str(&reply, MW_IPC_F_COUNTRY), "");
        MW_CHECK_STR(mw_json_str(&reply, MW_IPC_F_REGION), "");
        MW_CHECK_STR(mw_json_str(&reply, MW_IPC_F_CITY), "");
        MW_CHECK_STR(mw_json_str(&reply, MW_IPC_F_TIMEZONE), "");
        MW_CHECK_STR(mw_json_str(&reply, MW_IPC_F_LAT), "");
        MW_CHECK_STR(mw_json_str(&reply, MW_IPC_F_LON), "");
        MW_CHECK_STR(mw_json_str(&reply, MW_IPC_F_PROFILE), "");
        MW_CHECK_STR(mw_json_str(&reply, MW_IPC_F_TZ), "");
        MW_CHECK_STR(mw_json_str(&reply, MW_IPC_F_TZ_MODE), "");
        MW_CHECK_STR(mw_json_str(&reply, MW_IPC_F_LOCALE), "");
        MW_CHECK(mw_json_str(&reply, MW_IPC_F_VERSION) != NULL &&
                 mw_json_str(&reply, MW_IPC_F_VERSION)[0] != '\0');

        MW_CHECK(send_json(socket_path,
                           "{\"id\":49,\"cmd\":\"set-browser-mode\","
                           "\"mode\":2}",
                           49, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":34,\"cmd\":\"browser-status\"}",
                           34, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 2);

        /* Out-of-range and missing modes are refused, state unchanged. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":49,\"cmd\":\"set-browser-mode\","
                           "\"mode\":4}",
                           49, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":49,\"cmd\":\"set-browser-mode\"}",
                           49, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":34,\"cmd\":\"browser-status\"}",
                           34, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 2);

        /* The context reply carries the mode the extension gates on. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":32,\"cmd\":\"browser-context\","
                           "\"host\":\"example.com\"}",
                           32, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 2);
    }

    {
        /* Leak self-test (M11.1): one check per request (the flat JSON
         * parser has a member cap), so page through with index. The
         * browser-only facts stay skips; the drill runs on the mock
         * backend and never touches the host. */
        uint64_t count = 0;
        char request[128];
        char names[9][24];
        char states[9][16];
        int n, k;

        n = snprintf(request, sizeof request,
                     "{\"id\":39,\"cmd\":\"selftest\",\"index\":0}");
        MW_CHECK(n > 0 && (size_t)n < sizeof request);
        MW_CHECK(send_json(socket_path, request, 39, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &count) && count == 7);
        MW_CHECK(mw_json_uint(&reply, "index", &value) && value == 0);
        MW_CHECK_STR(mw_json_str(&reply, "name"), "public-ip");
        MW_CHECK_STR(mw_json_str(&reply, "status"), "warn");
        MW_CHECK_STR(mw_json_str(&reply, "detail"),
                     "The daemon has not seen your public IP yet.");
        MW_CHECK_STR(mw_json_str(&reply, "fix"),
                     "Add or fix an IP-check endpoint in Settings and wait for "
                     "the next check; the first answer takes a few seconds.");

        memset(names, 0, sizeof names);
        memset(states, 0, sizeof states);
        for (k = 1; k < 7; k++) {
            n = snprintf(request, sizeof request,
                         "{\"id\":39,\"cmd\":\"selftest\",\"index\":%d}",
                         k);
            MW_CHECK(n > 0 && (size_t)n < sizeof request);
            MW_CHECK(send_json(socket_path, request, 39, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "index", &value) &&
                     value == (uint64_t)k);
            (void)snprintf(names[k], sizeof names[k], "%s",
                           mw_json_str(&reply, "name"));
            (void)snprintf(states[k], sizeof states[k], "%s",
                           mw_json_str(&reply, "status"));
        }
        MW_CHECK_STR(names[1], "ipv6");
        MW_CHECK_STR(names[2], "dns");
        MW_CHECK_STR(states[2], "skip");
        MW_CHECK_STR(names[3], "timezone");
        MW_CHECK_STR(states[3], "pass"); /* no profile expectation here */
        MW_CHECK_STR(names[4], "kill-switch");
        MW_CHECK_STR(states[4], "warn"); /* init, firewalled until first IP */
        MW_CHECK_STR(names[5], "webrtc");
        MW_CHECK_STR(states[5], "skip");
        MW_CHECK_STR(names[6], "locale");
        MW_CHECK_STR(states[6], "skip");

        /* Out-of-range indexes are refused, not clamped. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":39,\"cmd\":\"selftest\",\"index\":7}",
                           39, &reply) == -1);

        /* The drill appends one check; it proves the mock block and restore. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":39,\"cmd\":\"selftest\",\"index\":0,"
                           "\"drill\":1}",
                           39, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &count) && count == 8);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":39,\"cmd\":\"selftest\",\"index\":7,"
                           "\"drill\":1}",
                           39, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "name"), "drill");
        MW_CHECK_STR(mw_json_str(&reply, "status"), "pass");
        MW_CHECK(strstr(mw_json_str(&reply, "detail"),
                        "real firewall was not touched") != NULL);
    }

        /* launch-prep (M9.2) refuses an unknown profile (and a missing one)
         * before touching the cgroup tree; the success path needs a writable
         * cgroup root and is covered by the launcher test. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":29,\"cmd\":\"launch-prep\","
                           "\"profile\":\"no-such-profile\"}",
                           29, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":29,\"cmd\":\"launch-prep\"}",
                           29, &reply) == -1);

        /* Profile-driven zones (M8.3): with follow_profile on, a custom
         * profile applies its zone and a system profile restores. Uses the
         * zone already in effect so it is accepted unprivileged. */
        {
            char zone_now[MW_TZ_ID_MAX];
            char request[4608];
            char saved_profiles[4096];
            const char *current;

            MW_CHECK(send_json(socket_path,
                               "{\"id\":22,\"cmd\":\"tz-status\"}",
                               22, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "follow_profile", &value) &&
                     value == 0);
            current = mw_json_str(&reply, "current");
            MW_CHECK(current != NULL);
            (void)snprintf(zone_now, sizeof zone_now, "%s",
                           current ? current : "");

            /* Remember the profiles in place so this can be undone. */
            MW_CHECK(send_json(socket_path,
                               "{\"id\":27,\"cmd\":\"profiles\"}",
                               27, &reply) == 1);
            {
                const char *text = mw_json_str(&reply, "profiles");

                MW_CHECK(text != NULL);
                (void)snprintf(saved_profiles, sizeof saved_profiles, "%s",
                               text ? text : "");
            }

            /* A custom profile for the current zone, then turn following on:
             * enabling evaluates immediately and applies it. */
            /* Keep the profile names referenced by the saved rules/apps so
             * BUG-035's reference guard permits this temporary edit. */
            (void)snprintf(request, sizeof request,
                           "{\"id\":28,\"cmd\":\"set-profiles\","
                           "\"profiles\":\"home|||custom|%s|\\n"
                           "work||US|system||\\n\"}",
                           zone_now);
            MW_CHECK(send_json(socket_path, request, 28, &reply) == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":22,\"cmd\":\"tz-status\"}",
                               22, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "changed", &value) && value == 0);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":25,\"cmd\":\"tz-settings\","
                               "\"follow_profile\":1}",
                               25, &reply) == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":22,\"cmd\":\"tz-status\"}",
                               22, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "changed", &value) && value == 1);
            MW_CHECK(mw_json_uint(&reply, "follow_profile", &value) &&
                     value == 1);
            MW_CHECK_STR(mw_json_str(&reply, "applied"), zone_now);

            /* A system profile restores the original. */
            MW_CHECK(send_json(socket_path,
                               "{\"id\":28,\"cmd\":\"set-profiles\","
                               "\"profiles\":\"home|||system||\\n"
                               "work||US|system||\\n\"}",
                               28, &reply) == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":22,\"cmd\":\"tz-status\"}",
                               22, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "changed", &value) && value == 0);

            /* Restoring over ipc also turns profile following off, in the
             * daemon state and the saved settings. */
            (void)snprintf(request, sizeof request,
                           "{\"id\":28,\"cmd\":\"set-profiles\","
                           "\"profiles\":\"home|||custom|%s|\\n"
                           "work||US|system||\\n\"}",
                           zone_now);
            MW_CHECK(send_json(socket_path, request, 28, &reply) == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":22,\"cmd\":\"tz-status\"}",
                               22, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "changed", &value) && value == 1);
            MW_CHECK(mw_json_uint(&reply, "follow_profile", &value) &&
                     value == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":24,\"cmd\":\"tz-restore\"}",
                               24, &reply) == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":22,\"cmd\":\"tz-status\"}",
                               22, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "changed", &value) && value == 0);
            MW_CHECK(mw_json_uint(&reply, "follow_profile", &value) &&
                     value == 0);
            {
                char saved_tz[2048];
                size_t len = read_file(config_path, saved_tz,
                                       sizeof saved_tz);

                MW_CHECK(len > 0);
                if (len > 0)
                    MW_CHECK(strstr(saved_tz, "tz_follow_profile = 0") !=
                             NULL);
            }

            /* A restore with no zone change still turns following off and
             * persists it. */
            MW_CHECK(send_json(socket_path,
                               "{\"id\":28,\"cmd\":\"set-profiles\","
                               "\"profiles\":\"home|||system||\\n"
                               "work||US|system||\\n\"}",
                               28, &reply) == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":25,\"cmd\":\"tz-settings\","
                               "\"follow_profile\":1}",
                               25, &reply) == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":22,\"cmd\":\"tz-status\"}",
                               22, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "follow_profile", &value) &&
                     value == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":24,\"cmd\":\"tz-restore\"}",
                               24, &reply) == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":22,\"cmd\":\"tz-status\"}",
                               22, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "changed", &value) && value == 0);
            MW_CHECK(mw_json_uint(&reply, "follow_profile", &value) &&
                     value == 0);

            /* Settings validation and undo. */
            MW_CHECK(send_json(socket_path,
                               "{\"id\":25,\"cmd\":\"tz-settings\","
                               "\"follow_profile\":2}",
                               25, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":25,\"cmd\":\"tz-settings\"}",
                               25, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":25,\"cmd\":\"tz-settings\","
                               "\"follow_profile\":0}",
                               25, &reply) == 1);
            {
                char *w = request;
                const char *r;

                w += snprintf(w, sizeof request,
                              "{\"id\":28,\"cmd\":\"set-profiles\","
                              "\"profiles\":\"");
                for (r = saved_profiles; *r && w < request + sizeof request - 4;
                     r++) {
                    if (*r == '\n') {
                        *w++ = '\\';
                        *w++ = 'n';
                    } else {
                        *w++ = *r;
                    }
                }
                (void)snprintf(w, sizeof request - (size_t)(w - request),
                               "\"}");
                MW_CHECK(send_json(socket_path, request, 28, &reply) == 1);
            }
        }
    }

    {
        uint64_t value;
        const char *stored;

        MW_CHECK(send_json(socket_path,
                           "{\"id\":7,\"cmd\":\"dns-settings\"}",
                           7, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 0);

        /* A plain forwarder on an ephemeral port; no takeover (needs port 53). */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":43,\"cmd\":\"set-dns\",\"enabled\":1,"
                           "\"mode\":0,\"takeover\":0,"
                           "\"listen\":\"127.0.0.1:0\","
                           "\"upstream\":\"127.0.0.1:9\",\"doh\":\"\","
                           "\"dot\":\"\"}", 43, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":7,\"cmd\":\"dns-settings\"}",
                           7, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 0);
        stored = mw_json_str(&reply, "upstream");
        MW_CHECK(stored && strcmp(stored, "127.0.0.1:9") == 0);

        /* DoH needs an https:// URL. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":43,\"cmd\":\"set-dns\",\"enabled\":1,"
                           "\"mode\":1,\"takeover\":0,"
                           "\"listen\":\"127.0.0.1:0\",\"upstream\":\"\","
                           "\"doh\":\"http://127.0.0.1/dns\",\"dot\":\"\"}",
                           43, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":43,\"cmd\":\"set-dns\",\"enabled\":1,"
                           "\"mode\":1,\"takeover\":0,"
                           "\"listen\":\"127.0.0.1:0\",\"upstream\":\"\","
                           "\"doh\":\"https://127.0.0.1/dns\",\"dot\":\"\"}",
                           43, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":7,\"cmd\":\"dns-settings\"}",
                           7, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 1);

        /* Values that the config writer would trim are refused before any
         * runtime state changes (ARCH-05). */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":43,\"cmd\":\"set-dns\",\"enabled\":1,"
                           "\"mode\":0,\"takeover\":0,"
                           "\"listen\":\"127.0.0.1:0\","
                           "\"upstream\":\"127.0.0.1:9 \",\"doh\":\"\","
                           "\"dot\":\"\"}", 43, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":7,\"cmd\":\"dns-settings\"}",
                           7, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 1);

        /* Takeover without a usable nameserver address is refused. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":43,\"cmd\":\"set-dns\",\"enabled\":1,"
                           "\"mode\":0,\"takeover\":1,"
                           "\"listen\":\"127.0.0.1:0\","
                           "\"upstream\":\"127.0.0.1:9\",\"doh\":\"\","
                           "\"dot\":\"\"}", 43, &reply) == -1);

        MW_CHECK(send_json(socket_path,
                           "{\"id\":43,\"cmd\":\"set-dns\",\"enabled\":0,"
                           "\"mode\":0,\"takeover\":0,\"listen\":\"\","
                           "\"upstream\":\"\",\"doh\":\"\",\"dot\":\"\"}",
                           43, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":7,\"cmd\":\"dns-settings\"}",
                           7, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 0);
    }

    {
        uint64_t value;
        const char *stored;

        MW_CHECK(send_json(socket_path,
                           "{\"id\":8,\"cmd\":\"geo-settings\"}",
                           8, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 0);

        /* Online needs an https:// template with {ip}. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":44,\"cmd\":\"set-geo\",\"mode\":1,"
                           "\"url\":\"http://127.0.0.1/{ip}\",\"path\":\"\"}",
                           44, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":44,\"cmd\":\"set-geo\",\"mode\":1,"
                           "\"url\":\"https://127.0.0.1/x\",\"path\":\"\"}",
                           44, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":44,\"cmd\":\"set-geo\",\"mode\":1,"
                           "\"url\":\"https://127.0.0.1/{ip}\",\"path\":\"\"}",
                           44, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":8,\"cmd\":\"geo-settings\"}",
                           8, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 1);
        stored = mw_json_str(&reply, "url");
        MW_CHECK(stored && strcmp(stored, "https://127.0.0.1/{ip}") == 0);

        /* Offline needs a database that opens. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":44,\"cmd\":\"set-geo\",\"mode\":2,"
                           "\"url\":\"\",\"path\":\"/nonexistent.mmdb\"}",
                           44, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":44,\"cmd\":\"set-geo\",\"mode\":0,"
                           "\"url\":\"\",\"path\":\"\"}", 44, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":8,\"cmd\":\"geo-settings\"}",
                           8, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 0);

        MW_CHECK(send_json(socket_path,
                           "{\"id\":44,\"cmd\":\"set-geo\",\"mode\":1,"
                           "\"url\":\"https://127.0.0.1/{ip} \","
                           "\"path\":\"\"}", 44, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":8,\"cmd\":\"geo-settings\"}",
                           8, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 0);

        /* A newline in a stored setting must never reach the file as an
         * injected extra line (BUG-008): the save must keep the file
         * free of the injected key (last-one-wins on load would apply it). */
        (void)send_json(socket_path,
                        "{\"id\":44,\"cmd\":\"set-geo\",\"mode\":1,"
                        "\"url\":\"https://127.0.0.1/{ip}\\ninterval=999\","
                        "\"path\":\"\"}", 44, &reply);
        {
            char inj[8192];
            size_t got = 0;
            FILE *cf2 = fopen(config_path, "r");

            MW_CHECK(cf2 != NULL);
            if (cf2) {
                got = fread(inj, 1, sizeof inj - 1, cf2);
                inj[got] = '\0';
                MW_CHECK(strstr(inj, "interval=999") == NULL);
                (void)fclose(cf2);
            }
        }
        MW_CHECK(send_json(socket_path,
                           "{\"id\":44,\"cmd\":\"set-geo\",\"mode\":0,"
                           "\"url\":\"\",\"path\":\"\"}", 44, &reply) == 1);

        /* BUG-134: maximum-length strings that each expand to 2x when JSON
         * escaped must still fit the geo-settings reply. */
        {
            char big_url[MW_GEO_URL_MAX], big_path[MW_GEO_PATH_MAX];
            char req[2048], *q;
            const char *got_url, *got_path;

            MW_CHECK(sizeof big_url == 256 && sizeof big_path == 256);
            memset(big_url, '"', sizeof big_url - 1);
            big_url[sizeof big_url - 1] = '\0';
            memset(big_path, '\\', sizeof big_path - 1);
            big_path[sizeof big_path - 1] = '\0';
            q = req;
            q += sprintf(q, "{\"id\":44,\"cmd\":\"set-geo\",\"mode\":0,"
                            "\"url\":\"");
            for (size_t gi = 0; big_url[gi]; gi++) {
                *q++ = '\\';
                *q++ = big_url[gi];
            }
            q += sprintf(q, "\",\"path\":\"");
            for (size_t gi = 0; big_path[gi]; gi++) {
                *q++ = '\\';
                *q++ = big_path[gi];
            }
            (void)sprintf(q, "\"}");
            MW_CHECK(send_json(socket_path, req, 44, &reply) == 1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":8,\"cmd\":\"geo-settings\"}",
                               8, &reply) == 1);
            got_url = mw_json_str(&reply, "url");
            got_path = mw_json_str(&reply, "path");
            MW_CHECK(got_url && strcmp(got_url, big_url) == 0);
            MW_CHECK(got_path && strcmp(got_path, big_path) == 0);
        }
        MW_CHECK(send_json(socket_path,
                           "{\"id\":44,\"cmd\":\"set-geo\",\"mode\":0,"
                           "\"url\":\"\",\"path\":\"\"}", 44, &reply) == 1);
    }

    {
        uint64_t value;

        /* Appearance starts dark, neutral, full motion. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":9,\"cmd\":\"appearance-settings\"}",
                           9, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "theme", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "accent", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "reduce_motion", &value) && value == 0);

        /* An out-of-range theme, accent or motion is refused and must leave
         * the stored values alone. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":47,\"cmd\":\"set-appearance\","
                           "\"theme\":3,\"accent\":0,\"reduce_motion\":0}",
                           47, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":47,\"cmd\":\"set-appearance\","
                           "\"theme\":0,\"accent\":8,\"reduce_motion\":0}",
                           47, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":47,\"cmd\":\"set-appearance\","
                           "\"theme\":0,\"accent\":0,\"reduce_motion\":2}",
                           47, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":9,\"cmd\":\"appearance-settings\"}",
                           9, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "theme", &value) && value == 1);
    }

    /* BUG-146: the endpoint failure above already transitioned INIT ->
     * blocked-no-connection (BUG-138), so there is no INIT pause rejection
     * here. Panic latches the blocked state and resume returns to armed-ok;
     * skipping a pre-pause keeps the unsafe-period check below single-period. */
    MW_CHECK(status(socket_path, &reply) == 1);
    MW_CHECK_STR(ks_state(&reply), "blocked-no-connection");
    MW_CHECK(send_json(socket_path, "{\"id\":38,\"cmd\":\"panic\"}", 38,
                       &reply) == 1);
    MW_CHECK(status(socket_path, &reply) == 1);
    MW_CHECK_STR(ks_state(&reply), "blocked-no-connection");
    MW_CHECK(mw_json_uint(&reply, "panic", &panic) && panic == 1);
    MW_CHECK(send_json(socket_path, "{\"id\":31,\"cmd\":\"resume\"}", 31,
                       &reply) == 1);
    MW_CHECK(status(socket_path, &reply) == 1);
    MW_CHECK_STR(ks_state(&reply), "armed-ok");
    MW_CHECK(!mw_json_uint(&reply, "panic", &panic));

    MW_CHECK(send_json(socket_path,
                       "{\"id\":2,\"cmd\":\"pause\",\"seconds\":1}",
                       2, &reply) == 1);
    MW_CHECK(status(socket_path, &reply) == 1);
    MW_CHECK_STR(ks_state(&reply), "paused-by-user");
    MW_CHECK(mw_json_uint(&reply, "pause_seconds", &remaining));
    MW_CHECK(remaining <= 1);
    {
        /* Unsafe moments (M5.11): the pause above is open right now, so it
         * is the last line with end 0 and cause 1 (paused by the user). */
        const char *periods;
        unsigned long long start = 0, end = 0;
        unsigned cause = 0;

        MW_CHECK(send_json(socket_path,
                           "{\"id\":11,\"cmd\":\"unsafe-periods\"}",
                           11, &reply) == 1);
        periods = mw_json_str(&reply, "periods");
        MW_CHECK(periods && sscanf(periods, "%llu|%llu|%u",
                                   &start, &end, &cause) == 3);
        MW_CHECK(end == 0 && cause == 1 && start > 0);
    }
    MW_CHECK(wait_ks_state(socket_path, "armed-ok"));
    MW_CHECK(status(socket_path, &reply) == 1);
    MW_CHECK_STR(ks_state(&reply), "armed-ok");
    {
        /* Once the pause expires, the period is closed: start and end are
         * both set and nothing is ongoing. */
        const char *periods;
        unsigned long long start = 0, end = 0;
        unsigned cause = 0;

        MW_CHECK(send_json(socket_path,
                           "{\"id\":11,\"cmd\":\"unsafe-periods\"}",
                           11, &reply) == 1);
        periods = mw_json_str(&reply, "periods");
        MW_CHECK(periods && sscanf(periods, "%llu|%llu|%u",
                                   &start, &end, &cause) == 3);
        MW_CHECK(end >= start && cause == 1 && strstr(periods, "|0|") == NULL);
    }

    MW_CHECK(send_json(socket_path,
                       "{\"id\":2,\"cmd\":\"pause\",\"seconds\":1}",
                       2, &reply) == 1);
    MW_CHECK(send_json(socket_path, "{\"id\":38,\"cmd\":\"panic\"}", 38,
                       &reply) == 1);
    MW_CHECK(wait_ks_state(socket_path, "blocked-no-connection"));
    MW_CHECK(status(socket_path, &reply) == 1);
    MW_CHECK_STR(ks_state(&reply), "blocked-no-connection");
    MW_CHECK(mw_json_uint(&reply, "panic", &panic) && panic == 1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":2,\"cmd\":\"pause\",\"seconds\":86401}",
                       2, &reply) == -1);
    MW_CHECK(send_json(socket_path, "{\"id\":31,\"cmd\":\"resume\"}", 31,
                       &reply) == 1);
    MW_CHECK(status(socket_path, &reply) == 1);
    MW_CHECK_STR(ks_state(&reply), "armed-ok");

    {
        uint64_t value;

        MW_CHECK(send_json(socket_path,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "auto_resume", &value) && value == 30);
        MW_CHECK_STR(mw_json_str(&reply, "expected"), "198.51.100.7");

        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"203.0.113.7\","
                           "\"allow_lan\":1,\"allow_ipv6_tunnel\":1,"
                           "\"pin_count\":1,\"pin0\":\"198.51.100.1:51820\","
                           "\"exempt_count\":2,\"exempt0\":\"eth0\","
                           "\"exempt1\":\"wg0\","
                           "\"auto_resume\":45}", 41, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "allow_lan", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "allow_ipv6_tunnel", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "pin_count", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "auto_resume", &value) && value == 45);
        MW_CHECK_STR(mw_json_str(&reply, "pin0"), "198.51.100.1:51820");
        MW_CHECK(mw_json_uint(&reply, "exempt_count", &value) && value == 2);
        MW_CHECK_STR(mw_json_str(&reply, "exempt0"), "eth0");
        MW_CHECK_STR(mw_json_str(&reply, "exempt1"), "wg0");

        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"203.0.113.7\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"exempt_count\":1,"
                           "\"exempt0\":\"bad name\",\"auto_resume\":0}",
                           41, &reply) == -1);

        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"bad-ip\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":0}",
                           41, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"203.0.113.7\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":1,\"pin0\":\"not-a-pin\","
                           "\"auto_resume\":0}", 41, &reply) == -1);

        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":0,\"expected\":\"\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":0}",
                           41, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
    }

    {
        uint64_t value;

        /* VPN reconnect (M11.3): the command is an argv array; running it
         * reports the exit status in the reply, not as a failed request. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":42,\"cmd\":\"set-reconnect\","
                           "\"enabled\":1,\"argc\":2,\"arg0\":\"/bin/true\","
                           "\"arg1\":\"wg0\"}", 42, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":35,\"cmd\":\"reconnect-settings\"}",
                           35, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "argc", &value) && value == 2);
        MW_CHECK_STR(mw_json_str(&reply, "arg0"), "/bin/true");
        MW_CHECK_STR(mw_json_str(&reply, "arg1"), "wg0");
        MW_CHECK(mw_json_uint(&reply, "attempts", &value) && value == 0);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":36,\"cmd\":\"reconnect-run\"}",
                           36, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "exit_ok", &value) && value == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":35,\"cmd\":\"reconnect-settings\"}",
                           35, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "attempts", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "last_ok", &value) && value == 1);

        /* Enabling with no command is refused: it would promise a reconnect
         * that can never run. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":42,\"cmd\":\"set-reconnect\","
                           "\"enabled\":1,\"argc\":0}", 42, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":42,\"cmd\":\"set-reconnect\","
                           "\"enabled\":0,\"argc\":1,\"arg0\":\"\"}",
                           42, &reply) == -1);

        /* Disabled reconnect never runs its command, even on manual run. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":42,\"cmd\":\"set-reconnect\","
                           "\"enabled\":0,\"argc\":1,\"arg0\":\"/bin/true\"}",
                           42, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":36,\"cmd\":\"reconnect-run\"}",
                           36, &reply) == -1);
        MW_CHECK_STR(mw_json_str(&reply, "error"),
                     "reconnect command is disabled");
        MW_CHECK(send_json(socket_path,
                           "{\"id\":35,\"cmd\":\"reconnect-settings\"}",
                           35, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "attempts", &value) && value == 0);

        /* A non-zero exit is a real run with a failed result, not an error. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":42,\"cmd\":\"set-reconnect\","
                           "\"enabled\":1,\"argc\":1,"
                           "\"arg0\":\"/bin/true \"}", 42, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":42,\"cmd\":\"set-reconnect\","
                           "\"enabled\":1,\"argc\":1,\"arg0\":\"/bin/false\"}",
                           42, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":36,\"cmd\":\"reconnect-run\"}",
                           36, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "exit_ok", &value) && value == 0);

        /* Leave a distinctive command for the restart check below. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":42,\"cmd\":\"set-reconnect\","
                           "\"enabled\":1,\"argc\":2,\"arg0\":\"/bin/true\","
                           "\"arg1\":\"wg-test\"}", 42, &reply) == 1);
    }

    {
        uint64_t value;

        /* IP reputation (M11.4 revision 2): off by default, sources are
         * owner-edited templates. The mock daemon knows no public IP, so a
         * run is refused; verdict parsing is covered by test_reputation. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":37,\"cmd\":\"reputation-settings\"}",
                           37, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 0);
        MW_CHECK_STR(mw_json_str(&reply, "result"), "off");

        MW_CHECK(send_json(socket_path,
                           "{\"id\":45,\"cmd\":\"set-reputation\","
                           "\"enabled\":1,\"count\":2,"
                           "\"url0\":\"https://127.0.0.1:9/ip-lookup/{ip}\","
                           "\"url1\":\"https://127.0.0.1:9/ip/{ip}\"}",
                           45, &reply) == 1);
        /* sync_dns_exempt must be a no-op with the forwarder off. */
        {
            char lb[65536];
            long ll = read_file(log_path, lb, sizeof lb);

            MW_CHECK(ll >= 0 && strstr(lb, "cannot set exempt hosts") == NULL);
        }
        MW_CHECK(send_json(socket_path,
                           "{\"id\":37,\"cmd\":\"reputation-settings\"}",
                           37, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 2);
        MW_CHECK_STR(mw_json_str(&reply, "url0"),
                     "https://127.0.0.1:9/ip-lookup/{ip}");
        MW_CHECK_STR(mw_json_str(&reply, "url1"),
                     "https://127.0.0.1:9/ip/{ip}");
        MW_CHECK_STR(mw_json_str(&reply, "result"), "unknown");
        MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 0);

        /* Status carries the verdict for the dashboard banner. */
        MW_CHECK(status(socket_path, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "reputation"), "unknown");

        /* No known IP yet: the run is refused, not reported as unknown. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":46,\"cmd\":\"reputation-run\"}",
                           46, &reply) == -1);
        /* No IP-check endpoints configured: manual check is refused too. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":52,\"cmd\":\"ip-check\"}",
                           52, &reply) == -1);

        /* Enabling without valid sources is refused. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":45,\"cmd\":\"set-reputation\","
                           "\"enabled\":1,\"count\":0}", 45, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":45,\"cmd\":\"set-reputation\","
                           "\"enabled\":1,\"count\":1,"
                           "\"url0\":\"http://127.0.0.1:9/{ip}\"}",
                           45, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":45,\"cmd\":\"set-reputation\","
                           "\"enabled\":1,\"count\":1,"
                           "\"url0\":\"https://127.0.0.1:9/no-ip\"}",
                           45, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":45,\"cmd\":\"set-reputation\","
                           "\"enabled\":1,\"count\":5,"
                           "\"url0\":\"https://127.0.0.1:9/{ip}\"}",
                           45, &reply) == -1);

        /* Off keeps the sources for later and reports off in status. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":45,\"cmd\":\"set-reputation\","
                           "\"enabled\":0,\"count\":2,"
                           "\"url0\":\"https://127.0.0.1:9/ip-lookup/{ip}\","
                           "\"url1\":\"https://127.0.0.1:9/ip/{ip}\"}",
                           45, &reply) == 1);
        MW_CHECK(status(socket_path, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "reputation"), "off");

        /* Leave distinctive sources for the restart check below. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":45,\"cmd\":\"set-reputation\","
                           "\"enabled\":1,\"count\":2,"
                           "\"url0\":\"https://127.0.0.1:9/lookup/{ip}\","
                           "\"url1\":\"https://127.0.0.1:9/reputation/{ip}\"}",
                           45, &reply) == 1);
    }

    {
        uint64_t value;
        const char *stored;
        long len;

        /* Distinctive values, then a restart proves they came from the file:
         * the restarted daemon gets no --interval/--endpoint/--geo-url flags. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":40,\"cmd\":\"set-settings\","
                           "\"interval\":42,\"endpoint_count\":1,"
                           "\"endpoint0\":\"https://127.0.0.1:9/ip\"}",
                           40, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":44,\"cmd\":\"set-geo\",\"mode\":1,"
                           "\"url\":\"https://127.0.0.1/{ip}\",\"path\":\"\"}",
                           44, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":47,\"cmd\":\"set-appearance\","
                           "\"theme\":0,\"accent\":4,\"reduce_motion\":1}",
                           47, &reply) == 1);
        /* Pinned endpoints keep their port through the config file: saving
         * only the address made the loader drop every pin on restart. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"203.0.113.7\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":2,\"pin0\":\"198.51.100.1:51820\","
                           "\"pin1\":\"[2001:db8::5]:443\",\"auto_resume\":0}",
                           41, &reply) == 1);

        len = read_file(config_path, saved, sizeof saved);
        MW_CHECK(len > 0);
        if (len > 0) {
            MW_CHECK(strstr(saved, "interval = 42") != NULL);
            MW_CHECK(strstr(saved, "endpoint0 = https://127.0.0.1:9/ip") !=
                     NULL);
            MW_CHECK(strstr(saved, "geo_mode = 1") != NULL);
            MW_CHECK(strstr(saved, "ui_theme = 0") != NULL);
            MW_CHECK(strstr(saved, "ui_accent = 4") != NULL);
            MW_CHECK(strstr(saved, "ui_reduce_motion = 1") != NULL);
            MW_CHECK(strstr(saved, "ks_pin0 = 198.51.100.1:51820") != NULL);
            MW_CHECK(strstr(saved, "ks_pin1 = [2001:db8::5]:443") != NULL);
            MW_CHECK(strstr(saved, "reconnect_authorized = 1") != NULL);
            MW_CHECK(strstr(saved, "reconnect_enabled = 1") != NULL);
            MW_CHECK(strstr(saved, "reconnect_arg1 = wg-test") != NULL);
            MW_CHECK(strstr(saved, "reputation_enabled = 1") != NULL);
            MW_CHECK(strstr(saved, "reputation_count = 2") != NULL);
            MW_CHECK(strstr(saved,
                            "reputation_url1 = https://127.0.0.1:9/"
                            "reputation/{ip}") != NULL);
        }

        (void)kill(pid, SIGTERM);
        MW_CHECK(waitpid(pid, &status_code, 0) == pid);
        MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0);

        /* Seed one record, so the site list and Forget see a real store and
         * not only the empty case. Start from a legacy passphrase-only file
         * (no key file) so the manual unlock also saves the auto-unlock key. */
        {
            mw_history store;
            char key_path[300];

            MW_CHECK(snprintf(key_path, sizeof key_path, "%s.key",
                              history_path) > 0);
            (void)unlink(history_path);
            (void)unlink(key_path);
            MW_CHECK(mw_history_open(&store, history_path) == MW_OK);
            MW_CHECK(mw_history_create(&store, "test passphrase") == MW_OK);
            MW_CHECK(mw_history_put(&store, "bank.example",
                                    "203.0.113.7") == MW_OK);
            MW_CHECK(mw_history_save(&store) == MW_OK);
            MW_CHECK(mw_history_lock(&store) == MW_OK);
        }

        pid = start_daemon_with_config(socket_path, log_path, profiles_path,
                                       rules_path, apps_path, history_path,
                                       config_path);
        MW_CHECK(pid > 0);
        if (pid <= 0)
            return 1;
        for (i = 0; i < 500 && access(socket_path, F_OK) != 0; i++)
            wait_ms(10);
        MW_CHECK(i < 500);

        MW_CHECK(settings(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "interval", &value) && value == 42);
        MW_CHECK(mw_json_uint(&reply, "endpoint_count", &value) && value == 1);
        MW_CHECK_STR(mw_json_str(&reply, "endpoint0"),
                     "https://127.0.0.1:9/ip");
        MW_CHECK(send_json(socket_path,
                           "{\"id\":52,\"cmd\":\"ip-check\"}",
                           52, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "result"), "started");
        MW_CHECK(send_json(socket_path,
                           "{\"id\":8,\"cmd\":\"geo-settings\"}",
                           8, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 1);
        stored = mw_json_str(&reply, "url");
        MW_CHECK(stored && strcmp(stored, "https://127.0.0.1/{ip}") == 0);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":9,\"cmd\":\"appearance-settings\"}",
                           9, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "theme", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "accent", &value) && value == 4);
        MW_CHECK(mw_json_uint(&reply, "reduce_motion", &value) && value == 1);

        /* The reconnect command and the pins came back from the file with
         * their arguments and ports intact. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":35,\"cmd\":\"reconnect-settings\"}",
                           35, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "argc", &value) && value == 2);
        MW_CHECK_STR(mw_json_str(&reply, "arg0"), "/bin/true");
        MW_CHECK_STR(mw_json_str(&reply, "arg1"), "wg-test");
        MW_CHECK(send_json(socket_path,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "pin_count", &value) && value == 2);
        MW_CHECK_STR(mw_json_str(&reply, "pin0"), "198.51.100.1:51820");
        MW_CHECK_STR(mw_json_str(&reply, "pin1"), "[2001:db8::5]:443");

        /* The reputation sources survived the restart; the verdict did
         * not (it is memory-only) and starts unknown again. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":37,\"cmd\":\"reputation-settings\"}",
                           37, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 2);
        MW_CHECK_STR(mw_json_str(&reply, "url0"),
                     "https://127.0.0.1:9/lookup/{ip}");
        MW_CHECK_STR(mw_json_str(&reply, "url1"),
                     "https://127.0.0.1:9/reputation/{ip}");
        MW_CHECK_STR(mw_json_str(&reply, "result"), "unknown");
        MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 0);

        /* The saved app list was loaded from its file at startup. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":26,\"cmd\":\"apps\"}",
                           26, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 2);
        stored = mw_json_str(&reply, "apps");
        MW_CHECK(stored && strstr(stored, "browser|/usr/bin/firefox|") != NULL);
        MW_CHECK(stored && strstr(stored, "terminal|/bin/sh||work|1\n") != NULL);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":34,\"cmd\":\"browser-status\"}",
                           34, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 2);

        /* The remembered site comes back over the paged list (M7.4), an
         * offset past the end is an empty page, and Forget removes it. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":14,\"cmd\":\"unlock-history\","
                           "\"passphrase_hex\":\"746573742070617373706872617365\"}",
                           14, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":18,\"cmd\":\"history-sites\","
                           "\"offset\":0}", 18, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "total", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "next", &value) && value == 1);
        MW_CHECK_STR(mw_json_str(&reply, "chunk"),
                     "bank.example\t203.0.113.7\n");
        MW_CHECK(send_json(socket_path,
                           "{\"id\":18,\"cmd\":\"history-sites\","
                           "\"offset\":9}", 18, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "total", &value) && value == 1);
        MW_CHECK_STR(mw_json_str(&reply, "chunk"), "");
        MW_CHECK(send_json(socket_path,
                           "{\"id\":19,\"cmd\":\"forget-site\","
                           "\"host\":\"bank.example\"}", 19, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":18,\"cmd\":\"history-sites\","
                           "\"offset\":0}", 18, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "total", &value) && value == 0);
    }

    /* Page-boundary chunk fill (BUG-034): history lines summing past the
     * reply chunk capacity must not overrun it. Fill with 133-byte lines
     * (120-byte host + tab + IP + newline) plus a final record sized to fill
     * the chunk exactly; the reply must page before the last record and the
     * daemon stay alive. */
    {
        char host[128];
        const char *stored = NULL;
        uint64_t value = 0;
        size_t chunk_cap = (MW_JSON_STR_MAX - 2) / 2;
        size_t full_count = chunk_cap / 133;
        size_t last_len = chunk_cap - full_count * 133 - 13;
        size_t hi;
        mw_history store2;

        MW_CHECK(full_count > 0 && full_count < 90);
        MW_CHECK(last_len >= 12 && last_len < sizeof host);
        (void)kill(pid, SIGTERM);
        MW_CHECK(waitpid(pid, &status_code, 0) == pid);
        MW_CHECK(mw_history_open(&store2, history_path) == MW_OK);
        MW_CHECK(mw_history_unlock(&store2, "test passphrase") == MW_OK);
        for (hi = 0; hi < full_count; hi++) {
            int pos = snprintf(host, sizeof host, "h%02zu", hi);

            MW_CHECK(pos == 3);
            memset(host + pos, 'a', 120 - 8 - (size_t)pos);
            memcpy(host + 112, ".example", 8);
            host[120] = '\0';
            MW_CHECK(strlen(host) == 120);
            MW_CHECK(mw_history_put(&store2, host, "203.0.113.7") == MW_OK);
        }
        {
            int pos = snprintf(host, sizeof host, "h99");

            MW_CHECK(pos == 3);
            memset(host + pos, 'a', last_len - 8 - (size_t)pos);
            memcpy(host + (last_len - 8), ".example", 8);
            host[last_len] = '\0';
            MW_CHECK(strlen(host) == last_len);
            MW_CHECK(mw_history_put(&store2, host, "203.0.113.7") == MW_OK);
        }
        MW_CHECK(mw_history_save(&store2) == MW_OK);
        MW_CHECK(mw_history_lock(&store2) == MW_OK);
        pid = start_daemon_with_config(socket_path, log_path, profiles_path,
                                       rules_path, apps_path, history_path,
                                       config_path);
        MW_CHECK(pid > 0);
        if (pid <= 0)
            return 1;
        for (i = 0; i < 500 && access(socket_path, F_OK) != 0; i++)
            wait_ms(10);
        MW_CHECK(i < 500);
        MW_CHECK(history_status(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "locked", &value) && value == 0);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":18,\"cmd\":\"history-sites\","
                           "\"offset\":0}", 18, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "total", &value) &&
                 value == full_count + 1);
        MW_CHECK(mw_json_uint(&reply, "next", &value) && value == full_count);
        stored = mw_json_str(&reply, "chunk");
        MW_CHECK(stored && strlen(stored) == full_count * 133);
        MW_CHECK(status(socket_path, &reply) == 1);
    }

    {
        const char *periods;

        /* Disarming while a period is open closes it with cause 2, and the
         * reply's last line is the closed unarmed period (the ring keeps
         * finished periods only). */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":0,\"expected\":\"\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":0}",
                           41, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":11,\"cmd\":\"unsafe-periods\"}",
                           11, &reply) == 1);
        periods = mw_json_str(&reply, "periods");
        MW_CHECK(periods && strstr(periods, "|0|2\n") != NULL);
    }

    /* IPC peer authorization (BUG-015, Batch A rework 1): with an explicit
     * --users file the daemon is strict — root plus listed uids only,
     * rejected before any parsing; the allow-list file itself must be
     * root- or daemon-euid-owned and not group/world-writable; rejection
     * logging is rate-limited. Skipped as root (uid 0 always passes). */
    {
        struct stat st;
        MW_CHECK(stat(socket_path, &st) == 0);
        MW_CHECK((st.st_mode & 0777) == 0666);
    }
    /* The daemon lock is product-wide, so stop the main instance before
     * starting the alternate-socket peer-authorization fixtures. */
    (void)kill(pid, SIGTERM);
    MW_CHECK(waitpid(pid, &status_code, 0) == pid);
    MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0);
    if (geteuid() != 0) {
        char users_path[256], socket2[256], log2[256], config2[256];
        char *paths[4] = { users_path, socket2, log2, config2 };
        const char *names[4] = { "/users.conf", "/users.sock", "/users.log",
                                 "/users-settings.conf" };
        pid_t pid2;
        int wstatus = 0;
        int i2;

        for (i2 = 0; i2 < 4; i2++) {
            int nn = snprintf(paths[i2], 256, "%s%s", dir, names[i2]);

            MW_CHECK(nn > 0 && (size_t)nn < 256);
        }
        /* Phase 1: strict list without our uid. No reply to a valid
         * request, garbage from the rejected uid never reaches the
         * parser, rejection logging is capped, daemon stays alive. */
        {
            FILE *uf = fopen(users_path, "w");

            MW_CHECK(uf != NULL);
            if (uf) {
                MW_CHECK(fputs("65534\n", uf) >= 0);
                MW_CHECK(fclose(uf) == 0);
            }
            MW_CHECK(chmod(users_path, 0644) == 0);
        }
        pid2 = fork();
        if (pid2 == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket2,
                  "--log", log2, "--profiles", profiles_path, "--rules",
                  rules_path, "--apps", apps_path, "--history",
                  history_path, "--config", config2, "--users", users_path,
                  "--kill-switch", "--expect-ip", "198.51.100.7",
                  "--auto-resume", "30", "--fw-backend", "mock",
                  (char *)NULL);
            _exit(127);
        }
        MW_CHECK(pid2 > 0);
        if (pid2 > 0) {
            MW_CHECK(wait_listen(socket2));
            MW_CHECK(status(socket2, &reply) == 0);
            {
                mw_ipc_conn *raw = NULL;
                const void *probe_body = NULL;
                size_t probe_len = 0;
                struct timespec t0, t1;
                long elapsed_ms;

                /* D3: rejection happens at accept, before reading any frame,
                 * so even a silent disallowed peer is closed immediately
                 * rather than at the 2 s pending deadline. */
                MW_CHECK(mw_ipc_client_connect(socket2, &raw) == MW_OK);
                if (raw) {
                    (void)clock_gettime(CLOCK_MONOTONIC, &t0);
                    MW_CHECK(mw_ipc_conn_recv(raw, &probe_body,
                                              &probe_len) != MW_OK);
                    (void)clock_gettime(CLOCK_MONOTONIC, &t1);
                    elapsed_ms = (long)(t1.tv_sec - t0.tv_sec) * 1000L +
                                 (t1.tv_nsec - t0.tv_nsec) / 1000000L;
                    MW_CHECK(elapsed_ms < 500);
                    mw_ipc_conn_close(raw);
                }
            }
            {
                mw_ipc_conn *raw = NULL;

                MW_CHECK(mw_ipc_client_connect(socket2, &raw) == MW_OK);
                if (raw) {
                    (void)mw_ipc_conn_send(raw, "garbage-not-json", 16);
                    mw_ipc_conn_close(raw);
                }
            }
            for (i2 = 0; i2 < 8; i2++)
                MW_CHECK(status(socket2, &reply) == 0);
            MW_CHECK(kill(pid2, 0) == 0);
            {
                char logbuf[16384];
                size_t got = 0;
                size_t hits = 0;
                const char *p;
                const char *hit = NULL;
                int poll_i;

                /* Poll briefly for the rejection line: the daemon writes
                 * it asynchronously and a loaded host can lag (BUG-115). */
                for (poll_i = 0; poll_i < 100 && !hit; poll_i++) {
                    FILE *lf = fopen(log2, "r");

                    if (lf) {
                        got = fread(logbuf, 1, sizeof logbuf - 1, lf);
                        logbuf[got] = '\0';
                        (void)fclose(lf);
                    } else {
                        logbuf[0] = '\0';
                    }
                    hit = strstr(logbuf, "not authorized");
                    if (!hit)
                        wait_ms(50);
                }
                MW_CHECK(hit != NULL);
                if (hit) {
                    for (p = logbuf; (p = strstr(p, "not authorized")) != NULL;
                         p++)
                        hits++;
                    MW_CHECK(hits >= 1 && hits <= 5);
                    MW_CHECK(strstr(logbuf, "malformed request") == NULL);
                }
            }
            (void)kill(pid2, SIGTERM);
            MW_CHECK(waitpid(pid2, &wstatus, 0) == pid2);
        }
        /* Phase 2: malformed allow-lists are startup-fatal (bad line,
         * out-of-range uid, duplicate uid, overlong line), as is a
         * group/world-writable file. */
        {
            static const char *const bad[] = {
                "not-a-uid\n",
                "4294967296\n",
            };
            char dup[64], big[256];
            int nn, bi;

            nn = snprintf(dup, sizeof dup, "%lu\n%lu\n",
                          (unsigned long)geteuid(),
                          (unsigned long)geteuid());
            MW_CHECK(nn > 0 && (size_t)nn < sizeof dup);
            /* >127-char line whose first chunk parses as uid 1: the old
             * fgets loop accepted it as two uids (1 and 2); the overlong
             * check must reject it (re-review F2). */
            big[0] = '1';
            memset(big + 1, ' ', 126);
            big[127] = '2';
            big[128] = '\n';
            big[129] = '\0';
            for (bi = 0; bi < 4; bi++) {
                const char *content = bi < 2 ? bad[bi]
                                             : (bi == 2 ? dup : big);
                FILE *uf;

                (void)unlink(socket2);
                uf = fopen(users_path, "w");
                MW_CHECK(uf != NULL);
                if (uf) {
                    MW_CHECK(fputs(content, uf) >= 0);
                    MW_CHECK(fclose(uf) == 0);
                }
                MW_CHECK(chmod(users_path, 0644) == 0);
                pid2 = fork();
                if (pid2 == 0) {
                    execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket",
                          socket2, "--log", log2, "--profiles",
                          profiles_path, "--rules", rules_path, "--apps",
                          apps_path, "--history", history_path, "--config",
                          config2, "--users", users_path, "--kill-switch",
                          "--expect-ip", "198.51.100.7", "--auto-resume",
                          "30", "--fw-backend", "mock", (char *)NULL);
                    _exit(127);
                }
                MW_CHECK(pid2 > 0);
                if (pid2 > 0) {
                    int exited = 0;

                    for (i2 = 0; i2 < 200 && !exited; i2++) {
                        pid_t r = waitpid(pid2, &wstatus, WNOHANG);

                        if (r == pid2)
                            exited = 1;
                        else
                            wait_ms(10);
                    }
                    MW_CHECK(exited);
                    if (exited)
                        MW_CHECK(WIFEXITED(wstatus) &&
                                 WEXITSTATUS(wstatus) != 0);
                    else {
                        (void)kill(pid2, SIGKILL);
                        (void)waitpid(pid2, &wstatus, 0);
                    }
                }
            }
            MW_CHECK(chmod(users_path, 0644) == 0);
        }
        /* Phase 2b: a group/world-writable allow-list is refused. */
        {
            FILE *uf = fopen(users_path, "w");
            char line[32];
            int nn;

            MW_CHECK(uf != NULL);
            nn = snprintf(line, sizeof line, "%lu\n",
                          (unsigned long)geteuid());
            MW_CHECK(nn > 0 && (size_t)nn < sizeof line);
            if (uf) {
                MW_CHECK(fputs(line, uf) >= 0);
                MW_CHECK(fclose(uf) == 0);
            }
            MW_CHECK(chmod(users_path, 0666) == 0);
            (void)unlink(socket2);
            pid2 = fork();
            if (pid2 == 0) {
                execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket2,
                      "--log", log2, "--profiles", profiles_path, "--rules",
                      rules_path, "--apps", apps_path, "--history",
                      history_path, "--config", config2, "--users",
                      users_path, "--kill-switch", "--expect-ip",
                      "198.51.100.7", "--auto-resume", "30", "--fw-backend",
                      "mock", (char *)NULL);
                _exit(127);
            }
            MW_CHECK(pid2 > 0);
            if (pid2 > 0) {
                int exited = 0;

                for (i2 = 0; i2 < 200 && !exited; i2++) {
                    pid_t r = waitpid(pid2, &wstatus, WNOHANG);

                    if (r == pid2)
                        exited = 1;
                    else
                        wait_ms(10);
                }
                MW_CHECK(exited);
                if (exited)
                    MW_CHECK(WIFEXITED(wstatus) &&
                             WEXITSTATUS(wstatus) != 0);
                if (!exited) {
                    (void)kill(pid2, SIGKILL);
                    (void)waitpid(pid2, &wstatus, 0);
                }
            }
            MW_CHECK(chmod(users_path, 0644) == 0);
        }
        /* Phase 3: an empty (but valid) allow-list is strict — root only,
         * so our non-root client is rejected. */
        {
            FILE *uf = fopen(users_path, "w");

            MW_CHECK(uf != NULL);
            if (uf)
                MW_CHECK(fclose(uf) == 0);
            MW_CHECK(chmod(users_path, 0644) == 0);
        }
        (void)unlink(socket2);
        pid2 = fork();
        if (pid2 == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket2,
                  "--log", log2, "--profiles", profiles_path, "--rules",
                  rules_path, "--apps", apps_path, "--history", history_path,
                  "--config", config2, "--users", users_path, "--kill-switch",
                  "--expect-ip", "198.51.100.7", "--auto-resume", "30",
                  "--fw-backend", "mock", (char *)NULL);
            _exit(127);
        }
        MW_CHECK(pid2 > 0);
        if (pid2 > 0) {
            MW_CHECK(wait_listen(socket2));
            MW_CHECK(status(socket2, &reply) == 0);
            (void)kill(pid2, SIGTERM);
            MW_CHECK(waitpid(pid2, &wstatus, 0) == pid2);
        }
        /* Phase 4: comments/blank lines ignored; our uid listed -> served. */
        {
            FILE *uf = fopen(users_path, "w");
            char line[64];
            int nn;

            MW_CHECK(uf != NULL);
            nn = snprintf(line, sizeof line, "# comment\n\n%lu\n",
                          (unsigned long)geteuid());
            MW_CHECK(nn > 0 && (size_t)nn < sizeof line);
            if (uf) {
                MW_CHECK(fputs(line, uf) >= 0);
                MW_CHECK(fclose(uf) == 0);
            }
            MW_CHECK(chmod(users_path, 0644) == 0);
        }
        (void)unlink(socket2);
        pid2 = fork();
        if (pid2 == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket2,
                  "--log", log2, "--profiles", profiles_path, "--rules",
                  rules_path, "--apps", apps_path, "--history", history_path,
                  "--config", config2, "--users", users_path, "--kill-switch",
                  "--expect-ip", "198.51.100.7", "--auto-resume", "30",
                  "--fw-backend", "mock", (char *)NULL);
            _exit(127);
        }
        MW_CHECK(pid2 > 0);
        if (pid2 > 0) {
            unsigned served = 0, stopped = 0;
            int fi;

            MW_CHECK(wait_listen(socket2));
            MW_CHECK(status(socket2, &reply) == 1);
            /* D3: a sustained connection flood from one allowed uid is
             * throttled, while normal clients stay served before and after
             * the bucket refills. */
            for (fi = 0; fi < 2000; fi++) {
                if (status(socket2, &reply) == 1)
                    served++;
                else
                    stopped++;
            }
            MW_CHECK(served >= 100);
            MW_CHECK(stopped > 0);
            wait_ms(1200);
            MW_CHECK(status(socket2, &reply) == 1);
            (void)kill(pid2, SIGTERM);
            MW_CHECK(waitpid(pid2, &wstatus, 0) == pid2);
            MW_CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
        }
        (void)unlink(users_path);
        (void)unlink(socket2);
        (void)unlink(log2);
        (void)unlink(config2);
    }

    /* Junk numerics (BUG-032) and persisted keys (BUG-005/D4): a hand-written
     * config with trailing junk must be ignored; dns_enabled stays absent
     * (derived from dns_listen) while ks_enabled records the arm state. */
    {
        FILE *cf;
        char savedbuf[8192];
        size_t got = 0;
        uint64_t value2 = 0;

        cf = fopen(config_path, "w");
        MW_CHECK(cf != NULL);
        if (cf) {
            MW_CHECK(fputs("interval = 5\n"
                           "dns_listen = 127.0.0.1:0\n"
                           "dns_upstream = 127.0.0.1:9\n"
                           "dns_mode = 1junk\n"
                           "ks_auto_resume = 12junk\n"
                           "reconnect_authorized = 1\n"
                           "reconnect_enabled = 1\n"
                           "reconnect_argc = 2\n"
                           "reconnect_arg0 = /bin/true\n"
                           "reconnect_arg1 = --ok\n",
                           cf) >= 0);
            MW_CHECK(fclose(cf) == 0);
        }
        pid = start_daemon_with_config(socket_path, log_path, profiles_path,
                                       rules_path, apps_path, history_path,
                                       config_path);
        MW_CHECK(pid > 0);
        if (pid <= 0)
            return 1;
        for (i = 0; i < 500 && access(socket_path, F_OK) != 0; i++)
            wait_ms(10);
        MW_CHECK(i < 500);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":7,\"cmd\":\"dns-settings\"}",
                           7, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "mode", &value2) && value2 == 0);
        /* BUG-031: an invalid dns_mode skips only the DNS block; the later
         * reconnect command still loads from the same file. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":35,\"cmd\":\"reconnect-settings\"}",
                           35, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value2) && value2 == 1);
        MW_CHECK(mw_json_uint(&reply, "argc", &value2) && value2 == 2);
        MW_CHECK_STR(mw_json_str(&reply, "arg0"), "/bin/true");
        MW_CHECK_STR(mw_json_str(&reply, "arg1"), "--ok");
        MW_CHECK(send_json(socket_path,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        /* Junk is ignored: the CLI's --auto-resume 30 (always passed by
         * start_daemon_with_config) stands; pre-fix the junk 12 overwrote it. */
        MW_CHECK(mw_json_uint(&reply, "auto_resume", &value2) &&
                 value2 == 30);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":40,\"cmd\":\"set-settings\","
                           "\"interval\":9,\"endpoint_count\":0}",
                           40, &reply) == 1);
        cf = fopen(config_path, "r");
        MW_CHECK(cf != NULL);
        if (cf) {
            got = fread(savedbuf, 1, sizeof savedbuf - 1, cf);
            savedbuf[got] = '\0';
            MW_CHECK(strstr(savedbuf, "dns_enabled") == NULL);
            MW_CHECK(strstr(savedbuf, "ks_enabled = 1") != NULL);
            (void)fclose(cf);
        }
    }

    /* Single-instance guard (BUG-033): a second daemon must refuse to start
     * on the same socket or an alternate --socket path; the product-wide
     * lock leaves the first instance serving and creates no alternate socket. */
    {
        char log3[256], socket_alt[256], log_alt[256];
        char config_alt[256], err_alt[256];
        pid_t pid2;
        int exited = 0;
        int wst = 0;
        int wi;
        int nn2 = snprintf(log3, sizeof log3, "%s/second.log", dir);

        MW_CHECK(nn2 > 0 && (size_t)nn2 < sizeof log3);
        pid2 = fork();
        if (pid2 == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path,
                  "--log", log3, "--profiles", profiles_path, "--rules",
                  rules_path, "--apps", apps_path, "--history",
                  history_path, "--config", config_path, "--kill-switch",
                  "--expect-ip", "198.51.100.7", "--auto-resume", "30",
                  "--fw-backend", "mock", (char *)NULL);
            _exit(127);
        }
        MW_CHECK(pid2 > 0);
        if (pid2 > 0) {
            for (wi = 0; wi < 200 && !exited; wi++) {
                pid_t r = waitpid(pid2, &wst, WNOHANG);

                if (r == pid2)
                    exited = 1;
                else
                    wait_ms(10);
            }
            MW_CHECK(exited);
            if (exited)
                MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) != 0);
            else {
                (void)kill(pid2, SIGKILL);
                (void)waitpid(pid2, &wst, 0);
            }
        }
        MW_CHECK(status(socket_path, &reply) == 1);
        (void)unlink(log3);

        MW_CHECK(snprintf(socket_alt, sizeof socket_alt, "%s/alt.sock",
                          dir) > 0);
        MW_CHECK(snprintf(log_alt, sizeof log_alt, "%s/alt.log", dir) > 0);
        MW_CHECK(snprintf(config_alt, sizeof config_alt, "%s/alt-settings.conf",
                          dir) > 0);
        MW_CHECK(snprintf(err_alt, sizeof err_alt, "%s/alt.err", dir) > 0);
        exited = 0;
        wst = 0;
        pid2 = start_daemon_extra(socket_alt, log_alt, profiles_path,
                                  rules_path, apps_path, history_path,
                                  config_alt, err_alt, 0, 0);
        MW_CHECK(pid2 > 0);
        if (pid2 > 0) {
            for (wi = 0; wi < 200 && !exited; wi++) {
                pid_t r = waitpid(pid2, &wst, WNOHANG);

                if (r == pid2)
                    exited = 1;
                else
                    wait_ms(10);
            }
            MW_CHECK(exited);
            if (exited)
                MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) != 0);
            else {
                (void)kill(pid2, SIGTERM);
                (void)waitpid(pid2, &wst, 0);
            }
        }
        {
            char errbuf[4096];
            long elen = read_file(err_alt, errbuf, sizeof errbuf);

            MW_CHECK(elen > 0);
            if (elen > 0)
                MW_CHECK(strstr(errbuf, "another instance is already running") !=
                         NULL);
        }
        MW_CHECK(access(socket_alt, F_OK) != 0);
        MW_CHECK(access(log_alt, F_OK) != 0);
        MW_CHECK(access(config_alt, F_OK) != 0);
        MW_CHECK(status(socket_path, &reply) == 1);
        (void)unlink(socket_alt);
        (void)unlink(log_alt);
        (void)unlink(config_alt);
        (void)unlink(err_alt);
    }

    /* BUG-007: largest IPC request/reply shapes (29-member kill-switch
     * settings with 4 pins + 16 exemptions, and a >4 KiB rules string) must
     * round-trip through the JSON parser and daemon. */
    {
        char ks_req[2048], rules_text[MW_RULE_TEXT_MAX];
        char rules_req[MW_RULE_TEXT_MAX * 2 + 128];
        size_t pos = 0, text_len = 0, req_len = 0;
        uint64_t value7 = 0;
        const char *stored = NULL;
        int pi, n;

        pos = (size_t)snprintf(ks_req, sizeof ks_req,
                               "{\"id\":41,\"cmd\":\"set-kill-switch\","
                               "\"enabled\":1,\"expected\":\"203.0.113.7\","
                               "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                               "\"pin_count\":4,\"exempt_count\":16,"
                               "\"auto_resume\":0");
        MW_CHECK(pos > 0 && pos < sizeof ks_req);
        for (pi = 0; pi < MW_NFT_MAX_PINS; pi++) {
            n = snprintf(ks_req + pos, sizeof ks_req - pos,
                         ",\"pin%d\":\"198.51.100.%d:51820\"", pi, 10 + pi);
            MW_CHECK(n > 0 && (size_t)n < sizeof ks_req - pos);
            pos += (size_t)n;
        }
        for (pi = 0; pi < MW_NFT_MAX_EXEMPT; pi++) {
            n = snprintf(ks_req + pos, sizeof ks_req - pos,
                         ",\"exempt%d\":\"ex%d\"", pi, pi);
            MW_CHECK(n > 0 && (size_t)n < sizeof ks_req - pos);
            pos += (size_t)n;
        }
        n = snprintf(ks_req + pos, sizeof ks_req - pos, "}");
        MW_CHECK(n == 1);
        MW_CHECK(send_json(socket_path, ks_req, 41, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value7) && value7 == 1);
        MW_CHECK(mw_json_uint(&reply, "pin_count", &value7) && value7 == 4);
        MW_CHECK(mw_json_uint(&reply, "exempt_count", &value7) &&
                 value7 == 16);
        MW_CHECK_STR(mw_json_str(&reply, "pin0"), "198.51.100.10:51820");
        MW_CHECK_STR(mw_json_str(&reply, "pin3"), "198.51.100.13:51820");
        MW_CHECK_STR(mw_json_str(&reply, "exempt0"), "ex0");
        MW_CHECK_STR(mw_json_str(&reply, "exempt15"), "ex15");
        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"198.51.100.7\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":30}",
                           41, &reply) == 1);

        for (pi = 0; pi < MW_RULE_MAX; pi++) {
            int k;

            memcpy(rules_text + text_len, "cgroup|", 7);
            text_len += 7;
            for (k = 0; k < 127; k++)
                rules_text[text_len++] = 'a';
            memcpy(rules_text + text_len, "|block|\n", 8);
            text_len += 8;
        }
        rules_text[text_len] = '\0';
        memcpy(rules_req, "{\"id\":48,\"cmd\":\"set-rules\",\"rules\":\"",
               36);
        req_len = 36;
        for (pi = 0; rules_text[pi] != '\0'; pi++) {
            if (rules_text[pi] == '\n') {
                rules_req[req_len++] = '\\';
                rules_req[req_len++] = 'n';
                continue;
            }
            rules_req[req_len++] = rules_text[pi];
        }
        memcpy(rules_req + req_len, "\"}", 3);
        MW_CHECK(text_len > 4096 && text_len < sizeof rules_text);
        MW_CHECK(text_len + 64 + 64 < MW_JSON_STR_MAX);
        MW_CHECK(send_json(socket_path, rules_req, 48, &reply) == 1);
        MW_CHECK(send_json(socket_path, "{\"id\":12,\"cmd\":\"rules\"}", 12,
                           &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value7) &&
                 value7 == MW_RULE_MAX);
        stored = mw_json_str(&reply, "rules");
        MW_CHECK(stored != NULL && strlen(stored) == text_len);
        if (stored)
            MW_CHECK(memcmp(stored, rules_text, text_len) == 0);
        (void)req_len;
    }

    (void)kill(pid, SIGTERM);
    MW_CHECK(waitpid(pid, &status_code, 0) == pid);
    MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0);

    /* VF-001 upgrade migration: a legacy allowlisted-user reconnect command
     * without the authorization marker must not load or run. */
    {
        char leg_cfg[512], leg_buf[4096];
        long leg_len;
        uint64_t value = 0;
        FILE *cf;

        MW_CHECK(snprintf(leg_cfg, sizeof leg_cfg, "%s/legacy.conf", dir) >
                 0);
        (void)unlink(leg_cfg);
        cf = fopen(leg_cfg, "w");
        MW_CHECK(cf != NULL);
        if (cf) {
            MW_CHECK(fputs("interval = 5\n"
                           "reconnect_enabled = 1\n"
                           "reconnect_argc = 2\n"
                           "reconnect_arg0 = /bin/true\n"
                           "reconnect_arg1 = --legacy\n", cf) >= 0);
            MW_CHECK(fclose(cf) == 0);
        }
        (void)unlink(socket_path);
        pid = start_daemon_with_config(socket_path, log_path, profiles_path,
                                       rules_path, apps_path, history_path,
                                       leg_cfg);
        MW_CHECK(pid > 0);
        if (pid > 0) {
            MW_CHECK(wait_listen(socket_path));
            MW_CHECK(send_json(socket_path,
                               "{\"id\":35,\"cmd\":\"reconnect-settings\"}",
                               35, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
            MW_CHECK(mw_json_uint(&reply, "argc", &value) && value == 0);
            /* Any later save drops the unmarked legacy command. */
            MW_CHECK(send_json(socket_path,
                               "{\"id\":40,\"cmd\":\"set-settings\","
                               "\"interval\":9,\"endpoint_count\":0}",
                               40, &reply) == 1);
            leg_len = read_file(leg_cfg, leg_buf, sizeof leg_buf);
            MW_CHECK(leg_len > 0);
            if (leg_len > 0) {
                MW_CHECK(strstr(leg_buf, "reconnect_authorized") == NULL);
                MW_CHECK(strstr(leg_buf, "reconnect_enabled = 0") != NULL);
                MW_CHECK(strstr(leg_buf, "reconnect_arg0") == NULL);
                MW_CHECK(strstr(leg_buf, "reconnect_arg1") == NULL);
            }
            (void)kill(pid, SIGTERM);
            MW_CHECK(waitpid(pid, &status_code, 0) == pid);
            MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0);
        }
        (void)unlink(leg_cfg);
    }

    /* Timezone transaction rollback: when saving settings fails pre-commit,
     * tz-set must restore the live zone and tz-settings must restore its
     * in-memory flags rather than reporting a partial change. */
    {
        char tf_sock[512], tf_log[512], tf_dir[512], tf_cfg[512];
        char tf_tz[512], tf_fail[512], tf_buf[256];
        const char *old_tz_file = getenv("MW_TZ_MOCK_FILE");
        const char *old_tz_fail = getenv("MW_TZ_MOCK_FAIL_FILE");
        char old_tz_file_val[512] = "", old_tz_fail_val[512] = "";
        int had_tz_file = old_tz_file != NULL;
        int had_tz_fail = old_tz_fail != NULL;
        uint64_t value = 0;
        pid_t tf_pid;
        int tf_status = 0;
        long tf_len;
        FILE *cf;

        if (had_tz_file)
            (void)snprintf(old_tz_file_val, sizeof old_tz_file_val, "%s",
                           old_tz_file);
        if (had_tz_fail)
            (void)snprintf(old_tz_fail_val, sizeof old_tz_fail_val, "%s",
                           old_tz_fail);
        MW_CHECK(snprintf(tf_sock, sizeof tf_sock, "%s/tzfail.sock", dir) >
                 0);
        MW_CHECK(snprintf(tf_log, sizeof tf_log, "%s/tzfail.log", dir) > 0);
        MW_CHECK(snprintf(tf_dir, sizeof tf_dir, "%s/tzfail-missing", dir) >
                 0);
        MW_CHECK(snprintf(tf_cfg, sizeof tf_cfg, "%s/settings.conf", tf_dir) >
                 0);
        MW_CHECK(snprintf(tf_tz, sizeof tf_tz, "%s/tzfail.tz", dir) > 0);
        MW_CHECK(snprintf(tf_fail, sizeof tf_fail, "%s/tzfail.fail", dir) >
                 0);
        (void)unlink(tf_sock);
        (void)unlink(tf_log);
        (void)unlink(tf_cfg);
        (void)unlink(tf_tz);
        (void)unlink(tf_fail);
        cf = fopen(tf_tz, "w");
        MW_CHECK(cf != NULL);
        if (cf) {
            MW_CHECK(fputs("UTC\n", cf) >= 0);
            MW_CHECK(fclose(cf) == 0);
        }
        MW_CHECK(setenv("MW_TZ_MOCK_FILE", tf_tz, 1) == 0);
        MW_CHECK(setenv("MW_TZ_MOCK_FAIL_FILE", tf_fail, 1) == 0);
        tf_pid = fork();
        if (tf_pid == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", tf_sock,
                  "--log", tf_log, "--profiles", profiles_path, "--rules",
                  rules_path, "--apps", apps_path, "--history", history_path,
                  "--config", tf_cfg, "--tz-backend", "mock",
                  "--fw-backend", "mock", (char *)NULL);
            _exit(127);
        }
        MW_CHECK(tf_pid > 0);
        if (tf_pid > 0) {
            MW_CHECK(wait_listen(tf_sock));
            MW_CHECK(send_json(tf_sock,
                               "{\"id\":23,\"cmd\":\"tz-set\","
                               "\"zone\":\"Europe/Berlin\"}",
                               23, &reply) == -1);
            MW_CHECK_STR(mw_json_str(&reply, "error"),
                         "cannot save settings");
            MW_CHECK(send_json(tf_sock,
                               "{\"id\":22,\"cmd\":\"tz-status\"}",
                               22, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "changed", &value) && value == 0);
            MW_CHECK(mw_json_uint(&reply, "revert_on_exit", &value) &&
                     value == 1);
            MW_CHECK_STR(mw_json_str(&reply, "original"), "UTC");
            MW_CHECK_STR(mw_json_str(&reply, "applied"), "");
            MW_CHECK_STR(mw_json_str(&reply, "current"), "UTC");
            tf_len = read_file(tf_tz, tf_buf, sizeof tf_buf);
            MW_CHECK(tf_len > 0 && strstr(tf_buf, "UTC") != NULL &&
                     strstr(tf_buf, "Berlin") == NULL);

            MW_CHECK(send_json(tf_sock,
                               "{\"id\":25,\"cmd\":\"tz-settings\","
                               "\"revert_on_exit\":0}",
                               25, &reply) == -1);
            MW_CHECK_STR(mw_json_str(&reply, "error"),
                         "cannot save settings");
            MW_CHECK(send_json(tf_sock,
                               "{\"id\":22,\"cmd\":\"tz-status\"}",
                               22, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "revert_on_exit", &value) &&
                     value == 1);
            (void)kill(tf_pid, SIGTERM);
            MW_CHECK(waitpid(tf_pid, &tf_status, 0) == tf_pid);
            MW_CHECK(WIFEXITED(tf_status) &&
                     WEXITSTATUS(tf_status) == 0);
        }
        (void)unlink(tf_sock);
        (void)unlink(tf_log);
        (void)unlink(tf_cfg);
        (void)unlink(tf_tz);
        (void)unlink(tf_fail);
        if (had_tz_file)
            (void)setenv("MW_TZ_MOCK_FILE", old_tz_file_val, 1);
        else
            (void)unsetenv("MW_TZ_MOCK_FILE");
        if (had_tz_fail)
            (void)setenv("MW_TZ_MOCK_FAIL_FILE", old_tz_fail_val, 1);
        else
            (void)unsetenv("MW_TZ_MOCK_FAIL_FILE");
    }

    /* Pipelined requests with pending output (BUG-018): a non-subscriber gets
     * one reply. Seed 64 long app rules so the rules reply exceeds the bounded
     * accepted-socket send buffer and remains queued while the second frame
     * is already readable. The daemon must not process that second request;
     * once the first reply flushes it closes the connection. */
    {
        FILE *rf;
        unsigned char pipe_buf[512];
        size_t used = 0, used2 = 0;
        mw_ipc_conn *pipe = NULL;
        const void *pbody = NULL, *pbody2 = NULL;
        size_t plen = 0, plen2 = 0;
        uint64_t interval_before = 0, interval_after = 0;
        char req2[160], pipe_log[256], pipe_log_text[16384];
        long pipe_log_len;
        int k;

        MW_CHECK(snprintf(pipe_log, sizeof pipe_log, "%s/pipeline.log",
                          dir) > 0);
        rf = fopen(rules_path, "w");
        MW_CHECK(rf != NULL);
        if (rf) {
            for (k = 0; k < 64; k++) {
                int j;

                MW_CHECK(fputs("cgroup|", rf) >= 0);
                for (j = 0; j < 120; j++)
                    MW_CHECK(fputc('a', rf) != EOF);
                MW_CHECK(fputs("|direct|\n", rf) >= 0);
            }
            MW_CHECK(fclose(rf) == 0);
        }

        pid = start_daemon_with_config(socket_path, pipe_log, profiles_path,
                                       rules_path, apps_path, history_path,
                                       config_path);
        MW_CHECK(pid > 0);
        if (pid <= 0)
            return 1;
        MW_CHECK(wait_listen(socket_path));
        MW_CHECK(settings(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "interval", &interval_before));
        MW_CHECK(snprintf(req2, sizeof req2,
                          "{\"id\":40,\"cmd\":\"set-settings\","
                          "\"interval\":%llu,\"endpoint_count\":0}",
                          (unsigned long long)(interval_before == 9 ? 37 : 9)) >
                 0);
        used = put_frame(pipe_buf, sizeof pipe_buf,
                         "{\"id\":12,\"cmd\":\"rules\"}");
        used2 = used ? put_frame(pipe_buf + used, sizeof pipe_buf - used,
                                 req2)
                     : 0;
        MW_CHECK(used > 0 && used2 > 0);
        MW_CHECK(mw_ipc_client_connect(socket_path, &pipe) == MW_OK);
        if (pipe && used > 0 && used2 > 0) {
            MW_CHECK(write_all_fd(mw_ipc_conn_fd(pipe), pipe_buf,
                                  used + used2));
            wait_ms(300);
            MW_CHECK(mw_ipc_conn_recv(pipe, &pbody, &plen) == MW_OK);
            MW_CHECK(pbody != NULL && plen > 8000 && plen < 10000);
            if (pbody && plen > 0 && plen < 10000) {
                char raw[10000];

                memcpy(raw, pbody, plen);
                raw[plen] = '\0';
                MW_CHECK(strstr(raw, "\"id\":12,") != NULL);
                MW_CHECK(strstr(raw, "\"ok\":1,") != NULL);
                MW_CHECK(strstr(raw, "\"count\":64,") != NULL);
                MW_CHECK(strstr(raw, "\"rules\":\"") != NULL);
            }
            /* The second pipelined request receives no reply; the daemon
             * closes after flushing the first frame. */
            MW_CHECK(mw_ipc_conn_recv(pipe, &pbody2, &plen2) != MW_OK);
        }
        if (pipe)
            mw_ipc_conn_close(pipe);
        MW_CHECK(settings(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "interval", &interval_after) &&
                 interval_after == interval_before);
        MW_CHECK(status(socket_path, &reply) == 1);
        /* The old poll loop kept re-entering the first handler while its
         * reply was queued, logging reply-delivery busy failures. */
        pipe_log_len = read_file(pipe_log, pipe_log_text,
                                 sizeof pipe_log_text);
        MW_CHECK(pipe_log_len >= 0);
        if (pipe_log_len >= 0)
            MW_CHECK(strstr(pipe_log_text, "reply delivery failed: busy") ==
                     NULL);

        (void)kill(pid, SIGTERM);
        MW_CHECK(waitpid(pid, &status_code, 0) == pid);
        MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0);
        (void)unlink(pipe_log);
    }

    /* Daemon log_line(): CR/LF from a path are scrubbed to spaces for both
     * the stderr sink and the event log, and >255-byte messages end with a
     * visible "..." truncation marker without splitting into extra records. */
    {
        char long_hist[512];
        char line_log[256], line_err[256], logbuf[8192];
        const char *files[2];
        size_t pos;
        long len;
        int fi;

        MW_CHECK(snprintf(long_hist, sizeof long_hist, "%s/his\ntory\r",
                          dir) > 0);
        pos = strlen(long_hist);
        while (pos < 300 && pos + 1 < sizeof long_hist)
            long_hist[pos++] = '/';
        MW_CHECK(snprintf(long_hist + pos, sizeof long_hist - pos,
                          "history.bin") > 0);
        MW_CHECK(strlen(long_hist) > 256 && strlen(long_hist) < 500);
        MW_CHECK(snprintf(line_log, sizeof line_log, "%s/logline.log",
                          dir) > 0);
        MW_CHECK(snprintf(line_err, sizeof line_err, "%s/logline.err",
                          dir) > 0);
        (void)unlink(socket_path);
        (void)unlink(line_log);
        (void)unlink(line_err);
        pid = start_daemon_extra(socket_path, line_log, profiles_path,
                                 rules_path, apps_path, long_hist, config_path,
                                 line_err, 0, 0);
        MW_CHECK(pid > 0);
        if (pid > 0) {
            MW_CHECK(wait_listen(socket_path));
            MW_CHECK(status(socket_path, &reply) == 1);
            (void)kill(pid, SIGTERM);
            MW_CHECK(waitpid(pid, &status_code, 0) == pid);
            MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0);
        }
        files[0] = line_log;
        files[1] = line_err;
        for (fi = 0; fi < 2; fi++) {
            size_t prefix = fi == 0 ? 27 : 6;
            char *line;
            int found = 0;

            len = read_file(files[fi], logbuf, sizeof logbuf);
            MW_CHECK(len > 0);
            if (len <= 0)
                continue;
            MW_CHECK(strchr(logbuf, '\r') == NULL);
            MW_CHECK(strstr(logbuf, "\ntory") == NULL);
            line = strstr(logbuf, "site history at ");
            MW_CHECK(line != NULL);
            if (!line)
                continue;
            {
                char *start = line;
                char *end = strchr(line, '\n');

                while (start > logbuf && start[-1] != '\n')
                    start--;
                MW_CHECK(end != NULL);
                if (!end)
                    continue;
                /* log_line keeps exactly 255 message bytes and overwrites
                 * bytes 252..254 with "..." (the 255-vs-256 boundary). */
                MW_CHECK((size_t)(end - start) == prefix + 255);
                MW_CHECK(prefix <= (size_t)(end - start));
                MW_CHECK(strncmp(start + prefix, "site history at ", 16) == 0);
                MW_CHECK(strncmp(start + prefix + 252, "...", 3) == 0);
                MW_CHECK(strstr(start + prefix, "his tory") != NULL);
                found = 1;
            }
            MW_CHECK(found == 1);
        }
        (void)unlink(socket_path);
        (void)unlink(line_log);
        (void)unlink(line_err);
    }

    /* Post-rename directory-fsync failure (MW_ERR_DURABILITY) through the
     * daemon handlers: saves are committed-with-warning, memory and disk stay
     * in sync, and history create/forget/wipe reply ok with a warning log. */
    {
        char dur_log[256], dur_err[256], logbuf[16384], filebuf[2048];
        char dur_key[512];
        mw_history seed;
        uint64_t value;
        const char *stored;
        long len;

        MW_CHECK(snprintf(dur_log, sizeof dur_log, "%s/dur.log", dir) > 0);
        MW_CHECK(snprintf(dur_err, sizeof dur_err, "%s/dur.err", dir) > 0);
        MW_CHECK(snprintf(dur_key, sizeof dur_key, "%s.key", history_path) > 0);
        (void)unlink(profiles_path);
        (void)unlink(rules_path);
        (void)unlink(apps_path);
        (void)unlink(config_path);
        (void)unlink(history_path);
        (void)unlink(dur_key);
        (void)unlink(socket_path);
        (void)unlink(dur_log);
        (void)unlink(dur_err);

        MW_CHECK(mw_history_open(&seed, history_path) == MW_OK);
        MW_CHECK(mw_history_create(&seed, "test passphrase") == MW_OK);
        MW_CHECK(mw_history_put(&seed, "bank.example", "203.0.113.7") ==
                 MW_OK);
        MW_CHECK(mw_history_put(&seed, "second.example", "203.0.113.7") ==
                 MW_OK);
        MW_CHECK(mw_history_save(&seed) == MW_OK);
        MW_CHECK(mw_history_lock(&seed) == MW_OK);

        pid = start_daemon_fail_fsync(socket_path, dur_log, profiles_path,
                                      rules_path, apps_path, history_path,
                                      config_path, dur_err);
        MW_CHECK(pid > 0);
        if (pid <= 0)
            return 1;
        MW_CHECK(wait_listen(socket_path));
        MW_CHECK(status(socket_path, &reply) == 1);

        MW_CHECK(send_json(socket_path,
                           "{\"id\":40,\"cmd\":\"set-settings\","
                           "\"interval\":33,\"endpoint_count\":0}",
                           40, &reply) == 1);
        MW_CHECK(settings(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "interval", &value) && value == 33);
        len = read_file(config_path, filebuf, sizeof filebuf);
        MW_CHECK(len > 0 && strstr(filebuf, "interval = 33") != NULL);

        MW_CHECK(send_json(socket_path,
                           "{\"id\":28,\"cmd\":\"set-profiles\",\"profiles\":"
                           "\"p1||US|follow-ip||\\n\"}",
                           28, &reply) == 1);
        MW_CHECK(profiles(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 1);
        stored = mw_json_str(&reply, "profiles");
        MW_CHECK(stored && strstr(stored, "p1||US|follow-ip||\n") != NULL);
        len = read_file(profiles_path, filebuf, sizeof filebuf);
        MW_CHECK(len > 0 && strstr(filebuf, "p1||US|follow-ip||") != NULL);

        MW_CHECK(send_json(socket_path,
                           "{\"id\":48,\"cmd\":\"set-rules\",\"rules\":"
                           "\"site|example.org|block|\\n\"}",
                           48, &reply) == 1);
        MW_CHECK(rules(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 1);
        stored = mw_json_str(&reply, "rules");
        MW_CHECK(stored && strstr(stored, "site|example.org|block|\n") != NULL);
        len = read_file(rules_path, filebuf, sizeof filebuf);
        MW_CHECK(len > 0 && strstr(filebuf, "site|example.org|block|") != NULL);

        MW_CHECK(send_json(socket_path,
                           "{\"id\":30,\"cmd\":\"set-apps\",\"apps\":"
                           "\"browser|/bin/true||p1|0\\n\"}",
                           30, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":26,\"cmd\":\"apps\"}",
                           26, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 1);
        stored = mw_json_str(&reply, "apps");
        MW_CHECK(stored && strstr(stored, "browser|/bin/true||p1|0\n") != NULL);
        len = read_file(apps_path, filebuf, sizeof filebuf);
        MW_CHECK(len > 0 && strstr(filebuf, "browser|/bin/true||p1|0") != NULL);

        MW_CHECK(send_json(socket_path,
                           "{\"id\":14,\"cmd\":\"unlock-history\","
                           "\"passphrase_hex\":\"746573742070617373706872617365\"}",
                           14, &reply) == 1);
        MW_CHECK(history_status(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "locked", &value) && value == 0);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":18,\"cmd\":\"history-sites\","
                           "\"offset\":0}", 18, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "total", &value) && value == 2);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":19,\"cmd\":\"forget-site\","
                           "\"host\":\"bank.example\"}", 19, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":18,\"cmd\":\"history-sites\","
                           "\"offset\":0}", 18, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "total", &value) && value == 1);
        stored = mw_json_str(&reply, "chunk");
        MW_CHECK(stored != NULL &&
                 strstr(stored, "second.example\t203.0.113.7\n") != NULL &&
                 strstr(stored, "bank.example") == NULL);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":20,\"cmd\":\"wipe-history\"}",
                           20, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":18,\"cmd\":\"history-sites\","
                           "\"offset\":0}", 18, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "total", &value) && value == 0);
        stored = mw_json_str(&reply, "chunk");
        MW_CHECK(stored != NULL && stored[0] == '\0');

        (void)kill(pid, SIGTERM);
        MW_CHECK(waitpid(pid, &status_code, 0) == pid);
        MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0);

        len = read_file(dur_log, logbuf, sizeof logbuf);
        MW_CHECK(len > 0);
        if (len > 0) {
            MW_CHECK(strstr(logbuf, "cannot save profiles") == NULL);
            MW_CHECK(strstr(logbuf, "cannot save rules") == NULL);
            MW_CHECK(strstr(logbuf, "cannot save apps") == NULL);
            MW_CHECK(strstr(logbuf, "cannot save settings") == NULL);
            MW_CHECK(count_substr(logbuf,
                     "settings: saved, but durability not confirmed") >= 1);
            MW_CHECK(count_substr(logbuf,
                     "profiles: saved, but durability not confirmed") >= 1);
            MW_CHECK(count_substr(logbuf,
                     "rules: saved, but durability not confirmed") >= 1);
            MW_CHECK(count_substr(logbuf,
                     "apps: saved, but durability not confirmed") >= 1);
            MW_CHECK(count_substr(logbuf,
                     "site history: saved, but durability not confirmed") >= 2);
        }

        /* Disk history reflects the committed forget/wipe. */
        MW_CHECK(mw_history_open(&seed, history_path) == MW_OK);
        MW_CHECK(mw_history_unlock(&seed, "test passphrase") == MW_OK);
        MW_CHECK(mw_history_count(&seed) == 0);
        MW_CHECK(mw_history_lock(&seed) == MW_OK);

        /* Startup auto-create also commits on post-rename directory-fsync
         * failure (key file + empty history). */
        (void)unlink(history_path);
        (void)unlink(dur_key);
        (void)unlink(socket_path);
        (void)unlink(dur_log);
        (void)unlink(dur_err);
        pid = start_daemon_fail_fsync(socket_path, dur_log, profiles_path,
                                      rules_path, apps_path, history_path,
                                      config_path, dur_err);
        MW_CHECK(pid > 0);
        if (pid > 0) {
            MW_CHECK(wait_listen(socket_path));
            MW_CHECK(history_status(socket_path, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "locked", &value) && value == 0);
            MW_CHECK(mw_json_uint(&reply, "exists", &value) && value == 1);
            (void)kill(pid, SIGTERM);
            MW_CHECK(waitpid(pid, &status_code, 0) == pid);
            MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0);
        }
        len = read_file(dur_log, logbuf, sizeof logbuf);
        MW_CHECK(len > 0);
        if (len > 0)
            MW_CHECK(count_substr(logbuf,
                     "site history: saved, but durability not confirmed") >= 1);
        MW_CHECK(access(history_path, F_OK) == 0);
        MW_CHECK(access(dur_key, F_OK) == 0);
        MW_CHECK(mw_history_open(&seed, history_path) == MW_OK);
        MW_CHECK(mw_history_auto_unlock(&seed) == MW_OK);
        MW_CHECK(mw_history_count(&seed) == 0);
        MW_CHECK(mw_history_lock(&seed) == MW_OK);

        (void)unlink(socket_path);
        (void)unlink(dur_log);
        (void)unlink(dur_err);
        (void)unlink(history_path);
        (void)unlink(dur_key);
    }

    /* Batch H: CLI flags override persisted kill-switch config (BUG-030);
     * live settings updates preserve ARMED_OK and roll back failed reconfigure
     * (BUG-029); failed disable keeps enabled/armed state and reports error
     * while a later retry succeeds (BUG-028). */
    {
        char bh_sock[256], bh_log[256], bh_cfg[256], bh_fail[256];
        char bh_state[256], statebuf[8192] = "", logbuf[16384];
        const char *old_fail = getenv("MW_FW_MOCK_FAIL_FILE");
        const char *old_state = getenv("MW_FW_MOCK_STATE_FILE");
        char old_fail_val[256] = "", old_state_val[256] = "";
        int had_fail = old_fail != NULL;
        int had_state = old_state != NULL;
        FILE *cf;
        pid_t pid2 = 0;
        int wst = 0;
        uint64_t value = 0;
        const char *stored = NULL;
        long len = 0;

        if (old_fail)
            (void)snprintf(old_fail_val, sizeof old_fail_val, "%s", old_fail);
        if (old_state)
            (void)snprintf(old_state_val, sizeof old_state_val, "%s",
                           old_state);
        MW_CHECK(snprintf(bh_sock, sizeof bh_sock, "%s/bh.sock", dir) > 0);
        MW_CHECK(snprintf(bh_log, sizeof bh_log, "%s/bh.log", dir) > 0);
        MW_CHECK(snprintf(bh_cfg, sizeof bh_cfg, "%s/bh.conf", dir) > 0);
        MW_CHECK(snprintf(bh_fail, sizeof bh_fail, "%s/bh.fail", dir) > 0);
        MW_CHECK(snprintf(bh_state, sizeof bh_state, "%s/bh.state", dir) > 0);
        (void)unlink(profiles_path);
        (void)unlink(rules_path);
        (void)unlink(apps_path);
        (void)unlink(history_path);
        (void)unlink(config_path);
        (void)unlink(bh_sock);
        (void)unlink(bh_log);
        (void)unlink(bh_cfg);
        (void)unlink(bh_fail);
        (void)unlink(bh_state);
        MW_CHECK(setenv("MW_FW_MOCK_FAIL_FILE", bh_fail, 1) == 0);
        MW_CHECK(setenv("MW_FW_MOCK_STATE_FILE", bh_state, 1) == 0);

        /* BUG-030: config tries to override every CLI kill-switch flag; the
         * CLI values win while config-only exemptions still load. */
        cf = fopen(bh_cfg, "w");
        MW_CHECK(cf != NULL);
        if (cf) {
            MW_CHECK(fputs("ks_expected = 203.0.113.99\n"
                           "ks_auto_resume = 5\n"
                           "ks_allow_lan = 0\n"
                           "ks_allow_ipv6_tunnel = 0\n"
                           "ks_pin_count = 1\n"
                           "ks_pin0 = 198.51.100.1:51820\n"
                           "ks_exempt_count = 1\n"
                           "ks_exempt0 = eth9\n",
                           cf) >= 0);
            MW_CHECK(fclose(cf) == 0);
        }
        pid2 = fork();
        if (pid2 == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", bh_sock,
                  "--log", bh_log, "--profiles", profiles_path, "--rules",
                  rules_path, "--apps", apps_path, "--history", history_path,
                  "--config", bh_cfg, "--kill-switch", "--expect-ip",
                  "198.51.100.7", "--auto-resume", "0", "--allow-lan",
                  "--allow-ipv6-tunnel", "--pin", "192.0.2.9:1194",
                  "--fw-backend", "mock", (char *)NULL);
            _exit(127);
        }
        MW_CHECK(pid2 > 0);
        if (pid2 > 0) {
            MW_CHECK(wait_listen(bh_sock));
            MW_CHECK(send_json(bh_sock,
                               "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                               6, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
            MW_CHECK_STR(mw_json_str(&reply, "expected"), "198.51.100.7");
            MW_CHECK(mw_json_uint(&reply, "auto_resume", &value) &&
                     value == 0);
            MW_CHECK(mw_json_uint(&reply, "allow_lan", &value) && value == 1);
            MW_CHECK(mw_json_uint(&reply, "allow_ipv6_tunnel", &value) &&
                     value == 1);
            MW_CHECK(mw_json_uint(&reply, "pin_count", &value) && value == 1);
            MW_CHECK_STR(mw_json_str(&reply, "pin0"), "192.0.2.9:1194");
            MW_CHECK(mw_json_uint(&reply, "exempt_count", &value) &&
                     value == 1);
            MW_CHECK_STR(mw_json_str(&reply, "exempt0"), "eth9");
            (void)kill(pid2, SIGTERM);
            MW_CHECK(waitpid(pid2, &wst, 0) == pid2);
            MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
        }
        (void)unlink(bh_sock);
        (void)unlink(bh_log);
        (void)unlink(bh_cfg);
        (void)unlink(bh_state);

        /* BUG-029 + BUG-028 daemon flows on a clean persisted state. */
        pid = start_daemon_with_config(bh_sock, bh_log, profiles_path,
                                       rules_path, apps_path, history_path,
                                       bh_cfg);
        MW_CHECK(pid > 0);
        if (pid <= 0) {
            (void)unlink(bh_sock);
            (void)unlink(bh_log);
            (void)unlink(bh_cfg);
            (void)unlink(bh_fail);
            (void)unlink(bh_state);
            if (had_fail)
                (void)setenv("MW_FW_MOCK_FAIL_FILE", old_fail_val, 1);
            else
                (void)unsetenv("MW_FW_MOCK_FAIL_FILE");
            if (had_state)
                (void)setenv("MW_FW_MOCK_STATE_FILE", old_state_val, 1);
            else
                (void)unsetenv("MW_FW_MOCK_STATE_FILE");
            goto cleanup_outer;
        }
        MW_CHECK(wait_listen(bh_sock));
        /* INIT -> blocked -> panic/resume arms it with no user rules. */
        MW_CHECK(send_json(bh_sock, "{\"id\":38,\"cmd\":\"panic\"}",
                           38, &reply) == 1);
        MW_CHECK(send_json(bh_sock, "{\"id\":31,\"cmd\":\"resume\"}",
                           31, &reply) == 1);
        MW_CHECK(status(bh_sock, &reply) == 1);
        MW_CHECK_STR(ks_state(&reply), "armed-ok");
        len = read_file(bh_state, statebuf, sizeof statebuf);
        MW_CHECK(len > 0 && strstr(statebuf, "armed-baseline ruleset") != NULL);
        MW_CHECK(strstr(statebuf, "generated kill-switch ruleset") == NULL);

        /* Saving identical settings keeps armed-ok and the persistent armed
         * baseline without applying blocking rules (pre-fix re-init dropped to
         * init and installed block rules). */
        MW_CHECK(send_json(bh_sock,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"198.51.100.7\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":30}",
                           41, &reply) == 1);
        MW_CHECK(status(bh_sock, &reply) == 1);
        MW_CHECK_STR(ks_state(&reply), "armed-ok");
        len = read_file(bh_state, statebuf, sizeof statebuf);
        MW_CHECK(len > 0 && strstr(statebuf, "armed-baseline ruleset") != NULL);
        MW_CHECK(strstr(statebuf, "generated kill-switch ruleset") == NULL);

        /* Failed live reconfigure: reply error, old settings/state/backend
         * stay intact. */
        cf = fopen(bh_fail, "w");
        MW_CHECK(cf != NULL);
        if (cf)
            MW_CHECK(fclose(cf) == 0);
        MW_CHECK(send_json(bh_sock,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"203.0.113.7\","
                           "\"allow_lan\":1,\"allow_ipv6_tunnel\":1,"
                           "\"pin_count\":1,\"pin0\":\"198.51.100.1:51820\","
                           "\"auto_resume\":45}", 41, &reply) == -1);
        MW_CHECK(status(bh_sock, &reply) == 1);
        MW_CHECK_STR(ks_state(&reply), "armed-ok");
        MW_CHECK(send_json(bh_sock,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "expected"), "198.51.100.7");
        MW_CHECK(mw_json_uint(&reply, "auto_resume", &value) &&
                 value == 30);
        MW_CHECK(mw_json_uint(&reply, "pin_count", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "allow_lan", &value) && value == 0);
        len = read_file(bh_state, statebuf, sizeof statebuf);
        MW_CHECK(len > 0 && strstr(statebuf, "armed-baseline ruleset") != NULL);
        MW_CHECK(strstr(statebuf, "generated kill-switch ruleset") == NULL);
        (void)unlink(bh_fail);
        MW_CHECK(send_json(bh_sock,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"198.51.100.7\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":30}",
                           41, &reply) == 1);
        MW_CHECK(status(bh_sock, &reply) == 1);
        MW_CHECK_STR(ks_state(&reply), "armed-ok");

        /* BUG-028: panic blocks and installs the ruleset; failed clear must
         * reject the disable, keep enabled+state and leave rules installed. */
        MW_CHECK(send_json(bh_sock, "{\"id\":38,\"cmd\":\"panic\"}",
                           38, &reply) == 1);
        MW_CHECK(status(bh_sock, &reply) == 1);
        MW_CHECK_STR(ks_state(&reply), "blocked-no-connection");
        len = read_file(bh_state, statebuf, sizeof statebuf);
        MW_CHECK(len > 0 && strstr(statebuf, "policy drop") != NULL);
        cf = fopen(bh_fail, "w");
        MW_CHECK(cf != NULL);
        if (cf)
            MW_CHECK(fclose(cf) == 0);
        MW_CHECK(send_json(bh_sock,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":0,\"expected\":\"\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":0}",
                           41, &reply) == -1);
        MW_CHECK(status(bh_sock, &reply) == 1);
        stored = mw_json_str(&reply, "killswitch");
        MW_CHECK(stored != NULL &&
                 strcmp(stored, "blocked-no-connection") == 0);
        MW_CHECK(send_json(bh_sock,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
        MW_CHECK_STR(mw_json_str(&reply, "expected"), "198.51.100.7");
        len = read_file(bh_state, statebuf, sizeof statebuf);
        MW_CHECK(len > 0 && strstr(statebuf, "policy drop") != NULL);
        (void)unlink(bh_fail);
        MW_CHECK(send_json(bh_sock,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":0,\"expected\":\"\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":0}",
                           41, &reply) == 1);
        MW_CHECK(send_json(bh_sock,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
        MW_CHECK(status(bh_sock, &reply) == 1);
        MW_CHECK(mw_json_str(&reply, "killswitch") == NULL);
        len = read_file(bh_state, statebuf, sizeof statebuf);
        MW_CHECK(len >= 0 && strstr(statebuf, "policy drop") == NULL);
        (void)kill(pid, SIGTERM);
        MW_CHECK(waitpid(pid, &status_code, 0) == pid);
        MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0);
        len = read_file(bh_log, logbuf, sizeof logbuf);
        MW_CHECK(len > 0);
        if (len > 0) {
            MW_CHECK(strstr(logbuf, "cannot remove firewall rules") != NULL);
            MW_CHECK(strstr(logbuf, "cannot update kill switch") != NULL);
        }

        (void)unlink(bh_sock);
        (void)unlink(bh_log);
        (void)unlink(bh_cfg);
        (void)unlink(bh_fail);
        (void)unlink(bh_state);
        if (had_fail)
            MW_CHECK(setenv("MW_FW_MOCK_FAIL_FILE", old_fail_val, 1) == 0);
        else
            MW_CHECK(unsetenv("MW_FW_MOCK_FAIL_FILE") == 0);
        if (had_state)
            MW_CHECK(setenv("MW_FW_MOCK_STATE_FILE", old_state_val, 1) == 0);
        else
            MW_CHECK(unsetenv("MW_FW_MOCK_STATE_FILE") == 0);
    }

    /* BUG-127: a pre-commit config save failure must reject the settings
     * command instead of replying success while disk is unchanged. */
    {
        char sf_cfg[512], sf_log[512], sf_buf[8192];
        long len2;
        uint64_t value = 0;

        MW_CHECK(snprintf(sf_cfg, sizeof sf_cfg, "%s/missing/settings.conf",
                          dir) > 0);
        MW_CHECK(snprintf(sf_log, sizeof sf_log, "%s/savefail.log", dir) > 0);
        (void)unlink(socket_path);
        (void)unlink(sf_log);
        pid = start_daemon_with_config(socket_path, sf_log, profiles_path,
                                       rules_path, apps_path, history_path,
                                       sf_cfg);
        MW_CHECK(pid > 0);
        if (pid > 0) {
            MW_CHECK(wait_listen(socket_path));
            MW_CHECK(send_json(socket_path,
                               "{\"id\":40,\"cmd\":\"set-settings\","
                               "\"interval\":77,\"endpoint_count\":0}",
                               40, &reply) == -1);
            MW_CHECK_STR(mw_json_str(&reply, "error"),
                         "cannot save settings");
            MW_CHECK(send_json(socket_path,
                               "{\"id\":47,\"cmd\":\"set-appearance\","
                               "\"theme\":1,\"accent\":2,"
                               "\"reduce_motion\":0}",
                               47, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":42,\"cmd\":\"set-reconnect\","
                               "\"enabled\":0,\"argc\":0}",
                               42, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":42,\"cmd\":\"set-reconnect\","
                               "\"enabled\":1,\"argc\":1,"
                               "\"arg0\":\"/bin/true\"}",
                               42, &reply) == -1);
            MW_CHECK_STR(mw_json_str(&reply, "error"),
                         "cannot save settings");
            MW_CHECK(send_json(socket_path,
                               "{\"id\":35,\"cmd\":\"reconnect-settings\"}",
                               35, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
            MW_CHECK(mw_json_uint(&reply, "argc", &value) && value == 0);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":44,\"cmd\":\"set-geo\","
                               "\"mode\":0,\"url\":\"\",\"path\":\"\"}",
                               44, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":25,\"cmd\":\"tz-settings\","
                               "\"revert_on_exit\":1}",
                               25, &reply) == -1);

            /* Every settings handler must roll back live state when the
             * config save fails pre-commit. */
            MW_CHECK(send_json(socket_path,
                               "{\"id\":40,\"cmd\":\"set-settings\","
                               "\"interval\":77,\"endpoint_count\":1,"
                               "\"endpoint0\":\"https://127.0.0.1:9/ip\"}",
                               40, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":4,\"cmd\":\"settings\"}",
                               4, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "interval", &value) && value == 5);
            MW_CHECK(mw_json_uint(&reply, "endpoint_count", &value) &&
                     value == 0);

            MW_CHECK(send_json(socket_path,
                               "{\"id\":47,\"cmd\":\"set-appearance\","
                               "\"theme\":0,\"accent\":0,"
                               "\"reduce_motion\":0}",
                               47, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":9,\"cmd\":\"appearance-settings\"}",
                               9, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "theme", &value) && value == 1);
            MW_CHECK(mw_json_uint(&reply, "accent", &value) && value == 0);
            MW_CHECK(mw_json_uint(&reply, "reduce_motion", &value) &&
                     value == 0);

            MW_CHECK(send_json(socket_path,
                               "{\"id\":44,\"cmd\":\"set-geo\","
                               "\"mode\":1,\"url\":"
                               "\"https://127.0.0.1/{ip}\",\"path\":\"\"}",
                               44, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":8,\"cmd\":\"geo-settings\"}",
                               8, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 0);

            MW_CHECK(send_json(socket_path,
                               "{\"id\":45,\"cmd\":\"set-reputation\","
                               "\"enabled\":1,\"count\":1,"
                               "\"url0\":\"https://127.0.0.1/{ip}\"}",
                               45, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":37,\"cmd\":\"reputation-settings\"}",
                               37, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
            MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 0);

            MW_CHECK(send_json(socket_path,
                               "{\"id\":43,\"cmd\":\"set-dns\","
                               "\"enabled\":1,\"mode\":0,\"takeover\":0,"
                               "\"listen\":\"127.0.0.1:0\","
                               "\"upstream\":\"127.0.0.1:9\","
                               "\"doh\":\"\",\"dot\":\"\"}",
                               43, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":7,\"cmd\":\"dns-settings\"}",
                               7, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
            MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 0);

            MW_CHECK(send_json(socket_path,
                               "{\"id\":41,\"cmd\":\"set-kill-switch\","
                               "\"enabled\":0,\"expected\":\"\","
                               "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                               "\"pin_count\":0,\"auto_resume\":0}",
                               41, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                               6, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
            MW_CHECK_STR(mw_json_str(&reply, "expected"), "198.51.100.7");

            MW_CHECK(send_json(socket_path,
                               "{\"id\":49,\"cmd\":\"set-browser-mode\","
                               "\"mode\":1}",
                               49, &reply) == -1);
            MW_CHECK(send_json(socket_path,
                               "{\"id\":34,\"cmd\":\"browser-status\"}",
                               34, &reply) == 1);
            MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 3);

            (void)kill(pid, SIGTERM);
            MW_CHECK(waitpid(pid, &status_code, 0) == pid);
            MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0);
            len2 = read_file(sf_log, sf_buf, sizeof sf_buf);
            MW_CHECK(len2 > 0 &&
                     strstr(sf_buf, "cannot save settings to") != NULL);
        }
        (void)unlink(socket_path);
        (void)unlink(sf_log);
    }

    /* BUG-107: daemon-created state, log and history files stay 0600 even
     * with a permissive umask (002), independent of any socket-group egid. */
    {
        char p_sock[512], p_log[512], p_prof[512], p_rules[512], p_apps[512];
        char p_hist[512], p_hist_key[520], p_cfg[512];
        struct stat st;
        pid_t ppid;

        MW_CHECK(snprintf(p_sock, sizeof p_sock, "%s/priv.sock", dir) > 0);
        MW_CHECK(snprintf(p_log, sizeof p_log, "%s/priv.log", dir) > 0);
        MW_CHECK(snprintf(p_prof, sizeof p_prof, "%s/priv-profiles.conf",
                          dir) > 0);
        MW_CHECK(snprintf(p_rules, sizeof p_rules, "%s/priv-rules.conf",
                          dir) > 0);
        MW_CHECK(snprintf(p_apps, sizeof p_apps, "%s/priv-apps.conf",
                          dir) > 0);
        MW_CHECK(snprintf(p_hist, sizeof p_hist, "%s/priv-history.bin",
                          dir) > 0);
        MW_CHECK(snprintf(p_hist_key, sizeof p_hist_key, "%s.key",
                          p_hist) > 0);
        MW_CHECK(snprintf(p_cfg, sizeof p_cfg, "%s/priv-settings.conf",
                          dir) > 0);
        ppid = start_daemon_extra(p_sock, p_log, p_prof, p_rules, p_apps,
                                  p_hist, p_cfg, NULL, 1, 0002);
        MW_CHECK(ppid > 0);
        if (ppid > 0) {
            MW_CHECK(wait_listen(p_sock));
            MW_CHECK(send_json(p_sock,
                               "{\"id\":40,\"cmd\":\"set-settings\","
                               "\"interval\":33,\"endpoint_count\":0}",
                               40, &reply) == 1);
            MW_CHECK(send_json(p_sock,
                               "{\"id\":28,\"cmd\":\"set-profiles\","
                               "\"profiles\":\"p1||US|follow-ip||\\n\"}",
                               28, &reply) == 1);
            MW_CHECK(send_json(p_sock,
                               "{\"id\":48,\"cmd\":\"set-rules\","
                               "\"rules\":\"site|example.org|block|\\n\"}",
                               48, &reply) == 1);
            MW_CHECK(send_json(p_sock,
                               "{\"id\":30,\"cmd\":\"set-apps\","
                               "\"apps\":\"browser|/bin/true||p1|0\\n\"}",
                               30, &reply) == 1);
            MW_CHECK(stat(p_log, &st) == 0 && S_ISREG(st.st_mode) &&
                     (st.st_mode & 0777) == 0600);
            MW_CHECK(stat(p_cfg, &st) == 0 && S_ISREG(st.st_mode) &&
                     (st.st_mode & 0777) == 0600);
            MW_CHECK(stat(p_prof, &st) == 0 && S_ISREG(st.st_mode) &&
                     (st.st_mode & 0777) == 0600);
            MW_CHECK(stat(p_rules, &st) == 0 && S_ISREG(st.st_mode) &&
                     (st.st_mode & 0777) == 0600);
            MW_CHECK(stat(p_apps, &st) == 0 && S_ISREG(st.st_mode) &&
                     (st.st_mode & 0777) == 0600);
            MW_CHECK(stat(p_hist, &st) == 0 && S_ISREG(st.st_mode) &&
                     (st.st_mode & 0777) == 0600);
            MW_CHECK(stat(p_hist_key, &st) == 0 && S_ISREG(st.st_mode) &&
                     (st.st_mode & 0777) == 0600);
            (void)kill(ppid, SIGTERM);
            MW_CHECK(waitpid(ppid, &status_code, 0) == ppid);
            MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0);
        }
        (void)unlink(p_sock);
        (void)unlink(p_log);
        (void)unlink(p_prof);
        (void)unlink(p_rules);
        (void)unlink(p_apps);
        (void)unlink(p_hist);
        (void)unlink(p_hist_key);
        (void)unlink(p_cfg);
    }

    /* BUG-130: explicit --auto-resume 0 without --kill-switch is rejected
     * even though the parsed value equals the default 0. Uses private temp
     * paths and a bounded wait so a pre-fix runaway daemon cannot hang the
     * suite or touch host default paths. */
    {
        char cli_err[512], ebuf[2048];
        pid_t cpid;
        int wst = 0;
        long elen;

        MW_CHECK(snprintf(cli_err, sizeof cli_err, "%s/auto-resume.err",
                          dir) > 0);
        (void)unlink(cli_err);
        cpid = fork();
        if (cpid == 0) {
            int fd = open(cli_err, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                          0600);

            if (fd < 0)
                _exit(127);
            if (dup2(fd, STDERR_FILENO) < 0)
                _exit(127);
            (void)close(fd);
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path,
                  "--log", log_path, "--profiles", profiles_path, "--rules",
                  rules_path, "--apps", apps_path, "--history", history_path,
                  "--config", config_path, "--auto-resume", "0",
                  "--fw-backend", "mock", (char *)NULL);
            _exit(127);
        }
        MW_CHECK(cpid > 0);
        if (cpid > 0) {
            MW_CHECK(wait_child_exit(cpid, &wst) == 1);
            MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) != 0);
            elen = read_file(cli_err, ebuf, sizeof ebuf);
            MW_CHECK(elen > 0 &&
                     strstr(ebuf, "need --kill-switch") != NULL);
        }
        (void)unlink(cli_err);
    }

    /* D5a (TestPhase.md section 7): the daemon's own fw_truth probe
     * (reply_status) must reflect the firewall backend's actual armed
     * state, and must say "unknown" -- never a confident "armed" carried
     * over from the kill-switch state machine's logical belief -- when the
     * probe itself cannot be read. The state machine and the probe are
     * deliberately driven out of step here (armed-ok vs. probe failure) to
     * prove the UI-facing field reports reality, not intent. */
    {
        char d5_sock[256], d5_log[256], d5_cfg[256], d5_fail[256];
        const char *old_fail = getenv("MW_FW_MOCK_FAIL_FILE");
        char old_fail_val[256] = "";
        int had_fail = old_fail != NULL;
        pid_t d5pid;
        int wst = 0, ffd;
        mw_json_obj reply;
        const char *truth;
        const char *ks;

        if (old_fail)
            (void)snprintf(old_fail_val, sizeof old_fail_val, "%s", old_fail);
        MW_CHECK(snprintf(d5_sock, sizeof d5_sock, "%s/d5a.sock", dir) > 0);
        MW_CHECK(snprintf(d5_log, sizeof d5_log, "%s/d5a.log", dir) > 0);
        MW_CHECK(snprintf(d5_cfg, sizeof d5_cfg, "%s/d5a.conf", dir) > 0);
        MW_CHECK(snprintf(d5_fail, sizeof d5_fail, "%s/d5a.fail", dir) > 0);
        (void)unlink(profiles_path);
        (void)unlink(rules_path);
        (void)unlink(apps_path);
        (void)unlink(history_path);
        (void)unlink(d5_sock);
        (void)unlink(d5_log);
        (void)unlink(d5_cfg);
        (void)unlink(d5_fail);
        /* setenv here, BEFORE the fork, so the daemon child inherits the
         * fail-file path at exec() time (an env change in this process
         * afterwards never reaches an already-running child); the file
         * itself (created/removed below) is what actually toggles the
         * fault, since mock_fail_requested() re-checks it on every call. */
        MW_CHECK(setenv("MW_FW_MOCK_FAIL_FILE", d5_fail, 1) == 0);

        d5pid = fork();
        if (d5pid == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", d5_sock,
                  "--log", d5_log, "--profiles", profiles_path, "--rules",
                  rules_path, "--apps", apps_path, "--history", history_path,
                  "--config", d5_cfg, "--kill-switch", "--expect-ip",
                  "198.51.100.42", "--auto-resume", "0", "--fw-backend",
                  "mock", (char *)NULL);
            _exit(127);
        }
        MW_CHECK(d5pid > 0);
        if (d5pid > 0) {
            MW_CHECK(wait_listen(d5_sock));
            /* No endpoint is configured, so panic/resume (not a real IP
             * check) is what reaches ARMED_OK here, same as Batch H above. */
            MW_CHECK(send_json(d5_sock, "{\"id\":38,\"cmd\":\"panic\"}",
                               38, &reply) == 1);
            MW_CHECK(send_json(d5_sock, "{\"id\":31,\"cmd\":\"resume\"}",
                               31, &reply) == 1);
            MW_CHECK(wait_ks_state(d5_sock, "armed-ok"));

            MW_CHECK(status(d5_sock, &reply) == 1);
            ks = ks_state(&reply);
            MW_CHECK_STR(ks, "armed-ok");
            truth = mw_json_str(&reply, "fw_truth");
            MW_CHECK_STR(truth, "armed");

            /* Force the probe itself to fail without touching apply/clear
             * (mock_armed's own fault injection, added for this task): the
             * state machine still believes armed-ok, but the truth field
             * must flip to "unknown" rather than parroting that belief.
             * The env var naming this file was already set before the
             * daemon was forked/exec'd; creating the file now is what the
             * already-running daemon actually observes on its next call. */
            ffd = open(d5_fail, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            MW_CHECK(ffd >= 0);
            if (ffd >= 0)
                MW_CHECK(close(ffd) == 0);
            MW_CHECK(status(d5_sock, &reply) == 1);
            ks = ks_state(&reply);
            MW_CHECK_STR(ks, "armed-ok");
            truth = mw_json_str(&reply, "fw_truth");
            MW_CHECK_STR(truth, "unknown");

            /* Recovery: once the probe works again, truth follows it. */
            (void)unlink(d5_fail);
            MW_CHECK(status(d5_sock, &reply) == 1);
            truth = mw_json_str(&reply, "fw_truth");
            MW_CHECK_STR(truth, "armed");

            (void)kill(d5pid, SIGTERM);
            MW_CHECK(waitpid(d5pid, &wst, 0) == d5pid);
            MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
        }
        (void)unlink(d5_sock);
        (void)unlink(d5_log);
        (void)unlink(d5_cfg);
        (void)unlink(d5_fail);
        if (had_fail)
            (void)setenv("MW_FW_MOCK_FAIL_FILE", old_fail_val, 1);
        else
            (void)unsetenv("MW_FW_MOCK_FAIL_FILE");
    }

    /* D5c: the daemon's own tz_truth field (reply_status) must reflect an
     * independent live read of the timezone backend, not just the belief
     * recorded in d->tz.applied -- mirroring the D5a fw_truth precedent,
     * now for timezone. Uses --tz-backend mock (tz_mock.c) so nothing here
     * ever touches the real system clock, /etc/localtime or timedatectl;
     * the mock's "live" file is rewritten directly, out from under the
     * already-running daemon, to simulate something outside the app
     * changing the zone. */
    {
        char d5c_sock[256], d5c_log[256], d5c_cfg[256];
        char d5c_file[256], d5c_fail[256];
        const char *old_file = getenv("MW_TZ_MOCK_FILE");
        const char *old_fail2 = getenv("MW_TZ_MOCK_FAIL_FILE");
        char old_file_val[256] = "", old_fail2_val[256] = "";
        int had_file = old_file != NULL, had_fail2 = old_fail2 != NULL;
        pid_t d5cpid;
        int wst2 = 0, ffd2;
        FILE *mfp;
        mw_json_obj reply;
        const char *truth;

        if (old_file)
            (void)snprintf(old_file_val, sizeof old_file_val, "%s", old_file);
        if (old_fail2)
            (void)snprintf(old_fail2_val, sizeof old_fail2_val, "%s",
                           old_fail2);
        MW_CHECK(snprintf(d5c_sock, sizeof d5c_sock, "%s/d5c.sock", dir) > 0);
        MW_CHECK(snprintf(d5c_log, sizeof d5c_log, "%s/d5c.log", dir) > 0);
        MW_CHECK(snprintf(d5c_cfg, sizeof d5c_cfg, "%s/d5c.conf", dir) > 0);
        MW_CHECK(snprintf(d5c_file, sizeof d5c_file, "%s/d5c.tz", dir) > 0);
        MW_CHECK(snprintf(d5c_fail, sizeof d5c_fail, "%s/d5c.fail", dir) > 0);
        (void)unlink(profiles_path);
        (void)unlink(rules_path);
        (void)unlink(apps_path);
        (void)unlink(history_path);
        (void)unlink(d5c_sock);
        (void)unlink(d5c_log);
        (void)unlink(d5c_cfg);
        (void)unlink(d5c_file);
        (void)unlink(d5c_fail);
        /* Seed the mock's "live" file with the zone that will be applied,
         * and set both env vars before fork(), same reasoning as D5a: an
         * env change after exec() never reaches the already-running
         * child. */
        mfp = fopen(d5c_file, "w");
        MW_CHECK(mfp != NULL);
        if (mfp) {
            MW_CHECK(fputs("UTC", mfp) >= 0);
            MW_CHECK(fclose(mfp) == 0);
        }
        /* Both env vars before fork(), same reasoning as D5a: a setenv in
         * this process after exec() never reaches the already-running
         * child. MW_TZ_MOCK_FAIL_FILE names the fail-file path now but the
         * file itself is not created yet, so the mock's get() stays healthy
         * until the file is actually created below -- its existence, not
         * the env var, is what toggles the fault. */
        MW_CHECK(setenv("MW_TZ_MOCK_FILE", d5c_file, 1) == 0);
        MW_CHECK(setenv("MW_TZ_MOCK_FAIL_FILE", d5c_fail, 1) == 0);

        d5cpid = fork();
        if (d5cpid == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", d5c_sock,
                  "--log", d5c_log, "--profiles", profiles_path, "--rules",
                  rules_path, "--apps", apps_path, "--history", history_path,
                  "--config", d5c_cfg, "--tz-backend", "mock",
                  (char *)NULL);
            _exit(127);
        }
        MW_CHECK(d5cpid > 0);
        if (d5cpid > 0) {
            MW_CHECK(wait_listen(d5c_sock));

            /* Nothing applied yet: tz_truth must be absent from status. */
            MW_CHECK(status(d5c_sock, &reply) == 1);
            truth = mw_json_str(&reply, "tz_truth");
            MW_CHECK(truth == NULL);

            /* Apply the same zone the mock already reports as live: an
             * honest "match". */
            MW_CHECK(send_json(d5c_sock,
                               "{\"id\":23,\"cmd\":\"tz-set\","
                               "\"zone\":\"UTC\"}",
                               23, &reply) == 1);
            MW_CHECK(status(d5c_sock, &reply) == 1);
            truth = mw_json_str(&reply, "tz_truth");
            MW_CHECK_STR(truth, "match");

            /* Something outside the app rewrites the mock's "live" file
             * directly, out from under the already-running daemon: the
             * daemon's belief (applied="UTC") now disagrees with an
             * independent live read, and tz_truth must say so. */
            mfp = fopen(d5c_file, "w");
            MW_CHECK(mfp != NULL);
            if (mfp) {
                MW_CHECK(fputs("Europe/London", mfp) >= 0);
                MW_CHECK(fclose(mfp) == 0);
            }
            MW_CHECK(status(d5c_sock, &reply) == 1);
            truth = mw_json_str(&reply, "tz_truth");
            MW_CHECK_STR(truth, "mismatch");

            /* The live read itself now fails: tz_truth must say "unknown",
             * never fall back to a confident match or mismatch. */
            ffd2 = open(d5c_fail, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            MW_CHECK(ffd2 >= 0);
            if (ffd2 >= 0)
                MW_CHECK(close(ffd2) == 0);
            MW_CHECK(status(d5c_sock, &reply) == 1);
            truth = mw_json_str(&reply, "tz_truth");
            MW_CHECK_STR(truth, "unknown");

            /* Recovery (mirrors D5a): once the live read works again and
             * agrees with what was applied, truth follows it back. Two
             * things to undo, not one: the fault file (so get() succeeds
             * at all) and the "live" zone itself, which the mismatch step
             * above deliberately left at "Europe/London" -- without
             * putting it back to the applied "UTC", get() would succeed
             * but still disagree, still reporting "mismatch". Clearing the
             * fault before shutdown also matters for its own sake here --
             * tz_mock_set() checks the same fault file as tz_mock_get(),
             * so leaving it in place would make the daemon's real
             * shutdown-time timezone revert fail for real instead of
             * exercising the clean-shutdown path this test is meant to
             * cover. */
            (void)unlink(d5c_fail);
            mfp = fopen(d5c_file, "w");
            MW_CHECK(mfp != NULL);
            if (mfp) {
                MW_CHECK(fputs("UTC", mfp) >= 0);
                MW_CHECK(fclose(mfp) == 0);
            }
            MW_CHECK(status(d5c_sock, &reply) == 1);
            truth = mw_json_str(&reply, "tz_truth");
            MW_CHECK_STR(truth, "match");

            (void)kill(d5cpid, SIGTERM);
            MW_CHECK(waitpid(d5cpid, &wst2, 0) == d5cpid);
            MW_CHECK(WIFEXITED(wst2) && WEXITSTATUS(wst2) == 0);
        }
        (void)unlink(d5c_sock);
        (void)unlink(d5c_log);
        (void)unlink(d5c_cfg);
        (void)unlink(d5c_file);
        (void)unlink(d5c_fail);
        if (had_file)
            (void)setenv("MW_TZ_MOCK_FILE", old_file_val, 1);
        else
            (void)unsetenv("MW_TZ_MOCK_FILE");
        if (had_fail2)
            (void)setenv("MW_TZ_MOCK_FAIL_FILE", old_fail2_val, 1);
        else
            (void)unsetenv("MW_TZ_MOCK_FAIL_FILE");
    }

    /* D5d-2: the daemon's status IPC must expose the independent live-ruleset
     * check (ruleset_truth), not just trust its own applied flags. Uses the
     * mock firewall backend plus MW_FW_MOCK_LIVE_FILE so this never touches
     * real nftables. */
    {
        char d5d_sock[256], d5d_log[256], d5d_cfg[256], d5d_live[256];
        char text[4096];
        const char *old_live = getenv("MW_FW_MOCK_LIVE_FILE");
        char old_live_val[256] = "";
        int had_live = old_live != NULL;
        pid_t d5dpid;
        int wst3 = 0;
        FILE *lfp;
        mw_nft_config cfg;
        mw_json_obj reply;
        const char *truth;

        if (old_live)
            (void)snprintf(old_live_val, sizeof old_live_val, "%s", old_live);
        MW_CHECK(snprintf(d5d_sock, sizeof d5d_sock, "%s/d5d.sock", dir) > 0);
        MW_CHECK(snprintf(d5d_log, sizeof d5d_log, "%s/d5d.log", dir) > 0);
        MW_CHECK(snprintf(d5d_cfg, sizeof d5d_cfg, "%s/d5d.conf", dir) > 0);
        MW_CHECK(snprintf(d5d_live, sizeof d5d_live, "%s/d5d.live", dir) > 0);
        (void)unlink(profiles_path);
        (void)unlink(rules_path);
        (void)unlink(apps_path);
        (void)unlink(history_path);
        (void)unlink(d5d_sock);
        (void)unlink(d5d_log);
        (void)unlink(d5d_cfg);
        (void)unlink(d5d_live);
        /* Seed the fake live table with the same blocked ruleset the daemon
         * installs at INIT (empty config). */
        memset(&cfg, 0, sizeof cfg);
        MW_CHECK(mw_nft_ruleset(&cfg, text, sizeof text) == MW_OK);
        lfp = fopen(d5d_live, "w");
        MW_CHECK(lfp != NULL);
        if (lfp) {
            MW_CHECK(fputs(text, lfp) >= 0);
            MW_CHECK(fclose(lfp) == 0);
        }
        MW_CHECK(setenv("MW_FW_MOCK_LIVE_FILE", d5d_live, 1) == 0);
        d5dpid = fork();
        if (d5dpid == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", d5d_sock,
                  "--log", d5d_log, "--profiles", profiles_path, "--rules",
                  rules_path, "--apps", apps_path, "--history", history_path,
                  "--config", d5d_cfg, "--kill-switch", "--expect-ip",
                  "198.51.100.42", "--auto-resume", "0", "--fw-backend",
                  "mock", (char *)NULL);
            _exit(127);
        }
        MW_CHECK(d5dpid > 0);
        if (d5dpid > 0) {
            MW_CHECK(wait_listen(d5d_sock));
            MW_CHECK(status(d5d_sock, &reply) == 1);
            truth = mw_json_str(&reply, "ruleset_truth");
            MW_CHECK_STR(truth, "match");

            /* Something outside the app changes the live table: one extra
             * exempt interface compared to cfg -> mismatch. */
            memset(&cfg, 0, sizeof cfg);
            MW_CHECK(mw_nft_ifname_valid("eth9"));
            memcpy(cfg.exempt[0], "eth9", 5);
            cfg.exempt_count = 1;
            MW_CHECK(mw_nft_ruleset(&cfg, text, sizeof text) == MW_OK);
            lfp = fopen(d5d_live, "w");
            MW_CHECK(lfp != NULL);
            if (lfp) {
                MW_CHECK(fputs(text, lfp) >= 0);
                MW_CHECK(fclose(lfp) == 0);
            }
            MW_CHECK(status(d5d_sock, &reply) == 1);
            truth = mw_json_str(&reply, "ruleset_truth");
            MW_CHECK_STR(truth, "mismatch");

            /* Unrecognized live text -> unknown, never a guessed match. */
            lfp = fopen(d5d_live, "w");
            MW_CHECK(lfp != NULL);
            if (lfp) {
                MW_CHECK(fputs("not an nft table\n", lfp) >= 0);
                MW_CHECK(fclose(lfp) == 0);
            }
            MW_CHECK(status(d5d_sock, &reply) == 1);
            truth = mw_json_str(&reply, "ruleset_truth");
            MW_CHECK_STR(truth, "unknown");

            (void)kill(d5dpid, SIGTERM);
            MW_CHECK(waitpid(d5dpid, &wst3, 0) == d5dpid);
            MW_CHECK(WIFEXITED(wst3) && WEXITSTATUS(wst3) == 0);
        }
        (void)unlink(d5d_sock);
        (void)unlink(d5d_log);
        (void)unlink(d5d_cfg);
        (void)unlink(d5d_live);
        if (had_live)
            (void)setenv("MW_FW_MOCK_LIVE_FILE", old_live_val, 1);
        else
            (void)unsetenv("MW_FW_MOCK_LIVE_FILE");
    }

    /* D5e-2: status IPC exposes app_rules_truth, cgroup_dirs_truth, and
     * dns_rules_truth. Uses mock firewall, a temp cgroup root, and a
     * loopback port-0 DNS listener; no host firewall/cgroupfs state touched. */
    {
        char d5e_sock[256], d5e_log[256], d5e_cfg[256], d5e_rules[256];
        char d5e_cg[300], d5e_sub[340], d5e_app[380], d5e_run[380];
        char d5e_live[300], live_text[4096];
        const char *old_live = getenv("MW_FW_MOCK_LIVE_FILE");
        char old_live_val[256] = "";
        int had_live = old_live != NULL;
        pid_t d5epid;
        int wst4 = 0;
        FILE *lfp;
        mw_nft_config live_cfg;
        mw_json_obj reply;
        const char *truth;

        if (old_live)
            (void)snprintf(old_live_val, sizeof old_live_val, "%s", old_live);
        MW_CHECK(snprintf(d5e_sock, sizeof d5e_sock, "%s/d5e.sock", dir) > 0);
        MW_CHECK(snprintf(d5e_log, sizeof d5e_log, "%s/d5e.log", dir) > 0);
        MW_CHECK(snprintf(d5e_cfg, sizeof d5e_cfg, "%s/d5e.conf", dir) > 0);
        MW_CHECK(snprintf(d5e_rules, sizeof d5e_rules, "%s/d5e-rules.conf",
                          dir) > 0);
        MW_CHECK(snprintf(d5e_cg, sizeof d5e_cg, "%s/d5e-cg", dir) > 0);
        MW_CHECK(snprintf(d5e_sub, sizeof d5e_sub, "%s/user.slice",
                          d5e_cg) > 0);
        MW_CHECK(snprintf(d5e_app, sizeof d5e_app, "%s/app.scope",
                          d5e_sub) > 0);
        MW_CHECK(snprintf(d5e_run, sizeof d5e_run, "%s/%s-run", d5e_cg,
                          MW_PRODUCT_SLUG) > 0);
        MW_CHECK(snprintf(d5e_live, sizeof d5e_live, "%s/d5e.live", dir) > 0);
        (void)unlink(d5e_sock);
        (void)unlink(d5e_log);
        (void)unlink(d5e_cfg);
        (void)unlink(d5e_rules);
        (void)unlink(d5e_live);
        MW_CHECK(mkdir(d5e_cg, 0755) == 0);
        MW_CHECK(mkdir(d5e_sub, 0755) == 0);
        MW_CHECK(mkdir(d5e_app, 0755) == 0);
        /* Seed the live override with the empty-config blocked ruleset the
         * daemon installs at INIT, then make app rules diverge later. */
        memset(&live_cfg, 0, sizeof live_cfg);
        MW_CHECK(mw_nft_ruleset(&live_cfg, live_text, sizeof live_text) ==
                 MW_OK);
        lfp = fopen(d5e_live, "w");
        MW_CHECK(lfp != NULL);
        if (lfp) {
            MW_CHECK(fputs(live_text, lfp) >= 0);
            MW_CHECK(fclose(lfp) == 0);
        }
        MW_CHECK(setenv("MW_FW_MOCK_LIVE_FILE", d5e_live, 1) == 0);

        d5epid = fork();
        if (d5epid == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", d5e_sock,
                  "--log", d5e_log, "--profiles", profiles_path, "--rules",
                  d5e_rules, "--apps", apps_path, "--history", history_path,
                  "--config", d5e_cfg, "--fw-backend", "mock", "--kill-switch",
                  "--expect-ip", "198.51.100.42", "--auto-resume", "0",
                  "--cgroup-root", d5e_cg, "--dns-listen", "127.0.0.1:0",
                  "--dns-upstream", "127.0.0.1:9", (char *)NULL);
            _exit(127);
        }
        MW_CHECK(d5epid > 0);
        if (d5epid > 0) {
            MW_CHECK(wait_listen(d5e_sock));
            MW_CHECK(status(d5e_sock, &reply) == 1);
            MW_CHECK(mw_json_str(&reply, "app_rules_truth") == NULL);
            MW_CHECK(mw_json_str(&reply, "cgroup_dirs_truth") == NULL);
            truth = mw_json_str(&reply, "dns_rules_truth");
            MW_CHECK_STR(truth, "match");

            MW_CHECK(send_json(d5e_sock,
                               "{\"id\":48,\"cmd\":\"set-rules\",\"rules\":"
                               "\"cgroup|user.slice/app.scope|block|\\n\"}",
                               48, &reply) == 1);
            MW_CHECK(status(d5e_sock, &reply) == 1);
            truth = mw_json_str(&reply, "app_rules_truth");
            MW_CHECK_STR(truth, "match");
            truth = mw_json_str(&reply, "cgroup_dirs_truth");
            MW_CHECK_STR(truth, "match");
            truth = mw_json_str(&reply, "dns_rules_truth");
            MW_CHECK_STR(truth, "match");

            /* Leak a compiled cgroup statement into the live table: the
             * app-rules truth field must flip to mismatch through status. */
            MW_CHECK(mw_nft_ruleset_armed(
                         &live_cfg,
                         "        socket cgroupv2 level 2"
                         " \"user.slice/app.scope\" drop\n",
                         live_text, sizeof live_text) == MW_OK);
            lfp = fopen(d5e_live, "w");
            MW_CHECK(lfp != NULL);
            if (lfp) {
                MW_CHECK(fputs(live_text, lfp) >= 0);
                MW_CHECK(fclose(lfp) == 0);
            }
            MW_CHECK(status(d5e_sock, &reply) == 1);
            truth = mw_json_str(&reply, "app_rules_truth");
            MW_CHECK_STR(truth, "mismatch");

            MW_CHECK(rmdir(d5e_app) == 0);
            MW_CHECK(status(d5e_sock, &reply) == 1);
            truth = mw_json_str(&reply, "cgroup_dirs_truth");
            MW_CHECK_STR(truth, "mismatch");

            (void)kill(d5epid, SIGTERM);
            MW_CHECK(waitpid(d5epid, &wst4, 0) == d5epid);
            MW_CHECK(WIFEXITED(wst4) && WEXITSTATUS(wst4) == 0);
        }
        (void)unlink(d5e_sock);
        (void)unlink(d5e_log);
        (void)unlink(d5e_cfg);
        (void)unlink(d5e_rules);
        (void)unlink(d5e_live);
        if (had_live)
            (void)setenv("MW_FW_MOCK_LIVE_FILE", old_live_val, 1);
        else
            (void)unsetenv("MW_FW_MOCK_LIVE_FILE");
        (void)rmdir(d5e_run);
        (void)rmdir(d5e_sub);
        (void)rmdir(d5e_cg);
    }

cleanup_outer:
    (void)unlink(socket_path);
    (void)unlink(log_path);
    (void)unlink(profiles_path);
    (void)unlink(rules_path);
    (void)unlink(apps_path);
    (void)unlink(history_path);
    unlink_history_key(history_path);
    (void)unlink(config_path);
    MW_CHECK(rmdir(dir) == 0);
    return mw_test_failures ? 1 : 0;
}
