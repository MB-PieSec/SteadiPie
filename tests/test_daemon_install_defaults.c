/* D7 install wiring defaults: a fresh service start with no config runs
 * disarmed (TD4), still sends systemd READY=1 and WATCHDOG=1, and a persisted
 * arm_at_startup=1 arms fail-closed at startup. */
#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MW_DAEMON_PATH
#error "MW_DAEMON_PATH must name the daemon executable"
#endif
#ifndef MW_TEST_TMP_DIR
#error "MW_TEST_TMP_DIR must name a writable test directory"
#endif

static void wait_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static int write_file(const char *path, const char *text, mode_t mode)
{
    FILE *fp = fopen(path, "w");
    int ok;

    if (!fp)
        return 0;
    ok = fputs(text, fp) >= 0;
    if (fclose(fp) != 0)
        ok = 0;
    return ok && chmod(path, mode) == 0;
}

static long read_file(const char *path, char *buf, size_t cap)
{
    FILE *fp = fopen(path, "r");
    size_t n;

    if (!fp)
        return -1;
    n = fread(buf, 1, cap - 1, fp);
    (void)fclose(fp);
    buf[n] = '\0';
    return (long)n;
}

static int wait_listen(const char *socket_path)
{
    int i;

    for (i = 0; i < 300; i++) {
        mw_ipc_conn *probe = NULL;

        if (mw_ipc_client_connect(socket_path, &probe) == MW_OK) {
            mw_ipc_conn_close(probe);
            return 1;
        }
        wait_ms(10);
    }
    return 0;
}

static int wait_nonempty(const char *path)
{
    char buf[256];
    int i;

    for (i = 0; i < 100; i++) {
        if (read_file(path, buf, sizeof buf) > 0)
            return 1;
        wait_ms(20);
    }
    return 0;
}

static int send_json(const char *socket_path, const char *request,
                     uint64_t expected_id, mw_json_obj *reply)
{
    mw_ipc_conn *conn = NULL;
    const void *body = NULL;
    size_t len = 0;
    uint64_t id, ok;
    mw_err rc;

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
    return ok == 1 ? 1 : -1;
}

typedef struct paths {
    char socket[400], log[400], profiles[400], rules[400], apps[400];
    char history[400], config[400], state[400], tz[400], cgroup[400];
    char notify[400];
} paths;

static pid_t start_daemon(const paths *p)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", p->socket,
          "--log", p->log, "--profiles", p->profiles, "--rules", p->rules,
          "--apps", p->apps, "--history", p->history, "--config", p->config,
          "--fw-backend", "mock", "--tz-backend", "mock", "--cgroup-root",
          p->cgroup, (char *)NULL);
    _exit(127);
}

static int stop_daemon(pid_t pid)
{
    int status = 0;
    pid_t r;

    if (pid <= 0)
        return 0;
    (void)kill(pid, SIGTERM);
    do {
        r = waitpid(pid, &status, 0);
    } while (r < 0 && errno == EINTR);
    return r == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void clean(const paths *p)
{
    (void)unlink(p->socket);
    (void)unlink(p->log);
    (void)unlink(p->profiles);
    (void)unlink(p->rules);
    (void)unlink(p->apps);
    (void)unlink(p->history);
    (void)unlink(p->config);
    (void)unlink(p->state);
    (void)unlink(p->tz);
}

static int open_notify(const char *path)
{
    struct sockaddr_un sa;
    int fd;

    (void)unlink(path);
    fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof sa.sun_path) {
        (void)close(fd);
        return -1;
    }
    memcpy(sa.sun_path, path, strlen(path) + 1);
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static int recv_notify_both(int fd)
{
    int got_ready = 0, got_watchdog = 0;
    int tries;

    for (tries = 0; tries < 100 && !(got_ready && got_watchdog); tries++) {
        struct pollfd pfd;
        int pr;

        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, 50);
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr > 0) {
            char buf[64];
            ssize_t n = recv(fd, buf, sizeof buf - 1, 0);

            if (n > 0) {
                buf[n] = '\0';
                if (strcmp(buf, "READY=1") == 0)
                    got_ready = 1;
                else if (strcmp(buf, "WATCHDOG=1") == 0)
                    got_watchdog = 1;
            }
        }
    }
    return got_ready && got_watchdog;
}

int main(int argc, char **argv)
{
    char dir[] = MW_TEST_TMP_DIR "/daemon-install-XXXXXX";
    char buf[16384];
    paths p;
    mw_json_obj reply;
    long len;
    int notify_fd;
    pid_t pid;
    uint64_t value = 0;
    const char *s;

    mw_test_sandbox_enter(argc, argv);
    if (!mkdtemp(dir))
        return 1;
    (void)snprintf(p.socket, sizeof p.socket, "%s/daemon.sock", dir);
    (void)snprintf(p.log, sizeof p.log, "%s/events.log", dir);
    (void)snprintf(p.profiles, sizeof p.profiles, "%s/profiles.conf", dir);
    (void)snprintf(p.rules, sizeof p.rules, "%s/rules.conf", dir);
    (void)snprintf(p.apps, sizeof p.apps, "%s/apps.conf", dir);
    (void)snprintf(p.history, sizeof p.history, "%s/history.bin", dir);
    (void)snprintf(p.config, sizeof p.config, "%s/settings.conf", dir);
    (void)snprintf(p.state, sizeof p.state, "%s/fw.state", dir);
    (void)snprintf(p.tz, sizeof p.tz, "%s/tz", dir);
    (void)snprintf(p.cgroup, sizeof p.cgroup, "%s/cgroup", dir);
    (void)snprintf(p.notify, sizeof p.notify, "%s/notify.sock", dir);
    MW_CHECK(mkdir(p.cgroup, 0755) == 0);
    MW_CHECK(write_file(p.tz, "UTC", 0600) != 0);
    MW_CHECK(setenv("MW_FW_MOCK_STATE_FILE", p.state, 1) == 0);
    MW_CHECK(setenv("MW_TZ_MOCK_FILE", p.tz, 1) == 0);
    MW_CHECK(setenv("NOTIFY_SOCKET", p.notify, 1) == 0);
    MW_CHECK(setenv("WATCHDOG_USEC", "300000", 1) == 0);
    notify_fd = open_notify(p.notify);
    MW_CHECK(notify_fd >= 0);

    /* 1. Fresh service start with no config: disarmed, no rules, READY and
     * WATCHDOG both sent. */
    clean(&p);
    pid = start_daemon(&p);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(recv_notify_both(notify_fd));
        MW_CHECK(send_json(p.socket, "{\"id\":1,\"cmd\":\"status\"}", 1,
                           &reply) == 1);
        s = mw_json_str(&reply, "killswitch");
        MW_CHECK(s == NULL || s[0] == '\0');
        MW_CHECK(send_json(p.socket,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "arm_at_startup", &value) &&
                 value == 0);
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len <= 0);
        MW_CHECK(stop_daemon(pid));
    }

    /* 2. Persisted arm_at_startup=1 arms fail-closed at startup using the
     * stored expected IP, without any CLI kill-switch flag. */
    clean(&p);
    MW_CHECK(write_file(p.config,
                        "ks_arm_at_startup = 1\n"
                        "ks_expected = 198.51.100.7\n",
                        0600) != 0);
    pid = start_daemon(&p);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        MW_CHECK(recv_notify_both(notify_fd));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "generated kill-switch ruleset") != NULL);
        MW_CHECK(send_json(p.socket, "{\"id\":1,\"cmd\":\"status\"}", 1,
                           &reply) == 1);
        MW_CHECK(strcmp(mw_json_str(&reply, "killswitch"), "init") == 0);
        MW_CHECK(send_json(p.socket,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "arm_at_startup", &value) &&
                 value == 1);
        MW_CHECK(strcmp(mw_json_str(&reply, "expected"),
                        "198.51.100.7") == 0);
        MW_CHECK(stop_daemon(pid));
    }

    /* 3. arm_at_startup=1 with no stored expected IP fails closed in INIT. */
    clean(&p);
    MW_CHECK(write_file(p.config, "ks_arm_at_startup = 1\n", 0600) != 0);
    pid = start_daemon(&p);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "generated kill-switch ruleset") != NULL);
        MW_CHECK(send_json(p.socket, "{\"id\":1,\"cmd\":\"status\"}", 1,
                           &reply) == 1);
        MW_CHECK(strcmp(mw_json_str(&reply, "killswitch"), "init") == 0);
        MW_CHECK(stop_daemon(pid));
    }

    /* 4. Corrupt existing config still fails closed even without --kill-switch. */
    clean(&p);
    MW_CHECK(write_file(p.config, "broken\n", 0600) != 0);
    pid = start_daemon(&p);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "generated kill-switch ruleset") != NULL);
        MW_CHECK(send_json(p.socket, "{\"id\":1,\"cmd\":\"status\"}", 1,
                           &reply) == 1);
        MW_CHECK(strcmp(mw_json_str(&reply, "killswitch"), "init") == 0);
        /* Saving an unrelated setting must preserve the fail-closed intent
         * on disk so the next clean start does not silently disarm. */
        MW_CHECK(send_json(p.socket,
                           "{\"id\":47,\"cmd\":\"set-appearance\","
                           "\"theme\":0,\"accent\":0,"
                           "\"reduce_motion\":0}", 47, &reply) == 1);
        len = read_file(p.config, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "ks_arm_at_startup = 1") != NULL);
        MW_CHECK(stop_daemon(pid));
        (void)unlink(p.state);
        (void)unlink(p.socket);
        pid = start_daemon(&p);
        MW_CHECK(pid > 0);
        if (pid > 0) {
            MW_CHECK(wait_listen(p.socket));
            MW_CHECK(wait_nonempty(p.state));
            len = read_file(p.state, buf, sizeof buf);
            MW_CHECK(len > 0 &&
                     strstr(buf, "generated kill-switch ruleset") != NULL);
            MW_CHECK(stop_daemon(pid));
        }
        clean(&p);
    }

    /* 5. Existing zero-byte config is treated as unreadable: no-gate startup
     * stays fail-closed in INIT instead of silently disarming (BUG-152). */
    clean(&p);
    MW_CHECK(write_file(p.config, "", 0600) != 0);
    pid = start_daemon(&p);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "generated kill-switch ruleset") != NULL);
        MW_CHECK(send_json(p.socket, "{\"id\":1,\"cmd\":\"status\"}", 1,
                           &reply) == 1);
        MW_CHECK(strcmp(mw_json_str(&reply, "killswitch"), "init") == 0);
        MW_CHECK(stop_daemon(pid));
    }

    /* 6. Crash-restart with arm_at_startup=0: a surviving product table is
     * adopted/rearmed before READY, never reported as disarmed while rules
     * still filter traffic. */
    clean(&p);
    MW_CHECK(write_file(p.config,
                        "ks_arm_at_startup = 0\n"
                        "ks_expected = 198.51.100.7\n",
                        0600) != 0);
    MW_CHECK(write_file(p.state,
                        "table inet steadipie { chain output { policy drop; } }\n",
                        0600) != 0);
    pid = start_daemon(&p);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(send_json(p.socket, "{\"id\":1,\"cmd\":\"status\"}", 1,
                           &reply) == 1);
        MW_CHECK(strcmp(mw_json_str(&reply, "killswitch"), "init") == 0);
        MW_CHECK(send_json(p.socket,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "arm_at_startup", &value) &&
                 value == 0);
        MW_CHECK(strcmp(mw_json_str(&reply, "expected"),
                        "198.51.100.7") == 0);
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "generated kill-switch ruleset") != NULL);
        len = read_file(p.log, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "adopting surviving firewall rules") != NULL);
        MW_CHECK(stop_daemon(pid));
    }

    /* 7. Missing offline geo database is degraded, never fatal before the
     * fail-closed kill switch is initialized (DEB-04). */
    clean(&p);
    MW_CHECK(write_file(p.config,
                        "ks_arm_at_startup = 1\n"
                        "ks_expected = 198.51.100.7\n"
                        "geo_mode = 2\n"
                        "geo_db = /nonexistent/steadipie-test.mmdb\n",
                        0600) != 0);
    pid = start_daemon(&p);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "generated kill-switch ruleset") != NULL);
        MW_CHECK(send_json(p.socket, "{\"id\":1,\"cmd\":\"status\"}", 1,
                           &reply) == 1);
        MW_CHECK(strcmp(mw_json_str(&reply, "killswitch"), "init") == 0);
        MW_CHECK(stop_daemon(pid));
    }

    /* 8. Invalid DNS options still fail startup, but only after the kill
     * switch has installed fail-closed rules; startup cleanup leaves them. */
    clean(&p);
    MW_CHECK(write_file(p.config,
                        "ks_arm_at_startup = 1\n"
                        "ks_expected = 198.51.100.7\n",
                        0600) != 0);
    pid = fork();
    MW_CHECK(pid >= 0);
    if (pid == 0) {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", p.socket,
              "--log", p.log, "--profiles", p.profiles, "--rules",
              p.rules, "--apps", p.apps, "--history", p.history,
              "--config", p.config, "--fw-backend", "mock", "--tz-backend",
              "mock", "--cgroup-root", p.cgroup, "--dns-takeover",
              (char *)NULL);
        _exit(127);
    }
    if (pid > 0) {
        int st = 0;
        pid_t r;

        do {
            r = waitpid(pid, &st, 0);
        } while (r < 0 && errno == EINTR);
        MW_CHECK(r == pid && WIFEXITED(st) && WEXITSTATUS(st) != 0);
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "generated kill-switch ruleset") != NULL);
    }

    /* 9. Rule/profile apply failures are reported and roll back both live
     * state and the files (DEB-19). */
    {
        char fail[400];
        const char *old_fail = getenv("MW_FW_MOCK_FAIL_FILE");
        char old_val[400] = "";
        int had_fail = old_fail != NULL;
        int ffd;

        if (old_fail)
            (void)snprintf(old_val, sizeof old_val, "%s", old_fail);
        (void)snprintf(fail, sizeof fail, "%s/fw-fail", dir);
        (void)unlink(fail);
        MW_CHECK(setenv("MW_FW_MOCK_FAIL_FILE", fail, 1) == 0);
        clean(&p);
        MW_CHECK(write_file(p.config,
                            "ks_arm_at_startup = 1\n"
                            "ks_expected = 198.51.100.7\n",
                            0600) != 0);
        pid = start_daemon(&p);
        MW_CHECK(pid > 0);
        if (pid > 0) {
            int i, armed = 0;

            MW_CHECK(wait_listen(p.socket));
            MW_CHECK(wait_nonempty(p.state));
            MW_CHECK(send_json(p.socket,
                               "{\"id\":38,\"cmd\":\"panic\"}",
                               38, &reply) == 1);
            MW_CHECK(send_json(p.socket,
                               "{\"id\":31,\"cmd\":\"resume\"}",
                               31, &reply) == 1);
            for (i = 0; i < 50; i++) {
                if (send_json(p.socket,
                              "{\"id\":1,\"cmd\":\"status\"}",
                              1, &reply) == 1 &&
                    mw_json_str(&reply, "killswitch") &&
                    strcmp(mw_json_str(&reply, "killswitch"),
                           "armed-ok") == 0) {
                    armed = 1;
                    break;
                }
                wait_ms(20);
            }
            MW_CHECK(armed);
            ffd = open(fail, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            MW_CHECK(ffd >= 0);
            if (ffd >= 0)
                MW_CHECK(close(ffd) == 0);
            {
                const char *err;

                MW_CHECK(send_json(
                             p.socket,
                             "{\"id\":48,\"cmd\":\"set-rules\","
                             "\"rules\":\"cgroup|steadipie-run/fail.scope|"
                             "block|\\n\"}",
                             48, &reply) == -1);
                err = mw_json_str(&reply, "error");
                MW_CHECK(err && strcmp(err, "cannot apply rules") == 0);
                MW_CHECK(access(p.rules, F_OK) != 0);
                MW_CHECK(send_json(
                             p.socket,
                             "{\"id\":28,\"cmd\":\"set-profiles\","
                             "\"profiles\":\"home||DE|follow-ip||\\n\"}",
                             28, &reply) == -1);
                err = mw_json_str(&reply, "error");
                MW_CHECK(err && strcmp(err, "cannot apply profiles") == 0);
                MW_CHECK(access(p.profiles, F_OK) != 0);
            }
            (void)unlink(fail);
            MW_CHECK(stop_daemon(pid));
        }
        if (had_fail)
            (void)setenv("MW_FW_MOCK_FAIL_FILE", old_val, 1);
        else
            (void)unsetenv("MW_FW_MOCK_FAIL_FILE");
        clean(&p);
    }

    (void)close(notify_fd);
    (void)unlink(p.notify);
    clean(&p);
    (void)rmdir(p.cgroup);
    (void)rmdir(dir);
    return mw_test_failures ? 1 : 0;
}
