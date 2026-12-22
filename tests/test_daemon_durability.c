/* C10 daemon durability: corrupt/truncated/newer persisted files still let
 * the kill switch start; read-only data directories and ENOSPC reject saves
 * without losing old files or stopping protection; wall-clock jumps and an
 * external timezone change mid-run do not break monotonic pause expiry or
 * the kill switch. */

#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MW_DAEMON_PATH
#error "MW_DAEMON_PATH must name the daemon executable"
#endif
#ifndef MW_TEST_TMP_DIR
#error "MW_TEST_TMP_DIR must name a writable test directory"
#endif
#ifndef MW_DURABILITY_PRELOAD_SO
#error "MW_DURABILITY_PRELOAD_SO must name the test preload library"
#endif

static void wait_ms(long ms)
{
    struct timespec delay;

    delay.tv_sec = ms / 1000;
    delay.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&delay, &delay) != 0 && errno == EINTR)
        ;
}

static long read_file(const char *path, char *buf, size_t cap)
{
    FILE *fp = fopen(path, "r");
    size_t len;

    if (!fp)
        return -1;
    len = fread(buf, 1, cap - 1, fp);
    (void)fclose(fp);
    buf[len] = '\0';
    return (long)len;
}

static int write_file(const char *path, const char *text, mode_t mode)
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

static int path_at(char *out, size_t cap, const char *dir, const char *name)
{
    int n = snprintf(out, cap, "%s/%s", dir, name);

    return n > 0 && (size_t)n < cap;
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

typedef struct paths {
    char root[256], data[320];
    char socket[400], log[400], profiles[400], rules[400], apps[400];
    char history[400], config[400], state[400], tz[400], offset[400];
} paths;

static int init_paths(paths *p, const char *root, int read_only_subdir)
{
    if (read_only_subdir) {
        if (!path_at(p->data, sizeof p->data, root, "data-ro"))
            return 0;
    } else if (snprintf(p->data, sizeof p->data, "%s", root) >=
               (int)sizeof p->data) {
        return 0;
    }
    if (!path_at(p->socket, sizeof p->socket, root, "daemon.sock") ||
        !path_at(p->log, sizeof p->log, root, "events.log") ||
        !path_at(p->state, sizeof p->state, root, "fw.state") ||
        !path_at(p->tz, sizeof p->tz, root, "tz") ||
        !path_at(p->offset, sizeof p->offset, root, "time.offset") ||
        !path_at(p->profiles, sizeof p->profiles, p->data, "profiles.conf") ||
        !path_at(p->rules, sizeof p->rules, p->data, "rules.conf") ||
        !path_at(p->apps, sizeof p->apps, p->data, "apps.conf") ||
        !path_at(p->history, sizeof p->history, p->data, "history.bin") ||
        !path_at(p->config, sizeof p->config, p->data, "settings.conf"))
        return 0;
    return 1;
}

static void clean_data(const paths *p)
{
    (void)unlink(p->socket);
    (void)unlink(p->log);
    (void)unlink(p->state);
    (void)unlink(p->tz);
    (void)unlink(p->offset);
    (void)unlink(p->profiles);
    (void)unlink(p->rules);
    (void)unlink(p->apps);
    (void)unlink(p->history);
    (void)unlink(p->config);
}

static pid_t start_daemon(const paths *p, int use_preload,
                          const char *time_file)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    (void)unsetenv("INVOCATION_ID");
    if (use_preload) {
        if (env_append("LD_PRELOAD", MW_DURABILITY_PRELOAD_SO) != 0 ||
            env_append("ASAN_OPTIONS", "verify_asan_link_order=0") != 0)
            _exit(127);
    }
    if (time_file)
        (void)setenv("MW_TEST_TIME_OFFSET_FILE", time_file, 1);
    else
        (void)unsetenv("MW_TEST_TIME_OFFSET_FILE");
    execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", p->socket, "--log",
          p->log, "--profiles", p->profiles, "--rules", p->rules, "--apps",
          p->apps, "--history", p->history, "--config", p->config,
          "--fw-backend", "mock", "--tz-backend", "mock", "--kill-switch",
          "--expect-ip", "198.51.100.7", "--auto-resume", "30", (char *)NULL);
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

static int status_ok(const char *socket_path, mw_json_obj *reply)
{
    return send_json(socket_path, "{\"id\":1,\"cmd\":\"status\"}", 1,
                     reply) == 1 &&
           mw_json_str(reply, "killswitch") != NULL;
}

static int log_event_matches_offset(const char *path, const char *needle,
                                    long offset)
{
    char buf[16384];
    char *hit;
    char *line;
    int y, mo, d, h, mi, sec;
    struct tm tm;
    time_t stamp, now;
    long len = read_file(path, buf, sizeof buf);

    if (len <= 0)
        return 0;
    hit = strstr(buf, needle);
    if (!hit)
        return 0;
    line = hit;
    while (line > buf && line[-1] != '\n')
        line--;
    if (sscanf(line, "%d-%d-%dT%d:%d:%dZ", &y, &mo, &d, &h, &mi, &sec) != 6)
        return 0;
    memset(&tm, 0, sizeof tm);
    tm.tm_year = y - 1900;
    tm.tm_mon = mo - 1;
    tm.tm_mday = d;
    tm.tm_hour = h;
    tm.tm_min = mi;
    tm.tm_sec = sec;
    stamp = timegm(&tm);
    now = time(NULL);
    if (stamp == (time_t)-1 || now == (time_t)-1)
        return 0;
    return (long)(stamp - now) > offset - 120 &&
           (long)(stamp - now) < offset + 120;
}

static int ks_is(const char *socket_path, const char *want)
{
    mw_json_obj reply;
    const char *state;

    if (send_json(socket_path, "{\"id\":1,\"cmd\":\"status\"}", 1,
                  &reply) != 1)
        return 0;
    state = mw_json_str(&reply, "killswitch");
    return state && strcmp(state, want) == 0;
}

static int log_has(const char *path, const char *needle)
{
    char buf[16384];
    long len = read_file(path, buf, sizeof buf);

    return len > 0 && strstr(buf, needle) != NULL;
}

int main(int argc, char **argv)
{
    char root[] = MW_TEST_TMP_DIR "/daemon-durability-XXXXXX";
    char buf[16384];
    char ro[300];
    char old_cfg[2048], old_prof[2048], old_rules[2048], old_apps[2048];
    paths p;
    mw_json_obj reply;
    long len;
    pid_t pid;

    mw_test_sandbox_enter(argc, argv);
    if (!mkdtemp(root))
        return 1;
    memset(&p, 0, sizeof p);
    if (!init_paths(&p, root, 0))
        return 1;
    MW_CHECK(setenv("MW_FW_MOCK_STATE_FILE", p.state, 1) == 0);
    MW_CHECK(setenv("MW_TZ_MOCK_FILE", p.tz, 1) == 0);

    /* 1. Corrupt, truncated and newer-format files must never prevent the
     * kill switch from coming up. */
    clean_data(&p);
    MW_CHECK(write_file(p.config, "broken\n", 0600) != 0);
    MW_CHECK(write_file(p.profiles, "home||DE|follow-ip", 0600) != 0);
    MW_CHECK(write_file(p.rules, "site|example.com|block||future\n", 0600) !=
             0);
    MW_CHECK(write_file(p.apps, "broken\n", 0600) != 0);
    MW_CHECK(write_file(p.history, "MWHIST02 this-is-not-a-valid-store\n",
                        0600) != 0);
    MW_CHECK(write_file(p.tz, "Asia/Tehran", 0600) != 0);
    pid = start_daemon(&p, 0, NULL);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "generated kill-switch ruleset") != NULL);
        MW_CHECK(status_ok(p.socket, &reply));
        MW_CHECK(send_json(p.socket,
                           "{\"id\":14,\"cmd\":\"unlock-history\","
                           "\"passphrase_hex\":"
                           "\"746573742070617373706872617365\"}",
                           14, &reply) == -1);
        MW_CHECK(status_ok(p.socket, &reply));
        len = read_file(p.log, buf, sizeof buf);
        MW_CHECK(len > 0);
        MW_CHECK(len > 0 && strstr(buf, "cannot load profiles from") != NULL);
        MW_CHECK(strstr(buf, "cannot load rules from") != NULL);
        MW_CHECK(strstr(buf, "cannot load apps from") != NULL);
        MW_CHECK(stop_daemon(pid));
    }

    /* 1b. BUG-152: if the expected IP exists only in the corrupt settings file
     * (or the file was truncated to empty) and no --expect-ip was given, the
     * daemon still comes up fail-closed in INIT with the blocking rules
     * installed and an empty expected IP. */
    {
        static const char *const bad_configs[] = { "broken\n", "" };
        size_t bi;

        for (bi = 0; bi < sizeof bad_configs / sizeof bad_configs[0]; bi++) {
            pid_t bad_pid;

            MW_CHECK(write_file(p.config, bad_configs[bi], 0600) != 0);
            (void)unlink(p.log);
            (void)unlink(p.state);
            (void)unlink(p.socket);
            bad_pid = fork();
            MW_CHECK(bad_pid >= 0);
            if (bad_pid == 0) {
                (void)unsetenv("INVOCATION_ID");
                execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", p.socket,
                      "--log", p.log, "--profiles", p.profiles, "--rules",
                      p.rules, "--apps", p.apps, "--history", p.history,
                      "--config", p.config, "--fw-backend", "mock",
                      "--tz-backend", "mock", "--kill-switch", (char *)NULL);
                _exit(127);
            }
            if (bad_pid > 0) {
                MW_CHECK(wait_listen(p.socket));
                MW_CHECK(wait_nonempty(p.state));
                len = read_file(p.state, buf, sizeof buf);
                MW_CHECK(len > 0 &&
                         strstr(buf, "generated kill-switch ruleset") !=
                             NULL);
                MW_CHECK(status_ok(p.socket, &reply));
                MW_CHECK_STR(mw_json_str(&reply, "killswitch"), "init");
                MW_CHECK(send_json(p.socket,
                                   "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                                   6, &reply) == 1);
                MW_CHECK_STR(mw_json_str(&reply, "expected"), "");
                MW_CHECK(log_has(
                    p.log, "starting blocked without an expected IP"));
                MW_CHECK(send_json(
                    p.socket,
                    "{\"id\":40,\"cmd\":\"set-settings\",\"interval\":7,"
                    "\"endpoint_count\":0}", 40, &reply) == 1);
                MW_CHECK(stop_daemon(bad_pid));
            }
            /* Saving settings in the no-expected state writes an empty
             * ks_expected; restarting must still come up fail-closed rather
             * than exit because the config file now loads empty. */
            (void)unlink(p.log);
            (void)unlink(p.state);
            (void)unlink(p.socket);
            bad_pid = fork();
            MW_CHECK(bad_pid >= 0);
            if (bad_pid == 0) {
                (void)unsetenv("INVOCATION_ID");
                execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", p.socket,
                      "--log", p.log, "--profiles", p.profiles, "--rules",
                      p.rules, "--apps", p.apps, "--history", p.history,
                      "--config", p.config, "--fw-backend", "mock",
                      "--tz-backend", "mock", "--kill-switch", (char *)NULL);
                _exit(127);
            }
            if (bad_pid > 0) {
                MW_CHECK(wait_listen(p.socket));
                MW_CHECK(wait_nonempty(p.state));
                MW_CHECK(status_ok(p.socket, &reply));
                MW_CHECK_STR(mw_json_str(&reply, "killswitch"), "init");
                MW_CHECK(send_json(
                    p.socket, "{\"id\":31,\"cmd\":\"resume\"}", 31,
                    &reply) == -1);
                MW_CHECK(stop_daemon(bad_pid));
            }
        }
    }

    /* 2. Read-only data directory: IPC saves fail, old files stay intact, the
     * kill switch stays running. */
    {
        paths ro_p;

        memset(&ro_p, 0, sizeof ro_p);
        MW_CHECK(snprintf(ro, sizeof ro, "%s/data-ro", root) > 0);
        MW_CHECK(mkdir(ro, 0700) == 0);
        MW_CHECK(init_paths(&ro_p, root, 1) != 0);
        clean_data(&ro_p);
        MW_CHECK(write_file(ro_p.config, "interval = 5\n", 0600) != 0);
        MW_CHECK(write_file(ro_p.profiles,
                            "home||DE|follow-ip||\n", 0600) != 0);
        MW_CHECK(write_file(ro_p.rules, "site|old.example|block|\n",
                            0600) != 0);
        MW_CHECK(write_file(ro_p.apps,
                            "browser|/bin/true||home|0\n", 0600) != 0);
        MW_CHECK(write_file(ro_p.tz, "Asia/Tehran", 0600) != 0);
        MW_CHECK(read_file(ro_p.config, old_cfg, sizeof old_cfg) > 0);
        MW_CHECK(read_file(ro_p.profiles, old_prof, sizeof old_prof) > 0);
        MW_CHECK(read_file(ro_p.rules, old_rules, sizeof old_rules) > 0);
        MW_CHECK(read_file(ro_p.apps, old_apps, sizeof old_apps) > 0);
        MW_CHECK(chmod(ro, 0500) == 0);
        pid = start_daemon(&ro_p, 0, NULL);
        MW_CHECK(pid > 0);
        if (pid > 0) {
            MW_CHECK(wait_listen(ro_p.socket));
            MW_CHECK(wait_nonempty(ro_p.state));
            MW_CHECK(status_ok(ro_p.socket, &reply));
            MW_CHECK(send_json(ro_p.socket,
                               "{\"id\":40,\"cmd\":\"set-settings\","
                               "\"interval\":77,\"endpoint_count\":0}",
                               40, &reply) == -1);
            MW_CHECK(send_json(ro_p.socket,
                               "{\"id\":28,\"cmd\":\"set-profiles\","
                               "\"profiles\":\"home||DE|follow-ip||\\n"
                               "work||US|follow-ip||\\n\"}",
                               28, &reply) == -1);
            MW_CHECK(send_json(ro_p.socket,
                               "{\"id\":48,\"cmd\":\"set-rules\","
                               "\"rules\":\"site|new.example|block|\\n\"}",
                               48, &reply) == -1);
            MW_CHECK(send_json(ro_p.socket,
                               "{\"id\":30,\"cmd\":\"set-apps\","
                               "\"apps\":\"x|/bin/true||home|1\\n\"}",
                               30, &reply) == -1);
            MW_CHECK(status_ok(ro_p.socket, &reply));
            MW_CHECK(log_has(ro_p.log, "cannot save settings"));
            MW_CHECK(log_has(ro_p.log, "cannot save profiles"));
            MW_CHECK(log_has(ro_p.log, "cannot save rules"));
            MW_CHECK(log_has(ro_p.log, "cannot save apps"));
            MW_CHECK(chmod(ro, 0700) == 0);
            len = read_file(ro_p.config, buf, sizeof buf);
            MW_CHECK(len > 0 && strcmp(buf, old_cfg) == 0);
            len = read_file(ro_p.profiles, buf, sizeof buf);
            MW_CHECK(len > 0 && strcmp(buf, old_prof) == 0);
            len = read_file(ro_p.rules, buf, sizeof buf);
            MW_CHECK(len > 0 && strcmp(buf, old_rules) == 0);
            len = read_file(ro_p.apps, buf, sizeof buf);
            MW_CHECK(len > 0 && strcmp(buf, old_apps) == 0);
            MW_CHECK(stop_daemon(pid));
        }
        MW_CHECK(chmod(ro, 0700) == 0);
        clean_data(&ro_p);
        MW_CHECK(rmdir(ro) == 0);
    }

    /* 3. Full disk (ENOSPC on atomic temp writes): saves fail cleanly, old
     * files stay intact, history is not created, kill switch stays up. */
    clean_data(&p);
    MW_CHECK(write_file(p.config, "interval = 5\n", 0600) != 0);
    MW_CHECK(write_file(p.profiles, "home||DE|follow-ip||\n", 0600) != 0);
    MW_CHECK(write_file(p.rules, "site|old.example|block|\n", 0600) != 0);
    MW_CHECK(write_file(p.apps, "browser|/bin/true||home|0\n", 0600) != 0);
    MW_CHECK(write_file(p.tz, "Asia/Tehran", 0600) != 0);
    MW_CHECK(read_file(p.config, old_cfg, sizeof old_cfg) > 0);
    MW_CHECK(read_file(p.profiles, old_prof, sizeof old_prof) > 0);
    MW_CHECK(read_file(p.rules, old_rules, sizeof old_rules) > 0);
    MW_CHECK(read_file(p.apps, old_apps, sizeof old_apps) > 0);
    MW_CHECK(setenv("MW_TEST_ENOSPC_TMP", "1", 1) == 0);
    pid = start_daemon(&p, 1, NULL);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        MW_CHECK(status_ok(p.socket, &reply));
        MW_CHECK(send_json(p.socket,
                           "{\"id\":40,\"cmd\":\"set-settings\","
                           "\"interval\":77,\"endpoint_count\":0}",
                           40, &reply) == -1);
        MW_CHECK(send_json(p.socket,
                           "{\"id\":28,\"cmd\":\"set-profiles\","
                           "\"profiles\":\"home||DE|follow-ip||\\n"
                           "work||US|follow-ip||\\n\"}",
                           28, &reply) == -1);
        MW_CHECK(send_json(p.socket,
                           "{\"id\":48,\"cmd\":\"set-rules\","
                           "\"rules\":\"site|new.example|block|\\n\"}",
                           48, &reply) == -1);
        MW_CHECK(send_json(p.socket,
                           "{\"id\":30,\"cmd\":\"set-apps\","
                           "\"apps\":\"x|/bin/true||home|1\\n\"}",
                           30, &reply) == -1);
        MW_CHECK(send_json(p.socket,
                           "{\"id\":15,\"cmd\":\"create-history\","
                           "\"passphrase_hex\":"
                           "\"746573742070617373706872617365\"}",
                           15, &reply) == -1);
        MW_CHECK(access(p.history, F_OK) != 0);
        MW_CHECK(log_has(p.log, "cannot save settings"));
        MW_CHECK(log_has(p.log, "cannot save profiles"));
        MW_CHECK(log_has(p.log, "cannot save rules"));
        MW_CHECK(log_has(p.log, "cannot save apps"));
        MW_CHECK(log_has(p.log, "history: create failed"));
        MW_CHECK(status_ok(p.socket, &reply));
        len = read_file(p.config, buf, sizeof buf);
        MW_CHECK(len > 0 && strcmp(buf, old_cfg) == 0);
        len = read_file(p.profiles, buf, sizeof buf);
        MW_CHECK(len > 0 && strcmp(buf, old_prof) == 0);
        len = read_file(p.rules, buf, sizeof buf);
        MW_CHECK(len > 0 && strcmp(buf, old_rules) == 0);
        len = read_file(p.apps, buf, sizeof buf);
        MW_CHECK(len > 0 && strcmp(buf, old_apps) == 0);
        MW_CHECK(stop_daemon(pid));
    }
    (void)unsetenv("MW_TEST_ENOSPC_TMP");

    /* 4. Wall-clock jumps and an external timezone change mid-run: pause uses
     * CLOCK_MONOTONIC; the kill switch and timezone truth survive. */
    clean_data(&p);
    MW_CHECK(write_file(p.config, "interval = 5\n", 0600) != 0);
    MW_CHECK(write_file(p.profiles, "", 0600) != 0);
    MW_CHECK(write_file(p.rules, "", 0600) != 0);
    MW_CHECK(write_file(p.apps, "", 0600) != 0);
    MW_CHECK(write_file(p.tz, "Asia/Tehran", 0600) != 0);
    MW_CHECK(write_file(p.offset, "0", 0600) != 0);
    pid = start_daemon(&p, 1, p.offset);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        int i, expired = 0;

        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        MW_CHECK(send_json(p.socket, "{\"id\":38,\"cmd\":\"panic\"}",
                           38, &reply) == 1);
        MW_CHECK(send_json(p.socket, "{\"id\":31,\"cmd\":\"resume\"}",
                           31, &reply) == 1);
        MW_CHECK(ks_is(p.socket, "armed-ok"));
        MW_CHECK(send_json(p.socket,
                           "{\"id\":2,\"cmd\":\"pause\",\"seconds\":2}",
                           2, &reply) == 1);
        MW_CHECK(ks_is(p.socket, "paused-by-user"));
        MW_CHECK(write_file(p.offset, "3600", 0600) != 0);
        wait_ms(150);
        MW_CHECK(ks_is(p.socket, "paused-by-user"));
        MW_CHECK(write_file(p.offset, "-7200", 0600) != 0);
        wait_ms(100);
        MW_CHECK(ks_is(p.socket, "paused-by-user"));
        for (i = 0; i < 80; i++) {
            mw_json_obj st;

            if (send_json(p.socket, "{\"id\":1,\"cmd\":\"status\"}", 1,
                          &st) == 1) {
                const char *ks = mw_json_str(&st, "killswitch");

                if (ks && strcmp(ks, "paused-by-user") != 0) {
                    expired = 1;
                    break;
                }
            }
            wait_ms(50);
        }
        MW_CHECK(expired);
        MW_CHECK(log_event_matches_offset(p.log, "pause expired", -7200));
        MW_CHECK(send_json(p.socket,
                           "{\"id\":23,\"cmd\":\"tz-set\","
                           "\"zone\":\"Europe/Paris\"}", 23, &reply) == 1);
        len = read_file(p.tz, buf, sizeof buf);
        MW_CHECK(len > 0 && strcmp(buf, "Europe/Paris") == 0);
        MW_CHECK(send_json(p.socket, "{\"id\":1,\"cmd\":\"status\"}", 1,
                           &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "tz_truth"), "match");
        MW_CHECK(write_file(p.tz, "America/New_York", 0600) != 0);
        MW_CHECK(send_json(p.socket, "{\"id\":1,\"cmd\":\"status\"}", 1,
                           &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "tz_truth"), "mismatch");
        MW_CHECK(mw_json_str(&reply, "killswitch") != NULL);
        MW_CHECK(send_json(p.socket, "{\"id\":24,\"cmd\":\"tz-restore\"}",
                           24, &reply) == 1);
        len = read_file(p.tz, buf, sizeof buf);
        MW_CHECK(len > 0 && strcmp(buf, "Asia/Tehran") == 0);
        MW_CHECK(status_ok(p.socket, &reply));
        MW_CHECK(stop_daemon(pid));
    }

    clean_data(&p);
    (void)rmdir(root);
    return mw_test_failures ? 1 : 0;
}
