/* D8 shutdown/crash semantics against the mock firewall and mock timezone:
 * a clean stop disarms and restores timezone; block_on_stop keeps the rules
 * and persists; a systemd restart job keeps the rules (no gap); kill -9
 * leaves rules in place and the next start re-applies them; boot with
 * --kill-switch installs blocking rules before any check, without it nothing
 * is installed. */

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

static int wait_listen(const char *socket_path)
{
    int i;

    for (i = 0; i < 200; i++) {
        mw_ipc_conn *probe = NULL;

        if (mw_ipc_client_connect(socket_path, &probe) == MW_OK) {
            mw_ipc_conn_close(probe);
            return 1;
        }
        wait_ms(10);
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
    char socket[256], log[256], profiles[256], rules[256], apps[256];
    char history[256], config[256], state[256], tz[256], fakebin[256];
    char fake_systemctl[256];
} paths;

static pid_t start_daemon(const paths *p, int kill_switch, int block_flag)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    if (kill_switch && block_flag) {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", p->socket,
              "--log", p->log, "--profiles", p->profiles, "--rules", p->rules,
              "--apps", p->apps, "--history", p->history, "--config",
              p->config, "--fw-backend", "mock", "--tz-backend", "mock",
              "--kill-switch", "--expect-ip", "198.51.100.7",
              "--block-on-stop", (char *)NULL);
    } else if (kill_switch) {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", p->socket,
              "--log", p->log, "--profiles", p->profiles, "--rules", p->rules,
              "--apps", p->apps, "--history", p->history, "--config",
              p->config, "--fw-backend", "mock", "--tz-backend", "mock",
              "--kill-switch", "--expect-ip", "198.51.100.7", (char *)NULL);
    } else {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", p->socket,
              "--log", p->log, "--profiles", p->profiles, "--rules", p->rules,
              "--apps", p->apps, "--history", p->history, "--config",
              p->config, "--fw-backend", "mock", "--tz-backend", "mock",
              (char *)NULL);
    }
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

static int set_fake_systemctl(const paths *p, const char *type)
{
    char script[256];
    int n = snprintf(script, sizeof script,
                     "#!/bin/sh\nprintf '1 " MW_PRODUCT_SLUG
                     ".service %s running\\n'\n", type);

    return n > 0 && (size_t)n < sizeof script &&
           write_file(p->fake_systemctl, script, 0700) != 0;
}

static void clean_files(const paths *p)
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

int main(int argc, char **argv)
{
    char dir[] = MW_TEST_TMP_DIR "/daemon-shutdown-XXXXXX";
    char buf[16384];
    char old_path[4096], new_path[8192];
    const char *old_path_env = getenv("PATH");
    const char *old_inv = getenv("INVOCATION_ID");
    char old_inv_val[128] = "";
    int had_inv = old_inv != NULL;
    paths p;
    mw_json_obj reply;
    uint64_t value = 0;
    long len;
    pid_t pid;

    memset(&p, 0, sizeof p);
    if (old_path_env)
        (void)snprintf(old_path, sizeof old_path, "%s", old_path_env);
    if (old_inv)
        (void)snprintf(old_inv_val, sizeof old_inv_val, "%s", old_inv);
    mw_test_sandbox_enter(argc, argv);
    if (!mkdtemp(dir))
        return 1;
    if (!path_at(p.socket, sizeof p.socket, dir, "daemon.sock") ||
        !path_at(p.log, sizeof p.log, dir, "events.log") ||
        !path_at(p.profiles, sizeof p.profiles, dir, "profiles.conf") ||
        !path_at(p.rules, sizeof p.rules, dir, "rules.conf") ||
        !path_at(p.apps, sizeof p.apps, dir, "apps.conf") ||
        !path_at(p.history, sizeof p.history, dir, "history.bin") ||
        !path_at(p.config, sizeof p.config, dir, "settings.conf") ||
        !path_at(p.state, sizeof p.state, dir, "state") ||
        !path_at(p.tz, sizeof p.tz, dir, "tz") ||
        !path_at(p.fakebin, sizeof p.fakebin, dir, "bin") ||
        !path_at(p.fake_systemctl, sizeof p.fake_systemctl, p.fakebin,
                 "systemctl"))
        return 1;
    MW_CHECK(mkdir(p.fakebin, 0700) == 0);
    MW_CHECK(setenv("MW_FW_MOCK_STATE_FILE", p.state, 1) == 0);
    MW_CHECK(setenv("MW_TZ_MOCK_FILE", p.tz, 1) == 0);
    MW_CHECK(set_fake_systemctl(&p, "restart"));
    if (old_path_env) {
        (void)snprintf(new_path, sizeof new_path, "%s:%s", p.fakebin,
                       old_path);
        MW_CHECK(setenv("PATH", new_path, 1) == 0);
    }

    /* 1. Boot: --kill-switch installs blocking rules before any check; without
     * it no firewall table is touched. Clean stop disarms and restores TZ. */
    clean_files(&p);
    MW_CHECK(write_file(p.tz, "Asia/Tehran", 0600) != 0);
    (void)unsetenv("INVOCATION_ID");
    pid = start_daemon(&p, 0, 0);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len <= 0);
        MW_CHECK(stop_daemon(pid));
    }
    clean_files(&p);
    MW_CHECK(write_file(p.tz, "Asia/Tehran", 0600) != 0);
    pid = start_daemon(&p, 1, 0);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "generated kill-switch ruleset") != NULL);
        MW_CHECK(send_json(p.socket,
                           "{\"id\":23,\"cmd\":\"tz-set\","
                           "\"zone\":\"Europe/Paris\"}", 23, &reply) == 1);
        len = read_file(p.tz, buf, sizeof buf);
        MW_CHECK(len > 0 && strcmp(buf, "Europe/Paris") == 0);
        MW_CHECK(stop_daemon(pid));
        len = read_file(p.tz, buf, sizeof buf);
        MW_CHECK(len > 0 && strcmp(buf, "Asia/Tehran") == 0);
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len == 0);
        len = read_file(p.log, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "disarmed on clean stop") != NULL);
    }

    /* 2. A systemd restart job keeps the rules during the stop half (no gap);
     * timezone still reverts then the next start reapplies settings. */
    clean_files(&p);
    MW_CHECK(write_file(p.tz, "Asia/Tehran", 0600) != 0);
    MW_CHECK(setenv("INVOCATION_ID", "d8-test-invocation", 1) == 0);
    pid = start_daemon(&p, 1, 0);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        MW_CHECK(send_json(p.socket,
                           "{\"id\":23,\"cmd\":\"tz-set\","
                           "\"zone\":\"Europe/Paris\"}", 23, &reply) == 1);
        len = read_file(p.tz, buf, sizeof buf);
        MW_CHECK(len > 0 && strcmp(buf, "Europe/Paris") == 0);
        MW_CHECK(stop_daemon(pid));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "generated kill-switch ruleset") != NULL);
        len = read_file(p.tz, buf, sizeof buf);
        MW_CHECK(len > 0 && strcmp(buf, "Asia/Tehran") == 0);
        len = read_file(p.log, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "rules stay in place for systemd restart") != NULL);
        MW_CHECK(strstr(buf, "disarmed on clean stop") == NULL);
    }

    /* 2b. A systemd stop job disarms like an ordinary clean stop. */
    clean_files(&p);
    MW_CHECK(write_file(p.tz, "Asia/Tehran", 0600) != 0);
    MW_CHECK(set_fake_systemctl(&p, "stop"));
    pid = start_daemon(&p, 1, 0);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        MW_CHECK(stop_daemon(pid));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len == 0);
        len = read_file(p.log, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "disarmed on clean stop") != NULL);
    }

    /* 2c. An unclear systemd job query keeps the rules fail-closed. */
    clean_files(&p);
    MW_CHECK(write_file(p.tz, "Asia/Tehran", 0600) != 0);
    MW_CHECK(write_file(p.fake_systemctl, "#!/bin/sh\nexit 1\n", 0700) != 0);
    pid = start_daemon(&p, 1, 0);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        MW_CHECK(stop_daemon(pid));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0);
        len = read_file(p.log, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "cannot determine the systemd job type") != NULL);
    }
    MW_CHECK(set_fake_systemctl(&p, "restart"));
    (void)unsetenv("INVOCATION_ID");

    /* 2d. IPC service-stop (Dashboard switch) is a clean stop: ok reply,
     * exit 0, firewall disarmed and timezone restored. */
    clean_files(&p);
    MW_CHECK(write_file(p.tz, "Asia/Tehran", 0600) != 0);
    pid = start_daemon(&p, 1, 0);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        int exited = 0, wst = 0, i;

        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        MW_CHECK(send_json(p.socket,
                           "{\"id\":50,\"cmd\":\"service-stop\"}",
                           50, &reply) == 1);
        for (i = 0; i < 300; i++) {
            pid_t r = waitpid(pid, &wst, WNOHANG);

            if (r == pid) {
                exited = 1;
                break;
            }
            if (r < 0 && errno != EINTR)
                break;
            wait_ms(10);
        }
        MW_CHECK(exited);
        if (!exited) {
            (void)kill(pid, SIGTERM);
            (void)waitpid(pid, &wst, 0);
        }
        MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len == 0);
        len = read_file(p.tz, buf, sizeof buf);
        MW_CHECK(len > 0 && strcmp(buf, "Asia/Tehran") == 0);
        len = read_file(p.log, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "background service stop requested over ipc") !=
                     NULL &&
                 strstr(buf, "disarmed on clean stop") != NULL);
    }

    /* 2e. Under systemd an IPC service-stop with a successful empty job list
     * (no queued job for the unit) is still an ordinary clean stop. */
    clean_files(&p);
    MW_CHECK(write_file(p.tz, "Asia/Tehran", 0600) != 0);
    MW_CHECK(write_file(p.fake_systemctl, "#!/bin/sh\nexit 0\n", 0700) != 0);
    MW_CHECK(setenv("INVOCATION_ID", "d8-test-invocation", 1) == 0);
    pid = start_daemon(&p, 1, 0);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        int exited = 0, wst = 0, i;

        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        MW_CHECK(send_json(p.socket,
                           "{\"id\":50,\"cmd\":\"service-stop\"}",
                           50, &reply) == 1);
        for (i = 0; i < 300; i++) {
            pid_t r = waitpid(pid, &wst, WNOHANG);

            if (r == pid) {
                exited = 1;
                break;
            }
            if (r < 0 && errno != EINTR)
                break;
            wait_ms(10);
        }
        MW_CHECK(exited);
        if (!exited) {
            (void)kill(pid, SIGTERM);
            (void)waitpid(pid, &wst, 0);
        }
        MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len == 0);
        len = read_file(p.tz, buf, sizeof buf);
        MW_CHECK(len > 0 && strcmp(buf, "Asia/Tehran") == 0);
        len = read_file(p.log, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "disarmed on clean stop") != NULL);
    }
    MW_CHECK(set_fake_systemctl(&p, "restart"));
    (void)unsetenv("INVOCATION_ID");

    /* 3. --block-on-stop keeps the rules on a clean stop. */
    clean_files(&p);
    MW_CHECK(write_file(p.tz, "Asia/Tehran", 0600) != 0);
    pid = start_daemon(&p, 1, 1);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        MW_CHECK(stop_daemon(pid));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "generated kill-switch ruleset") != NULL);
        len = read_file(p.log, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "block on stop is on") != NULL);
    }

    /* 4. block_on_stop is persisted over IPC and reloaded from config without
     * the CLI flag. */
    clean_files(&p);
    MW_CHECK(write_file(p.tz, "Asia/Tehran", 0600) != 0);
    pid = start_daemon(&p, 1, 0);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(send_json(p.socket,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "block_on_stop", &value) && value == 0);
        MW_CHECK(send_json(p.socket,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"198.51.100.7\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"block_on_stop\":2,\"pin_count\":0,"
                           "\"auto_resume\":0}", 41, &reply) == -1);
        MW_CHECK(send_json(p.socket,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"198.51.100.7\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"block_on_stop\":\"1\",\"pin_count\":0,"
                           "\"auto_resume\":0}", 41, &reply) == -1);
        MW_CHECK(send_json(p.socket,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "block_on_stop", &value) && value == 0);
        MW_CHECK(send_json(p.socket,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"198.51.100.7\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"block_on_stop\":1,\"pin_count\":0,"
                           "\"auto_resume\":0}", 41, &reply) == 1);
        MW_CHECK(send_json(p.socket,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "block_on_stop", &value) && value == 1);
        len = read_file(p.config, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "ks_block_on_stop = 1") != NULL);
        MW_CHECK(stop_daemon(pid));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0);
    }
    MW_CHECK(unlink(p.log) == 0);
    pid = start_daemon(&p, 1, 0);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(send_json(p.socket,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "block_on_stop", &value) && value == 1);
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0);
        MW_CHECK(stop_daemon(pid));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0);
        len = read_file(p.log, buf, sizeof buf);
        MW_CHECK(len > 0 &&
                 strstr(buf, "block on stop is on") != NULL);
    }

    /* 5. Crash (kill -9): rules stay; next start applies blocking rules again
     * before any IP check (fail closed). */
    clean_files(&p);
    MW_CHECK(write_file(p.tz, "Asia/Tehran", 0600) != 0);
    pid = start_daemon(&p, 1, 0);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        MW_CHECK(wait_nonempty(p.state));
        MW_CHECK(kill(pid, SIGKILL) == 0);
        MW_CHECK(waitpid(pid, NULL, 0) == pid);
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "generated kill-switch ruleset") != NULL);
    }
    (void)unlink(p.log);
    pid = start_daemon(&p, 1, 0);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(p.socket));
        len = read_file(p.state, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "generated kill-switch ruleset") != NULL);
        len = read_file(p.tz, buf, sizeof buf);
        MW_CHECK(len > 0 && strcmp(buf, "Asia/Tehran") == 0);
        MW_CHECK(stop_daemon(pid));
    }

    clean_files(&p);
    (void)unlink(p.fake_systemctl);
    (void)rmdir(p.fakebin);
    (void)rmdir(dir);
    if (old_path_env)
        (void)setenv("PATH", old_path, 1);
    else
        (void)unsetenv("PATH");
    if (had_inv)
        (void)setenv("INVOCATION_ID", old_inv_val, 1);
    else
        (void)unsetenv("INVOCATION_ID");
    return mw_test_failures ? 1 : 0;
}
