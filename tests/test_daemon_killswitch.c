/* Batch H rework daemon regressions: disabled-save without firewall backend,
 * unconditional clear failure/retry, transactional re-enable rollback with
 * disabled pending clear retry, positive pending shutdown warning, and live
 * expected-IP reconfigure success/failure including blocked-state UX. Uses
 * the mock backend and a loopback HTTPS endpoint; the sandbox supplies
 * private /run and a private net namespace. */

#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
#include <mw/fw.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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
#ifndef MW_OPENSSL_EXECUTABLE
#define MW_OPENSSL_EXECUTABLE ""
#endif

static void wait_ms(long ms)
{
    struct timespec delay;

    delay.tv_sec = ms / 1000;
    delay.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&delay, &delay) != 0 && errno == EINTR)
        ;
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

static int count_substr(const char *text, const char *needle)
{
    int count = 0;
    size_t n = strlen(needle);

    while ((text = strstr(text, needle)) != NULL) {
        count++;
        text += n;
    }
    return count;
}

static int tool_usable(const char *path)
{
    return path && path[0] != '\0' && access(path, X_OK) == 0;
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

static int path_at(char *out, size_t cap, const char *dir, const char *name)
{
    int n = snprintf(out, cap, "%s/%s", dir, name);

    return n > 0 && (size_t)n < cap;
}

static int free_tcp_port(void)
{
    struct sockaddr_in sa;
    socklen_t len = sizeof sa;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    unsigned port = 0;

    if (fd < 0)
        return 0;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) == 0 &&
        getsockname(fd, (struct sockaddr *)&sa, &len) == 0)
        port = ntohs(sa.sin_port);
    (void)close(fd);
    return (int)port;
}

static int tcp_port_open(int port)
{
    struct sockaddr_in sa;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int ok;

    if (fd < 0)
        return 0;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons((uint16_t)port);
    ok = connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0;
    (void)close(fd);
    return ok;
}

static int run_openssl(char *const argv[])
{
    pid_t pid = fork();
    int status = 0;

    if (pid == 0) {
        execvp(argv[0], argv);
        _exit(127);
    }
    if (pid < 0)
        return 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return 0;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static pid_t start_daemon(const char *socket_path, const char *log_path,
                          const char *profiles_path, const char *rules_path,
                          const char *apps_path, const char *history_path,
                          const char *config_path, const char *endpoint,
                          int kill_switch)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    if (!kill_switch) {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path,
              "--log", log_path, "--profiles", profiles_path, "--rules",
              rules_path, "--apps", apps_path, "--history", history_path,
              "--config", config_path, "--fw-backend", "mock", (char *)NULL);
        _exit(127);
    }
    if (endpoint) {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path,
              "--log", log_path, "--profiles", profiles_path, "--rules",
              rules_path, "--apps", apps_path, "--history", history_path,
              "--config", config_path, "--kill-switch", "--expect-ip",
              "198.51.100.7", "--auto-resume", "30", "--fw-backend", "mock",
              "--endpoint", endpoint, "--interval", "1", (char *)NULL);
    } else {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path,
              "--log", log_path, "--profiles", profiles_path, "--rules",
              rules_path, "--apps", apps_path, "--history", history_path,
              "--config", config_path, "--kill-switch", "--expect-ip",
              "198.51.100.7", "--auto-resume", "30", "--fw-backend", "mock",
              (char *)NULL);
    }
    _exit(127);
}

/* Fresh boot with auto-resume disabled: only the first expected-IP check
 * should arm without a manual Resume. */
static pid_t start_daemon_boot(const char *socket_path, const char *log_path,
                               const char *profiles_path, const char *rules_path,
                               const char *apps_path, const char *history_path,
                               const char *config_path, const char *endpoint)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path,
          "--log", log_path, "--profiles", profiles_path, "--rules",
          rules_path, "--apps", apps_path, "--history", history_path,
          "--config", config_path, "--kill-switch", "--expect-ip",
          "198.51.100.7", "--auto-resume", "0", "--fw-backend", "mock",
          "--endpoint", endpoint, "--interval", "1", (char *)NULL);
    _exit(127);
}

/* Starts the daemon with stderr redirected to err_path, for startup-failure
 * paths that must report retained firewall rules (BUG-132). */
static pid_t start_daemon_stderr(const char *socket_path, const char *log_path,
                                const char *config_path, const char *err_path)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    {
        int fd = open(err_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);

        if (fd >= 0) {
            (void)dup2(fd, STDERR_FILENO);
            (void)close(fd);
        }
    }
    execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path, "--log",
          log_path, "--config", config_path, "--kill-switch", "--expect-ip",
          "198.51.100.7", "--fw-backend", "mock", (char *)NULL);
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

static int wait_armed(const char *socket_path)
{
    int i;

    /* Tolerant polling deadline (10s) for loaded hosts, not a fixed sleep. */
    for (i = 0; i < 500; i++) {
        mw_json_obj reply;
        const char *state;

        if (send_json(socket_path, "{\"id\":1,\"cmd\":\"status\"}", 1,
                      &reply) == 1) {
            state = mw_json_str(&reply, "killswitch");
            if (state && strcmp(state, "armed-ok") == 0)
                return 1;
        }
        wait_ms(20);
    }
    return 0;
}

static int wait_killswitch_present(const char *socket_path)
{
    int i;

    for (i = 0; i < 500; i++) {
        mw_json_obj reply;

        if (send_json(socket_path, "{\"id\":1,\"cmd\":\"status\"}", 1,
                      &reply) == 1 &&
            mw_json_str(&reply, "killswitch") != NULL)
            return 1;
        wait_ms(20);
    }
    return 0;
}

static int wait_disarmed_status(const char *socket_path)
{
    int i;

    for (i = 0; i < 500; i++) {
        mw_json_obj reply;

        if (send_json(socket_path, "{\"id\":1,\"cmd\":\"status\"}", 1,
                      &reply) == 1 &&
            mw_json_str(&reply, "killswitch") == NULL)
            return 1;
        wait_ms(20);
    }
    return 0;
}

static int wait_log_contains(const char *path, const char *needle)
{
    int i;

    for (i = 0; i < 500; i++) {
        char buf[16384];
        long len = read_file(path, buf, sizeof buf);

        if (len > 0 && strstr(buf, needle) != NULL)
            return 1;
        wait_ms(20);
    }
    return 0;
}

static int wait_path_gone(const char *path)
{
    int i;

    for (i = 0; i < 500; i++) {
        if (access(path, F_OK) != 0)
            return 1;
        wait_ms(20);
    }
    return 0;
}

static int start_server(const char *dir, const char *cert_path,
                        const char *key_path, const char *server_log,
                        char *addr, size_t addr_cap, int *port_out,
                        pid_t *pid_out)
{
    int attempt;

    *pid_out = 0;
    *port_out = 0;
    for (attempt = 0; attempt < 5; attempt++) {
        int port = free_tcp_port();
        pid_t pid;
        int i;

        if (port <= 0)
            continue;
        if (snprintf(addr, addr_cap, "127.0.0.1:%d", port) < 0)
            continue;
        pid = fork();
        if (pid < 0)
            continue;
        if (pid == 0) {
            int fd;

            if (chdir(dir) != 0)
                _exit(2);
            fd = open(server_log, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (fd >= 0) {
                (void)dup2(fd, STDOUT_FILENO);
                (void)dup2(fd, STDERR_FILENO);
                (void)close(fd);
            }
            execl(MW_OPENSSL_EXECUTABLE, "openssl", "s_server", "-quiet",
                  "-accept", addr, "-cert", cert_path, "-key", key_path,
                  "-WWW", (char *)NULL);
            _exit(127);
        }
        for (i = 0; i < 150; i++) {
            int st = 0;

            if (waitpid(pid, &st, WNOHANG) == pid) {
                pid = -1;
                break;
            }
            if (tcp_port_open(port))
                break;
            wait_ms(20);
        }
        if (pid > 0 && tcp_port_open(port)) {
            *pid_out = pid;
            *port_out = port;
            return 1;
        }
        if (pid > 0) {
            (void)kill(pid, SIGTERM);
            (void)waitpid(pid, NULL, 0);
        }
        (void)unlink(server_log);
    }
    return 0;
}

static void make_fail_file(const char *path)
{
    FILE *fp = fopen(path, "w");

    MW_CHECK(fp != NULL);
    if (fp)
        MW_CHECK(fclose(fp) == 0);
}

int main(int argc, char **argv)
{
    char dir[] = MW_TEST_TMP_DIR "/daemon-killswitch-XXXXXX";
    char socket_path[256], log_path[256], profiles_path[256];
    char rules_path[256], apps_path[256], history_path[256];
    char config_path[256], fail_path[256], state_path[256], err_path[256];
    char cert_path[256], key_path[256], answer_path[256], server_log[256];
    char endpoint[300], addr[64], buf[16384];
    const char *old_fail = getenv("MW_FW_MOCK_FAIL_FILE");
    const char *old_state = getenv("MW_FW_MOCK_STATE_FILE");
    const char *old_ssl = getenv("SSL_CERT_FILE");
    char old_fail_val[256] = "", old_state_val[256] = "";
    char old_ssl_val[256] = "";
    int had_fail = old_fail != NULL;
    int had_state = old_state != NULL;
    int had_ssl = old_ssl != NULL;
    mw_json_obj reply;
    uint64_t value = 0;
    long len;
    pid_t pid;
    int status = 0;

    if (old_fail)
        (void)snprintf(old_fail_val, sizeof old_fail_val, "%s", old_fail);
    if (old_state)
        (void)snprintf(old_state_val, sizeof old_state_val, "%s", old_state);
    if (old_ssl)
        (void)snprintf(old_ssl_val, sizeof old_ssl_val, "%s", old_ssl);

    mw_test_sandbox_enter(argc, argv);

    if (!mkdtemp(dir))
        return 1;
    if (!path_at(socket_path, sizeof socket_path, dir, "daemon.sock") ||
        !path_at(log_path, sizeof log_path, dir, "events.log") ||
        !path_at(profiles_path, sizeof profiles_path, dir, "profiles.conf") ||
        !path_at(rules_path, sizeof rules_path, dir, "rules.conf") ||
        !path_at(apps_path, sizeof apps_path, dir, "apps.conf") ||
        !path_at(history_path, sizeof history_path, dir, "history.bin") ||
        !path_at(config_path, sizeof config_path, dir, "settings.conf") ||
        !path_at(fail_path, sizeof fail_path, dir, "fail") ||
        !path_at(state_path, sizeof state_path, dir, "state") ||
        !path_at(cert_path, sizeof cert_path, dir, "cert.pem") ||
        !path_at(key_path, sizeof key_path, dir, "key.pem") ||
        !path_at(answer_path, sizeof answer_path, dir, "ip") ||
        !path_at(server_log, sizeof server_log, dir, "server.log") ||
        !path_at(err_path, sizeof err_path, dir, "stderr")) {
        (void)rmdir(dir);
        return 1;
    }

    MW_CHECK(setenv("MW_FW_MOCK_FAIL_FILE", fail_path, 1) == 0);
    MW_CHECK(setenv("MW_FW_MOCK_STATE_FILE", state_path, 1) == 0);

    /* 1. Disabled settings save without --kill-switch (no firewall backend):
     * must succeed, update persisted config, and report the new settings. */
    pid = start_daemon(socket_path, log_path, profiles_path, rules_path,
                       apps_path, history_path, config_path, NULL, 0);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(socket_path));
        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":0,\"expected\":\"\","
                           "\"allow_lan\":1,\"allow_ipv6_tunnel\":1,"
                           "\"pin_count\":1,\"pin0\":\"198.51.100.1:51820\","
                           "\"exempt_count\":1,\"exempt0\":\"eth7\","
                           "\"auto_resume\":45}", 41, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
        MW_CHECK(mw_json_uint(&reply, "auto_resume", &value) && value == 45);
        MW_CHECK(mw_json_uint(&reply, "allow_lan", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "allow_ipv6_tunnel", &value) &&
                 value == 1);
        MW_CHECK(mw_json_uint(&reply, "exempt_count", &value) && value == 1);
        MW_CHECK_STR(mw_json_str(&reply, "exempt0"), "eth7");
        len = read_file(config_path, buf, sizeof buf);
        MW_CHECK(len > 0);
        if (len > 0) {
            MW_CHECK(strstr(buf, "ks_allow_lan = 1") != NULL);
            MW_CHECK(strstr(buf, "ks_pin0 = 198.51.100.1:51820") != NULL);
            MW_CHECK(strstr(buf, "ks_auto_resume = 45") != NULL);
        }
        MW_CHECK(stop_daemon(pid));
    }
    (void)unlink(socket_path);
    (void)unlink(log_path);
    (void)unlink(config_path);
    (void)unlink(state_path);
    (void)unlink(fail_path);
    (void)unlink(profiles_path);
    (void)unlink(rules_path);
    (void)unlink(apps_path);
    (void)unlink(history_path);

    /* 2. Clear failure while ARMED_OK owns the persistent baseline table:
     * disable attempts an unconditional clear, failure keeps enabled/state;
     * retry succeeds. */
    pid = start_daemon(socket_path, log_path, profiles_path, rules_path,
                       apps_path, history_path, config_path, NULL, 1);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(socket_path));
        MW_CHECK(send_json(socket_path, "{\"id\":38,\"cmd\":\"panic\"}",
                           38, &reply) == 1);
        MW_CHECK(send_json(socket_path, "{\"id\":31,\"cmd\":\"resume\"}",
                           31, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":1,\"cmd\":\"status\"}", 1, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "killswitch"), "armed-ok");

        /* Expected-IP change with no known public IP preserves state (no
         * observation) and updates config/expected. */
        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"203.0.113.9\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":0}",
                           41, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":1,\"cmd\":\"status\"}", 1, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "killswitch"), "armed-ok");
        MW_CHECK(send_json(socket_path,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "expected"), "203.0.113.9");
        len = read_file(state_path, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "armed-baseline ruleset") != NULL);
        MW_CHECK(strstr(buf, "generated kill-switch ruleset") == NULL);
        make_fail_file(fail_path);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":0,\"expected\":\"\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":0}",
                           41, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":1,\"cmd\":\"status\"}", 1, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "killswitch"), "armed-ok");
        MW_CHECK(send_json(socket_path,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
        (void)unlink(fail_path);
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
        MW_CHECK(send_json(socket_path,
                           "{\"id\":1,\"cmd\":\"status\"}", 1, &reply) == 1);
        MW_CHECK(mw_json_str(&reply, "killswitch") == NULL);
        MW_CHECK(stop_daemon(pid));
        len = read_file(log_path, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "cannot remove firewall rules") != NULL);
    }
    (void)unlink(socket_path);
    (void)unlink(log_path);
    (void)unlink(config_path);
    (void)unlink(state_path);
    (void)unlink(fail_path);

    /* 3. Failed re-enable is transactional: old expected/config survive a
     * later save, retry clears while disabled without a pending warning, and
     * recovery logs once. */
    pid = start_daemon(socket_path, log_path, profiles_path, rules_path,
                       apps_path, history_path, config_path, NULL, 1);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(socket_path));
        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":0,\"expected\":\"\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":0}",
                           41, &reply) == 1);
        len = read_file(state_path, buf, sizeof buf);
        MW_CHECK(len >= 0 && (len == 0 || buf[0] == '\0'));
        make_fail_file(fail_path);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"203.0.113.9\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":10}",
                           41, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":40,\"cmd\":\"set-settings\","
                           "\"interval\":17,\"endpoint_count\":0}",
                           40, &reply) == 1);
        len = read_file(config_path, buf, sizeof buf);
        MW_CHECK(len > 0);
        if (len > 0) {
            MW_CHECK(strstr(buf, "ks_expected = 198.51.100.7") != NULL);
            MW_CHECK(strstr(buf, "203.0.113.9") == NULL);
            MW_CHECK(strstr(buf, "interval = 17") != NULL);
        }
        {
            int tries;
            int failed_logs = -1;

            for (tries = 0; tries < 300; tries++) {
                len = read_file(log_path, buf, sizeof buf);
                if (len > 0 &&
                    strstr(buf, "pending firewall sync retry failed") != NULL)
                    break;
                wait_ms(20);
            }
            MW_CHECK(len > 0 &&
                     strstr(buf, "pending firewall sync retry failed") != NULL);
            wait_ms(1200);
            len = read_file(log_path, buf, sizeof buf);
            failed_logs = len > 0
                              ? count_substr(
                                    buf,
                                    "pending firewall sync retry failed")
                              : -1;
            MW_CHECK(failed_logs == 1);
        }
        (void)unlink(fail_path);
        {
            int tries;

            for (tries = 0; tries < 300; tries++) {
                len = read_file(log_path, buf, sizeof buf);
                if (len > 0 &&
                    strstr(buf, "pending firewall sync retry succeeded") != NULL)
                    break;
                wait_ms(20);
            }
            MW_CHECK(len > 0 &&
                     strstr(buf, "pending firewall sync retry succeeded") != NULL);
        }
        MW_CHECK(send_json(socket_path,
                           "{\"id\":1,\"cmd\":\"status\"}", 1, &reply) == 1);
        MW_CHECK(mw_json_str(&reply, "killswitch") == NULL);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                           6, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
        len = read_file(state_path, buf, sizeof buf);
        MW_CHECK(len >= 0 && (len == 0 || buf[0] == '\0'));
        MW_CHECK(strstr(buf, "policy drop") == NULL);
        MW_CHECK(stop_daemon(pid));
        len = read_file(log_path, buf, sizeof buf);
        MW_CHECK(len > 0);
        if (len > 0) {
            MW_CHECK(strstr(buf, "cannot arm kill switch") != NULL);
            MW_CHECK(strstr(buf, "resync pending") == NULL);
            MW_CHECK(count_substr(buf,
                                  "pending firewall sync retry failed") == 1);
            MW_CHECK(count_substr(
                         buf, "pending firewall sync retry succeeded") == 1);
        }
    }
    (void)unlink(socket_path);
    (void)unlink(log_path);
    (void)unlink(config_path);
    (void)unlink(state_path);
    (void)unlink(fail_path);

    /* 3b. Failed reconfigure/observe leaves resync_pending; with no IP-check
     * endpoints the daemon loop still retries automatically after recovery. */
    pid = start_daemon(socket_path, log_path, profiles_path, rules_path,
                       apps_path, history_path, config_path, NULL, 1);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        int tries;

        MW_CHECK(wait_listen(socket_path));
        MW_CHECK(send_json(socket_path, "{\"id\":38,\"cmd\":\"panic\"}",
                           38, &reply) == 1);
        MW_CHECK(send_json(socket_path, "{\"id\":31,\"cmd\":\"resume\"}",
                           31, &reply) == 1);
        make_fail_file(fail_path);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"203.0.113.9\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":7}",
                           41, &reply) == -1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":1,\"cmd\":\"status\"}", 1, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "killswitch"), "armed-ok");
        MW_CHECK_STR(mw_json_str(&reply, "expected"), "198.51.100.7");
        (void)unlink(fail_path);
        for (tries = 0; tries < 300; tries++) {
            len = read_file(log_path, buf, sizeof buf);
            if (len > 0 &&
                strstr(buf, "pending firewall sync retry succeeded") != NULL)
                break;
            wait_ms(20);
        }
        MW_CHECK(len > 0 &&
                 strstr(buf, "pending firewall sync retry succeeded") != NULL);
        len = read_file(state_path, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "armed-baseline ruleset") != NULL);
        MW_CHECK(strstr(buf, "generated kill-switch ruleset") == NULL);
        MW_CHECK(stop_daemon(pid));
        len = read_file(log_path, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "resync pending") == NULL);
        MW_CHECK(count_substr(buf, "pending firewall sync retry failed") == 1);
        MW_CHECK(count_substr(buf,
                              "pending firewall sync retry succeeded") == 1);
    }
    (void)unlink(socket_path);
    (void)unlink(log_path);
    (void)unlink(config_path);
    (void)unlink(state_path);
    (void)unlink(fail_path);

    /* 3c. Stopping while failed re-enable rollback is still pending logs the
     * positive shutdown warning. */
    pid = start_daemon(socket_path, log_path, profiles_path, rules_path,
                       apps_path, history_path, config_path, NULL, 1);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        MW_CHECK(wait_listen(socket_path));
        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":0,\"expected\":\"\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":0}",
                           41, &reply) == 1);
        make_fail_file(fail_path);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":41,\"cmd\":\"set-kill-switch\","
                           "\"enabled\":1,\"expected\":\"203.0.113.9\","
                           "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                           "\"pin_count\":0,\"auto_resume\":0}",
                           41, &reply) == -1);
        MW_CHECK(stop_daemon(pid));
        len = read_file(log_path, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "resync pending") != NULL);
    }
    (void)unlink(socket_path);
    (void)unlink(log_path);
    (void)unlink(config_path);
    (void)unlink(state_path);
    (void)unlink(fail_path);

    /* 3d. A later startup failure after the kill switch applied blocking rules
     * warns instead of closing the backend silently (BUG-132). The event-log
     * path is a directory, so mw_eventlog_open fails after mw_ksctl_init. */
    pid = start_daemon_stderr(socket_path, dir, config_path, err_path);
    MW_CHECK(pid > 0);
    if (pid > 0) {
        int failed;

        do {
            failed = waitpid(pid, &status, 0);
        } while (failed < 0 && errno == EINTR);
        MW_CHECK(failed == pid && WIFEXITED(status) &&
                 WEXITSTATUS(status) != 0);
        len = read_file(err_path, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "blocked rules left in place") != NULL);
        len = read_file(state_path, buf, sizeof buf);
        MW_CHECK(len > 0 && strstr(buf, "policy drop") != NULL);
    }
    (void)unlink(socket_path);
    (void)unlink(config_path);
    (void)unlink(state_path);
    (void)unlink(err_path);

    /* 4. Live expected-IP change success/failure with a known public IP from
     * a local HTTPS endpoint (skipped cleanly if CMake found no openssl or
     * openssl req -addext is unusable). */
    if (tool_usable(MW_OPENSSL_EXECUTABLE)) {
        char *req_argv[] = {
            (char *)MW_OPENSSL_EXECUTABLE, "req", "-x509", "-newkey",
            "rsa:2048", "-nodes", "-keyout", key_path, "-out", cert_path,
            "-days", "2", "-subj", "/CN=127.0.0.1", "-addext",
            "subjectAltName=IP:127.0.0.1", NULL
        };
        pid_t server_pid = 0;
        int port = 0;
        int ready;

        ready = run_openssl(req_argv);
        if (ready) {
            MW_CHECK(access(cert_path, F_OK) == 0);
            MW_CHECK(access(key_path, F_OK) == 0);
            MW_CHECK(chmod(cert_path, 0600) == 0);
            MW_CHECK(write_text_file(answer_path, "198.51.100.7\n", 0644));
        }
        if (!ready) {
            /* openssl exists but req -addext is unusable: skip cleanly. */
        } else if (!start_server(dir, cert_path, key_path, server_log, addr,
                                 sizeof addr, &port, &server_pid)) {
            MW_CHECK(0);
        } else {
            MW_CHECK(snprintf(endpoint, sizeof endpoint,
                              "https://127.0.0.1:%d/ip", port) > 0);
            MW_CHECK(setenv("SSL_CERT_FILE", cert_path, 1) == 0);

            pid = start_daemon(socket_path, log_path, profiles_path,
                               rules_path, apps_path, history_path,
                               config_path, endpoint, 1);
            MW_CHECK(pid > 0);
            if (pid > 0) {
                MW_CHECK(wait_listen(socket_path));
                MW_CHECK(wait_armed(socket_path));
                len = read_file(state_path, buf, sizeof buf);
                MW_CHECK(len > 0 &&
                         strstr(buf, "armed-baseline ruleset") != NULL);
                MW_CHECK(strstr(buf, "generated kill-switch ruleset") == NULL);

                /* Expected-IP change with known old IP mismatching blocks at
                 * once and applies the blocked ruleset. */
                MW_CHECK(send_json(socket_path,
                                   "{\"id\":41,\"cmd\":\"set-kill-switch\","
                                   "\"enabled\":1,"
                                   "\"expected\":\"203.0.113.9\","
                                   "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                                   "\"pin_count\":0,\"auto_resume\":0}",
                                   41, &reply) == 1);
                MW_CHECK(send_json(socket_path,
                                   "{\"id\":1,\"cmd\":\"status\"}",
                                   1, &reply) == 1);
                MW_CHECK_STR(mw_json_str(&reply, "killswitch"),
                             "blocked-ip-changed");
                len = read_file(state_path, buf, sizeof buf);
                MW_CHECK(len > 0 && strstr(buf, "policy drop") != NULL);
                MW_CHECK(send_json(socket_path,
                                   "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                                   6, &reply) == 1);
                MW_CHECK_STR(mw_json_str(&reply, "expected"), "203.0.113.9");
                len = read_file(log_path, buf, sizeof buf);
                MW_CHECK(len > 0 &&
                         strstr(buf,
                                "blocked-ip-changed after expected IP change") !=
                             NULL);

                /* From blocked, changing expected to match known IP with
                 * auto-resume disabled stays blocked (fail-closed). */
                MW_CHECK(send_json(socket_path,
                                   "{\"id\":41,\"cmd\":\"set-kill-switch\","
                                   "\"enabled\":1,"
                                   "\"expected\":\"198.51.100.7\","
                                   "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                                   "\"pin_count\":0,\"auto_resume\":0}",
                                   41, &reply) == 1);
                MW_CHECK(send_json(socket_path,
                                   "{\"id\":1,\"cmd\":\"status\"}",
                                   1, &reply) == 1);
                MW_CHECK_STR(mw_json_str(&reply, "killswitch"),
                             "blocked-ip-changed");
                len = read_file(state_path, buf, sizeof buf);
                MW_CHECK(len > 0 && strstr(buf, "policy drop") != NULL);

                /* Failed expected-IP reconfigure replies error, does not save
                 * the new expected value, restores old control fields and
                 * leaves old blocked backend rules in place. */
                make_fail_file(fail_path);
                MW_CHECK(send_json(socket_path,
                                   "{\"id\":41,\"cmd\":\"set-kill-switch\","
                                   "\"enabled\":1,"
                                   "\"expected\":\"203.0.113.9\","
                                   "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                                   "\"pin_count\":0,\"auto_resume\":7}",
                                   41, &reply) == -1);
                MW_CHECK(send_json(socket_path,
                                   "{\"id\":1,\"cmd\":\"status\"}",
                                   1, &reply) == 1);
                MW_CHECK_STR(mw_json_str(&reply, "killswitch"),
                             "blocked-ip-changed");
                MW_CHECK_STR(mw_json_str(&reply, "expected"),
                             "198.51.100.7");
                MW_CHECK(send_json(socket_path,
                                   "{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                                   6, &reply) == 1);
                MW_CHECK_STR(mw_json_str(&reply, "expected"),
                             "198.51.100.7");
                MW_CHECK(mw_json_uint(&reply, "auto_resume", &value) &&
                         value == 0);
                len = read_file(config_path, buf, sizeof buf);
                MW_CHECK(len > 0);
                if (len > 0) {
                    MW_CHECK(strstr(buf, "ks_expected = 198.51.100.7") !=
                             NULL);
                    MW_CHECK(strstr(buf, "203.0.113.9") == NULL);
                }
                len = read_file(state_path, buf, sizeof buf);
                MW_CHECK(len > 0 && strstr(buf, "policy drop") != NULL);
                (void)unlink(fail_path);

                /* Removing the fault lets retry/auto-retry clear pending. */
                MW_CHECK(send_json(socket_path,
                                   "{\"id\":41,\"cmd\":\"set-kill-switch\","
                                   "\"enabled\":1,"
                                   "\"expected\":\"198.51.100.7\","
                                   "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                                   "\"pin_count\":0,\"auto_resume\":0}",
                                   41, &reply) == 1);
                MW_CHECK(send_json(socket_path,
                                   "{\"id\":1,\"cmd\":\"status\"}",
                                   1, &reply) == 1);
                MW_CHECK_STR(mw_json_str(&reply, "killswitch"),
                             "blocked-ip-changed");
                MW_CHECK(stop_daemon(pid));
                len = read_file(log_path, buf, sizeof buf);
                MW_CHECK(len > 0 &&
                         strstr(buf, "resync pending") == NULL);
            }

            /* 4b. Fresh boot with auto-resume 0: the first checks see the
             * physical IP (mismatch), then the VPN's expected IP appears.
             * That first expected-IP observation must arm automatically;
             * this is not a post-arm runtime IP change. */
            (void)unlink(socket_path);
            (void)unlink(log_path);
            (void)unlink(config_path);
            (void)unlink(state_path);
            MW_CHECK(write_text_file(answer_path, "203.0.113.55\n", 0644));
            pid = start_daemon_boot(socket_path, log_path, profiles_path,
                                    rules_path, apps_path, history_path,
                                    config_path, endpoint);
            MW_CHECK(pid > 0);
            if (pid > 0) {
                int tries;

                MW_CHECK(wait_listen(socket_path));
                for (tries = 0; tries < 500; tries++) {
                    if (send_json(socket_path,
                                  "{\"id\":1,\"cmd\":\"status\"}",
                                  1, &reply) == 1 &&
                        mw_json_str(&reply, "killswitch") != NULL &&
                        strcmp(mw_json_str(&reply, "killswitch"),
                               "blocked-ip-changed") == 0)
                        break;
                    wait_ms(20);
                }
                MW_CHECK(send_json(socket_path,
                                   "{\"id\":1,\"cmd\":\"status\"}",
                                   1, &reply) == 1);
                MW_CHECK_STR(mw_json_str(&reply, "killswitch"),
                             "blocked-ip-changed");
                len = read_file(state_path, buf, sizeof buf);
                MW_CHECK(len > 0 && strstr(buf, "policy drop") != NULL);

                /* The tunnel comes up and the expected IP appears. */
                MW_CHECK(write_text_file(answer_path, "198.51.100.7\n",
                                         0644));
                for (tries = 0; tries < 500; tries++) {
                    if (send_json(socket_path,
                                  "{\"id\":1,\"cmd\":\"status\"}",
                                  1, &reply) == 1 &&
                        mw_json_str(&reply, "killswitch") != NULL &&
                        strcmp(mw_json_str(&reply, "killswitch"),
                               "armed-ok") == 0)
                        break;
                    wait_ms(20);
                }
                MW_CHECK(send_json(socket_path,
                                   "{\"id\":1,\"cmd\":\"status\"}",
                                   1, &reply) == 1);
                MW_CHECK_STR(mw_json_str(&reply, "killswitch"), "armed-ok");
                len = read_file(state_path, buf, sizeof buf);
                MW_CHECK(len > 0 &&
                         strstr(buf, "armed-baseline ruleset") != NULL &&
                         strstr(buf, "generated kill-switch ruleset") == NULL);
                len = read_file(log_path, buf, sizeof buf);
                MW_CHECK(len > 0 &&
                         strstr(buf, "resume confirmed by user") == NULL);
                MW_CHECK(stop_daemon(pid));
            }
            (void)unlink(socket_path);
            (void)unlink(log_path);
            (void)unlink(config_path);
            (void)unlink(state_path);

            if (server_pid > 0) {
                (void)kill(server_pid, SIGTERM);
                MW_CHECK(waitpid(server_pid, &status, 0) == server_pid);
            }
        }
        (void)unlink(socket_path);
        (void)unlink(log_path);
        (void)unlink(config_path);
        (void)unlink(state_path);
        (void)unlink(fail_path);
        (void)unlink(cert_path);
        (void)unlink(key_path);
        (void)unlink(answer_path);
        (void)unlink(server_log);
    }

    /* 5. BUG-161: a local-disarm marker from steadipiectl disarm disables a
     * live daemon, clears any table, survives a failed clear for retry, and an
     * explicit re-arm works. A stale marker present at startup is discarded.
     * Uses a closed loopback endpoint (no OpenSSL server needed) so periodic
     * connection-loss checks exercise the transition that used to re-lock. */
    {
        char marker[300];
        const char *dead_endpoint = "https://127.0.0.1:1/ip";
        int tries;

        MW_CHECK(snprintf(marker, sizeof marker, "/run/%s/%s",
                          MW_PRODUCT_SLUG, MW_LOCAL_DISARM_MARKER) > 0);
        (void)unlink(socket_path);
        (void)unlink(log_path);
        (void)unlink(config_path);
        (void)unlink(state_path);
        (void)unlink(fail_path);
        (void)unlink(marker);
        pid = start_daemon(socket_path, log_path, profiles_path, rules_path,
                           apps_path, history_path, config_path,
                           dead_endpoint, 1);
        MW_CHECK(pid > 0);
        if (pid > 0) {
            MW_CHECK(wait_listen(socket_path));
            MW_CHECK(wait_killswitch_present(socket_path));
            for (tries = 0; tries < 300; tries++) {
                len = read_file(state_path, buf, sizeof buf);
                if (len > 0 && strstr(buf, "policy drop") != NULL)
                    break;
                wait_ms(20);
            }
            len = read_file(state_path, buf, sizeof buf);
            MW_CHECK(len > 0 && strstr(buf, "policy drop") != NULL);

            /* Clear failure handling: marker stays, daemon stays enabled,
             * error is logged once and retried. */
            make_fail_file(fail_path);
            MW_CHECK(write_text_file(marker, "1\n", 0600));
            MW_CHECK(wait_log_contains(
                log_path, "cannot clear firewall for local disarm"));
            MW_CHECK(send_json(socket_path,
                               "{\"id\":1,\"cmd\":\"status\"}", 1,
                               &reply) == 1);
            MW_CHECK(mw_json_str(&reply, "killswitch") != NULL);
            MW_CHECK(access(marker, F_OK) == 0);
            (void)unlink(fail_path);

            /* Marker clears the backend and disables the kill switch; status
             * no longer reports it and the marker is removed. */
            MW_CHECK(wait_disarmed_status(socket_path));
            MW_CHECK(wait_path_gone(marker));
            MW_CHECK(wait_log_contains(
                log_path, "kill switch: local disarm detected"));
            len = read_file(state_path, buf, sizeof buf);
            MW_CHECK(len >= 0 && (len == 0 || buf[0] == '\0'));
            /* Failing periodic checks after disarm must not reapply rules. */
            for (tries = 0; tries < 3; tries++) {
                wait_ms(1200);
                len = read_file(state_path, buf, sizeof buf);
                MW_CHECK(len >= 0 && (len == 0 || buf[0] == '\0'));
                MW_CHECK(send_json(socket_path,
                                   "{\"id\":1,\"cmd\":\"status\"}", 1,
                                   &reply) == 1);
                MW_CHECK(mw_json_str(&reply, "killswitch") == NULL);
            }

            /* Explicit UI re-arm after local disarm works (with this dead
             * endpoint it stays armed/blocked, not disabled). */
            MW_CHECK(send_json(socket_path,
                               "{\"id\":41,\"cmd\":\"set-kill-switch\","
                               "\"enabled\":1,"
                               "\"expected\":\"198.51.100.7\","
                               "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,"
                               "\"pin_count\":0,\"auto_resume\":0}",
                               41, &reply) == 1);
            MW_CHECK(wait_killswitch_present(socket_path));
            for (tries = 0; tries < 300; tries++) {
                len = read_file(state_path, buf, sizeof buf);
                if (len > 0 && strstr(buf, "policy drop") != NULL)
                    break;
                wait_ms(20);
            }
            len = read_file(state_path, buf, sizeof buf);
            MW_CHECK(len > 0 && strstr(buf, "policy drop") != NULL);
            MW_CHECK(stop_daemon(pid));

            /* A stale marker left while no daemon was running is discarded
             * on startup, so arming policy still applies. */
            MW_CHECK(write_text_file(marker, "1\n", 0600));
            (void)unlink(log_path);
            (void)unlink(state_path);
            pid = start_daemon(socket_path, log_path, profiles_path,
                               rules_path, apps_path, history_path,
                               config_path, dead_endpoint, 1);
            MW_CHECK(pid > 0);
            if (pid > 0) {
                MW_CHECK(wait_listen(socket_path));
                MW_CHECK(wait_path_gone(marker));
                MW_CHECK(wait_killswitch_present(socket_path));
                for (tries = 0; tries < 300; tries++) {
                    len = read_file(state_path, buf, sizeof buf);
                    if (len > 0 && strstr(buf, "policy drop") != NULL)
                        break;
                    wait_ms(20);
                }
                len = read_file(state_path, buf, sizeof buf);
                MW_CHECK(len > 0 && strstr(buf, "policy drop") != NULL);
                MW_CHECK(stop_daemon(pid));
            }
        }
        (void)unlink(marker);
    }

    (void)unlink(socket_path);
    (void)unlink(log_path);
    (void)unlink(profiles_path);
    (void)unlink(rules_path);
    (void)unlink(apps_path);
    (void)unlink(history_path);
    {
        char hist_key[300];

        if (snprintf(hist_key, sizeof hist_key, "%s.key", history_path) > 0)
            (void)unlink(hist_key);
    }
    (void)unlink(config_path);
    (void)unlink(fail_path);
    (void)unlink(state_path);
    (void)unlink(err_path);
    if (had_fail)
        MW_CHECK(setenv("MW_FW_MOCK_FAIL_FILE", old_fail_val, 1) == 0);
    else
        MW_CHECK(unsetenv("MW_FW_MOCK_FAIL_FILE") == 0);
    if (had_state)
        MW_CHECK(setenv("MW_FW_MOCK_STATE_FILE", old_state_val, 1) == 0);
    else
        MW_CHECK(unsetenv("MW_FW_MOCK_STATE_FILE") == 0);
    if (had_ssl)
        MW_CHECK(setenv("SSL_CERT_FILE", old_ssl_val, 1) == 0);
    else
        MW_CHECK(unsetenv("SSL_CERT_FILE") == 0);
    MW_CHECK(rmdir(dir) == 0);
    return mw_test_failures ? 1 : 0;
}
