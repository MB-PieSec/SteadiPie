/* Batch J daemon regressions: empty site-action validation, transactional
 * history saves on pre-commit failure, reputation-host exemption parity with
 * the resolver for site visits, and invalid dns_mode not skipping reconnect
 * config is covered in test_daemon_controls. Uses the mock backend, scratch
 * files, and an optional loopback HTTPS endpoint in the sandbox. */

#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
#include <mw/history.h>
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

static const char passphrase[] = "test passphrase";
static const char passphrase_hex[] = "746573742070617373706872617365";
#define OLD_IP "198.51.100.1"
#define NEW_IP "203.0.113.10"
#define C_IP "203.0.113.20"
#define D_IP "203.0.113.30"
#define QUOTE_IP "198.51.100.1\"\\"
static const char old_ip[] = OLD_IP;
static const char new_ip[] = NEW_IP;
static const char quote_ip[] = QUOTE_IP;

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

static int wait_pid_timeout(pid_t pid, int *status);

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
    if (!wait_pid_timeout(pid, &status))
        return 0;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static pid_t start_server(const char *dir, const char *cert_path,
                          const char *key_path, const char *server_log,
                          char *addr, size_t addr_cap, int *pid_out)
{
    int attempt;

    *pid_out = 0;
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
            return 1;
        }
        if (pid > 0) {
            int st = 0;

            (void)kill(pid, SIGTERM);
            (void)wait_pid_timeout(pid, &st);
        }
        (void)unlink(server_log);
    }
    return 0;
}

static pid_t start_site_daemon(const char *socket_path, const char *log_path,
                               const char *profiles_path,
                               const char *rules_path,
                               const char *apps_path,
                               const char *history_path,
                               const char *config_path,
                               const char *endpoint)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    if (endpoint) {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path,
              "--log", log_path, "--profiles", profiles_path, "--rules",
              rules_path, "--apps", apps_path, "--history", history_path,
              "--config", config_path, "--endpoint", endpoint, "--interval",
              "1", "--fw-backend", "mock", (char *)NULL);
    } else {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path,
              "--log", log_path, "--profiles", profiles_path, "--rules",
              rules_path, "--apps", apps_path, "--history", history_path,
              "--config", config_path, "--fw-backend", "mock",
              (char *)NULL);
    }
    _exit(127);
}

static int wait_pid_timeout(pid_t pid, int *status)
{
    int i;

    for (i = 0; i < 300; i++) {
        pid_t r = waitpid(pid, status, WNOHANG);

        if (r == pid)
            return 1;
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return 0;
        }
        wait_ms(10);
    }
    (void)kill(pid, SIGKILL);
    for (;;) {
        pid_t r = waitpid(pid, status, 0);

        if (r == pid)
            break;
        if (r < 0 && errno == EINTR)
            continue;
        break;
    }
    return 0;
}

static int stop_daemon(pid_t pid, int *status)
{
    if (pid <= 0)
        return 0;
    *status = 0;
    (void)kill(pid, SIGTERM);
    if (!wait_pid_timeout(pid, status))
        return 0;
    return WIFEXITED(*status) && WEXITSTATUS(*status) == 0;
}

static void unlink_history_key(const char *history_path)
{
    char key_path[600];

    if (snprintf(key_path, sizeof key_path, "%s.key", history_path) > 0)
        (void)unlink(key_path);
}

static int wait_ip(const char *socket_path, const char *want)
{
    int i;

    for (i = 0; i < 500; i++) {
        mw_json_obj reply;
        const char *ip;

        if (send_json(socket_path, "{\"id\":1,\"cmd\":\"status\"}", 1,
                      &reply) == 1) {
            ip = mw_json_str(&reply, "ip");
            if (ip && strcmp(ip, want) == 0)
                return 1;
        }
        wait_ms(20);
    }
    return 0;
}

static int wait_reputation(const char *socket_path, const char *want_ip,
                           const char *want_result)
{
    int i;

    for (i = 0; i < 300; i++) {
        mw_json_obj reply;
        const char *result, *ip;
        uint64_t checked = 0;

        if (send_json(socket_path,
                      "{\"id\":37,\"cmd\":\"reputation-settings\"}",
                      37, &reply) == 1) {
            result = mw_json_str(&reply, "result");
            ip = mw_json_str(&reply, "ip");
            if (result && strcmp(result, want_result) == 0 && ip &&
                strcmp(ip, want_ip) == 0 &&
                mw_json_uint(&reply, "checked", &checked) && checked == 1)
                return 1;
        }
        wait_ms(20);
    }
    return 0;
}

static int history_sites(const char *socket_path, mw_json_obj *reply,
                         uint64_t *total, const char **chunk)
{
    if (send_json(socket_path,
                  "{\"id\":18,\"cmd\":\"history-sites\",\"offset\":0}",
                  18, reply) != 1 ||
        !mw_json_uint(reply, "total", total))
        return 0;
    *chunk = mw_json_str(reply, "chunk");
    return *chunk != NULL;
}

static int disk_count(const char *path)
{
    mw_history h;
    int count;

    if (mw_history_open(&h, path) != MW_OK ||
        mw_history_unlock(&h, passphrase) != MW_OK)
        return -1;
    count = (int)mw_history_count(&h);
    (void)mw_history_lock(&h);
    return count;
}

static int disk_ip(const char *path, const char *host, char *out, size_t cap)
{
    mw_history h;
    const mw_history_site *site;
    int found = 0;

    out[0] = '\0';
    if (mw_history_open(&h, path) != MW_OK ||
        mw_history_unlock(&h, passphrase) != MW_OK)
        return 0;
    site = mw_history_find(&h, host);
    if (site) {
        (void)snprintf(out, cap, "%s", site->ip);
        found = 1;
    }
    (void)mw_history_lock(&h);
    return found;
}

int main(int argc, char **argv)
{
    char dir[] = MW_TEST_TMP_DIR "/daemon-sites-XXXXXX";
    char socket_path[256], log_path[256], profiles_path[256];
    char rules_path[256], apps_path[256], history_path[256];
    char config_path[256], cert_path[256], key_path[256], answer_path[256];
    char server_log[256], endpoint[300], addr[64], buf[2048];
    const char *old_ssl = getenv("SSL_CERT_FILE");
    char old_ssl_val[256] = "";
    int had_ssl = old_ssl != NULL;
    int have_ip = 0;
    mw_history seed;
    mw_json_obj reply;
    uint64_t value = 0;
    uint64_t seq = 0;
    const char *stored = NULL;
    pid_t pid = 0, server_pid = 0;
    int status = 0;
    int i;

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
        !path_at(cert_path, sizeof cert_path, dir, "cert.pem") ||
        !path_at(key_path, sizeof key_path, dir, "key.pem") ||
        !path_at(answer_path, sizeof answer_path, dir, "ip") ||
        !path_at(server_log, sizeof server_log, dir, "server.log")) {
        (void)rmdir(dir);
        return 1;
    }

    if (tool_usable(MW_OPENSSL_EXECUTABLE)) {
        char *req_argv[] = {
            (char *)MW_OPENSSL_EXECUTABLE, "req", "-x509", "-newkey",
            "rsa:2048", "-nodes", "-keyout", key_path, "-out", cert_path,
            "-days", "2", "-subj", "/CN=127.0.0.1", "-addext",
            "subjectAltName=IP:127.0.0.1", NULL
        };
        int ready = run_openssl(req_argv);

        if (ready) {
            MW_CHECK(access(cert_path, F_OK) == 0);
            MW_CHECK(access(key_path, F_OK) == 0);
            MW_CHECK(chmod(cert_path, 0600) == 0);
            MW_CHECK(write_text_file(answer_path, NEW_IP "\n", 0644));
            if (start_server(dir, cert_path, key_path, server_log, addr,
                             sizeof addr, &server_pid)) {
                MW_CHECK(snprintf(endpoint, sizeof endpoint, "https://%s/ip",
                                  addr) > 0);
                MW_CHECK(setenv("SSL_CERT_FILE", cert_path, 1) == 0);
                have_ip = 1;
            } else {
                MW_CHECK(0);
            }
        }
    }
    if (!have_ip) {
        int failed = mw_test_failures != 0;

        (void)unlink(cert_path);
        (void)unlink(key_path);
        (void)unlink(answer_path);
        (void)unlink(server_log);
        (void)rmdir(dir);
        if (!failed) {
            fprintf(stderr,
                    "daemon_sites: usable openssl/req unavailable; skipping\n");
            return 77;
        }
        return 1;
    }

    MW_CHECK(mw_history_open(&seed, history_path) == MW_OK);
    MW_CHECK(mw_history_create(&seed, passphrase) == MW_OK);
    MW_CHECK(mw_history_put(&seed, "bank.example", old_ip) == MW_OK);
    MW_CHECK(mw_history_put(&seed, "other.example", old_ip) == MW_OK);
    MW_CHECK(mw_history_put(&seed, "quote.example", quote_ip) == MW_OK);
    MW_CHECK(mw_history_save(&seed) == MW_OK);
    MW_CHECK(mw_history_lock(&seed) == MW_OK);

    pid = start_site_daemon(socket_path, log_path, profiles_path, rules_path,
                            apps_path, history_path, config_path, endpoint);
    MW_CHECK(pid > 0);
    if (pid <= 0) {
        if (server_pid > 0) {
            (void)kill(server_pid, SIGTERM);
            MW_CHECK(wait_pid_timeout(server_pid, &status));
        }
        (void)unlink(socket_path);
        (void)unlink(log_path);
        (void)unlink(profiles_path);
        (void)unlink(rules_path);
        (void)unlink(apps_path);
        (void)unlink(history_path);
        (void)unlink(config_path);
        (void)unlink(cert_path);
        (void)unlink(key_path);
        (void)unlink(answer_path);
        (void)unlink(server_log);
        (void)rmdir(dir);
        return 1;
    }
    MW_CHECK(wait_listen(socket_path));
    MW_CHECK(wait_ip(socket_path, NEW_IP));

    /* Unlock the seeded store. */
    {
        char req[256];

        MW_CHECK(snprintf(req, sizeof req,
                          "{\"id\":14,\"cmd\":\"unlock-history\","
                          "\"passphrase_hex\":\"%s\"}",
                          passphrase_hex) > 0);
        MW_CHECK(send_json(socket_path, req, 14, &reply) == 1);
    }
    MW_CHECK(history_sites(socket_path, &reply, &value, &stored));
    MW_CHECK(value == 3);
    MW_CHECK(stored && strstr(stored, "bank.example\t" OLD_IP "\n") != NULL);
    MW_CHECK(stored && strstr(stored, "other.example\t" OLD_IP "\n") != NULL);
    MW_CHECK(stored && strstr(stored, "quote.example\t" QUOTE_IP "\n") != NULL);

    /* BUG-040: remembered IPs with JSON metacharacters are escaped in the
     * site-mismatches polling reply, so lenient UI parsers still see valid
     * JSON and the decoded value survives intact. */
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"quote.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "quote.example");
    MW_CHECK_STR(mw_json_str(&reply, "seen_ip"), QUOTE_IP);
    MW_CHECK_STR(mw_json_str(&reply, "now_ip"), NEW_IP);
    MW_CHECK(mw_json_uint(&reply, "seq", &seq) && seq > 0);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "quote.example");
    MW_CHECK_STR(mw_json_str(&reply, "seen_ip"), QUOTE_IP);
    MW_CHECK_STR(mw_json_str(&reply, "now_ip"), NEW_IP);
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"quote.example\",\"mode\":0}",
                       21, &reply) == 1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "allow-once");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);

    /* BUG-036: empty site-action without a mismatch is refused and never
     * consumes allow-once slots. */
    for (i = 0; i < 17; i++) {
        MW_CHECK(send_json(socket_path,
                           "{\"id\":21,\"cmd\":\"site-action\","
                           "\"site\":\"\",\"mode\":0}",
                           21, &reply) == -1);
    }
    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"\",\"mode\":1}",
                       21, &reply) == -1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"\",\"mode\":2}",
                       21, &reply) == -1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"example.com\",\"mode\":0}",
                       21, &reply) == -1);
    MW_CHECK_STR(mw_json_str(&reply, "error"), "no such mismatch");
    {
        static const char *const bad_sites[] = {
            "Example.com", "example.com.", "com", "bad!host.example",
            "example.com:443"
        };
        char req[512], big[160];
        size_t bi;

        for (bi = 0; bi < sizeof bad_sites / sizeof bad_sites[0]; bi++) {
            MW_CHECK(snprintf(req, sizeof req,
                              "{\"id\":21,\"cmd\":\"site-action\","
                              "\"site\":\"%s\",\"mode\":0}",
                              bad_sites[bi]) > 0);
            MW_CHECK(send_json(socket_path, req, 21, &reply) == -1);
            MW_CHECK_STR(mw_json_str(&reply, "error"),
                         "invalid site action");
        }
        memset(big, 'a', 127);
        memcpy(big + 127, ".com", 5);
        MW_CHECK(snprintf(req, sizeof req,
                          "{\"id\":21,\"cmd\":\"site-action\","
                          "\"site\":\"%s\",\"mode\":0}", big) > 0);
        MW_CHECK(send_json(socket_path, req, 21, &reply) == -1);
        MW_CHECK_STR(mw_json_str(&reply, "error"), "invalid site action");
    }

    /* BUG-038: a configured reputation source host is exempt from site
     * visits just like the resolver's exempt list. */
    MW_CHECK(send_json(socket_path,
                       "{\"id\":45,\"cmd\":\"set-reputation\","
                       "\"enabled\":1,\"count\":1,"
                       "\"url0\":\"https://reputation.test:1/rep/{ip}\"}",
                       45, &reply) == 1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"reputation.test\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 0);
    MW_CHECK(history_sites(socket_path, &reply, &value, &stored));
    MW_CHECK(value == 3);
    MW_CHECK(stored && strstr(stored, "reputation.test") == NULL);

    /* BUG-037: failed forget/wipe saves leave memory and disk unchanged. */
    MW_CHECK(chmod(dir, 0500) == 0);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":19,\"cmd\":\"forget-site\","
                       "\"host\":\"bank.example\"}",
                       19, &reply) == -1);
    MW_CHECK(history_sites(socket_path, &reply, &value, &stored));
    MW_CHECK(value == 3);
    MW_CHECK(stored && strstr(stored, "bank.example\t" OLD_IP "\n") != NULL);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":20,\"cmd\":\"wipe-history\"}",
                       20, &reply) == -1);
    MW_CHECK(history_sites(socket_path, &reply, &value, &stored));
    MW_CHECK(value == 3);
    MW_CHECK(stored && strstr(stored, "other.example\t" OLD_IP "\n") != NULL);
    MW_CHECK(chmod(dir, 0700) == 0);
    MW_CHECK(disk_count(history_path) == 3);

    /* BUG-037: on_site new-record save failure leaves memory unchanged. */
    MW_CHECK(chmod(dir, 0500) == 0);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"news.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK(history_sites(socket_path, &reply, &value, &stored));
    MW_CHECK(value == 3);
    MW_CHECK(stored && strstr(stored, "news.example") == NULL);
    MW_CHECK(chmod(dir, 0700) == 0);
    MW_CHECK(disk_count(history_path) == 3);

    /* BUG-037 with a live mismatch: failed remember restores the old IP and a
     * retry commits the new IP; allow-once still has slots afterward. */
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"bank.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "bank.example");
    MW_CHECK_STR(mw_json_str(&reply, "seen_ip"), OLD_IP);
    MW_CHECK_STR(mw_json_str(&reply, "now_ip"), NEW_IP);
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value > seq);
    seq = value;
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "bank.example");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);
    MW_CHECK(chmod(dir, 0500) == 0);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"bank.example\",\"mode\":1}",
                       21, &reply) == -1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "bank.example");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);
    MW_CHECK(history_sites(socket_path, &reply, &value, &stored));
    MW_CHECK(value == 3);
    MW_CHECK(stored && strstr(stored, "bank.example\t" OLD_IP "\n") != NULL);
    MW_CHECK(stored && strstr(stored, NEW_IP) == NULL);
    MW_CHECK(chmod(dir, 0700) == 0);
    MW_CHECK(disk_ip(history_path, "bank.example", buf, sizeof buf));
    MW_CHECK_STR(buf, old_ip);

    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"bank.example\",\"mode\":1}",
                       21, &reply) == 1);
    MW_CHECK(history_sites(socket_path, &reply, &value, &stored));
    MW_CHECK(value == 3);
    MW_CHECK(stored && strstr(stored, "bank.example\t" NEW_IP "\n") != NULL);
    MW_CHECK(disk_ip(history_path, "bank.example", buf, sizeof buf));
    MW_CHECK_STR(buf, new_ip);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "remember");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);

    /* BUG-036 same-site mismatch across two IP changes A->B then B->C: the
     * fresh C visit must refresh mismatch fields (not stay stuck at B) and
     * remain actionable. */
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"other.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "other.example");
    MW_CHECK_STR(mw_json_str(&reply, "seen_ip"), OLD_IP);
    MW_CHECK_STR(mw_json_str(&reply, "now_ip"), NEW_IP);
    MW_CHECK(write_text_file(answer_path, C_IP "\n", 0644));
    MW_CHECK(wait_ip(socket_path, C_IP));
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"other.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "other.example");
    MW_CHECK_STR(mw_json_str(&reply, "seen_ip"), OLD_IP);
    MW_CHECK_STR(mw_json_str(&reply, "now_ip"), C_IP);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "other.example");
    MW_CHECK_STR(mw_json_str(&reply, "seen_ip"), OLD_IP);
    MW_CHECK_STR(mw_json_str(&reply, "now_ip"), C_IP);
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value > seq);
    seq = value;
    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"other.example\",\"mode\":1}",
                       21, &reply) == 1);
    MW_CHECK(history_sites(socket_path, &reply, &value, &stored));
    MW_CHECK(value == 3);
    MW_CHECK(stored && strstr(stored, "other.example\t" C_IP "\n") != NULL);
    MW_CHECK(disk_ip(history_path, "other.example", buf, sizeof buf));
    MW_CHECK_STR(buf, C_IP);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "remember");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);

    /* A genuinely stale mismatch (another IP change with no fresh visit) is
     * rejected; a fresh same-site visit refreshes it and mode 0 still needs
     * its allow-once slot. */
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"bank.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "bank.example");
    MW_CHECK_STR(mw_json_str(&reply, "seen_ip"), NEW_IP);
    MW_CHECK_STR(mw_json_str(&reply, "now_ip"), C_IP);
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value > seq);
    seq = value;
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "bank.example");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "");
    MW_CHECK(write_text_file(answer_path, D_IP "\n", 0644));
    MW_CHECK(wait_ip(socket_path, D_IP));
    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"bank.example\",\"mode\":1}",
                       21, &reply) == -1);
    MW_CHECK_STR(mw_json_str(&reply, "error"), "no such mismatch");
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "bank.example");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"bank.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "bank.example");
    MW_CHECK_STR(mw_json_str(&reply, "seen_ip"), NEW_IP);
    MW_CHECK_STR(mw_json_str(&reply, "now_ip"), D_IP);
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value > seq);
    seq = value;
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "bank.example");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "");
    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"bank.example\",\"mode\":0}",
                       21, &reply) == 1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "allow-once");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);

    /* Late allow/remember no-ops stay accepted when the remembered IP matches
     * the current one, without changing history. */
    MW_CHECK(write_text_file(answer_path, NEW_IP "\n", 0644));
    MW_CHECK(wait_ip(socket_path, NEW_IP));
    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"bank.example\",\"mode\":0}",
                       21, &reply) == 1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"bank.example\",\"mode\":1}",
                       21, &reply) == 1);
    MW_CHECK(history_sites(socket_path, &reply, &value, &stored));
    MW_CHECK(value == 3);
    MW_CHECK(stored && strstr(stored, "bank.example\t" NEW_IP "\n") != NULL);
    MW_CHECK(stored && strstr(stored, "other.example\t" C_IP "\n") != NULL);

    /* Allow once permits exactly one top-level visit: the following visit
     * consumes the allowance and is blocked again. */
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"other.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"other.example\",\"mode\":0}",
                       21, &reply) == 1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"other.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "");
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"other.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "other.example");
    MW_CHECK_STR(mw_json_str(&reply, "seen_ip"), C_IP);
    MW_CHECK_STR(mw_json_str(&reply, "now_ip"), NEW_IP);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "other.example");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value > seq);
    seq = value;

    /* Desktop/browser sync: the remembered IP returns and a fresh same-site
     * visit resolves the pending mismatch ("resolved", seq unchanged). */
    MW_CHECK(write_text_file(answer_path, C_IP "\n", 0644));
    MW_CHECK(wait_ip(socket_path, C_IP));
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"other.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "resolved");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);

    /* A new mismatch resets the outcome; locking clears a pending one. */
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"bank.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "bank.example");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value > seq);
    seq = value;
    MW_CHECK(send_json(socket_path,
                       "{\"id\":15,\"cmd\":\"lock-history\"}",
                       15, &reply) == 1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":13,\"cmd\":\"history-status\"}",
                       13, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "locked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "checks_on", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "count", &value) && value == 0);
    /* Lock hides the site list but site checks keep running. */
    MW_CHECK(send_json(socket_path,
                       "{\"id\":18,\"cmd\":\"history-sites\","
                       "\"offset\":0}", 18, &reply) == -1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "bank.example");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);

    /* Mode 2 (Block) records its outcome too. */
    {
        char req[256];

        MW_CHECK(snprintf(req, sizeof req,
                          "{\"id\":14,\"cmd\":\"unlock-history\","
                          "\"passphrase_hex\":\"%s\"}",
                          passphrase_hex) > 0);
        MW_CHECK(send_json(socket_path, req, 14, &reply) == 1);
    }
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"bank.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"bank.example\",\"mode\":2}",
                       21, &reply) == 1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "block");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);

    /* Late allow/remember on a warning whose remembered IP returned clears
     * it with "resolved" so an open interstitial tab stops polling stale. */
    MW_CHECK(write_text_file(answer_path, NEW_IP "\n", 0644));
    MW_CHECK(wait_ip(socket_path, NEW_IP));
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"other.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value > seq);
    seq = value;
    MW_CHECK(write_text_file(answer_path, C_IP "\n", 0644));
    MW_CHECK(wait_ip(socket_path, C_IP));
    MW_CHECK(send_json(socket_path,
                       "{\"id\":21,\"cmd\":\"site-action\","
                       "\"site\":\"other.example\",\"mode\":0}",
                       21, &reply) == 1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "resolved");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);

    /* Forgetting the site that owns the pending mismatch clears it too. */
    MW_CHECK(send_json(socket_path,
                       "{\"id\":33,\"cmd\":\"site-visit\","
                       "\"host\":\"quote.example\"}",
                       33, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "blocked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value > seq);
    seq = value;
    MW_CHECK(send_json(socket_path,
                       "{\"id\":19,\"cmd\":\"forget-site\","
                       "\"host\":\"quote.example\"}",
                       19, &reply) == 1);
    MW_CHECK(send_json(socket_path,
                       "{\"id\":17,\"cmd\":\"site-mismatches\"}",
                       17, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "site"), "");
    MW_CHECK_STR(mw_json_str(&reply, "outcome"), "cleared");
    MW_CHECK(mw_json_uint(&reply, "seq", &value) && value == seq);
    MW_CHECK(history_sites(socket_path, &reply, &value, &stored));
    MW_CHECK(value == 2);
    MW_CHECK(stored && strstr(stored, "quote.example") == NULL);

    /* BUG-191: wiping IP-check endpoints clears the cached public IP and
     * its reputation verdict instead of continuing to report/check the old
     * address from the removed endpoint set. */
    {
        char rep_dir[320], rep_file[420], rep_url[512], req[1024];

        MW_CHECK(snprintf(rep_dir, sizeof rep_dir, "%s/rep", dir) > 0);
        MW_CHECK(snprintf(rep_file, sizeof rep_file, "%s/%s", rep_dir,
                          C_IP) > 0);
        MW_CHECK(mkdir(rep_dir, 0700) == 0);
        MW_CHECK(write_text_file(rep_file, "clean\n", 0600));
        MW_CHECK(snprintf(rep_url, sizeof rep_url, "https://%s/rep/{ip}",
                          addr) > 0);
        MW_CHECK(snprintf(req, sizeof req,
                          "{\"id\":45,\"cmd\":\"set-reputation\","
                          "\"enabled\":1,\"count\":1,\"url0\":\"%s\"}",
                          rep_url) > 0);
        MW_CHECK(send_json(socket_path, req, 45, &reply) == 1);
        MW_CHECK(wait_reputation(socket_path, C_IP, "clean"));

        MW_CHECK(send_json(socket_path,
                           "{\"id\":40,\"cmd\":\"set-settings\","
                           "\"interval\":1,\"endpoint_count\":0}",
                           40, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":1,\"cmd\":\"status\"}", 1,
                           &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "ip"), "");
        MW_CHECK(mw_json_uint(&reply, "family", &value) && value == 0);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":37,\"cmd\":\"reputation-settings\"}",
                           37, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "result"), "unknown");
        MW_CHECK_STR(mw_json_str(&reply, "ip"), "");
        MW_CHECK_STR(mw_json_str(&reply, "detail"), "");
        MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 0);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":46,\"cmd\":\"reputation-run\"}",
                           46, &reply) == -1);
        MW_CHECK_STR(mw_json_str(&reply, "error"), "no public IP known yet");

        /* Replacing/restoring endpoints re-observes the IP and re-runs the
         * reputation check; saving reputation settings then clears the
         * verdict even when checks are disabled. */
        MW_CHECK(snprintf(req, sizeof req,
                          "{\"id\":40,\"cmd\":\"set-settings\","
                          "\"interval\":1,\"endpoint_count\":1,"
                          "\"endpoint0\":\"%s\"}", endpoint) > 0);
        MW_CHECK(send_json(socket_path, req, 40, &reply) == 1);
        MW_CHECK(wait_ip(socket_path, C_IP));
        MW_CHECK(wait_reputation(socket_path, C_IP, "clean"));
        MW_CHECK(snprintf(req, sizeof req,
                          "{\"id\":45,\"cmd\":\"set-reputation\","
                          "\"enabled\":0,\"count\":1,\"url0\":\"%s\"}",
                          rep_url) > 0);
        MW_CHECK(send_json(socket_path, req, 45, &reply) == 1);
        MW_CHECK(send_json(socket_path,
                           "{\"id\":37,\"cmd\":\"reputation-settings\"}",
                           37, &reply) == 1);
        MW_CHECK_STR(mw_json_str(&reply, "result"), "off");
        MW_CHECK_STR(mw_json_str(&reply, "ip"), "");
        MW_CHECK_STR(mw_json_str(&reply, "detail"), "");
        MW_CHECK(mw_json_uint(&reply, "checked", &value) && value == 0);
        (void)unlink(rep_file);
        (void)rmdir(rep_dir);
    }

    MW_CHECK(stop_daemon(pid, &status));
    if (server_pid > 0) {
        (void)kill(server_pid, SIGTERM);
        MW_CHECK(wait_pid_timeout(server_pid, &status));
    }
    if (had_ssl)
        MW_CHECK(setenv("SSL_CERT_FILE", old_ssl_val, 1) == 0);
    else
        MW_CHECK(unsetenv("SSL_CERT_FILE") == 0);
    (void)chmod(dir, 0700);
    (void)unlink(socket_path);
    (void)unlink(log_path);
    (void)unlink(profiles_path);
    (void)unlink(rules_path);
    (void)unlink(apps_path);
    (void)unlink(history_path);
    unlink_history_key(history_path);
    (void)unlink(config_path);
    (void)unlink(cert_path);
    (void)unlink(key_path);
    (void)unlink(answer_path);
    (void)unlink(server_log);
    MW_CHECK(rmdir(dir) == 0);
    return mw_test_failures ? 1 : 0;
}
