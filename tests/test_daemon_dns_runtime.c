/* Runtime DNS takeover transaction and persistence regressions (Batch C
 * rework 5, BUG-016/BUG-017/BUG-041). Every path is under the test scratch
 * directory; fake nmcli/resolvectl live on PATH and no host DNS, firewall,
 * timezone, or service state is touched. The test sandbox supplies a private
 * /run and network namespace so binding 127.0.0.1:53 is safe. */

#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
#include <mw/dnsquery.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <fcntl.h>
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
#error MW_DAEMON_PATH must name the daemon executable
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

static unsigned long long mono_ms(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000ULL +
           (unsigned long long)ts.tv_nsec / 1000000ULL;
}

static size_t make_a_query(unsigned char *b, unsigned id)
{
    static const char name[] = "a.test";
    size_t n = 12;
    const char *p = name;

    memset(b, 0, 12);
    b[0] = (unsigned char)(id >> 8);
    b[1] = (unsigned char)(id & 0xff);
    b[2] = 0x01; /* recursion desired, a query */
    b[5] = 1;    /* one question */
    for (;;) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);

        b[n++] = (unsigned char)len;
        memcpy(b + n, p, len);
        n += len;
        if (!dot)
            break;
        p = dot + 1;
    }
    b[n++] = 0;
    b[n++] = 0;
    b[n++] = 1; /* A */
    b[n++] = 0;
    b[n++] = 1; /* IN */
    return n;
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

static int file_contains(const char *path, const char *needle)
{
    char buf[4096];
    long len = read_file(path, buf, sizeof buf);

    return len >= 0 && strstr(buf, needle) != NULL;
}

static int bytes_contain(const char *hay, size_t hlen, const char *needle)
{
    size_t n = strlen(needle);
    size_t i;

    if (n > hlen)
        return 0;
    for (i = 0; i + n <= hlen; i++)
        if (memcmp(hay + i, needle, n) == 0)
            return 1;
    return 0;
}

static int path_at(char *out, size_t cap, const char *dir, const char *name)
{
    int n = snprintf(out, cap, "%s/%s", dir, name);

    return n > 0 && (size_t)n < cap;
}

static int dns_settings(const char *socket_path, mw_json_obj *reply)
{
    return send_json(socket_path, "{\"id\":7,\"cmd\":\"dns-settings\"}", 7,
                     reply);
}

struct dns_error_reply {
    int parsed;
    uint64_t rollback_failed;
    uint64_t listener_active;
    uint64_t takeover_active;
    uint64_t requested_takeover;
    char takeover_state[32];
    char last_error[256];
};

static void copy_text(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);

    if (n >= cap)
        n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int set_dns_ex(const char *socket_path, int enabled, int takeover,
                      const char *listen, const char *upstream,
                      struct dns_error_reply *err)
{
    char req[1024];
    mw_json_obj reply;
    const char *state, *last;
    int result;
    int n = snprintf(req, sizeof req,
                     "{\"id\":43,\"cmd\":\"set-dns\",\"enabled\":%d,"
                     "\"mode\":0,\"takeover\":%d,\"listen\":\"%s\","
                     "\"upstream\":\"%s\",\"doh\":\"\",\"dot\":\"\"}",
                     enabled, takeover, listen, upstream);

    if (err)
        memset(err, 0, sizeof *err);
    if (n <= 0 || (size_t)n >= sizeof req)
        return 0;
    result = send_json(socket_path, req, 43, &reply);
    if (err && result == -1) {
        state = mw_json_str(&reply, "takeover_state");
        last = mw_json_str(&reply, "last_error");
        err->parsed =
            mw_json_uint(&reply, "rollback_failed", &err->rollback_failed) &&
            mw_json_uint(&reply, "listener_active", &err->listener_active) &&
            mw_json_uint(&reply, "takeover_active", &err->takeover_active) &&
            mw_json_uint(&reply, "requested_takeover",
                         &err->requested_takeover) &&
            state != NULL && last != NULL;
        if (err->parsed) {
            copy_text(err->takeover_state, sizeof err->takeover_state, state);
            copy_text(err->last_error, sizeof err->last_error, last);
        }
    }
    return result;
}

static int set_dns(const char *socket_path, int enabled, int takeover,
                   const char *listen, const char *upstream)
{
    return set_dns_ex(socket_path, enabled, takeover, listen, upstream, NULL);
}

static pid_t start_dns_daemon(const char *socket_path, const char *log_path,
                              const char *profiles_path, const char *rules_path,
                              const char *apps_path, const char *history_path,
                              const char *config_path,
                              const char *resolv_path, const char *nm_path,
                              int with_dns_flags)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    if (with_dns_flags)
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path, "--log",
              log_path, "--profiles", profiles_path, "--rules", rules_path,
              "--apps", apps_path, "--history", history_path, "--config",
              config_path, "--kill-switch", "--expect-ip", "198.51.100.7",
              "--auto-resume", "30", "--fw-backend", "mock", "--dns-listen",
              "127.0.0.1:53", "--dns-upstream", "127.0.0.1:9",
              "--dns-takeover", "--resolvconf", resolv_path, "--nm-conf",
              nm_path, (char *)NULL);
    else
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path, "--log",
              log_path, "--profiles", profiles_path, "--rules", rules_path,
              "--apps", apps_path, "--history", history_path, "--config",
              config_path, "--kill-switch", "--expect-ip", "198.51.100.7",
              "--auto-resume", "30", "--fw-backend", "mock", "--resolvconf",
              resolv_path, "--nm-conf", nm_path, (char *)NULL);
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

static int write_fake_cli(const char *path, const char *log_path,
                          const char *fail_path)
{
    char script[1024];
    int n;

    if (fail_path)
        n = snprintf(script, sizeof script,
                     "#!/bin/sh\n"
                     "if [ \"$1\" = dns ] && [ \"$#\" -eq 2 ]; then "
                     "printf 'Link 1 (%%s):\\n' \"$2\"; exit 0; fi\n"
                     "printf '%%s\\n' \"$*\" >> '%s'\n"
                     "[ -f '%s' ] && exit 1\nexit 0\n",
                     log_path, fail_path);
    else
        n = snprintf(script, sizeof script,
                     "#!/bin/sh\n"
                     "if [ \"$1\" = dns ] && [ \"$#\" -eq 2 ]; then "
                     "printf 'Link 1 (%%s):\\n' \"$2\"; exit 0; fi\n"
                     "printf '%%s\\n' \"$*\" >> '%s'\nexit 0\n",
                     log_path);
    if (n <= 0 || (size_t)n >= sizeof script)
        return 0;
    return write_text_file(path, script, 0755);
}

int main(int argc, char **argv)
{
    char dir[] = MW_TEST_TMP_DIR "/daemon-dns-XXXXXX";
    char socket_path[256], log_path[256], profiles_path[256];
    char rules_path[256], apps_path[256], history_path[256];
    char config_path[256], resolv_path[256], nm_path[256];
    char resolv_backup[300], nm_backup[300], nmcli_fail[300];
    char bin_dir[256], nmcli_path[300], nmcli_log[300], resolvectl_log[300];
    char original_resolv[512], path_env[512];
    mw_json_obj reply;
    struct dns_error_reply err;
    const char *text;
    uint64_t value;
    pid_t pid;
    int status = 0;
    int i;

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
        !path_at(resolv_path, sizeof resolv_path, dir, "resolv.conf") ||
        !path_at(nm_path, sizeof nm_path, dir, "nm-dns.conf") ||
        !path_at(bin_dir, sizeof bin_dir, dir, "bin"))
        return 1;
    if (mkdir(bin_dir, 0755) != 0)
        return 1;

    /* Fake CLIs are first on PATH for the daemon; the sandbox network has no
     * default route, so resolved normally has no links to touch. */
    if (!path_at(nmcli_path, sizeof nmcli_path, bin_dir, "nmcli") ||
        !path_at(nmcli_log, sizeof nmcli_log, dir, "nmcli.log") ||
        !path_at(nmcli_fail, sizeof nmcli_fail, dir, "nmcli.fail") ||
        !path_at(resolvectl_log, sizeof resolvectl_log, dir,
                 "resolvectl.log"))
        return 1;
    {
        char resolvectl_path[300];

        if (!path_at(resolvectl_path, sizeof resolvectl_path, bin_dir,
                     "resolvectl") ||
            !write_fake_cli(nmcli_path, nmcli_log, nmcli_fail) ||
            !write_fake_cli(resolvectl_path, resolvectl_log, NULL))
            return 1;
    }
    i = snprintf(path_env, sizeof path_env, "%s:/usr/bin:/bin", bin_dir);
    if (i < 0 || (size_t)i >= sizeof path_env ||
        setenv("PATH", path_env, 1) != 0)
        return 1;

    (void)snprintf(original_resolv, sizeof original_resolv,
                   "nameserver 192.0.2.53\n# original resolver\n");
    if (!write_text_file(resolv_path, original_resolv, 0644) ||
        !write_text_file(nm_path, "[main]\n# original nm\n", 0644))
        return 1;
    (void)snprintf(resolv_backup, sizeof resolv_backup, "%s.%s-backup",
                   resolv_path, MW_PRODUCT_SLUG);
    (void)snprintf(nm_backup, sizeof nm_backup, "%s.%s-backup", nm_path,
                   MW_PRODUCT_SLUG);

    pid = start_dns_daemon(socket_path, log_path, profiles_path, rules_path,
                           apps_path, history_path, config_path, resolv_path,
                           nm_path, 1);
    MW_CHECK(pid > 0);
    if (pid <= 0)
        return 1;
    MW_CHECK(wait_listen(socket_path));

    /* Startup takeover: the temporary resolv.conf and NM drop-in are active
     * and the backup exists. */
    MW_CHECK(dns_settings(socket_path, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "takeover", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:9");
    MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "resolvconf_state", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "nm_state", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "resolved_state", &value) && value == 4);
    MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "active_config"),
                 "0\n127.0.0.1:53\n127.0.0.1:9\n\n");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(file_contains(resolv_path, "nameserver 127.0.0.1"));
    MW_CHECK(!file_contains(resolv_path, "192.0.2.53"));
    MW_CHECK(access(resolv_backup, F_OK) == 0);
    MW_CHECK(access("/run/" MW_PRODUCT_SLUG "/" MW_DNS_SNAPSHOT_FILE,
                     F_OK) == 0);
    {
        char snapbuf[1024];
        long snap_len = read_file("/run/" MW_PRODUCT_SLUG "/" MW_DNS_SNAPSHOT_FILE,
                                  snapbuf, sizeof snapbuf);

        MW_CHECK(snap_len > 0 && strstr(snapbuf, "nameserver ") != NULL);
        MW_CHECK(snap_len >= 0 &&
                 strstr(snapbuf, "nameserver 127.0.0.1\n") == NULL);
    }
    MW_CHECK(file_contains(nm_path, "dns=none"));
    MW_CHECK(access(nm_backup, F_OK) == 0);
    MW_CHECK(file_contains(nmcli_log, "general reload"));

    /* Runtime success commits both dns_takeover flags before saving. */
    MW_CHECK(set_dns(socket_path, 1, 1, "127.0.0.1:53",
                     "127.0.0.1:10") == 1);
    MW_CHECK(dns_settings(socket_path, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "takeover", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:10");
    MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "resolvconf_state", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "nm_state", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "resolved_state", &value) && value == 4);
    MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "active_config"),
                 "0\n127.0.0.1:53\n127.0.0.1:10\n\n");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(file_contains(resolv_path, "nameserver 127.0.0.1"));
    MW_CHECK(file_contains(nm_path, "dns=none"));
    MW_CHECK(file_contains(config_path, "dns_takeover = 1"));
    MW_CHECK(file_contains(config_path, "dns_listen = 127.0.0.1:53"));
    MW_CHECK(file_contains(config_path, "dns_upstream = 127.0.0.1:10"));

    MW_CHECK(stop_daemon(pid));
    MW_CHECK(file_contains(resolv_path, "192.0.2.53"));
    MW_CHECK(!file_contains(resolv_path, "DNS takeover"));
    MW_CHECK(access(resolv_backup, F_OK) != 0);
    MW_CHECK(access("/run/" MW_PRODUCT_SLUG "/" MW_DNS_SNAPSHOT_FILE,
                     F_OK) != 0);
    MW_CHECK(file_contains(nm_path, "original nm"));
    MW_CHECK(!file_contains(nm_path, "dns=none"));
    MW_CHECK(access(nm_backup, F_OK) != 0);

    /* Restart from the saved config (no --dns-listen/upstream/takeover flags)
     * and verify the takeover choice, listener and upstream survived. */
    pid = start_dns_daemon(socket_path, log_path, profiles_path, rules_path,
                           apps_path, history_path, config_path, resolv_path,
                           nm_path, 0);
    MW_CHECK(pid > 0);
    if (pid <= 0)
        return 1;
    MW_CHECK(wait_listen(socket_path));
    MW_CHECK(dns_settings(socket_path, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "takeover", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:10");
    MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "resolvconf_state", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "nm_state", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "resolved_state", &value) && value == 4);
    MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "active_config"),
                 "0\n127.0.0.1:53\n127.0.0.1:10\n\n");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(file_contains(resolv_path, "nameserver 127.0.0.1"));
    MW_CHECK(file_contains(nm_path, "dns=none"));
    MW_CHECK(file_contains(nmcli_log, "general reload"));

    /* Disable persists takeover=0 and only clears DNS fields after restore. */
    MW_CHECK(set_dns(socket_path, 0, 0, "", "") == 1);
    MW_CHECK(dns_settings(socket_path, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "takeover", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "resolvconf_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "nm_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "resolved_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) && value == 0);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "active_config"), "");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(file_contains(resolv_path, "192.0.2.53"));
    MW_CHECK(!file_contains(resolv_path, "DNS takeover"));
    MW_CHECK(file_contains(nm_path, "original nm"));
    MW_CHECK(file_contains(config_path, "dns_takeover = 0"));

    /* A listener without takeover: then make the resolv.conf path a directory
     * so the new takeover's capture fails after the new listener is open. The
     * daemon must undo the NM step, close the new listener, reopen the old
     * listener, and leave the old settings and saved config unchanged. */
    MW_CHECK(set_dns(socket_path, 1, 0, "127.0.0.1:53",
                     "127.0.0.1:11") == 1);
    MW_CHECK(dns_settings(socket_path, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "takeover", &value) && value == 0);
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:11");
    MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "resolvconf_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "nm_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "resolved_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) && value == 0);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "active_config"),
                 "0\n127.0.0.1:53\n127.0.0.1:11\n\n");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(unlink(resolv_path) == 0);
    MW_CHECK(mkdir(resolv_path, 0700) == 0);
    MW_CHECK(set_dns_ex(socket_path, 1, 1, "127.0.0.1:53",
                        "127.0.0.1:12", &err) == -1);
    MW_CHECK(err.parsed);
    MW_CHECK(err.rollback_failed == 0);
    MW_CHECK(err.listener_active == 1);
    MW_CHECK(err.takeover_active == 0);
    MW_CHECK(err.requested_takeover == 0);
    MW_CHECK_STR(err.takeover_state, "ok");
    MW_CHECK(err.last_error[0] != '\0');
    MW_CHECK(dns_settings(socket_path, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "takeover", &value) && value == 0);
    MW_CHECK_STR(mw_json_str(&reply, "listen"), "127.0.0.1:53");
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:11");
    MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "resolvconf_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "nm_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "resolved_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) && value == 0);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "active_config"),
                 "0\n127.0.0.1:53\n127.0.0.1:11\n\n");
    text = mw_json_str(&reply, "last_error");
    MW_CHECK(text != NULL && text[0] != '\0');
    MW_CHECK(file_contains(config_path, "dns_takeover = 0"));
    MW_CHECK(file_contains(config_path, "dns_upstream = 127.0.0.1:11"));
    MW_CHECK(!file_contains(config_path, "dns_upstream = 127.0.0.1:12"));
    MW_CHECK(file_contains(nm_path, "original nm"));
    MW_CHECK(rmdir(resolv_path) == 0);
    MW_CHECK(write_text_file(resolv_path, original_resolv, 0644));

    /* Enable with takeover again, then make resolv.conf restoration fail
     * during disable (replace the path with a directory). The listener,
     * requested config and takeover_active must remain retryable; retrying
     * after the path is usable restores the file and clears the saved flag. */
    MW_CHECK(set_dns(socket_path, 1, 1, "127.0.0.1:53",
                     "127.0.0.1:13") == 1);
    MW_CHECK(dns_settings(socket_path, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "resolvconf_state", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "nm_state", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "resolved_state", &value) && value == 4);
    MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "active_config"),
                 "0\n127.0.0.1:53\n127.0.0.1:13\n\n");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(file_contains(resolv_path, "nameserver 127.0.0.1"));
    MW_CHECK(file_contains(nm_path, "dns=none"));
    MW_CHECK(unlink(resolv_path) == 0);
    MW_CHECK(mkdir(resolv_path, 0700) == 0);
    MW_CHECK(set_dns_ex(socket_path, 0, 0, "", "", &err) == -1);
    MW_CHECK(err.parsed);
    MW_CHECK(err.rollback_failed == 0);
    MW_CHECK(err.listener_active == 1);
    MW_CHECK(err.takeover_active == 1);
    MW_CHECK(err.requested_takeover == 1);
    MW_CHECK_STR(err.takeover_state, "partial");
    MW_CHECK(err.last_error[0] != '\0');
    MW_CHECK(dns_settings(socket_path, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "takeover", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:13");
    MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "resolvconf_state", &value) && value == 2);
    MW_CHECK(mw_json_uint(&reply, "nm_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "resolved_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "partial");
    MW_CHECK_STR(mw_json_str(&reply, "active_config"),
                 "0\n127.0.0.1:53\n127.0.0.1:13\n\n");
    text = mw_json_str(&reply, "last_error");
    MW_CHECK(text != NULL && strstr(text, "resolv.conf") != NULL);
    MW_CHECK(file_contains(config_path, "dns_takeover = 1"));
    MW_CHECK(file_contains(config_path, "dns_upstream = 127.0.0.1:13"));
    MW_CHECK(access(resolv_backup, F_OK) == 0);
    MW_CHECK(rmdir(resolv_path) == 0);
    MW_CHECK(set_dns(socket_path, 0, 0, "", "") == 1);
    MW_CHECK(dns_settings(socket_path, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "takeover", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "resolvconf_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "nm_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "resolved_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) && value == 0);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "active_config"), "");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(file_contains(resolv_path, "192.0.2.53"));
    MW_CHECK(file_contains(nm_path, "original nm"));
    MW_CHECK(access(resolv_backup, F_OK) != 0);
    MW_CHECK(file_contains(config_path, "dns_takeover = 0"));

    /* Failed new-listener open restores the previous listener and takeover:
     * make the new listen port unusable by binding it in the test. */
    {
        struct sockaddr_in sa;
        int hold;

        MW_CHECK(set_dns(socket_path, 1, 1, "127.0.0.1:53",
                         "127.0.0.1:14") == 1);
        MW_CHECK(file_contains(resolv_path, "nameserver 127.0.0.1"));
        hold = socket(AF_INET, SOCK_DGRAM, 0);
        MW_CHECK(hold >= 0);
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_port = htons(5353);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        MW_CHECK(bind(hold, (struct sockaddr *)&sa, sizeof sa) == 0);
        MW_CHECK(set_dns_ex(socket_path, 1, 1, "127.0.0.1:5353",
                            "127.0.0.1:15", &err) == -1);
        MW_CHECK(err.parsed);
        MW_CHECK(err.rollback_failed == 0);
        MW_CHECK(err.listener_active == 1);
        MW_CHECK(err.takeover_active == 1);
        MW_CHECK(err.requested_takeover == 1);
        MW_CHECK_STR(err.takeover_state, "ok");
        MW_CHECK(err.last_error[0] != '\0');
        MW_CHECK(dns_settings(socket_path, &reply) == 1);
        MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "takeover", &value) && value == 1);
        MW_CHECK_STR(mw_json_str(&reply, "listen"), "127.0.0.1:53");
        MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:14");
        MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) &&
                 value == 1);
        MW_CHECK(mw_json_uint(&reply, "resolvconf_state", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "nm_state", &value) && value == 1);
        MW_CHECK(mw_json_uint(&reply, "resolved_state", &value) && value == 4);
        MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) &&
                 value == 1);
        MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
        MW_CHECK_STR(mw_json_str(&reply, "active_config"),
                     "0\n127.0.0.1:53\n127.0.0.1:14\n\n");
        text = mw_json_str(&reply, "last_error");
        MW_CHECK(text != NULL && text[0] != '\0');
        MW_CHECK(file_contains(resolv_path, "nameserver 127.0.0.1"));
        MW_CHECK(file_contains(nm_path, "dns=none"));
        MW_CHECK(file_contains(config_path, "dns_upstream = 127.0.0.1:14"));
        MW_CHECK(!file_contains(config_path, "dns_upstream = 127.0.0.1:15"));
        (void)close(hold);
    }

    /* NM reload failure during disable: the forwarder/listener/config stay
     * active and retryable until the failure is removed; a retry finishes the
     * restore and clears the saved takeover flag. */
    if (!write_text_file(nmcli_fail, "x\n", 0644))
        return 1;
    MW_CHECK(set_dns_ex(socket_path, 0, 0, "", "", &err) == -1);
    MW_CHECK(err.parsed);
    MW_CHECK(err.rollback_failed == 0);
    MW_CHECK(err.listener_active == 1);
    MW_CHECK(err.takeover_active == 1);
    MW_CHECK(err.requested_takeover == 1);
    MW_CHECK_STR(err.takeover_state, "partial");
    MW_CHECK(err.last_error[0] != '\0');
    MW_CHECK(dns_settings(socket_path, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:14");
    MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "resolvconf_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "nm_state", &value) && value == 3);
    MW_CHECK(mw_json_uint(&reply, "resolved_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "partial");
    MW_CHECK_STR(mw_json_str(&reply, "active_config"),
                 "0\n127.0.0.1:53\n127.0.0.1:14\n\n");
    text = mw_json_str(&reply, "last_error");
    MW_CHECK(text != NULL && text[0] != '\0');
    MW_CHECK(file_contains(config_path, "dns_takeover = 1"));
    MW_CHECK(file_contains(config_path, "dns_upstream = 127.0.0.1:14"));
    MW_CHECK(file_contains(nm_path, "original nm"));
    if (unlink(nmcli_fail) != 0)
        return 1;
    MW_CHECK(set_dns(socket_path, 0, 0, "", "") == 1);
    MW_CHECK(dns_settings(socket_path, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "takeover", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "resolvconf_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "nm_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "resolved_state", &value) && value == 0);
    MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) && value == 0);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "active_config"), "");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(file_contains(config_path, "dns_takeover = 0"));
    MW_CHECK(file_contains(resolv_path, "192.0.2.53"));
    MW_CHECK(file_contains(nm_path, "original nm"));

    /* Shutdown with a failed resolv.conf restore leaves the backup on disk;
     * the next start recovers the original before taking over again. */
    MW_CHECK(set_dns(socket_path, 1, 1, "127.0.0.1:53",
                     "127.0.0.1:15") == 1);
    MW_CHECK(file_contains(resolv_path, "nameserver 127.0.0.1"));
    MW_CHECK(file_contains(config_path, "dns_upstream = 127.0.0.1:15"));
    MW_CHECK(unlink(resolv_path) == 0);
    MW_CHECK(mkdir(resolv_path, 0700) == 0);
    MW_CHECK(stop_daemon(pid));
    MW_CHECK(access(resolv_backup, F_OK) == 0);
    MW_CHECK(rmdir(resolv_path) == 0);
    pid = start_dns_daemon(socket_path, log_path, profiles_path, rules_path,
                           apps_path, history_path, config_path, resolv_path,
                           nm_path, 0);
    MW_CHECK(pid > 0);
    if (pid <= 0)
        return 1;
    MW_CHECK(wait_listen(socket_path));
    MW_CHECK(dns_settings(socket_path, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "enabled", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "listening", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "takeover", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:15");
    MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "resolvconf_state", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "nm_state", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "resolved_state", &value) && value == 4);
    MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "active_config"),
                 "0\n127.0.0.1:53\n127.0.0.1:15\n\n");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(file_contains(resolv_path, "nameserver 127.0.0.1"));
    /* The new backup holds the recovered original, not the old marker. */
    {
        char bbuf[4096];
        long blen = read_file(resolv_backup, bbuf, sizeof bbuf);

        MW_CHECK(blen > 0);
        if (blen > 0) {
            MW_CHECK(bytes_contain(bbuf, (size_t)blen, "192.0.2.53"));
            MW_CHECK(!bytes_contain(bbuf, (size_t)blen, "DNS takeover"));
        }
    }

    /* Event-loop responsiveness (BUG-044): a query stuck on a silent upstream
     * has a bounded total wait, and queued IPC still makes progress. */
    {
        struct sockaddr_in sa;
        socklen_t slen = sizeof sa;
        unsigned char query[64];
        size_t qlen = make_a_query(query, 0x3456);
        char upstream[64];
        int fake, cli;
        unsigned port;
        unsigned long long start, elapsed;

        fake = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        cli = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        MW_CHECK(fake >= 0 && cli >= 0);
        if (fake >= 0 && cli >= 0) {
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            MW_CHECK(bind(fake, (struct sockaddr *)&sa, sizeof sa) == 0);
            MW_CHECK(getsockname(fake, (struct sockaddr *)&sa, &slen) == 0);
            port = ntohs(sa.sin_port);
            MW_CHECK(snprintf(upstream, sizeof upstream, "127.0.0.1:%u",
                               port) > 0);
            MW_CHECK(set_dns(socket_path, 1, 1, "127.0.0.1:53",
                             upstream) == 1);
            MW_CHECK(connect(cli, (struct sockaddr *)&sa, sizeof sa) == 0);
            MW_CHECK(sa.sin_port != htons(53));
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = htons(53);
            MW_CHECK(connect(cli, (struct sockaddr *)&sa, sizeof sa) == 0);
            MW_CHECK(send(cli, query, qlen, 0) == (ssize_t)qlen);
            wait_ms(1000);
            start = mono_ms();
            MW_CHECK(dns_settings(socket_path, &reply) == 1);
            elapsed = mono_ms() - start;
            MW_CHECK(elapsed < 2500);
            {
                unsigned char resp[64];
                ssize_t r = recv(cli, resp, sizeof resp, MSG_DONTWAIT);

                MW_CHECK(r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
            }
        }
        if (fake >= 0)
            (void)close(fake);
        if (cli >= 0)
            (void)close(cli);
    }

    (void)kill(pid, SIGTERM);
    for (i = 0; i < 200; i++) {
        pid_t r = waitpid(pid, &status, WNOHANG);

        if (r == pid)
            break;
        if (r < 0 && errno != EINTR)
            break;
        wait_ms(10);
    }
    if (i == 200) {
        MW_CHECK(0);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, &status, 0);
    } else {
        MW_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    return mw_test_failures ? 1 : 0;
}
