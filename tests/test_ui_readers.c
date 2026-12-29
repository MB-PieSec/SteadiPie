/* UI IPC readers must reject truncated/missing fields and leave the caller's
 * state untouched when a reply is malformed (BUG-027). Uses a loopback fake
 * daemon per case only. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define main ui_main_unused
#include "../src/ui/daemon_client.c"
#undef main

#include <mw/ipc.h>
#include <mw/json.h>
#include <mw/version.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MW_TEST_TMP_DIR
#error MW_TEST_TMP_DIR must name a writable test directory
#endif

static int failed;

#define CHECK(cond) do { \
    if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        failed++; } \
} while (0)

static void wait_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static void fake_daemon(const char *path, const char *target_cmd,
                        const char *fields)
{
    mw_ipc_server *server = NULL;
    static char reply[8192];

    if (mw_ipc_server_open(path, &server) != MW_OK)
        _exit(1);
    for (;;) {
        mw_ipc_conn *conn = NULL;
        const void *body = NULL;
        size_t len = 0;
        mw_json_obj req;
        uint64_t id = 0;
        const char *cmd;
        int n;

        if (mw_ipc_server_accept(server, &conn) != MW_OK)
            _exit(1);
        if (mw_ipc_conn_recv(conn, &body, &len) != MW_OK ||
            mw_json_parse(body, len, &req) != MW_OK ||
            !mw_json_uint(&req, "id", &id)) {
            mw_ipc_conn_close(conn);
            continue;
        }
        cmd = mw_json_str(&req, "cmd");
        if (cmd && target_cmd && strcmp(cmd, target_cmd) == 0)
            n = snprintf(reply, sizeof reply, "{\"id\":%llu,%s}",
                         (unsigned long long)id, fields);
        else
            n = snprintf(reply, sizeof reply, "{\"id\":%llu,\"ok\":0}",
                         (unsigned long long)id);
        if (n > 0 && (size_t)n < sizeof reply)
            (void)mw_ipc_conn_send(conn, reply, (size_t)n);
        mw_ipc_conn_close(conn);
    }
}

static pid_t start_fake(const char *path, const char *cmd, const char *fields)
{
    pid_t pid;
    int i;

    (void)unlink(path);
    pid = fork();
    if (pid == 0)
        fake_daemon(path, cmd, fields);
    if (pid < 0)
        return -1;
    for (i = 0; i < 200; i++) {
        if (access(path, F_OK) == 0)
            break;
        wait_ms(10);
    }
    return pid;
}

static void stop_fake(pid_t pid, const char *path)
{
    int status = 0;

    if (pid <= 0)
        return;
    (void)kill(pid, SIGTERM);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    (void)unlink(path);
}

int main(void)
{
    char path[512];
    char fields[1024];
    char big[400];
    pid_t child;

    (void)snprintf(path, sizeof path, "%s/ui-readers-%ld.sock",
                   MW_TEST_TMP_DIR, (long)getpid());

    /* events / unsafe periods truncation. */
    {
        char buf[4] = "xxx";

        child = start_fake(path, "events",
                           "\"ok\":1,\"events\":\"abcdef\"");
        CHECK(child > 0);
        CHECK(read_events(path, buf, sizeof buf) == 0);
        CHECK(strcmp(buf, "xxx") == 0);
        stop_fake(child, path);

        (void)snprintf(buf, sizeof buf, "%s", "xxx");
        child = start_fake(path, "unsafe-periods",
                           "\"ok\":1,\"periods\":\"12345\"");
        CHECK(child > 0);
        CHECK(read_unsafe_periods(path, buf, sizeof buf) == 0);
        CHECK(strcmp(buf, "xxx") == 0);
        stop_fake(child, path);
    }

    /* settings: missing late endpoint must not commit interfaces/interval. */
    {
        settings_state s;

        memset(&s, 0, sizeof s);
        (void)snprintf(s.interfaces, sizeof s.interfaces, "%s", "keep");
        s.interval = 77;
        (void)snprintf(s.endpoints[0], sizeof s.endpoints[0], "%s",
                       "https://keep");
        child = start_fake(path, "settings",
                           "\"ok\":1,\"interfaces\":\"if0\\n\","
                           "\"interval\":5,\"endpoint_count\":1");
        CHECK(child > 0);
        CHECK(read_settings(path, &s, 1) == 0);
        CHECK(strcmp(s.interfaces, "keep") == 0);
        CHECK(s.interval == 77);
        CHECK(strcmp(s.endpoints[0], "https://keep") == 0);
        stop_fake(child, path);
    }

    /* kill-switch settings: oversized pin is rejected, old state preserved. */
    {
        kill_switch_settings_state s;

        memset(&s, 0, sizeof s);
        (void)snprintf(s.expected, sizeof s.expected, "%s", "old");
        memset(big, 'p', 100);
        big[100] = '\0';
        (void)snprintf(fields, sizeof fields,
                       "\"ok\":1,\"enabled\":1,\"allow_lan\":0,"
                       "\"allow_ipv6_tunnel\":0,\"pin_count\":1,"
                       "\"exempt_count\":0,\"auto_resume\":0,"
                       "\"expected\":\"203.0.113.7\",\"pin0\":\"%s\"", big);
        child = start_fake(path, "kill-switch-settings", fields);
        CHECK(child > 0);
        CHECK(read_kill_switch_settings(path, &s, 1) == 0);
        CHECK(s.ok == 0 && s.enabled == 0);
        CHECK(strcmp(s.expected, "old") == 0);
        stop_fake(child, path);
    }

    /* reconnect: missing late arg must not commit enabled/command. */
    {
        reconnect_settings_state s;

        memset(&s, 0, sizeof s);
        s.enabled = 0;
        s.attempts = 9;
        (void)snprintf(s.command, sizeof s.command, "%s", "keep");
        child = start_fake(path, "reconnect-settings",
                           "\"ok\":1,\"enabled\":1,\"argc\":2,"
                           "\"attempts\":5,\"last_ok\":0,\"last_age\":7,"
                           "\"arg0\":\"/bin/true\"");
        CHECK(child > 0);
        CHECK(read_reconnect_settings(path, &s, 1) == 0);
        CHECK(s.ok == 0 && s.enabled == 0 && s.attempts == 9);
        CHECK(strcmp(s.command, "keep") == 0);
        stop_fake(child, path);
    }

    /* DNS: oversized last_error is rejected, live state untouched. */
    {
        dns_settings_state s;

        memset(&s, 0, sizeof s);
        (void)snprintf(s.last_error, sizeof s.last_error, "%s", "keep");
        (void)snprintf(s.listen, sizeof s.listen, "%s", "keep");
        memset(big, 'e', 200);
        big[200] = '\0';
        (void)snprintf(fields, sizeof fields,
                       "\"ok\":1,\"enabled\":1,\"mode\":0,\"listening\":1,"
                       "\"takeover\":0,\"takeover_state\":\"ok\","
                       "\"active_config\":\"\",\"last_error\":\"%s\","
                       "\"requested_takeover\":0,\"listen\":\"127.0.0.1:53\","
                       "\"upstream\":\"127.0.0.1:9\",\"doh\":\"\",\"dot\":\"\"",
                       big);
        child = start_fake(path, "dns-settings", fields);
        CHECK(child > 0);
        CHECK(read_dns_settings(path, &s, 1) == 0);
        CHECK(s.ok == 0 && s.enabled == 0 && s.listening == 0);
        CHECK(strcmp(s.listen, "keep") == 0);
        CHECK(strcmp(s.last_error, "keep") == 0);
        stop_fake(child, path);
    }

    /* geo: oversized url rejected, form untouched. */
    {
        geo_settings_state s;

        memset(&s, 0, sizeof s);
        s.mode = 2;
        (void)snprintf(s.url, sizeof s.url, "%s", "keep");
        (void)snprintf(s.path, sizeof s.path, "%s", "keep");
        memset(big, 'u', 300);
        big[300] = '\0';
        (void)snprintf(fields, sizeof fields,
                       "\"ok\":1,\"mode\":1,\"url\":\"%s\","
                       "\"path\":\"/tmp/db\"", big);
        child = start_fake(path, "geo-settings", fields);
        CHECK(child > 0);
        CHECK(read_geo_settings(path, &s, 1) == 0);
        CHECK(s.ok == 0 && s.mode == 2);
        CHECK(strcmp(s.url, "keep") == 0 && strcmp(s.path, "keep") == 0);
        stop_fake(child, path);
    }

    /* mismatch: oversized site rejected, old mismatch untouched. */
    {
        site_mismatch m;

        memset(&m, 0, sizeof m);
        m.seq = 1;
        (void)snprintf(m.site, sizeof m.site, "%s", "old.example");
        memset(big, 'a', 200);
        big[200] = '\0';
        (void)snprintf(fields, sizeof fields,
                       "\"ok\":1,\"seq\":2,\"site\":\"%s\","
                       "\"seen_ip\":\"203.0.113.7\",\"seen_where\":\"Berlin\","
                       "\"now_ip\":\"198.51.100.9\",\"now_where\":\"Paris\"",
                       big);
        child = start_fake(path, "site-mismatches", fields);
        CHECK(child > 0);
        CHECK(read_mismatch(path, &m) == 0);
        CHECK(m.seq == 1);
        CHECK(strcmp(m.site, "old.example") == 0);
        CHECK(m.seen_ip[0] == '\0');
        stop_fake(child, path);
    }

    /* D1 hello handshake: matching protocol + version succeeds; either
     * mismatch is -1 even on the daemon's error reply; malformed is 0. */
    {
        char dv[32] = "keep";

        (void)snprintf(fields, sizeof fields,
                       "\"ok\":1,\"protocol\":1,\"version\":\"%s\"",
                       mw_version());
        child = start_fake(path, "hello", fields);
        CHECK(child > 0);
        CHECK(read_hello(path, dv, sizeof dv) == 1);
        CHECK(strcmp(dv, mw_version()) == 0);
        stop_fake(child, path);

        child = start_fake(path, "hello",
                           "\"ok\":0,\"code\":\"version_mismatch\","
                           "\"error\":\"version mismatch\","
                           "\"protocol\":2,\"version\":\"0.1.0\"");
        CHECK(child > 0);
        CHECK(read_hello(path, dv, sizeof dv) == -1);
        stop_fake(child, path);

        (void)snprintf(fields, sizeof fields,
                       "\"ok\":1,\"protocol\":1,\"version\":\"9.9.9\"");
        child = start_fake(path, "hello", fields);
        CHECK(child > 0);
        CHECK(read_hello(path, dv, sizeof dv) == -1);
        CHECK(strcmp(dv, "9.9.9") == 0);
        stop_fake(child, path);

        child = start_fake(path, "hello", "\"ok\":1");
        CHECK(child > 0);
        CHECK(read_hello(path, dv, sizeof dv) == 0);
        stop_fake(child, path);
        CHECK(read_hello(path, dv, sizeof dv) == 0);

        /* A daemon predating hello answers unknown command: versions differ. */
        child = start_fake(path, "hello",
                           "\"ok\":0,\"error\":\"unknown command\"");
        CHECK(child > 0);
        CHECK(read_hello(path, dv, sizeof dv) == -1);
        stop_fake(child, path);
    }

    /* D4: exact comma-token flag override lookup for Settings notes. */
    {
        mw_json_obj ov;
        const char *js = "{\"flag_overrides\":\"--allow-lan,--interval\"}";

        CHECK(mw_json_parse(js, strlen(js), &ov) == MW_OK);
        CHECK(flag_overridden(&ov, "--allow-lan") == 1);
        CHECK(flag_overridden(&ov, "--interval") == 1);
        CHECK(flag_overridden(&ov, "--allow") == 0);
        CHECK(flag_overridden(&ov, "--pin") == 0);
        CHECK(flag_overridden(&ov, NULL) == 0);
        CHECK(mw_json_parse("{\"flag_overrides\":\"\"}", 21, &ov) == MW_OK);
        CHECK(flag_overridden(&ov, "--interval") == 0);
        CHECK(flag_overridden(&(mw_json_obj){0}, "--interval") == 0);
    }

    /* Manual IP check accepts only the daemon's "started" answer. */
    child = start_fake(path, "ip-check", "\"ok\":1,\"result\":\"started\"");
    CHECK(child > 0);
    CHECK(run_ip_check(path) == 1);
    stop_fake(child, path);
    child = start_fake(path, "ip-check",
                       "\"ok\":0,\"code\":\"failed\","
                       "\"error\":\"no IP check endpoints\"");
    CHECK(child > 0);
    CHECK(run_ip_check(path) == -1);
    stop_fake(child, path);
    CHECK(run_ip_check(path) == -1);

    if (failed) {
        printf("ui readers: %d check(s) failed\n", failed);
        return 1;
    }
    printf("ui readers: all checks passed\n");
    return 0;
}
