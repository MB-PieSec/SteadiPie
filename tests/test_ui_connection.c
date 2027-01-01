/* D2: the UI connection lifecycle against a real loopback IPC server.
 * Covers failure states (not running, permission denied, version mismatch,
 * unresponsive), exponential backoff, automatic recovery after a daemon
 * restart (stale data cleared and re-read), last-updated staleness, and the
 * bounded response time for a hung daemon. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <mw/version.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "daemon_client.h"
#include "refresh.h"
#include "shell.h"
#include "state.h"
#include "ui.h"

#ifndef MW_TEST_TMP_DIR
#error MW_TEST_TMP_DIR must name a writable test directory
#endif

static int failed;

#define CHECK(cond) do { \
    if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        failed++; } \
} while (0)

typedef struct fake_daemon {
    pid_t pid;
    char path[512];
} fake_daemon;

typedef struct fake_opts {
    long pid_value;
    const char *ks;
    const char *events;
    int mismatch;
    int hang;
    int reject;       /* accept then close without reading (unauthorized uid) */
    int delay_ms;     /* delay every reply (or only delay_cmd when set) */
    const char *delay_cmd;
    int fail_history; /* reply ok:0 to history-status */
    int fail_profiles_after; /* first N profiles reads succeed, then fail */
    int kill_mid;     /* exit after receiving a request, before replying */
    unsigned long long mismatch_seq; /* >0: unlocked history with this mismatch */
    int mismatch_empty; /* reply with seq but an empty site (cleared) */
} fake_opts;

static void fake_child(const char *path, const fake_opts *opts,
                       const char *log_path, int ready_fd)
{
    mw_ipc_server *server = NULL;
    char ready = '1';
    static char reply[4096];
    int profiles_reads = 0;

    if (mw_ipc_server_open(path, &server) != MW_OK)
        _exit(1);
    if (write(ready_fd, &ready, 1) != 1)
        _exit(1);
    (void)close(ready_fd);
    for (;;) {
        mw_ipc_conn *conn = NULL;
        const void *body = NULL;
        size_t len = 0;
        mw_json_obj req;
        uint64_t id = 0;
        const char *cmd = NULL;
        int n = -1;

        if (mw_ipc_server_accept(server, &conn) != MW_OK)
            _exit(2);
        if (opts->hang) {
            for (;;)
                pause();
        }
        if (opts->reject) {
            mw_ipc_conn_close(conn);
            continue;
        }
        if (mw_ipc_conn_recv(conn, &body, &len) != MW_OK ||
            mw_json_parse(body, len, &req) != MW_OK ||
            !mw_json_uint(&req, "id", &id)) {
            mw_ipc_conn_close(conn);
            continue;
        }
        cmd = mw_json_str(&req, "cmd");
        if (opts->kill_mid)
            _exit(9);
        if (cmd && log_path) {
            FILE *lf = fopen(log_path, "a");

            if (lf) {
                (void)fprintf(lf, "%s\n", cmd);
                (void)fclose(lf);
            }
        }
        if (opts->delay_ms > 0 &&
            (!opts->delay_cmd || (cmd && strcmp(cmd, opts->delay_cmd) == 0)))
            (void)usleep((useconds_t)opts->delay_ms * 1000u);
        if (cmd && strcmp(cmd, "hello") == 0) {
            if (opts->mismatch)
                n = snprintf(reply, sizeof reply,
                             "{\"id\":%llu,\"ok\":1,\"protocol\":99,"
                             "\"version\":\"other-build\"}",
                             (unsigned long long)id);
            else
                n = snprintf(reply, sizeof reply,
                             "{\"id\":%llu,\"ok\":1,\"protocol\":%d,"
                             "\"version\":\"" MW_VERSION_STRING "\"}",
                             (unsigned long long)id,
                             (int)MW_IPC_PROTO_VERSION);
        } else if (cmd && strcmp(cmd, "status") == 0) {
            n = snprintf(reply, sizeof reply,
                         "{\"id\":%llu,\"ok\":1,\"pid\":%ld,"
                         "\"version\":\"" MW_VERSION_STRING "\","
                         "\"status\":\"running\",\"killswitch\":\"%s\","
                         "\"ip\":\"203.0.113.7\",\"family\":4,"
                         "\"tunnel\":0,\"since\":0}",
                         (unsigned long long)id, opts->pid_value, opts->ks);
        } else if (cmd && strcmp(cmd, "events") == 0) {
            n = snprintf(reply, sizeof reply,
                         "{\"id\":%llu,\"ok\":1,\"events\":\"event-%s\\n\"}",
                         (unsigned long long)id, opts->events);
        } else if (cmd && strcmp(cmd, "unsafe-periods") == 0) {
            n = snprintf(reply, sizeof reply,
                         "{\"id\":%llu,\"ok\":1,\"periods\":\"\"}",
                         (unsigned long long)id);
        } else if (cmd && strcmp(cmd, "appearance-settings") == 0) {
            n = snprintf(reply, sizeof reply,
                         "{\"id\":%llu,\"ok\":1,\"theme\":1,\"accent\":2,"
                         "\"reduce_motion\":0}",
                         (unsigned long long)id);
        } else if (cmd && strcmp(cmd, "settings") == 0) {
            n = snprintf(reply, sizeof reply,
                         "{\"id\":%llu,\"ok\":1,\"interval\":30,"
                         "\"endpoint_count\":1,"
                         "\"endpoint0\":\"https://ip.example/check\","
                         "\"interfaces\":\"\"}",
                         (unsigned long long)id);
        } else if (cmd && strcmp(cmd, "profiles") == 0) {
            profiles_reads++;
            if (opts->fail_profiles_after > 0 &&
                profiles_reads > opts->fail_profiles_after)
                n = snprintf(reply, sizeof reply,
                             "{\"id\":%llu,\"ok\":0,"
                             "\"code\":\"failed\","
                             "\"error\":\"profiles failed\"}",
                             (unsigned long long)id);
            else
                n = snprintf(reply, sizeof reply,
                             "{\"id\":%llu,\"ok\":1,\"count\":1,"
                             "\"profiles\":\"p||US|follow-ip||"
                             "en_US.UTF-8\\n\"}",
                             (unsigned long long)id);
        } else if (cmd && strcmp(cmd, "rules") == 0) {
            n = snprintf(reply, sizeof reply,
                         "{\"id\":%llu,\"ok\":1,\"count\":1,"
                         "\"rules\":\"site|example.com|block|\\n\"}",
                         (unsigned long long)id);
        } else if (cmd && strcmp(cmd, "browser-status") == 0) {
            n = snprintf(reply, sizeof reply,
                         "{\"id\":%llu,\"ok\":1,\"mode\":3,"
                         "\"last_seen\":0,\"contexts\":0,\"visits\":0}",
                         (unsigned long long)id);
        } else if (cmd && strcmp(cmd, "history-status") == 0) {
            if (opts->fail_history)
                n = snprintf(reply, sizeof reply,
                             "{\"id\":%llu,\"ok\":0,"
                             "\"code\":\"failed\",\"error\":\"failed\"}",
                             (unsigned long long)id);
            else
                n = snprintf(reply, sizeof reply,
                             "{\"id\":%llu,\"ok\":1,\"locked\":%d,"
                             "\"exists\":1,\"count\":0}",
                             (unsigned long long)id,
                             opts->mismatch_seq ? 0 : 1);
        } else if (cmd && strcmp(cmd, "service-stop") == 0) {
            n = snprintf(reply, sizeof reply,
                         "{\"id\":%llu,\"ok\":1}",
                         (unsigned long long)id);
        } else if (cmd && strcmp(cmd, "site-mismatches") == 0) {
            if (opts->mismatch_empty)
                n = snprintf(reply, sizeof reply,
                             "{\"id\":%llu,\"ok\":1,\"seq\":%llu,"
                             "\"site\":\"\",\"seen_ip\":\"\","
                             "\"seen_where\":\"\",\"now_ip\":\"\","
                             "\"now_where\":\"\"}",
                             (unsigned long long)id, opts->mismatch_seq);
            else
                n = snprintf(reply, sizeof reply,
                             "{\"id\":%llu,\"ok\":1,\"seq\":%llu,"
                             "\"site\":\"bank.example\","
                             "\"seen_ip\":\"203.0.113.7\","
                             "\"seen_where\":\"Berlin, DE\","
                             "\"now_ip\":\"198.51.100.9\","
                             "\"now_where\":\"Paris, FR\"}",
                             (unsigned long long)id, opts->mismatch_seq);
        } else {
            n = snprintf(reply, sizeof reply,
                         "{\"id\":%llu,\"ok\":0,\"code\":\"failed\","
                         "\"error\":\"unsupported\"}",
                         (unsigned long long)id);
        }
        if (n > 0 && (size_t)n < sizeof reply)
            (void)mw_ipc_conn_send(conn, reply, (size_t)n);
        mw_ipc_conn_close(conn);
    }
}

static int start_fake(fake_daemon *d, const char *tag,
                      const fake_opts *opts, const char *log_path)
{
    int ready[2];
    char ch = 0;
    ssize_t got;

    if (!d)
        return 0;
    d->pid = -1;
    if (snprintf(d->path, sizeof d->path, "%s/ui-conn-%s-%ld.sock",
                 MW_TEST_TMP_DIR, tag, (long)getpid()) >=
        (int)sizeof d->path)
        return 0;
    (void)unlink(d->path);
    if (pipe(ready) != 0)
        return 0;
    d->pid = fork();
    if (d->pid < 0) {
        (void)close(ready[0]);
        (void)close(ready[1]);
        return 0;
    }
    if (d->pid == 0) {
        (void)close(ready[0]);
        fake_child(d->path, opts, log_path, ready[1]);
    }
    (void)close(ready[1]);
    do {
        got = read(ready[0], &ch, 1);
    } while (got < 0 && errno == EINTR);
    (void)close(ready[0]);
    if (got != 1 || ch != '1') {
        (void)kill(d->pid, SIGTERM);
        while (waitpid(d->pid, NULL, 0) < 0 && errno == EINTR)
            ;
        (void)unlink(d->path);
        d->pid = -1;
        return 0;
    }
    return 1;
}

static void stop_fake(fake_daemon *d)
{
    if (!d || d->pid <= 0)
        return;
    (void)kill(d->pid, SIGTERM);
    while (waitpid(d->pid, NULL, 0) < 0 && errno == EINTR)
        ;
    (void)unlink(d->path);
    d->pid = -1;
}

static double mono_secs(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static int count_lines(const char *path)
{
    FILE *fp = fopen(path, "r");
    int c, lines = 0;

    if (!fp)
        return 0;
    while ((c = fgetc(fp)) != EOF)
        if (c == '\n')
            lines++;
    (void)fclose(fp);
    return lines;
}

static int log_has(const char *path, const char *needle)
{
    FILE *fp = fopen(path, "r");
    char line[256];

    if (!fp)
        return 0;
    while (fgets(line, sizeof line, fp))
        if (strstr(line, needle) != NULL) {
            (void)fclose(fp);
            return 1;
        }
    (void)fclose(fp);
    return 0;
}

static int test_action_rc;
static int test_action_done_called;
static char test_action_error[512];

static int test_action_worker(const char *socket_path, void *arg)
{
    (void)arg;
    return send_control(socket_path,
                        "{\"id\":38,\"cmd\":\"panic\"}", 38);
}

static void test_action_done(cui_ctx *ui, dashboard_state *d, int rc,
                             void *arg, const char *socket_path)
{
    (void)ui;
    (void)d;
    (void)arg;
    (void)socket_path;
    test_action_rc = rc;
    test_action_done_called++;
    {
        const char *err = daemon_client_error_notice();

        (void)snprintf(test_action_error, sizeof test_action_error, "%s",
                       err ? err : "");
    }
}

static int test_mutate_seen;
static int test_mutate_rc;
static int test_crash_seen;
static int test_crash_rc;

static int test_crash_worker(const char *socket_path, void *arg)
{
    (void)socket_path;
    *(int *)arg = 99;
    _exit(3);
}

static void test_crash_done(cui_ctx *ui, dashboard_state *d, int rc,
                            void *arg, const char *socket_path)
{
    (void)ui;
    (void)d;
    (void)socket_path;
    test_crash_rc = rc;
    test_crash_seen = *(int *)arg;
}

static int test_mutate_worker(const char *socket_path, void *arg)
{
    (void)socket_path;
    *(int *)arg = 42;
    return 7;
}

static void test_mutate_done(cui_ctx *ui, dashboard_state *d, int rc,
                             void *arg, const char *socket_path)
{
    (void)ui;
    (void)d;
    (void)socket_path;
    test_mutate_rc = rc;
    test_mutate_seen = *(int *)arg;
}

static int near(double a, double b)
{
    double d = a - b;

    return d > -0.0001 && d < 0.0001;
}

int main(void)
{
    dashboard_state d;
    fake_daemon fake;
    char missing[512];
    char log_path[512];

    /* D6: every wire error code maps to plain-language text + a fix. */
    {
        static const char *const codes[] = {
            MW_IPC_CODE_FAILED, MW_IPC_CODE_BAD_REQUEST,
            MW_IPC_CODE_MISSING_CMD, MW_IPC_CODE_UNKNOWN_COMMAND,
            MW_IPC_CODE_TOO_MANY_SUBSCRIBERS, MW_IPC_CODE_VERSION_MISMATCH,
            MW_IPC_CODE_DAEMON_UNREACHABLE, MW_IPC_CODE_DAEMON_NO_ANSWER,
            MW_IPC_CODE_BAD_REPLY, MW_IPC_CODE_INVALID_MESSAGE,
            MW_IPC_CODE_COMMAND_NOT_ALLOWED
        };
        size_t ci;

        for (ci = 0; ci < sizeof codes / sizeof codes[0]; ci++) {
            const char *txt = daemon_client_explain_error(codes[ci], "detail");

            CHECK(txt != NULL && strstr(txt, "Fix:") != NULL);
            CHECK(strstr(txt, "operation failed") == NULL);
        }
        CHECK(strstr(daemon_client_explain_error(
                         MW_IPC_CODE_FAILED,
                         "profile is still used by a rule or app"),
                     "Change or delete") != NULL);
        {
            char b1[384], b2[384];
            const char *s1 = daemon_client_format_error(
                MW_IPC_CODE_FAILED, "profile is still used by a rule or app",
                b1, sizeof b1, "fallback1");
            const char *s2 = daemon_client_format_error(
                MW_IPC_CODE_FAILED, "missing profiles", b2, sizeof b2,
                "fallback2");

            CHECK(s1 == b1 && s2 == b2);
            CHECK(strstr(b1, "still used by a rule") != NULL);
            CHECK(strstr(b2, "profile list is missing") != NULL);
            CHECK(strcmp(daemon_client_format_error(
                             MW_IPC_CODE_FAILED, "", b1, sizeof b1,
                             "fallback"), "fallback") == 0);
        }
    }

    (void)snprintf(missing, sizeof missing, "%s/ui-conn-missing-%ld.sock",
                   MW_TEST_TMP_DIR, (long)getpid());
    (void)unlink(missing);
    {
        mw_ipc_conn *probe = NULL;

        CHECK(mw_ipc_client_connect_timeout(missing, 100, &probe) ==
              MW_ERR_NOTFOUND);
        CHECK(probe == NULL);
        CHECK(mw_ipc_client_connect_timeout(missing, 0, &probe) ==
              MW_ERR_INVALID);
        CHECK(mw_ipc_conn_set_timeout_ms(NULL, 100) == MW_ERR_INVALID);
    }
    if (snprintf(log_path, sizeof log_path, "%s/ui-conn-log-%ld.txt",
                 MW_TEST_TMP_DIR, (long)getpid()) >= (int)sizeof log_path)
        return 1;

    /* Failure states and exponential backoff against a missing socket. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    dashboard_refresh(missing, &d, 10.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_NOT_RUNNING);
    CHECK(d.status_checked == 1 && d.connected == 0);
    CHECK(d.status_checked == 1 && d.events_checked == 1 &&
          d.settings_checked == 1 && d.history.checked == 1);
    CHECK(d.have_updated == 0 && d.last_updated == 0.0);
    CHECK(d.link_backoff_ms == MW_UI_BACKOFF_MIN_MS);
    CHECK(near(d.link_retry_at, 11.0));
    dashboard_refresh(missing, &d, 10.5); /* before deadline: no new attempt */
    CHECK(d.link_backoff_ms == MW_UI_BACKOFF_MIN_MS &&
          near(d.link_retry_at, 11.0));
    dashboard_refresh(missing, &d, 11.0);
    CHECK(d.link_backoff_ms == 2000u && near(d.link_retry_at, 13.0));
    dashboard_refresh(missing, &d, 13.0);
    CHECK(d.link_backoff_ms == 4000u && near(d.link_retry_at, 17.0));
    dashboard_refresh(missing, &d, 17.0);
    CHECK(d.link_backoff_ms == 8000u && near(d.link_retry_at, 25.0));
    dashboard_refresh(missing, &d, 25.0);
    CHECK(d.link_backoff_ms == MW_UI_BACKOFF_MAX_MS &&
          near(d.link_retry_at, 33.0));

    /* Start a daemon, connect, then stop it: data is discarded and state is
     * honest; the last-updated age stays visible and becomes stale. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    CHECK(start_fake(&fake, "one",
                     &(fake_opts){ .pid_value = 1111, .ks = "armed-ok",
                                   .events = "one" }, NULL));
    dashboard_refresh(fake.path, &d, 10.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED);
    CHECK(d.connected == 1 && d.version_mismatch == 0);
    CHECK(d.daemon_pid == 1111 && near(d.last_updated, 10.0));
    CHECK(d.have_updated == 1 && d.link_backoff_ms == 0);
    CHECK(strcmp(mw_json_str(&d.status, MW_IPC_F_KILLSWITCH), "armed-ok") == 0);
    CHECK(strstr(d.events, "event-one") != NULL);
    CHECK(ui_data_stale(&d, 11.0) == 0 && ui_data_stale(&d, 13.0) == 1);
    /* Local launcher bookkeeping and some loaded form state to verify the
     * reset policy on failure/restart. */
    d.settings.ok = 1;
    d.settings.loaded = 1;
    d.settings_checked = 1;
    d.apps.running[0] = 1;
    d.apps.pid[0] = 999;
    stop_fake(&fake);
    dashboard_refresh(fake.path, &d, 11.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_NOT_RUNNING);
    CHECK(d.connected == 0 && d.daemon_pid == 0);
    CHECK(mw_json_str(&d.status, MW_IPC_F_KILLSWITCH) == NULL);
    CHECK(d.events[0] == '\0' && d.settings.ok == 0 &&
          d.settings.loaded == 0 && d.history.ok == 0);
    CHECK(d.events_checked == 1 && d.settings_checked == 1 &&
          d.history.checked == 1);
    CHECK(d.apps.running[0] == 1 && d.apps.pid[0] == 999);
    CHECK(d.have_updated == 1 && near(d.last_updated, 10.0));
    CHECK(ui_data_stale(&d, 13.0) == 1);
    CHECK(d.link_backoff_ms == MW_UI_BACKOFF_MIN_MS &&
          near(d.link_retry_at, 12.0));

    /* Bring a new daemon up on the same path: before the backoff retry no
     * connection; at the retry it recovers without restarting the UI. */
    CHECK(start_fake(&fake, "two",
                     &(fake_opts){ .pid_value = 2222,
                                   .ks = "paused-by-user", .events = "two" },
                     NULL));
    dashboard_refresh(fake.path, &d, 11.5);
    CHECK(ui_link_state_of(&d) == UI_LINK_NOT_RUNNING && d.connected == 0);
    dashboard_refresh(fake.path, &d, 12.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED && d.connected == 1);
    CHECK(d.daemon_pid == 2222 && near(d.last_updated, 12.0));
    CHECK(strcmp(mw_json_str(&d.status, MW_IPC_F_KILLSWITCH),
                 "paused-by-user") == 0);
    CHECK(strstr(d.events, "event-two") != NULL);
    CHECK(d.history.ok == 1 && d.link_backoff_ms == 0);
    CHECK(d.apps.running[0] == 1 && d.apps.pid[0] == 999);

    /* A stale lock notice clears once the daemon reports unlocked. */
    d.history.notice = text.history_locked_toast;
    d.history.notice_tone = CUI_TONE_WARNING;
    stop_fake(&fake);
    CHECK(start_fake(&fake, "histstale",
                     &(fake_opts){ .pid_value = 2223, .ks = "armed-ok",
                                   .events = "histstale",
                                   .mismatch_seq = 1 }, NULL));
    dashboard_refresh(fake.path, &d, 12.5);
    CHECK(d.history.ok == 1 && d.history.locked == 0 &&
          d.history.notice == NULL &&
          d.history.notice_tone == CUI_TONE_NEUTRAL);
    stop_fake(&fake);
    CHECK(start_fake(&fake, "histstale2",
                     &(fake_opts){ .pid_value = 2224, .ks = "armed-ok",
                                   .events = "histstale2" }, NULL));
    dashboard_refresh(fake.path, &d, 12.8);
    d.history.notice = text.history_unlocked_toast;
    d.history.notice_tone = CUI_TONE_SUCCESS;
    dashboard_refresh(fake.path, &d, 12.9);
    CHECK(d.history.ok == 1 && d.history.locked == 1 &&
          d.history.notice == NULL &&
          d.history.notice_tone == CUI_TONE_NEUTRAL);

    /* Daemon restart while already connected: a changed status pid clears
     * previously loaded forms and re-reads everything from the new daemon. */
    d.settings.ok = 1;
    d.settings.loaded = 1;
    d.reconnect.ok = 1;
    d.reconnect.loaded = 1;
    stop_fake(&fake);
    CHECK(start_fake(&fake, "three",
                     &(fake_opts){ .pid_value = 3333, .ks = "armed-ok",
                                   .events = "three" }, NULL));
    dashboard_refresh(fake.path, &d, 13.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED);
    CHECK(d.daemon_pid == 3333 && near(d.last_updated, 13.0));
    CHECK(strcmp(mw_json_str(&d.status, MW_IPC_F_KILLSWITCH), "armed-ok") == 0);
    CHECK(strstr(d.events, "event-three") != NULL);
    CHECK(d.settings.ok == 1 && d.settings.endpoint_count == 1 &&
          d.settings.loaded == 0 &&
          d.reconnect.ok == 0 && d.reconnect.loaded == 0);
    stop_fake(&fake);

    /* A dashboard action error clears when the kill-switch state it named
     * changes; unrelated status refreshes keep it, and info notices stay. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    CHECK(start_fake(&fake, "notice",
                     &(fake_opts){ .pid_value = 3334, .ks = "init",
                                   .events = "notice" }, NULL));
    dashboard_refresh(fake.path, &d, 13.5);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED && d.connected == 1);
    d.notice = "The kill switch is not armed.";
    d.notice_tone = CUI_TONE_DANGER;
    stop_fake(&fake);
    CHECK(start_fake(&fake, "notice",
                     &(fake_opts){ .pid_value = 3334, .ks = "init",
                                   .events = "notice" }, NULL));
    dashboard_refresh(fake.path, &d, 14.0);
    CHECK(d.notice != NULL && d.notice_tone == CUI_TONE_DANGER);
    stop_fake(&fake);
    CHECK(start_fake(&fake, "notice",
                     &(fake_opts){ .pid_value = 3334, .ks = "armed-ok",
                                   .events = "notice" }, NULL));
    dashboard_refresh(fake.path, &d, 14.5);
    CHECK(d.notice == NULL && d.notice_tone == CUI_TONE_NEUTRAL);
    d.notice = "Protection resumed.";
    d.notice_tone = CUI_TONE_INFO;
    stop_fake(&fake);
    CHECK(start_fake(&fake, "notice",
                     &(fake_opts){ .pid_value = 3334,
                                   .ks = "paused-by-user",
                                   .events = "notice" }, NULL));
    d.notice_until = 15.0 + MW_UI_NOTICE_LINGER_SEC;
    dashboard_refresh(fake.path, &d, 15.0);
    CHECK(d.notice != NULL && d.notice_tone == CUI_TONE_INFO);
    dashboard_refresh(fake.path, &d,
                      15.0 + MW_UI_NOTICE_LINGER_SEC - 0.1);
    CHECK(d.notice != NULL && d.notice_tone == CUI_TONE_INFO);
    dashboard_refresh(fake.path, &d, 15.0 + MW_UI_NOTICE_LINGER_SEC);
    CHECK(d.notice == NULL && d.notice_tone == CUI_TONE_NEUTRAL &&
          d.notice_until == 0.0);
    stop_fake(&fake);

    /* Version mismatch is distinct from unreachable and recovers after the
     * daemon is replaced with a matching build. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    CHECK(start_fake(&fake, "bad",
                     &(fake_opts){ .pid_value = 4444, .ks = "armed-ok",
                                   .events = "bad", .mismatch = 1 }, NULL));
    dashboard_refresh(fake.path, &d, 20.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_VERSION_MISMATCH);
    CHECK(d.connected == 0 && d.version_mismatch == 1);
    CHECK(d.link_backoff_ms == MW_UI_BACKOFF_MIN_MS &&
          near(d.link_retry_at, 21.0));
    stop_fake(&fake);
    CHECK(start_fake(&fake, "good",
                     &(fake_opts){ .pid_value = 5555, .ks = "armed-ok",
                                   .events = "good" }, NULL));
    dashboard_refresh(fake.path, &d, 21.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED && d.connected == 1);
    CHECK(d.daemon_pid == 5555 && d.version_mismatch == 0);
    stop_fake(&fake);

    /* Permission denied: the socket exists but is not reachable for this
     * user (root bypasses DAC, so this check needs an unprivileged uid). */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    CHECK(start_fake(&fake, "perm",
                     &(fake_opts){ .pid_value = 6666, .ks = "armed-ok",
                                   .events = "perm" }, NULL));
    if (geteuid() != 0) {
        CHECK(chmod(fake.path, 0000) == 0);
        dashboard_refresh(fake.path, &d, 30.0);
        CHECK(ui_link_state_of(&d) == UI_LINK_PERMISSION_DENIED);
        CHECK(d.connected == 0 && d.status_checked == 1);
        CHECK(d.link_backoff_ms == MW_UI_BACKOFF_MIN_MS);
        CHECK(chmod(fake.path, 0660) == 0);
    } else {
        printf("ui connection: permission-denied case skipped as root\n");
    }
    stop_fake(&fake);

    /* A real allow-list rejection accepts the connection and closes it
     * without reading a frame; the UI must still show permission denied. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    CHECK(start_fake(&fake, "reject",
                     &(fake_opts){ .pid_value = 6667, .ks = "armed-ok",
                                   .reject = 1 }, NULL));
    dashboard_refresh(fake.path, &d, 31.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTION_FAILED);
    CHECK(d.connected == 0 && d.status_checked == 1);
    stop_fake(&fake);

    /* A daemon ok:0 rejection in one reader must fail the refresh and not
     * mark the data fresh, even though the transport answered. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    CHECK(start_fake(&fake, "fresh",
                     &(fake_opts){ .pid_value = 1111, .ks = "armed-ok",
                                   .events = "one" }, NULL));
    dashboard_refresh(fake.path, &d, 10.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED &&
          near(d.last_updated, 10.0));
    stop_fake(&fake);
    CHECK(start_fake(&fake, "failhist",
                     &(fake_opts){ .pid_value = 1111, .ks = "armed-ok",
                                   .events = "one", .fail_history = 1 },
                     NULL));
    dashboard_refresh(fake.path, &d, 11.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTION_FAILED);
    CHECK(d.connected == 0 && d.have_updated == 1 &&
          near(d.last_updated, 10.0));
    CHECK(d.history.ok == 0 &&
          mw_json_str(&d.status, MW_IPC_F_KILLSWITCH) == NULL);
    stop_fake(&fake);

    /* RD profile dropdown: a failed profiles read must clear the cached
     * profiles_ok flags instead of leaving a stale select list/fallback. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_RULES;
    CHECK(start_fake(&fake, "ruleprofiles",
                     &(fake_opts){ .pid_value = 1120, .ks = "armed-ok",
                                   .events = "rules",
                                   .fail_profiles_after = 1 }, NULL));
    dashboard_refresh(fake.path, &d, 10.0);
    CHECK(d.connected == 1 && d.rules.profiles_ok == 1);
    dashboard_refresh(fake.path, &d, 11.0);
    CHECK(d.rules.profiles_ok == 0);
    stop_fake(&fake);

    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_BROWSER;
    CHECK(start_fake(&fake, "browserprofiles",
                     &(fake_opts){ .pid_value = 1121, .ks = "armed-ok",
                                   .events = "browser",
                                   .fail_profiles_after = 1 }, NULL));
    dashboard_refresh(fake.path, &d, 10.0);
    CHECK(d.connected == 1 && d.browser.profiles.ok == 1);
    /* Leave and reopen the tab: a fresh read fails and must clear the flag
     * instead of leaving the previous list marked usable. */
    d.tab = MW_PAGE_DASHBOARD;
    dashboard_refresh(fake.path, &d, 10.5);
    d.tab = MW_PAGE_BROWSER;
    dashboard_refresh(fake.path, &d, 11.0);
    CHECK(d.browser.profiles.ok == 0);
    stop_fake(&fake);

    /* A new site mismatch asks the window to come forward once, not on
     * every refresh of the same pending mismatch. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    CHECK(start_fake(&fake, "sitemismatch",
                     &(fake_opts){ .pid_value = 1130, .ks = "armed-ok",
                                   .events = "one", .mismatch_seq = 9 },
                     NULL));
    dashboard_refresh(fake.path, &d, 10.0);
    CHECK(d.connected == 1 && d.history.mismatch_dialog == 1 &&
          d.history.mismatch_raise == 1 && d.history.mismatch_seen == 9);
    d.history.mismatch_raise = false;
    dashboard_refresh(fake.path, &d, 11.0);
    CHECK(d.history.mismatch_raise == 0 && d.history.mismatch_dialog == 1);
    stop_fake(&fake);

    /* A cleared mismatch (new seq, empty site) advances the seen marker
     * without raising the window for a dialog that would not render. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    CHECK(start_fake(&fake, "sitemismatchempty",
                     &(fake_opts){ .pid_value = 1131, .ks = "armed-ok",
                                   .events = "one", .mismatch_seq = 5,
                                   .mismatch_empty = 1 }, NULL));
    dashboard_refresh(fake.path, &d, 10.0);
    CHECK(d.connected == 1 && d.history.mismatch_seen == 5 &&
          d.history.mismatch_dialog == 0 && d.history.mismatch_raise == 0);
    stop_fake(&fake);

    /* Slow-but-answering daemon: each reply is under the 250 ms per-call
     * limit, but the whole refresh must stop at its 400 ms cycle budget
     * rather than running a long chain of sequential calls. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    (void)unlink(log_path);
    CHECK(start_fake(&fake, "slow",
                     &(fake_opts){ .pid_value = 1112, .ks = "armed-ok",
                                   .events = "slow", .delay_ms = 100 },
                     log_path));
    {
        double t0 = mono_secs();
        double elapsed;
        int requests;

        dashboard_refresh(fake.path, &d, 32.0);
        elapsed = mono_secs() - t0;
        requests = count_lines(log_path);
        CHECK(ui_link_state_of(&d) == UI_LINK_UNRESPONSIVE);
        CHECK(d.connected == 0 && d.status_checked == 1);
        CHECK(elapsed < 0.85);
        CHECK(requests > 0 && requests < 6);
    }
    stop_fake(&fake);
    (void)unlink(log_path);

    /* Actions outside a refresh cycle keep the normal timeout: a valid
     * 400 ms reply must not be failed by the refresh cycle's 250 ms limit. */
    memset(&d, 0, sizeof d);
    CHECK(start_fake(&fake, "action",
                     &(fake_opts){ .pid_value = 1113, .ks = "armed-ok",
                                   .delay_ms = 400 }, NULL));
    {
        double t0 = mono_secs();
        double elapsed;
        int rc = send_control(fake.path,
                              "{\"id\":38,\"cmd\":\"panic\"}", 38);

        elapsed = mono_secs() - t0;
        CHECK(rc == -1); /* the fake rejects panic, but only after 400 ms */
        CHECK(elapsed >= 0.35 && elapsed < 1.5);
    }
    stop_fake(&fake);

    /* Slow 500 ms replies: the UI must bound the refresh, report unresponsive
     * honestly, then recover by itself when a fast daemon returns. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    CHECK(start_fake(&fake, "slow500",
                     &(fake_opts){ .pid_value = 1115, .ks = "armed-ok",
                                   .events = "slow500", .delay_ms = 500 },
                     NULL));
    {
        double t0 = mono_secs();
        double elapsed;

        dashboard_refresh(fake.path, &d, 33.0);
        elapsed = mono_secs() - t0;
        CHECK(ui_link_state_of(&d) == UI_LINK_UNRESPONSIVE);
        CHECK(d.connected == 0 && d.status_checked == 1);
        CHECK(elapsed < 0.9);
    }
    stop_fake(&fake);
    CHECK(start_fake(&fake, "slow500",
                     &(fake_opts){ .pid_value = 1116, .ks = "armed-ok",
                                   .events = "slow500ok", .delay_ms = 0 },
                     NULL));
    dashboard_refresh(fake.path, &d, 33.5); /* still inside backoff */
    CHECK(ui_link_state_of(&d) == UI_LINK_UNRESPONSIVE);
    dashboard_refresh(fake.path, &d, 35.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED && d.connected == 1);
    CHECK(strstr(d.events, "slow500ok") != NULL);
    stop_fake(&fake);

    /* Already connected: a brief daemon timeout (main-loop busy in an IP
     * check) keeps the last data instead of flashing unreachable; a
     * persistent timeout still reports unresponsive after the grace period. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    CHECK(start_fake(&fake, "busygrace",
                     &(fake_opts){ .pid_value = 1120, .ks = "armed-ok",
                                   .events = "steady" }, NULL));
    dashboard_refresh(fake.path, &d, 80.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED && d.connected == 1);
    CHECK(d.last_updated == 80.0);
    stop_fake(&fake);
    CHECK(start_fake(&fake, "busygrace",
                     &(fake_opts){ .pid_value = 1120, .ks = "armed-ok",
                                   .events = "steady", .delay_ms = 500 },
                     NULL));
    dashboard_refresh(fake.path, &d, 81.0);
    CHECK(daemon_client_last_error() == MW_ERR_TIMEOUT);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED && d.connected == 1);
    CHECK(d.last_updated == 80.0);
    CHECK(d.link_transient_since == 81.0);
    CHECK(strcmp(mw_json_str(&d.status, MW_IPC_F_KILLSWITCH), "armed-ok") ==
          0);
    stop_fake(&fake);
    CHECK(start_fake(&fake, "busygrace",
                     &(fake_opts){ .pid_value = 1120, .ks = "armed-ok",
                                   .events = "steady" }, NULL));
    dashboard_refresh(fake.path, &d, 82.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED && d.connected == 1);
    CHECK(d.last_updated == 82.0 && d.link_transient_since == 0.0);
    stop_fake(&fake);
    CHECK(start_fake(&fake, "busygrace",
                     &(fake_opts){ .pid_value = 1120, .ks = "armed-ok",
                                   .hang = 1 }, NULL));
    dashboard_refresh(fake.path, &d, 90.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED && d.connected == 1);
    CHECK(d.link_transient_since == 90.0);
    dashboard_refresh(fake.path, &d, 154.9);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED && d.connected == 1);
    dashboard_refresh(fake.path, &d, 155.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_UNRESPONSIVE && d.connected == 0);
    CHECK(d.link_transient_since == 0.0);
    stop_fake(&fake);

    /* Mid-cycle timeout after hello/status: fields read before the timeout
     * stay intact instead of being zeroed/blanked while still connected. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    CHECK(start_fake(&fake, "partialtimeout",
                     &(fake_opts){ .pid_value = 1130, .ks = "armed-ok",
                                   .events = "before-timeout" }, NULL));
    dashboard_refresh(fake.path, &d, 160.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED && d.connected == 1);
    CHECK(strstr(d.events, "event-before-timeout") != NULL);
    stop_fake(&fake);
    CHECK(start_fake(&fake, "partialtimeout",
                     &(fake_opts){ .pid_value = 1130, .ks = "armed-ok",
                                   .events = "after-timeout",
                                   .delay_cmd = "events", .delay_ms = 500 },
                     NULL));
    dashboard_refresh(fake.path, &d, 161.0);
    CHECK(daemon_client_last_error() == MW_ERR_TIMEOUT);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED && d.connected == 1);
    CHECK(d.events_ok == 1 && d.history.ok == 1 &&
          d.settings.ok == 1);
    CHECK(strstr(d.events, "event-before-timeout") != NULL);
    CHECK(near(d.last_updated, 160.0));
    stop_fake(&fake);
    CHECK(start_fake(&fake, "partialtimeout",
                     &(fake_opts){ .pid_value = 1130, .ks = "armed-ok",
                                   .events = "recovered" }, NULL));
    dashboard_refresh(fake.path, &d, 162.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED && d.connected == 1);
    CHECK(strstr(d.events, "event-recovered") != NULL);
    CHECK(near(d.last_updated, 162.0) && d.link_transient_since == 0.0);
    stop_fake(&fake);

    /* Daemon killed mid-request: a closed connection is a bounded failure,
     * clears stale data, and a replacement daemon recovers after backoff. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    CHECK(start_fake(&fake, "killmid",
                     &(fake_opts){ .pid_value = 1117, .ks = "armed-ok",
                                   .events = "kill", .kill_mid = 1 },
                     NULL));
    {
        double t0 = mono_secs();
        double elapsed;

        dashboard_refresh(fake.path, &d, 60.0);
        elapsed = mono_secs() - t0;
        CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTION_FAILED);
        CHECK(d.connected == 0 && d.status_checked == 1);
        CHECK(d.events[0] == '\0');
        CHECK(elapsed < 0.9);
    }
    stop_fake(&fake);
    CHECK(start_fake(&fake, "killmid",
                     &(fake_opts){ .pid_value = 1118, .ks = "armed-ok",
                                   .events = "after-kill", .delay_ms = 0 },
                     NULL));
    dashboard_refresh(fake.path, &d, 62.0);
    CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED && d.connected == 1);
    CHECK(strstr(d.events, "after-kill") != NULL);
    stop_fake(&fake);

    /* Two independent UI clients connected to the same daemon at once. */
    CHECK(start_fake(&fake, "twoui",
                     &(fake_opts){ .pid_value = 1119, .ks = "armed-ok",
                                   .events = "two-ui" }, NULL));
    {
        pid_t kids[2];
        int k;

        for (k = 0; k < 2; k++) {
            kids[k] = fork();
            if (kids[k] == 0) {
                dashboard_state two;
                int rc = 1;

                memset(&two, 0, sizeof two);
                two.tab = MW_PAGE_DASHBOARD;
                dashboard_refresh(fake.path, &two, 70.0);
                if (ui_link_state_of(&two) == UI_LINK_CONNECTED &&
                    two.connected && two.daemon_pid == 1119 &&
                    strstr(two.events, "two-ui") != NULL)
                    rc = 0;
                _exit(rc);
            }
            CHECK(kids[k] > 0);
        }
        for (k = 0; k < 2; k++) {
            int status = -1;

            if (kids[k] > 0)
                CHECK(waitpid(kids[k], &status, 0) == kids[k] &&
                      WIFEXITED(status) && WEXITSTATUS(status) == 0);
        }
    }
    stop_fake(&fake);

    /* Hung daemon: accepts the connection and never replies. The refresh
     * returns after the short UI timeout, reports unresponsive, and does not
     * retry until the backoff deadline. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    CHECK(start_fake(&fake, "hang",
                     &(fake_opts){ .pid_value = 7777, .ks = "armed-ok",
                                   .events = "hang", .hang = 1 }, NULL));
    {
        double t0 = mono_secs();
        double elapsed;

        dashboard_refresh(fake.path, &d, 40.0);
        elapsed = mono_secs() - t0;
        CHECK(ui_link_state_of(&d) == UI_LINK_UNRESPONSIVE);
        CHECK(d.connected == 0 && d.status_checked == 1);
        CHECK(d.link_backoff_ms == MW_UI_BACKOFF_MIN_MS &&
              near(d.link_retry_at, 41.0));
        CHECK(elapsed < 0.9);
        t0 = mono_secs();
        dashboard_refresh(fake.path, &d, 40.5);
        elapsed = mono_secs() - t0;
        CHECK(elapsed < 0.05);
        CHECK(ui_link_state_of(&d) == UI_LINK_UNRESPONSIVE);
    }
    stop_fake(&fake);

    /* Polling cost measurement (TD7): one connected dashboard refresh sends
     * a small fixed number of IPC requests and stays far below one second. */
    memset(&d, 0, sizeof d);
    d.tab = MW_PAGE_DASHBOARD;
    (void)unlink(log_path);
    CHECK(start_fake(&fake, "measure",
                     &(fake_opts){ .pid_value = 8888, .ks = "armed-ok",
                                   .events = "measure" }, log_path));
    {
        double t0 = mono_secs();
        double elapsed;
        int requests;

        dashboard_refresh(fake.path, &d, 50.0);
        elapsed = mono_secs() - t0;
        requests = count_lines(log_path);
        printf("ui connection: refresh=%d requests, %.2f ms (1 Hz polling)\n",
               requests, elapsed * 1000.0);
        CHECK(ui_link_state_of(&d) == UI_LINK_CONNECTED);
        CHECK(requests > 0 && requests <= 12);
        CHECK(elapsed < 0.5);
        /* Opening Settings adds its tab reads; still a small fixed cost. */
        {
            FILE *trunc = fopen(log_path, "w");

            if (trunc)
                (void)fclose(trunc);
            d.tab = MW_PAGE_SETTINGS;
            t0 = mono_secs();
            dashboard_refresh(fake.path, &d, 51.0);
            elapsed = mono_secs() - t0;
            requests = count_lines(log_path);
            printf("ui connection: settings refresh=%d requests, %.2f ms\n",
                   requests, elapsed * 1000.0);
            CHECK(requests > 6 && requests <= 20);
            CHECK(elapsed < 0.5);
        }
        /* Leak selftest loading is no longer inside the refresh cycle. */
        {
            FILE *trunc = fopen(log_path, "w");

            if (trunc)
                (void)fclose(trunc);
            d.tab = MW_PAGE_LEAK;
            d.leak.checked = 0;
            t0 = mono_secs();
            dashboard_refresh(fake.path, &d, 52.0);
            elapsed = mono_secs() - t0;
            printf("ui connection: leak tab refresh=%d requests, %.2f ms\n",
                   count_lines(log_path), elapsed * 1000.0);
            CHECK(!log_has(log_path, "selftest"));
            CHECK(d.leak.checked == 0);
            CHECK(elapsed < 0.5);
        }
    }
    stop_fake(&fake);

    /* Async result path: a worker-mutated arg is carried back to the parent
     * callback (shared mapping), along with the int result. */
    memset(&d, 0, sizeof d);
    test_mutate_seen = 0;
    test_mutate_rc = 0;
    ui_action_set_async(1);
    {
        int input = 0;
        double t0 = mono_secs();

        CHECK(ui_action_submit(NULL, &d, missing, test_mutate_worker, &input,
                               sizeof input, test_mutate_done) == 1);
        while (test_mutate_rc == 0 && mono_secs() - t0 < 2.0) {
            usleep(10000);
            ui_action_poll(NULL, &d);
        }
        CHECK(test_mutate_rc == 7);
        CHECK(test_mutate_seen == 42);
        CHECK(test_mutate_rc == 7);
        CHECK(ui_action_busy() == 0);
    }
    /* A killed/abnormal worker must not overwrite the parent snapshot with
     * the zero/unfinished shared mapping. */
    {
        int input = 5;
        double t0 = mono_secs();

        test_crash_seen = -1;
        test_crash_rc = 1;
        CHECK(ui_action_submit(NULL, &d, missing, test_crash_worker, &input,
                               sizeof input, test_crash_done) == 1);
        while (test_crash_seen == -1 && mono_secs() - t0 < 2.0) {
            usleep(10000);
            ui_action_poll(NULL, &d);
        }
        CHECK(test_crash_seen == 5);
        CHECK(test_crash_rc == 0);
        CHECK(ui_action_busy() == 0);
    }
    ui_action_set_async(0);

    /* Async action path: submit returns immediately, multiple actions may be
     * in flight (so Panic is not dropped behind another action), and the
     * frame loop polling gets the 400 ms results later without blocking. */
    memset(&d, 0, sizeof d);
    test_action_done_called = 0;
    test_action_rc = 0;
    CHECK(start_fake(&fake, "async-action",
                     &(fake_opts){ .pid_value = 1114, .ks = "armed-ok",
                                   .delay_ms = 400 }, NULL));
    {
        double t0, elapsed;
        int started1, started2;

        ui_action_set_async(1);
        t0 = mono_secs();
        started1 = ui_action_submit(NULL, &d, fake.path,
                                    test_action_worker, NULL, 0,
                                    test_action_done);
        started2 = ui_action_submit(NULL, &d, fake.path,
                                    test_action_worker, NULL, 0,
                                    test_action_done);
        elapsed = mono_secs() - t0;
        CHECK(started1 == 1 && started2 == 1);
        CHECK(elapsed < 0.1);
        CHECK(ui_action_busy() == 1);
        CHECK(test_action_done_called == 0);
        while (test_action_done_called < 2 &&
               mono_secs() - t0 < 3.0) {
            usleep(10000);
            ui_action_poll(NULL, &d);
        }
        elapsed = mono_secs() - t0;
        CHECK(test_action_done_called == 2);
        CHECK(test_action_rc == -1);
        CHECK(strstr(test_action_error, "unsupported") != NULL);
        CHECK(strstr(test_action_error, "Fix:") != NULL);
        CHECK(elapsed >= 0.35 && elapsed < 2.5);
        CHECK(ui_action_busy() == 0);
        ui_action_set_async(0);
    }
    stop_fake(&fake);
    (void)unlink(log_path);

    if (failed) {
        printf("ui connection: %d check(s) failed\n", failed);
        return 1;
    }
    printf("ui connection: all checks passed\n");
    return 0;
}
