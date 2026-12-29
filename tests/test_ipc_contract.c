/* D1 IPC contract test: enumerates every command from mw/ipc_proto.h and
 * round-trips a request against the real daemon, plus envelope error replies
 * and the version handshake. Wire field names in this test are literal on
 * purpose: the header is the production contract, this file is its fixture. */
#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/ipc_proto.h>
#include <mw/json.h>
#include <mw/version.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

typedef struct contract_case {
    const char *cmd;
    const char *fields;      /* JSON members appended after "cmd" */
    int expect_ok;           /* 1 = ok reply, 0 = error reply */
    const char *reply_field; /* required reply field when ok (or NULL) */
} contract_case;

static const contract_case cases[] = {
    { "hello", ",\"protocol\":1", 1, "version" },
    { "status", "", 1, "status" },
    { "events", "", 1, "events" },
    { "events-export", ",\"offset\":0", 1, "chunk" },
    { "unsafe-periods", "", 1, "periods" },
    { "selftest", ",\"index\":0", 1, "status" },
    { "diagnostics", "", 1, "entries" },
    { "settings", "", 1, "interval" },
    { "set-settings", ",\"interval\":30,\"endpoint_count\":0", 1, NULL },
    { "ip-check", "", 0, NULL },
    { "kill-switch-settings", "", 1, "enabled" },
    { "set-kill-switch",
      ",\"enabled\":1,\"expected\":\"198.51.100.7\",\"allow_lan\":0,"
      "\"allow_ipv6_tunnel\":0,\"block_on_stop\":0,\"pin_count\":0,"
      "\"exempt_count\":0,\"auto_resume\":30", 1, NULL },
    { "reconnect-settings", "", 1, "enabled" },
    { "set-reconnect",
      ",\"enabled\":1,\"argc\":1,\"arg0\":\"/bin/true\"", 1, NULL },
    { "reconnect-run", "", 1, "exit_ok" },
    { "profiles", "", 1, "profiles" },
    { "set-profiles",
      ",\"profiles\":\"home|||follow-ip||\"", 1, NULL },
    { "rules", "", 1, "rules" },
    { "set-rules",
      ",\"rules\":\"site|bank.example|profile|home\"", 1, NULL },
    { "apps", "", 1, "apps" },
    { "set-apps",
      ",\"apps\":\"browser|/bin/true||home|0\"", 1, NULL },
    { "browser-context", ",\"host\":\"bank.example\"", 1, "mode" },
    { "site-visit", ",\"host\":\"bank.example\"", 1, "blocked" },
    { "browser-status", "", 1, "mode" },
    { "set-browser-mode", ",\"mode\":0", 1, NULL },
    { "history-status", "", 1, "locked" },
    { "tz-status", "", 1, "readable" },
    { "tz-set", ",\"zone\":\"UTC\"", 1, NULL },
    { "tz-restore", "", 1, NULL },
    { "tz-settings", ",\"revert_on_exit\":1,\"follow_profile\":0", 1, NULL },
    { "launch-prep", ",\"profile\":\"home\"", 1, "group" },
    { "site-mismatches", "", 1, "seq" },
    { "create-history",
      ",\"passphrase_hex\":\"70617373776f7264313233\"", 0, NULL },
    { "lock-history", "", 1, NULL },
    { "unlock-history", ",\"use_key\":1", 1, NULL },
    { "history-sites", ",\"offset\":0", 1, "next" },
    { "forget-site", ",\"host\":\"not-there.example\"", 0, NULL },
    { "wipe-history", "", 1, NULL },
    { "site-action", ",\"site\":\"example.com\",\"mode\":0", 0, NULL },
    { "dns-settings", "", 1, "enabled" },
    { "set-dns",
      ",\"enabled\":0,\"mode\":0,\"takeover\":0,\"listen\":\"\","
      "\"upstream\":\"\",\"doh\":\"\",\"dot\":\"\"", 1, NULL },
    { "geo-settings", "", 1, "mode" },
    { "set-geo", ",\"mode\":0,\"url\":\"\",\"path\":\"\"", 1, NULL },
    { "reputation-settings", "", 1, "result" },
    { "set-reputation", ",\"enabled\":0,\"count\":0", 1, NULL },
    { "reputation-run", "", 0, NULL },
    { "appearance-settings", "", 1, "theme" },
    { "set-appearance",
      ",\"theme\":1,\"accent\":0,\"reduce_motion\":0", 1, NULL },
    { "subscribe", "", 1, "subscribed" },
    /* INIT cannot pause; panic latches blocked, resume arms, then pause. */
    { "panic", "", 1, NULL },
    { "resume", "", 1, NULL },
    { "pause", ",\"seconds\":1", 1, NULL },
    /* Terminal: stops the daemon cleanly after its ok reply is flushed. */
    { "service-stop", "", 1, NULL },
};

static void wait_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static int wait_socket(const char *path)
{
    int i;

    for (i = 0; i < 500; i++) {
        mw_ipc_conn *probe = NULL;

        if (mw_ipc_client_connect(path, &probe) == MW_OK) {
            mw_ipc_conn_close(probe);
            return 1;
        }
        wait_ms(10);
    }
    return 0;
}

/* Sends one raw body and parses any reply. Returns 1 when a valid JSON
 * object came back (ok may be 0), 0 on transport/parse failure. */
static int send_raw(const char *socket_path, const char *body,
                    mw_json_obj *reply)
{
    mw_ipc_conn *conn = NULL;
    const void *rb = NULL;
    size_t rlen = 0;
    mw_err rc;

    rc = mw_ipc_client_connect(socket_path, &conn);
    if (rc != MW_OK)
        return 0;
    rc = mw_ipc_conn_send(conn, body, strlen(body));
    if (rc == MW_OK)
        rc = mw_ipc_conn_recv(conn, &rb, &rlen);
    if (rc == MW_OK)
        rc = mw_json_parse(rb, rlen, reply);
    mw_ipc_conn_close(conn);
    return rc == MW_OK;
}

static int write_text(const char *path, const char *text)
{
    FILE *fp = fopen(path, "w");

    if (!fp)
        return 0;
    if (fputs(text, fp) < 0 || fclose(fp) != 0)
        return 0;
    return chmod(path, 0600) == 0;
}

/* Every command in the header must appear exactly once in the table. */
static void check_table_covers_header(void)
{
    static const char *const header_cmds[] = {
#define X(cmd) cmd,
        MW_IPC_COMMAND_LIST(X)
#undef X
    };
    size_t i, j, hits;

    MW_CHECK(sizeof header_cmds / sizeof header_cmds[0] ==
             sizeof cases / sizeof cases[0]);
    for (i = 0; i < sizeof header_cmds / sizeof header_cmds[0]; i++) {
        hits = 0;
        for (j = 0; j < sizeof cases / sizeof cases[0]; j++)
            if (strcmp(header_cmds[i], cases[j].cmd) == 0)
                hits++;
        MW_CHECK(hits == 1);
    }
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        MW_CHECK(strlen(cases[i].cmd) + 1 <= MW_IPC_MAX_CMD);
        for (j = i + 1; j < sizeof cases / sizeof cases[0]; j++)
            MW_CHECK(strcmp(cases[i].cmd, cases[j].cmd) != 0);
    }
    MW_CHECK(MW_IPC_FRAME_VERSION == 1);
    MW_CHECK(MW_IPC_PROTO_VERSION == 1);
    MW_CHECK(MW_IPC_MAX_BODY == 64u * 1024u);
    MW_CHECK(MW_IPC_MAX_MEMBERS == 31);
    MW_CHECK(MW_IPC_MAX_KEY == 32);
    MW_CHECK(MW_IPC_MAX_STRING == 16385);
    MW_CHECK(MW_IPC_MAX_CMD == 24);
    MW_CHECK(MW_IPC_MAX_CODE == 32);
    MW_CHECK(MW_IPC_MAX_ERROR == 128);
    MW_CHECK(MW_IPC_MAX_VERSION == 32);
}

static void check_reply_error(const char *label, const mw_json_obj *reply,
                              uint64_t want_id, const char *want_err,
                              const char *want_code)
{
    uint64_t id = 0, ok = 0;
    const char *err = mw_json_str(reply, "error");
    const char *code = mw_json_str(reply, "code");

    if (!mw_json_uint(reply, "id", &id) || id != want_id)
        fprintf(stderr, "%s: wrong id\n", label);
    MW_CHECK(mw_json_uint(reply, "id", &id) && id == want_id);
    MW_CHECK(mw_json_uint(reply, "ok", &ok) && ok == 0);
    MW_CHECK(err != NULL && err[0] != '\0');
    MW_CHECK(code != NULL && code[0] != '\0');
    if (want_err)
        MW_CHECK_STR(err, want_err);
    if (want_code)
        MW_CHECK_STR(code, want_code);
}

int main(int argc, char **argv)
{
    char dir[] = MW_TEST_TMP_DIR "/ipc-contract-XXXXXX";
    char sock[256], logp[256], prof[256], rules[256], apps[256];
    char hist[256], cfg[256], cg[256], tzfile[256], tzfail[256];
    pid_t pid;
    int wst = 0, n, i;
    mw_json_obj reply;

    mw_test_sandbox_enter(argc, argv);
    if (!mkdtemp(dir))
        return 1;
    n = snprintf(sock, sizeof sock, "%s/daemon.sock", dir);
    if (n < 0 || (size_t)n >= sizeof sock)
        return 1;
    (void)snprintf(logp, sizeof logp, "%s/events.log", dir);
    (void)snprintf(prof, sizeof prof, "%s/profiles.conf", dir);
    (void)snprintf(rules, sizeof rules, "%s/rules.conf", dir);
    (void)snprintf(apps, sizeof apps, "%s/apps.conf", dir);
    (void)snprintf(hist, sizeof hist, "%s/history.bin", dir);
    (void)snprintf(cfg, sizeof cfg, "%s/settings.conf", dir);
    (void)snprintf(cg, sizeof cg, "%s/cgroup", dir);
    (void)snprintf(tzfile, sizeof tzfile, "%s/tz.current", dir);
    (void)snprintf(tzfail, sizeof tzfail, "%s/tz.fail", dir);
    MW_CHECK(mkdir(cg, 0755) == 0);
    {
        char run_parent[320], home_group[384], procs_path[420];
        FILE *pf;

        (void)snprintf(run_parent, sizeof run_parent, "%s/steadipie-run",
                       cg);
        (void)snprintf(home_group, sizeof home_group, "%s/home", run_parent);
        (void)snprintf(procs_path, sizeof procs_path, "%s/cgroup.procs",
                       home_group);
        MW_CHECK(mkdir(run_parent, 0755) == 0);
        MW_CHECK(mkdir(home_group, 0755) == 0);
        pf = fopen(procs_path, "w");
        MW_CHECK(pf != NULL);
        if (pf)
            (void)fclose(pf);
    }
    MW_CHECK(write_text(prof, "home|||follow-ip||\n"));
    MW_CHECK(write_text(rules, "site|bank.example|profile|home\n"));
    MW_CHECK(write_text(apps, "browser|/bin/true||home|0\n"));
    MW_CHECK(write_text(tzfile, "UTC"));
    MW_CHECK(write_text(logp, ""));
    MW_CHECK(setenv("MW_TZ_MOCK_FILE", tzfile, 1) == 0);
    MW_CHECK(setenv("MW_TZ_MOCK_FAIL_FILE", tzfail, 1) == 0);

    check_table_covers_header();

    pid = fork();
    if (pid == 0) {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", sock, "--log",
              logp, "--profiles", prof, "--rules", rules, "--apps", apps,
              "--history", hist, "--config", cfg, "--kill-switch",
              "--expect-ip", "198.51.100.7", "--auto-resume", "30",
              "--fw-backend", "mock", "--tz-backend", "mock",
              "--cgroup-root", cg, (char *)NULL);
        _exit(127);
    }
    MW_CHECK(pid > 0);
    if (pid <= 0)
        return 1;
    if (!wait_socket(sock)) {
        (void)kill(pid, SIGTERM);
        (void)waitpid(pid, &wst, 0);
        MW_CHECK(!"daemon socket never became connectable");
        return 1;
    }

    for (i = 0; i < (int)(sizeof cases / sizeof cases[0]); i++) {
        const contract_case *c = &cases[i];
        char body[1024];
        uint64_t id = 1000u + (uint64_t)i;
        uint64_t got_id = 0, ok = 0;
        uint64_t num = 0;

        n = snprintf(body, sizeof body,
                     "{\"id\":%llu,\"cmd\":\"%s\"%s}",
                     (unsigned long long)id, c->cmd, c->fields);
        MW_CHECK(n > 0 && (size_t)n < sizeof body);
        if (n <= 0 || (size_t)n >= sizeof body)
            continue;
        if (strcmp(c->cmd, "service-stop") == 0)
            continue; /* terminal command exercised after error cases */
        if (!send_raw(sock, body, &reply)) {
            fprintf(stderr, "contract: %s got no reply\n", c->cmd);
            MW_CHECK(0);
            continue;
        }
        if (!mw_json_uint(&reply, "id", &got_id) || got_id != id) {
            fprintf(stderr, "contract: %s wrong id\n", c->cmd);
            MW_CHECK(0);
            continue;
        }
        if (!mw_json_uint(&reply, "ok", &ok)) {
            fprintf(stderr, "contract: %s missing ok\n", c->cmd);
            MW_CHECK(0);
            continue;
        }
        if (c->expect_ok) {
            if (ok != 1) {
                fprintf(stderr, "contract: %s failed: %s\n", c->cmd,
                        mw_json_str(&reply, "error") ?
                        mw_json_str(&reply, "error") : "(no error)");
            }
            MW_CHECK(ok == 1);
            if (c->reply_field) {
                int has = mw_json_str(&reply, c->reply_field) != NULL ||
                          mw_json_uint(&reply, c->reply_field, &num);
                if (!has)
                    fprintf(stderr, "contract: %s missing field %s\n",
                            c->cmd, c->reply_field);
                MW_CHECK(has);
            }
            if (strcmp(c->cmd, "hello") == 0) {
                const char *ver = mw_json_str(&reply, "version");

                MW_CHECK(mw_json_uint(&reply, "protocol", &num) &&
                         num == MW_IPC_PROTO_VERSION);
                MW_CHECK_STR(ver, mw_version());
            }
        } else {
            const char *err = mw_json_str(&reply, "error");
            const char *code = mw_json_str(&reply, "code");

            if (ok != 0) {
                fprintf(stderr, "contract: %s unexpectedly succeeded\n",
                        c->cmd);
            }
            MW_CHECK(ok == 0);
            MW_CHECK(err != NULL && err[0] != '\0');
            MW_CHECK(code != NULL && code[0] != '\0');
        }
    }

    /* launch-prep moved the peer process (this test) into the fake cgroup. */
    {
        char procs_path[420], line[64];
        FILE *pf;

        (void)snprintf(procs_path, sizeof procs_path,
                       "%s/steadipie-run/home/cgroup.procs", cg);
        pf = fopen(procs_path, "r");
        MW_CHECK(pf != NULL);
        if (pf) {
            char *got = fgets(line, sizeof line, pf);

            MW_CHECK(got != NULL);
            MW_CHECK(got && strtoul(line, NULL, 10) == (unsigned long)getpid());
            MW_CHECK(fclose(pf) == 0);
        }
    }

    /* Envelope error replies and the hello mismatch path. */
    if (send_raw(sock, "{\"id\":7", &reply))
        check_reply_error("malformed", &reply, 0, "bad request",
                          "bad_request");
    else
        MW_CHECK(0);
    if (send_raw(sock, "{\"id\":77}", &reply))
        check_reply_error("missing cmd", &reply, 77, "missing cmd",
                          "missing_cmd");
    else
        MW_CHECK(0);
    if (send_raw(sock, "{\"id\":78,\"cmd\":\"no-such-command\"}", &reply))
        check_reply_error("unknown cmd", &reply, 78, "unknown command",
                          "unknown_command");
    else
        MW_CHECK(0);
    if (send_raw(sock,
                 "{\"id\":79,\"cmd\":\"hello\",\"protocol\":999}",
                 &reply)) {
        const char *ver = mw_json_str(&reply, "version");
        uint64_t protocol = 0;

        check_reply_error("hello mismatch", &reply, 79, "version mismatch",
                          "version_mismatch");
        MW_CHECK(mw_json_uint(&reply, "protocol", &protocol) &&
                 protocol == MW_IPC_PROTO_VERSION);
        MW_CHECK_STR(ver, mw_version());
    } else {
        MW_CHECK(0);
    }
    if (send_raw(sock, "{\"id\":80,\"cmd\":\"hello\"}", &reply)) {
        const char *ver = mw_json_str(&reply, "version");
        uint64_t protocol = 0;

        check_reply_error("hello missing protocol", &reply, 80,
                          "version mismatch", "version_mismatch");
        MW_CHECK(mw_json_uint(&reply, "protocol", &protocol) &&
                 protocol == MW_IPC_PROTO_VERSION);
        MW_CHECK_STR(ver, mw_version());
    } else {
        MW_CHECK(0);
    }
    if (send_raw(sock,
                 "{\"id\":81,\"cmd\":\"set-settings\",\"interval\":0,"
                 "\"endpoint_count\":0}", &reply))
        check_reply_error("handler error", &reply, 81, "interval out of range",
                          "failed");
    else
        MW_CHECK(0);

    /* Dashboard service switch: ok reply arrives, then clean exit status 0. */
    if (send_raw(sock, "{\"id\":500,\"cmd\":\"service-stop\"}", &reply)) {
        uint64_t id = 0, ok = 0;

        MW_CHECK(mw_json_uint(&reply, "id", &id) && id == 500);
        MW_CHECK(mw_json_uint(&reply, "ok", &ok) && ok == 1);
    } else {
        MW_CHECK(!"service-stop got no reply");
    }
    {
        int exited = 0;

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
    }
    if (mw_test_failures)
        return 1;
    printf("ipc contract: %zu commands checked\n",
           sizeof cases / sizeof cases[0]);
    return 0;
}
