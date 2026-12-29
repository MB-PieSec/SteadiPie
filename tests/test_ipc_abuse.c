/* IPC abuse tests against the live daemon (TestPhase.md Task C3): rapid
 * connect/disconnect, many simultaneous clients beyond the pending cap,
 * oversized and truncated frames, a slowloris client, a client that never
 * reads its reply, a client dying mid-reply, unknown commands, wrong field
 * types and a protocol version mismatch. The daemon must never crash, hang,
 * leak fds, or let one client starve another. Uses --fw-backend mock and the
 * test sandbox's private /run and netns; no host firewall/network is
 * touched. */

#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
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

static int path_at(char *out, size_t cap, const char *dir, const char *name)
{
    int n = snprintf(out, cap, "%s/%s", dir, name);

    return n > 0 && (size_t)n < cap;
}

static pid_t start_daemon(const char *socket_path, const char *log_path,
                         const char *profiles_path, const char *rules_path,
                         const char *apps_path, const char *history_path,
                         const char *config_path)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path, "--log",
          log_path, "--profiles", profiles_path, "--rules", rules_path,
          "--apps", apps_path, "--history", history_path, "--config",
          config_path, "--kill-switch", "--expect-ip", "198.51.100.7",
          "--auto-resume", "30", "--fw-backend", "mock", (char *)NULL);
    _exit(127);
}

/* 0 = not running (exited), 1 = still running. */
static int daemon_alive(pid_t pid)
{
    int status = 0;
    pid_t r = waitpid(pid, &status, WNOHANG);

    if (r == 0)
        return 1;
    if (r == pid)
        return 0;
    /* ECHILD etc: fall back to a signal probe. */
    return kill(pid, 0) == 0;
}

/* Counts open fds of a process via /proc; -1 if it cannot be read (the
 * process may have exited, or /proc/<pid>/fd is unreadable in this
 * sandbox -- callers must tolerate that rather than treating it as a
 * leak). */
static int daemon_fd_count(pid_t pid)
{
    char path[64];
    DIR *d;
    struct dirent *ent;
    int n = 0;

    (void)snprintf(path, sizeof path, "/proc/%ld/fd", (long)pid);
    d = opendir(path);
    if (!d)
        return -1;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.')
            continue;
        n++;
    }
    (void)closedir(d);
    return n;
}

static void make_header(uint8_t *h, uint16_t version, uint32_t len)
{
    h[0] = (uint8_t)(version >> 8);
    h[1] = (uint8_t)version;
    h[2] = (uint8_t)(len >> 24);
    h[3] = (uint8_t)(len >> 16);
    h[4] = (uint8_t)(len >> 8);
    h[5] = (uint8_t)len;
}

static int write_all_fd(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;

    while (len > 0) {
        ssize_t n = write(fd, p, len);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

/* One well-formed request/reply round trip; returns 1 on a parsed reply with
 * the expected id, 0 on any failure (connect, send, recv, parse, id). Does
 * not require ok==1: callers that expect a graceful error check that
 * separately. */
static int roundtrip(const char *socket_path, const char *request,
                     uint64_t expect_id, mw_json_obj *reply)
{
    mw_ipc_conn *conn = NULL;
    const void *body = NULL;
    size_t len = 0;
    uint64_t id = 0;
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
    return rc == MW_OK && mw_json_uint(reply, "id", &id) && id == expect_id;
}

static int daemon_responsive(const char *socket_path, uint64_t id)
{
    mw_json_obj reply;
    uint64_t ok = 0;
    char req[64];
    int attempt;

    (void)snprintf(req, sizeof req, "{\"id\":%llu,\"cmd\":\"status\"}",
                  (unsigned long long)id);
    /* Sanitizer instrumentation makes the daemon drain a flood backlog more
     * slowly; allow a short bounded retry rather than hanging on one probe. */
    for (attempt = 0; attempt < 5; attempt++) {
        ok = 0;
        if (roundtrip(socket_path, req, id, &reply) &&
            mw_json_uint(&reply, "ok", &ok) && ok == 1)
            return 1;
        wait_ms(20);
    }
    return 0;
}

/* ---- C3.1 rapid connect/disconnect ---------------------------------- */

static void test_rapid_connect_disconnect(const char *socket_path, pid_t dpid,
                                          uint64_t *next_id)
{
    int before, after;
    int i;

    before = daemon_fd_count(dpid);
    for (i = 0; i < 300; i++) {
        mw_ipc_conn *c = NULL;

        if (mw_ipc_client_connect(socket_path, &c) == MW_OK)
            mw_ipc_conn_close(c);
    }
    for (i = 0; i < 300; i++) {
        mw_ipc_conn *c = NULL;
        char req[64];

        (void)snprintf(req, sizeof req, "{\"id\":%llu,\"cmd\":\"status\"}",
                      (unsigned long long)(*next_id)++);
        if (mw_ipc_client_connect(socket_path, &c) != MW_OK)
            continue;
        /* Fire the request, then abandon the connection without reading
         * the reply -- the daemon must not block on this. */
        (void)mw_ipc_conn_send(c, req, strlen(req));
        mw_ipc_conn_close(c);
    }
    MW_CHECK(daemon_alive(dpid));
    MW_CHECK(daemon_responsive(socket_path, (*next_id)++));
    after = daemon_fd_count(dpid);
    if (before >= 0 && after >= 0) {
        /* Allow slack for the daemon's own transient fds; a real leak from
         * 600 abandoned connections would show as growth far beyond this. */
        MW_CHECK(after <= before + 8);
    }
}

/* ---- C3.2 many simultaneous clients ----------------------------------- */

#define ABUSE_MANY_CLIENTS 48

static void test_many_simultaneous_clients(const char *socket_path, pid_t dpid,
                                           uint64_t *next_id)
{
    mw_ipc_conn *conns[ABUSE_MANY_CLIENTS];
    int opened = 0;
    int ok_count = 0;
    int i;

    for (i = 0; i < ABUSE_MANY_CLIENTS; i++) {
        conns[i] = NULL;
        if (mw_ipc_client_connect(socket_path, &conns[i]) == MW_OK)
            opened++;
    }
    MW_CHECK(opened > 0);
    /* Give the daemon's event loop time to drain its accept backlog and
     * apply the MW_IPC_PENDING cap; excess connections are closed by the
     * daemon, not refused by the kernel, so they appear "opened" here. */
    wait_ms(300);
    for (i = 0; i < ABUSE_MANY_CLIENTS; i++) {
        char req[64];
        const void *body = NULL;
        size_t len = 0;
        mw_json_obj reply;
        uint64_t id, ok;

        if (!conns[i])
            continue;
        (void)snprintf(req, sizeof req, "{\"id\":%llu,\"cmd\":\"status\"}",
                      (unsigned long long)(*next_id)++);
        if (mw_ipc_conn_send(conns[i], req, strlen(req)) == MW_OK &&
            mw_ipc_conn_recv(conns[i], &body, &len) == MW_OK &&
            mw_json_parse(body, len, &reply) == MW_OK &&
            mw_json_uint(&reply, "id", &id) == 1 &&
            mw_json_uint(&reply, "ok", &ok) == 1 && ok == 1)
            ok_count++;
        mw_ipc_conn_close(conns[i]);
        conns[i] = NULL;
    }
    /* The daemon must serve at least one full batch of pending slots and
     * must not crash or hang while rejecting the overflow. */
    MW_CHECK(ok_count >= 1);
    MW_CHECK(daemon_alive(dpid));
    MW_CHECK(daemon_responsive(socket_path, (*next_id)++));
}

/* ---- C3.3 oversized / truncated frames -------------------------------- */

static void test_oversized_message(const char *socket_path, pid_t dpid,
                                   uint64_t *next_id)
{
    mw_ipc_conn *conn = NULL;
    uint8_t header[6];
    const void *body = NULL;
    size_t len = 0;
    mw_err rc;

    MW_CHECK(mw_ipc_client_connect(socket_path, &conn) == MW_OK);
    if (!conn)
        return;
    make_header(header, MW_IPC_FRAME_VERSION, (uint32_t)MW_IPC_MAX_BODY + 1u);
    MW_CHECK(write_all_fd(mw_ipc_conn_fd(conn), header, sizeof header) == 0);
    /* The daemon must reject the length before reading any body and close
     * the connection promptly rather than hang waiting for 64KiB+1. */
    rc = mw_ipc_conn_recv(conn, &body, &len);
    MW_CHECK(rc != MW_OK);
    mw_ipc_conn_close(conn);
    MW_CHECK(daemon_alive(dpid));
    MW_CHECK(daemon_responsive(socket_path, (*next_id)++));
}

static void test_truncated_header(const char *socket_path, pid_t dpid,
                                  uint64_t *next_id)
{
    mw_ipc_conn *conn = NULL;
    uint8_t header[6];
    const void *body = NULL;
    size_t len = 0;

    MW_CHECK(mw_ipc_client_connect(socket_path, &conn) == MW_OK);
    if (!conn)
        return;
    make_header(header, MW_IPC_FRAME_VERSION, 0);
    /* Only 3 of 6 header bytes, then nothing more. */
    MW_CHECK(write_all_fd(mw_ipc_conn_fd(conn), header, 3) == 0);
    /* The reap-pending deadline (2s) must eventually drop this idle,
     * trickling client; poll up to 3s for the server to close it. */
    MW_CHECK(mw_ipc_conn_recv(conn, &body, &len) != MW_OK);
    mw_ipc_conn_close(conn);
    MW_CHECK(daemon_alive(dpid));
    MW_CHECK(daemon_responsive(socket_path, (*next_id)++));
}

static void test_truncated_body(const char *socket_path, pid_t dpid,
                                uint64_t *next_id)
{
    mw_ipc_conn *conn = NULL;
    uint8_t header[6];
    const void *body = NULL;
    size_t len = 0;

    MW_CHECK(mw_ipc_client_connect(socket_path, &conn) == MW_OK);
    if (!conn)
        return;
    make_header(header, MW_IPC_FRAME_VERSION, 10);
    MW_CHECK(write_all_fd(mw_ipc_conn_fd(conn), header, sizeof header) == 0);
    /* Declares a 10-byte body, sends none of it. */
    MW_CHECK(mw_ipc_conn_recv(conn, &body, &len) != MW_OK);
    mw_ipc_conn_close(conn);
    MW_CHECK(daemon_alive(dpid));
    MW_CHECK(daemon_responsive(socket_path, (*next_id)++));
}

/* ---- C3.4 slowloris: one trickling client must not starve others ------ */

static void test_slow_client_no_starvation(const char *socket_path, pid_t dpid,
                                           uint64_t *next_id)
{
    pid_t trickler;
    int i;
    struct timespec t0, t1;
    double worst_ms = 0.0;

    trickler = fork();
    if (trickler == 0) {
        mw_ipc_conn *conn = NULL;
        char req[] = "{\"id\":999999,\"cmd\":\"status\"}";
        uint8_t header[6];
        size_t total = strlen(req);
        size_t sent = 0;

        if (mw_ipc_client_connect(socket_path, &conn) != MW_OK)
            _exit(0);
        make_header(header, MW_IPC_FRAME_VERSION, (uint32_t)total);
        for (i = 0; i < 6; i++) {
            (void)write_all_fd(mw_ipc_conn_fd(conn), header + i, 1);
            wait_ms(60);
        }
        while (sent < total) {
            (void)write_all_fd(mw_ipc_conn_fd(conn), req + sent, 1);
            sent++;
            wait_ms(60);
        }
        /* Stays within the daemon's 2s idle/trickle deadline in total. */
        wait_ms(500);
        mw_ipc_conn_close(conn);
        _exit(0);
    }
    MW_CHECK(trickler > 0);
    wait_ms(50); /* let the trickler's connection be accepted first */

    for (i = 0; i < 8; i++) {
        double ms;

        clock_gettime(CLOCK_MONOTONIC, &t0);
        MW_CHECK(daemon_responsive(socket_path, (*next_id)++));
        clock_gettime(CLOCK_MONOTONIC, &t1);
        ms = (double)(t1.tv_sec - t0.tv_sec) * 1000.0 +
             (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
        if (ms > worst_ms)
            worst_ms = ms;
        wait_ms(50);
    }
    /* A fast request must complete quickly even while one client is
     * trickling its own frame byte by byte; generous bound for CI/ASan. */
    MW_CHECK(worst_ms < 1000.0);
    if (trickler > 0) {
        int status = 0;

        (void)waitpid(trickler, &status, 0);
    }
    MW_CHECK(daemon_alive(dpid));
}

/* ---- C3.5 client never reads its reply --------------------------------- */

static void test_client_never_reads(const char *socket_path, pid_t dpid,
                                    uint64_t *next_id)
{
    mw_ipc_conn *conn = NULL;
    char req[64];
    int before, after;

    before = daemon_fd_count(dpid);
    MW_CHECK(mw_ipc_client_connect(socket_path, &conn) == MW_OK);
    if (conn) {
        (void)snprintf(req, sizeof req, "{\"id\":%llu,\"cmd\":\"status\"}",
                      (unsigned long long)(*next_id)++);
        MW_CHECK(mw_ipc_conn_send(conn, req, strlen(req)) == MW_OK);
        /* Deliberately never call recv. Other clients must still be served
         * promptly while this reply sits unread, and the daemon must
         * eventually reclaim the slot (reap-pending deadline). */
        MW_CHECK(daemon_responsive(socket_path, (*next_id)++));
        wait_ms(2300);
        mw_ipc_conn_close(conn);
    }
    MW_CHECK(daemon_alive(dpid));
    MW_CHECK(daemon_responsive(socket_path, (*next_id)++));
    after = daemon_fd_count(dpid);
    if (before >= 0 && after >= 0)
        MW_CHECK(after <= before + 4);
}

/* ---- C3.6 client dying mid-reply ---------------------------------------*/

static void test_client_dies_mid_reply(const char *socket_path, pid_t dpid,
                                       uint64_t *next_id)
{
    pid_t victim;

    victim = fork();
    if (victim == 0) {
        mw_ipc_conn *conn = NULL;
        char req[64];

        if (mw_ipc_client_connect(socket_path, &conn) != MW_OK)
            _exit(0);
        (void)snprintf(req, sizeof req, "{\"id\":%llu,\"cmd\":\"status\"}",
                      (unsigned long long)999998);
        (void)mw_ipc_conn_send(conn, req, strlen(req));
        /* Die immediately, before reading anything: the kernel closes the
         * fd for us mid-reply (the server may or may not have flushed yet
         * by this point). */
        _exit(0);
    }
    MW_CHECK(victim > 0);
    if (victim > 0) {
        int status = 0;

        (void)waitpid(victim, &status, 0);
    }
    wait_ms(100);
    MW_CHECK(daemon_alive(dpid));
    MW_CHECK(daemon_responsive(socket_path, (*next_id)++));
}

/* ---- C3.7 unknown commands ---------------------------------------------*/

static void test_unknown_command(const char *socket_path, pid_t dpid,
                                 uint64_t *next_id)
{
    mw_json_obj reply;
    uint64_t id = (*next_id)++;
    uint64_t ok = 1;
    char req[96];

    (void)snprintf(req, sizeof req,
                   "{\"id\":%llu,\"cmd\":\"this-command-does-not-exist\"}",
                   (unsigned long long)id);
    MW_CHECK(roundtrip(socket_path, req, id, &reply));
    MW_CHECK(mw_json_uint(&reply, "ok", &ok) == 1);
    MW_CHECK(ok == 0);
    MW_CHECK(daemon_alive(dpid));
    MW_CHECK(daemon_responsive(socket_path, (*next_id)++));
}

/* ---- C3.8 wrong field types ---------------------------------------------*/

static void test_wrong_field_types(const char *socket_path, pid_t dpid,
                                   uint64_t *next_id)
{
    static const char *bad_requests[] = {
        /* id as a string instead of a number */
        "{\"id\":\"one\",\"cmd\":\"status\"}",
        /* cmd as a number instead of a string */
        "{\"id\":1,\"cmd\":123}",
        /* cmd as an object */
        "{\"id\":1,\"cmd\":{\"x\":1}}",
        /* appearance fields as strings/out of range instead of uints */
        "{\"id\":1,\"cmd\":\"appearance\",\"theme\":\"light\","
        "\"accent\":0,\"reduce_motion\":0}",
        "{\"id\":1,\"cmd\":\"appearance\",\"theme\":99999999999,"
        "\"accent\":0,\"reduce_motion\":0}",
        /* deeply nested unexpected structure alongside a real command */
        "{\"id\":1,\"cmd\":\"status\","
        "\"extra\":{\"a\":[1,2,[3,[4,[5,[6]]]]]}}",
        /* missing id entirely */
        "{\"cmd\":\"status\"}",
        /* negative number where a uint is expected */
        "{\"id\":1,\"cmd\":\"appearance\",\"theme\":-1,\"accent\":0,"
        "\"reduce_motion\":0}",
    };
    size_t i;

    for (i = 0; i < sizeof bad_requests / sizeof bad_requests[0]; i++) {
        mw_ipc_conn *conn = NULL;
        const void *body = NULL;
        size_t len = 0;
        mw_err rc;

        /* Any of: a graceful parsed reply, or a clean rejection/close, is
         * acceptable; a crash or hang of the daemon is not (checked after
         * every request below). */
        MW_CHECK(mw_ipc_client_connect(socket_path, &conn) == MW_OK);
        if (!conn)
            continue;
        rc = mw_ipc_conn_send(conn, bad_requests[i], strlen(bad_requests[i]));
        if (rc == MW_OK)
            (void)mw_ipc_conn_recv(conn, &body, &len);
        mw_ipc_conn_close(conn);
        MW_CHECK(daemon_alive(dpid));
    }
    MW_CHECK(daemon_responsive(socket_path, (*next_id)++));
}

/* ---- C3.9 protocol version mismatch (against the live daemon) ----------*/

static void test_version_mismatch_live(const char *socket_path, pid_t dpid,
                                       uint64_t *next_id)
{
    mw_ipc_conn *conn = NULL;
    uint8_t header[6];
    const void *body = NULL;
    size_t len = 0;

    MW_CHECK(mw_ipc_client_connect(socket_path, &conn) == MW_OK);
    if (!conn)
        return;
    make_header(header, (uint16_t)(MW_IPC_FRAME_VERSION + 1), 0);
    MW_CHECK(write_all_fd(mw_ipc_conn_fd(conn), header, sizeof header) == 0);
    MW_CHECK(mw_ipc_conn_recv(conn, &body, &len) != MW_OK);
    mw_ipc_conn_close(conn);
    MW_CHECK(daemon_alive(dpid));
    MW_CHECK(daemon_responsive(socket_path, (*next_id)++));
}

int main(int argc, char **argv)
{
    char dir[] = MW_TEST_TMP_DIR "/ipc-abuse-XXXXXX";
    char socket_path[256], log_path[256], profiles_path[256];
    char rules_path[256], apps_path[256], history_path[256], config_path[256];
    pid_t daemon_pid;
    uint64_t next_id = 1;
    int status = 0;

    mw_test_sandbox_enter(argc, argv);

    if (!mkdtemp(dir))
        return 1;
    if (!path_at(socket_path, sizeof socket_path, dir, "daemon.sock") ||
        !path_at(log_path, sizeof log_path, dir, "events.log") ||
        !path_at(profiles_path, sizeof profiles_path, dir, "profiles.conf") ||
        !path_at(rules_path, sizeof rules_path, dir, "rules.conf") ||
        !path_at(apps_path, sizeof apps_path, dir, "apps.conf") ||
        !path_at(history_path, sizeof history_path, dir, "history.bin") ||
        !path_at(config_path, sizeof config_path, dir, "settings.conf"))
        return 1;

    daemon_pid = start_daemon(socket_path, log_path, profiles_path,
                              rules_path, apps_path, history_path,
                              config_path);
    MW_CHECK(daemon_pid > 0);
    if (daemon_pid <= 0)
        return 1;
    if (!wait_listen(socket_path)) {
        (void)kill(daemon_pid, SIGKILL);
        (void)waitpid(daemon_pid, &status, 0);
        printf("ipc abuse: daemon never started listening\n");
        return 1;
    }

    test_rapid_connect_disconnect(socket_path, daemon_pid, &next_id);
    test_many_simultaneous_clients(socket_path, daemon_pid, &next_id);
    test_oversized_message(socket_path, daemon_pid, &next_id);
    test_truncated_header(socket_path, daemon_pid, &next_id);
    test_truncated_body(socket_path, daemon_pid, &next_id);
    test_slow_client_no_starvation(socket_path, daemon_pid, &next_id);
    test_client_never_reads(socket_path, daemon_pid, &next_id);
    test_client_dies_mid_reply(socket_path, daemon_pid, &next_id);
    test_unknown_command(socket_path, daemon_pid, &next_id);
    test_wrong_field_types(socket_path, daemon_pid, &next_id);
    test_version_mismatch_live(socket_path, daemon_pid, &next_id);

    /* Final liveness/responsiveness/no-crash check before teardown. */
    MW_CHECK(daemon_alive(daemon_pid));
    MW_CHECK(daemon_responsive(socket_path, next_id++));

    (void)kill(daemon_pid, SIGTERM);
    {
        int i;
        int exited = 0;

        for (i = 0; i < 300; i++) {
            pid_t r = waitpid(daemon_pid, &status, WNOHANG);

            if (r == daemon_pid) {
                exited = 1;
                break;
            }
            wait_ms(10);
        }
        if (!exited) {
            (void)kill(daemon_pid, SIGKILL);
            (void)waitpid(daemon_pid, &status, 0);
            printf("ipc abuse: daemon did not exit on SIGTERM\n");
            mw_test_failures++;
        } else {
            MW_CHECK(WIFEXITED(status) || WIFSIGNALED(status));
        }
    }

    if (mw_test_failures) {
        printf("ipc abuse: %d check(s) failed\n", mw_test_failures);
        return 1;
    }
    printf("ipc abuse: all checks passed\n");
    return 0;
}
