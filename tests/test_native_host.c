/* Native messaging host (M10.1): framed JSON in on stdin, validated and
 * relayed to a real daemon over IPC, framed reply out on stdout. Covers the
 * happy path, daemon refusals, host-side validation, a dead daemon, an
 * oversized frame, and Chromium's origin argv. */
#define _GNU_SOURCE
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/ipc.h>
#include <mw/json.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MW_DAEMON_PATH
#error MW_DAEMON_PATH must name the daemon executable
#endif
#ifndef MW_NATIVE_HOST_PATH
#error MW_NATIVE_HOST_PATH must name the native host executable
#endif
#ifndef MW_TEST_TMP_DIR
#error MW_TEST_TMP_DIR must name a writable test directory
#endif

static void wait_ms(long ms)
{
    struct timespec ts;

    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

/* Reads exactly n bytes with a deadline; -1 on timeout/error/EOF. */
static int read_exact_timed(int fd, unsigned char *buf, size_t n)
{
    size_t got = 0;

    while (got < n) {
        struct pollfd pfd;
        ssize_t r;
        int pr;

        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, 5000);
        if (pr <= 0)
            return -1;
        r = read(fd, buf + got, n - got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const unsigned char *buf, size_t n)
{
    size_t sent = 0;

    while (sent < n) {
        ssize_t w = write(fd, buf + sent, n - sent);

        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int send_msg(int fd, const char *body)
{
    unsigned char hdr[4];
    uint32_t n = (uint32_t)strlen(body);

    hdr[0] = (unsigned char)(n & 0xffu);
    hdr[1] = (unsigned char)((n >> 8) & 0xffu);
    hdr[2] = (unsigned char)((n >> 16) & 0xffu);
    hdr[3] = (unsigned char)((n >> 24) & 0xffu);
    return write_all(fd, hdr, 4) == 0 &&
           write_all(fd, (const unsigned char *)body, n) == 0
               ? 0
               : -1;
}

/* Receives one framed reply into buf (NUL-terminated). Returns its length
 * or -1. */
static long recv_msg(int fd, char *buf, size_t cap)
{
    unsigned char hdr[4];
    uint32_t n;
    size_t got;

    if (read_exact_timed(fd, hdr, 4) != 0)
        return -1;
    n = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) |
        ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
    if (n == 0 || n >= cap)
        return -1;
    if (read_exact_timed(fd, (unsigned char *)buf, n) != 0)
        return -1;
    buf[n] = '\0';
    got = n;
    return (long)got;
}

/* Parses a reply and checks id + ok. */
static int reply_is(const char *buf, long len, uint64_t id, uint64_t ok)
{
    mw_json_obj obj;
    uint64_t v = 99;

    if (mw_json_parse(buf, (size_t)len, &obj) != MW_OK)
        return 0;
    return mw_json_uint(&obj, "id", &v) && v == id &&
           mw_json_uint(&obj, "ok", &v) && v == ok;
}

struct host {
    pid_t pid;
    int to_host;   /* write end: test -> host stdin */
    int from_host; /* read end: host stdout -> test */
};

/* extra_arg, when set, is passed as argv[1] before --socket (Chromium passes
 * the extension origin there). */
static int start_host(struct host *h, const char *socket_path,
                      const char *extra_arg)
{
    int in_pipe[2], out_pipe[2];

    if (pipe(in_pipe) != 0 || pipe(out_pipe) != 0)
        return -1;
    h->pid = fork();
    if (h->pid == 0) {
        (void)dup2(in_pipe[0], STDIN_FILENO);
        (void)dup2(out_pipe[1], STDOUT_FILENO);
        (void)close(in_pipe[0]);
        (void)close(in_pipe[1]);
        (void)close(out_pipe[0]);
        (void)close(out_pipe[1]);
        if (extra_arg)
            execl(MW_NATIVE_HOST_PATH, MW_NATIVE_HOST_PATH, extra_arg,
                  "--socket", socket_path, (char *)NULL);
        else
            execl(MW_NATIVE_HOST_PATH, MW_NATIVE_HOST_PATH, "--socket",
                  socket_path, (char *)NULL);
        _exit(127);
    }
    if (h->pid < 0)
        return -1;
    (void)close(in_pipe[0]);
    (void)close(out_pipe[1]);
    h->to_host = in_pipe[1];
    h->from_host = out_pipe[0];
    return 0;
}

/* Closes stdin (clean EOF) and expects the host to exit 0. */
static int stop_host(struct host *h)
{
    int status = 0;
    int i;

    (void)close(h->to_host);
    (void)close(h->from_host);
    for (i = 0; i < 200; i++) {
        pid_t r = waitpid(h->pid, &status, WNOHANG);

        if (r == h->pid)
            return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
        if (r < 0)
            return -1;
        wait_ms(10);
    }
    (void)kill(h->pid, SIGKILL);
    (void)waitpid(h->pid, &status, 0);
    return -1;
}

int main(int argc, char **argv)
{
    char dir[] = MW_TEST_TMP_DIR "/native-host-XXXXXX";
    char socket_path[256], log_path[256], profiles_path[256];
    char rules_path[256], apps_path[256], history_path[256];
    char config_path[256], cgroup_root[256];
    char buf[8192];
    long len;
    pid_t daemon;
    int status_code = 0;
    int i, n;

    mw_test_sandbox_enter(argc, argv);
    MW_CHECK(mkdtemp(dir) != NULL);
    n = snprintf(socket_path, sizeof socket_path, "%s/daemon.sock", dir);
    MW_CHECK(n > 0 && (size_t)n < sizeof socket_path);
    n = snprintf(log_path, sizeof log_path, "%s/events.log", dir);
    MW_CHECK(n > 0 && (size_t)n < sizeof log_path);
    n = snprintf(profiles_path, sizeof profiles_path, "%s/p.conf", dir);
    MW_CHECK(n > 0 && (size_t)n < sizeof profiles_path);
    n = snprintf(rules_path, sizeof rules_path, "%s/r.conf", dir);
    MW_CHECK(n > 0 && (size_t)n < sizeof rules_path);
    n = snprintf(apps_path, sizeof apps_path, "%s/a.conf", dir);
    MW_CHECK(n > 0 && (size_t)n < sizeof apps_path);
    n = snprintf(history_path, sizeof history_path, "%s/h.bin", dir);
    MW_CHECK(n > 0 && (size_t)n < sizeof history_path);
    n = snprintf(config_path, sizeof config_path, "%s/settings.conf", dir);
    MW_CHECK(n > 0 && (size_t)n < sizeof config_path);
    n = snprintf(cgroup_root, sizeof cgroup_root, "%s/cgroup", dir);
    MW_CHECK(n > 0 && (size_t)n < sizeof cgroup_root);

    daemon = fork();
    if (daemon == 0) {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path,
              "--log", log_path, "--profiles", profiles_path, "--rules",
              rules_path, "--apps", apps_path, "--history", history_path,
              "--config", config_path, "--fw-backend", "mock",
              "--cgroup-root", cgroup_root, (char *)NULL);
        _exit(127);
    }
    MW_CHECK(daemon > 0);
    if (daemon <= 0)
        return 1;
    for (i = 0; i < 500 && access(socket_path, F_OK) != 0; i++)
        wait_ms(10);
    MW_CHECK(i < 500);

    {
        struct host h;

        /* Chromium-style argv[1] origin is tolerated. One session answers
         * several messages in order: ok, daemon refusal, host validation,
         * then a clean EOF exit. */
        MW_CHECK(start_host(&h, socket_path,
                            "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/") == 0);

        MW_CHECK(send_msg(h.to_host,
                          "{\"id\":41,\"cmd\":\"browser-status\"}") == 0);
        len = recv_msg(h.from_host, buf, sizeof buf);
        MW_CHECK(len > 0 && reply_is(buf, len, 41, 1));

        MW_CHECK(send_msg(h.to_host, "{\"id\":42,\"cmd\":\"nope\"}") == 0);
        len = recv_msg(h.from_host, buf, sizeof buf);
        MW_CHECK(len > 0 && reply_is(buf, len, 42, 0));

        /* No cmd: refused by the host itself, id echoed, still serving. */
        MW_CHECK(send_msg(h.to_host, "{\"id\":43}") == 0);
        len = recv_msg(h.from_host, buf, sizeof buf);
        MW_CHECK(len > 0 && reply_is(buf, len, 43, 0));
        MW_CHECK(strstr(buf, "invalid message") != NULL);

        /* Not JSON at all: answered with id 0. */
        MW_CHECK(send_msg(h.to_host, "hello") == 0);
        len = recv_msg(h.from_host, buf, sizeof buf);
        MW_CHECK(len > 0 && reply_is(buf, len, 0, 0));

        MW_CHECK(send_msg(h.to_host,
                          "{\"id\":44,\"cmd\":\"browser-status\"}") == 0);
        len = recv_msg(h.from_host, buf, sizeof buf);
        MW_CHECK(len > 0 && reply_is(buf, len, 44, 1));

        /* Command allow-list (BUG-024): a daemon command the extension
         * never sends is refused by the host itself ("invalid message")
         * without reaching the daemon; an allow-listed browser command
         * still goes through. */
        MW_CHECK(send_msg(h.to_host, "{\"id\":38,\"cmd\":\"panic\"}") == 0);
        len = recv_msg(h.from_host, buf, sizeof buf);
        MW_CHECK(len > 0 && reply_is(buf, len, 38, 0));
        MW_CHECK(strstr(buf, "command not allowed") != NULL);

        /* Read-only state poll (site-mismatches) is on the six-command
         * allow-list and reaches the daemon even while history is locked. */
        MW_CHECK(send_msg(h.to_host,
                          "{\"id\":46,\"cmd\":\"site-mismatches\"}") == 0);
        len = recv_msg(h.from_host, buf, sizeof buf);
        MW_CHECK(len > 0 && reply_is(buf, len, 46, 1));
        {
            mw_json_obj state;
            uint64_t seq = 99;
            const char *outcome;

            MW_CHECK(mw_json_parse(buf, (size_t)len, &state) == MW_OK);
            MW_CHECK(mw_json_uint(&state, "seq", &seq));
            outcome = mw_json_str(&state, "outcome");
            MW_CHECK(outcome != NULL && outcome[0] == '\0');
        }

        /* Read-only rules list for the Sites popup tab is also allow-listed. */
        MW_CHECK(send_msg(h.to_host,
                          "{\"id\":48,\"cmd\":\"rules\"}") == 0);
        len = recv_msg(h.from_host, buf, sizeof buf);
        MW_CHECK(len > 0 && reply_is(buf, len, 48, 1));
        {
            mw_json_obj state;
            const char *rules;

            MW_CHECK(mw_json_parse(buf, (size_t)len, &state) == MW_OK);
            rules = mw_json_str(&state, MW_IPC_F_RULES);
            MW_CHECK(rules != NULL && rules[0] == '\0');
        }

        MW_CHECK(send_msg(h.to_host,
                          "{\"id\":47,\"cmd\":\"browser-status\"}") == 0);
        len = recv_msg(h.from_host, buf, sizeof buf);
        MW_CHECK(len > 0 && reply_is(buf, len, 47, 1));

        MW_CHECK(stop_host(&h) == 0);
    }

    {
        struct host h;
        unsigned char hdr[4];
        uint32_t big = MW_IPC_MAX_BODY + 1;

        /* An oversized frame is fatal: the host exits instead of trying to
         * resync, and no reply bytes are emitted. */
        MW_CHECK(start_host(&h, socket_path, NULL) == 0);
        hdr[0] = (unsigned char)(big & 0xffu);
        hdr[1] = (unsigned char)((big >> 8) & 0xffu);
        hdr[2] = (unsigned char)((big >> 16) & 0xffu);
        hdr[3] = (unsigned char)((big >> 24) & 0xffu);
        MW_CHECK(write_all(h.to_host, hdr, 4) == 0);
        (void)close(h.to_host);
        MW_CHECK(waitpid(h.pid, &status_code, 0) == h.pid);
        MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) != 0);
        (void)close(h.from_host);
    }

    {
        struct host h;

        /* Dead daemon: a framed error reply, not a hang, then clean exit. */
        MW_CHECK(start_host(&h, "/tmp/no-such-dir-xyz/daemon.sock", NULL) == 0);
        MW_CHECK(send_msg(h.to_host,
                          "{\"id\":45,\"cmd\":\"browser-status\"}") == 0);
        len = recv_msg(h.from_host, buf, sizeof buf);
        MW_CHECK(len > 0 && reply_is(buf, len, 45, 0));
        MW_CHECK(strstr(buf, "daemon unreachable") != NULL);
        MW_CHECK(stop_host(&h) == 0);
    }

    (void)kill(daemon, SIGTERM);
    MW_CHECK(waitpid(daemon, &status_code, 0) == daemon);
    MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0);
    (void)unlink(socket_path);
    return mw_test_failures ? 1 : 0;
}
