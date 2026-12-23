/* D7 watchdog liveness + worker isolation: a slow HTTPS endpoint runs in the
 * exec'd IP-check worker for several seconds, the main loop keeps answering
 * status IPC, and the separate watchdog thread keeps sending WATCHDOG=1 while
 * the main-loop heartbeat is fresh. */
#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
#include <mw/ipc.h>
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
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
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static int write_file(const char *path, const char *text, mode_t mode)
{
    FILE *fp = fopen(path, "w");
    int ok;

    if (!fp)
        return 0;
    ok = fputs(text, fp) >= 0;
    if (fclose(fp) != 0)
        ok = 0;
    return ok && chmod(path, mode) == 0;
}

static int open_notify(const char *path)
{
    struct sockaddr_un sa;
    int fd;

    (void)unlink(path);
    fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof sa.sun_path) {
        (void)close(fd);
        return -1;
    }
    memcpy(sa.sun_path, path, strlen(path) + 1);
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

/* Reads one notify datagram into buf; 0 on timeout/error. */
static int file_count(const char *path, const char *needle)
{
    FILE *fp = fopen(path, "r");
    char buf[16384];
    size_t n;
    int count = 0;
    char *p;

    if (!fp)
        return 0;
    n = fread(buf, 1, sizeof buf - 1, fp);
    (void)fclose(fp);
    buf[n] = '\0';
    p = buf;
    while ((p = strstr(p, needle)) != NULL) {
        count++;
        p += strlen(needle);
    }
    return count;
}

static int ipc_req(const char *path, const char *req, char *reply, size_t cap)
{
    mw_ipc_conn *conn = NULL;
    const void *body = NULL;
    size_t len = 0;
    int ok = 0;

    if (mw_ipc_client_connect_timeout(path, 500, &conn) != MW_OK)
        return 0;
    if (mw_ipc_conn_set_timeout_ms(conn, 500) == MW_OK &&
        mw_ipc_conn_send(conn, req, strlen(req)) == MW_OK &&
        mw_ipc_conn_recv(conn, &body, &len) == MW_OK && body != NULL) {
        size_t n = len < cap - 1 ? len : cap - 1;

        memcpy(reply, body, n);
        reply[n] = '\0';
        ok = 1;
    }
    mw_ipc_conn_close(conn);
    return ok;
}

static int recv_notify(int fd, char *buf, size_t cap, int timeout_ms)
{
    struct pollfd pfd;
    int pr;

    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    do {
        pr = poll(&pfd, 1, timeout_ms);
    } while (pr < 0 && errno == EINTR);
    if (pr <= 0)
        return 0;
    {
        ssize_t n = recv(fd, buf, cap - 1, 0);

        if (n <= 0)
            return 0;
        buf[n] = '\0';
    }
    return 1;
}

int main(int argc, char **argv)
{
    char dir[] = MW_TEST_TMP_DIR "/daemon-watchdog-XXXXXX";
    char buf[4096];
    char probe[512], probe_out[512], script[1200];
    char paths[10][400];
    const char *names[10] = {
        "daemon.sock", "events.log", "profiles.conf", "rules.conf",
        "apps.conf", "history.bin", "settings.conf", "fw.state", "tz",
        "notify.sock"
    };
    struct sockaddr_in sa;
    socklen_t salen = sizeof sa;
    int listen_fd, notify_fd, port, i;
    pid_t daemon_pid, server_pid;
    int got_ready = 0, got_watchdog = 0, got_late_watchdog = 0;
    int status = 0;

    mw_test_sandbox_enter(argc, argv);
    if (!mkdtemp(dir))
        return 1;
    for (i = 0; i < 10; i++) {
        char *p = paths[i];

        (void)snprintf(p, sizeof paths[i], "%s/%s", dir, names[i]);
    }
    (void)snprintf(buf, sizeof buf, "%s/cgroup", dir);
    if (mkdir(buf, 0755) != 0)
        return 1;
    (void)snprintf(probe, sizeof probe, "%s/notify-probe.sh", dir);
    (void)snprintf(probe_out, sizeof probe_out, "%s/notify-probe.out", dir);
    (void)snprintf(script, sizeof script,
                   "#!/bin/sh\nif [ -n \"$NOTIFY_SOCKET\" ]; then"
                   " printf '%%s\\n' \"$NOTIFY_SOCKET\" > '%s'; fi\n",
                   probe_out);
    if (!write_file(probe, script, 0755))
        return 1;
    if (!write_file(paths[8], "UTC", 0600))
        return 1;
    if (setenv("MW_FW_MOCK_STATE_FILE", paths[7], 1) != 0 ||
        setenv("MW_TZ_MOCK_FILE", paths[8], 1) != 0 ||
        setenv("NOTIFY_SOCKET", paths[9], 1) != 0 ||
        setenv("WATCHDOG_USEC", "6000000", 1) != 0)
        return 1;
    notify_fd = open_notify(paths[9]);
    MW_CHECK(notify_fd >= 0);
    if (notify_fd < 0)
        return 1;

    /* A loopback TCP listener that accepts and stalls 5 s: curl blocks in
     * the endpoint check long enough that a main-loop-only keepalive cannot
     * send WATCHDOG=1 while the check is in progress. */
    listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    MW_CHECK(listen_fd >= 0);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    MW_CHECK(bind(listen_fd, (struct sockaddr *)&sa, sizeof sa) == 0);
    MW_CHECK(listen(listen_fd, 1) == 0);
    MW_CHECK(getsockname(listen_fd, (struct sockaddr *)&sa, &salen) == 0);
    port = (int)ntohs(sa.sin_port);
    server_pid = fork();
    if (server_pid == 0) {
        int cfd = accept(listen_fd, NULL, NULL);

        if (cfd >= 0) {
            wait_ms(5000);
            (void)close(cfd);
        }
        _exit(0);
    }
    MW_CHECK(server_pid > 0);
    (void)close(listen_fd);
    if (server_pid <= 0)
        return 1;

    {
        char endpoint[128];

        (void)snprintf(endpoint, sizeof endpoint,
                       "https://127.0.0.1:%d/ip", port);
        daemon_pid = fork();
        if (daemon_pid == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH,
                  "--socket", paths[0], "--log", paths[1],
                  "--profiles", paths[2], "--rules", paths[3],
                  "--apps", paths[4], "--history", paths[5],
                  "--config", paths[6], "--endpoint", endpoint,
                  "--interval", "1", "--fw-backend", "mock",
                  "--tz-backend", "mock", "--cgroup-root", buf,
                  (char *)NULL);
            _exit(127);
        }
    }
    MW_CHECK(daemon_pid > 0);
    if (daemon_pid <= 0)
        return 1;

    /* Consume READY and the immediate startup WATCHDOG. */
    for (i = 0; i < 200 && !(got_ready && got_watchdog); i++) {
        if (recv_notify(notify_fd, buf, sizeof buf, 50)) {
            if (strcmp(buf, "READY=1") == 0)
                got_ready = 1;
            else if (strcmp(buf, "WATCHDOG=1") == 0)
                got_watchdog = 1;
        }
    }
    MW_CHECK(got_ready && got_watchdog);

    /* The slow endpoint is still pending in the worker; the main loop must
     * answer status promptly instead of blocking behind the HTTPS fetch. */
    {
        mw_ipc_conn *conn = NULL;
        const void *body = NULL;
        size_t blen = 0;
        static const char req[] =
            "{\"id\":1,\"cmd\":\"status\"}";

        MW_CHECK(mw_ipc_client_connect_timeout(paths[0], 500, &conn) ==
                 MW_OK);
        if (conn) {
            MW_CHECK(mw_ipc_conn_set_timeout_ms(conn, 500) == MW_OK);
            MW_CHECK(mw_ipc_conn_send(conn, req, strlen(req)) == MW_OK);
            MW_CHECK(mw_ipc_conn_recv(conn, &body, &blen) == MW_OK);
            MW_CHECK(body != NULL && blen > 0);
            mw_ipc_conn_close(conn);
        }
    }

    /* BUG-187: child helper/reconnect processes must not inherit
     * NOTIFY_SOCKET and emit notifications while the daemon owns the notify
     * socket. The daemon still sent READY/WATCHDOG above after unsetting it. */
    {
        char req[900], reply[512] = "";

        (void)snprintf(req, sizeof req,
                       "{\"id\":42,\"cmd\":\"set-reconnect\","
                       "\"enabled\":1,\"argc\":1,\"arg0\":\"%s\"}",
                       probe);
        MW_CHECK(ipc_req(paths[0], req, reply, sizeof reply));
        MW_CHECK(strstr(reply, "\"ok\":1") != NULL);
        MW_CHECK(ipc_req(paths[0],
                         "{\"id\":36,\"cmd\":\"reconnect-run\"}",
                         reply, sizeof reply));
        MW_CHECK(strstr(reply, "\"ok\":1") != NULL);
        MW_CHECK(strstr(reply, "\"exit_ok\":1") != NULL);
        MW_CHECK(access(probe_out, F_OK) != 0);
    }

    /* The watchdog thread must send another WATCHDOG=1 at ~2 s
     * (WATCHDOG_USEC=6 s) while the slow endpoint worker is still running. */
    for (i = 0; i < 70 && !got_late_watchdog; i++) {
        if (recv_notify(notify_fd, buf, sizeof buf, 50) &&
            strcmp(buf, "WATCHDOG=1") == 0)
            got_late_watchdog = 1;
    }
    MW_CHECK(got_late_watchdog);
    MW_CHECK(kill(daemon_pid, 0) == 0);
    /* The slow server child is still running: the keepalive arrived during
     * the blocking check, not after it completed. */
    MW_CHECK(waitpid(server_pid, &status, WNOHANG) == 0);

    (void)kill(daemon_pid, SIGTERM);
    while (waitpid(daemon_pid, &status, 0) < 0 && errno == EINTR)
        ;
    MW_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    while (waitpid(server_pid, &status, 0) < 0 && errno == EINTR)
        ;

    /* Worker deadline + netlink reschedule: a worker that never returns is
     * killed/reaped at the deadline, and a link event during it schedules the
     * next check soon even with a 1 h interval. */
    {
        int lfd2, server2, daemon2 = -1;
        int ip_status = 0, have_event = 0;
        struct sockaddr_in sa2;
        socklen_t salen2 = sizeof sa2;
        char endpoint2[128];
        int port2;
        int tries;

        (void)unlink(paths[1]);
        (void)unlink(paths[0]);
        lfd2 = socket(AF_INET, SOCK_STREAM, 0);
        MW_CHECK(lfd2 >= 0);
        memset(&sa2, 0, sizeof sa2);
        sa2.sin_family = AF_INET;
        sa2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa2.sin_port = 0;
        MW_CHECK(bind(lfd2, (struct sockaddr *)&sa2, sizeof sa2) == 0);
        MW_CHECK(listen(lfd2, 2) == 0);
        MW_CHECK(getsockname(lfd2, (struct sockaddr *)&sa2, &salen2) == 0);
        port2 = (int)ntohs(sa2.sin_port);
        server2 = fork();
        if (server2 == 0) {
            int cfd = accept(lfd2, NULL, NULL);

            if (cfd >= 0) {
                wait_ms(5000);
                (void)close(cfd);
            }
            _exit(0);
        }
        MW_CHECK(server2 > 0);
        (void)close(lfd2);
        (void)snprintf(endpoint2, sizeof endpoint2,
                       "https://127.0.0.1:%d/ip", port2);
        MW_CHECK(setenv("MW_TEST_NET_JOB_TIMEOUT_MS", "300", 1) == 0);
        (void)snprintf(buf, sizeof buf, "%s/cgroup", dir);
        daemon2 = fork();
        if (daemon2 == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH,
                  "--socket", paths[0], "--log", paths[1],
                  "--profiles", paths[2], "--rules", paths[3],
                  "--apps", paths[4], "--history", paths[5],
                  "--config", paths[6], "--endpoint", endpoint2,
                  "--interval", "3600", "--fw-backend", "mock",
                  "--tz-backend", "mock", "--cgroup-root", buf,
                  (char *)NULL);
            _exit(127);
        }
        MW_CHECK(daemon2 > 0);
        for (tries = 0; tries < 200; tries++) {
            if (file_count(paths[1], "starting") > 0)
                break;
            wait_ms(10);
        }
        MW_CHECK(tries < 200);
        wait_ms(100);
        {
            pid_t ip = fork();

            if (ip == 0) {
                execlp("ip", "ip", "link", "add", "mwtest0", "type",
                       "dummy", (char *)NULL);
                _exit(127);
            }
            if (ip > 0) {
                while (waitpid(ip, &ip_status, 0) < 0 && errno == EINTR)
                    ;
                have_event = WIFEXITED(ip_status) &&
                             WEXITSTATUS(ip_status) == 0;
            }
        }
        if (!have_event)
            fprintf(stderr,
                    "daemon_watchdog: ip unavailable; skipping netlink"
                    " reschedule subcheck\n");
        for (tries = 0; tries < 350; tries++) {
            int need = have_event ? 2 : 1;

            if (file_count(paths[1], "ip check failed") >= need)
                break;
            wait_ms(10);
        }
        MW_CHECK(file_count(paths[1], "ip check failed") >=
                 (have_event ? 2 : 1));
        MW_CHECK(kill(daemon2, 0) == 0);
        (void)kill(daemon2, SIGTERM);
        while (waitpid(daemon2, &status, 0) < 0 && errno == EINTR)
            ;
        MW_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        (void)kill(server2, SIGKILL);
        while (waitpid(server2, &status, 0) < 0 && errno == EINTR)
            ;
        (void)unsetenv("MW_TEST_NET_JOB_TIMEOUT_MS");
    }
    (void)close(notify_fd);
    (void)unlink(probe);
    (void)unlink(probe_out);
    for (i = 0; i < 10; i++)
        (void)unlink(paths[i]);
    (void)snprintf(buf, sizeof buf, "%s/cgroup/steadipie-run", dir);
    (void)rmdir(buf);
    (void)snprintf(buf, sizeof buf, "%s/cgroup", dir);
    (void)rmdir(buf);
    (void)rmdir(dir);
    return mw_test_failures ? 1 : 0;
}
