/* D7 watchdog liveness: a slow HTTPS endpoint blocks check_ip for several
 * seconds, yet the separate watchdog thread must keep sending WATCHDOG=1
 * while the main-loop heartbeat is fresh (and stop if it is not). */
#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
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

    /* The slow check is still blocking the daemon now; the watchdog thread
     * must send another WATCHDOG=1 at ~2 s (WATCHDOG_USEC=6 s). */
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
    (void)close(notify_fd);
    for (i = 0; i < 10; i++)
        (void)unlink(paths[i]);
    (void)snprintf(buf, sizeof buf, "%s/cgroup/steadipie-run", dir);
    (void)rmdir(buf);
    (void)snprintf(buf, sizeof buf, "%s/cgroup", dir);
    (void)rmdir(buf);
    (void)rmdir(dir);
    return mw_test_failures ? 1 : 0;
}
