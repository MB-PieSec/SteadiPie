/* Bounded execution helper: reaps a child and optionally drains its pipe
 * before a deadline, killing it rather than letting a wedged helper stall the
 * daemon. */
#define _POSIX_C_SOURCE 200809L

#include <mw/exec.h>
#include <mw/mono.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int64_t remaining_ms(int64_t deadline)
{
    int64_t now = mw_mono_ms();
    int64_t left = deadline - now;

    return left > 0 ? left : 0;
}

mw_err mw_exec_finish(pid_t pid, int pipe_fd, char *out, size_t cap,
                      int *overflow, int timeout_ms, int *status)
{
    int64_t deadline;
    int st = 0;
    int timed_out = 0;
    int read_err = 0;

    if (overflow)
        *overflow = 0;
    if (out && cap > 0)
        out[0] = '\0';
    if (pid <= 0) {
        if (pipe_fd >= 0)
            (void)close(pipe_fd);
        return MW_ERR_INVALID;
    }
    if (timeout_ms <= 0)
        timeout_ms = MW_EXEC_DEFAULT_TIMEOUT_MS;
    deadline = mw_mono_ms() + timeout_ms;
    if (pipe_fd >= 0) {
        size_t used = 0;

        for (;;) {
            struct pollfd pfd;
            char buf[256];
            ssize_t n;
            int pr;
            int64_t left = remaining_ms(deadline);

            if (left <= 0) {
                timed_out = 1;
                break;
            }
            pfd.fd = pipe_fd;
            pfd.events = POLLIN | POLLHUP;
            pfd.revents = 0;
            pr = poll(&pfd, 1, (int)left);
            if (pr < 0 && errno == EINTR)
                continue;
            if (pr < 0)
                break;
            if (pr == 0) {
                timed_out = 1;
                break;
            }
            n = read(pipe_fd, buf, sizeof buf);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0) {
                read_err = 1;
                break;
            }
            if (n == 0)
                break;
            if (out && cap > 0) {
                size_t i;

                for (i = 0; i < (size_t)n; i++) {
                    if (used + 1 < cap)
                        out[used++] = buf[i];
                    else if (overflow)
                        *overflow = 1;
                }
            } else if (overflow) {
                *overflow = 1;
            }
        }
        if (out && cap > 0)
            out[used] = '\0';
        (void)close(pipe_fd);
    }
    if (timed_out)
        (void)kill(pid, SIGKILL);
    for (;;) {
        pid_t got = waitpid(pid, &st, WNOHANG);

        if (got == pid)
            break;
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0)
            return MW_ERR_IO;
        if (timed_out) {
            struct timespec nap = { 0, 10 * 1000 * 1000 };

            (void)nanosleep(&nap, NULL);
            continue;
        }
        if (remaining_ms(deadline) <= 0) {
            (void)kill(pid, SIGKILL);
            timed_out = 1;
            continue;
        }
        {
            struct timespec nap = { 0, 5 * 1000 * 1000 };

            (void)nanosleep(&nap, NULL);
        }
    }
    if (status)
        *status = st;
    if (timed_out)
        return MW_ERR_TIMEOUT;
    return read_err ? MW_ERR_IO : MW_OK;
}
