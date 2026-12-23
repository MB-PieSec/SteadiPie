/* Bounded child execution helper: exit status capture, output drain/overflow,
 * and SIGKILL timeout with pipe held open. */
#define _POSIX_C_SOURCE 200809L
#include "mw_test.h"
#include <mw/exec.h>
#include <mw/mono.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    int status = 0;

    /* Normal exit status. */
    {
        pid_t pid = fork();

        MW_CHECK(pid >= 0);
        if (pid == 0)
            _exit(7);
        MW_CHECK(mw_exec_finish(pid, -1, NULL, 0, NULL, 1000, &status) ==
                 MW_OK);
        MW_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 7);
    }

    /* Hung child is killed and reaped at the deadline. */
    {
        int64_t start = mw_mono_ms();
        pid_t pid = fork();

        MW_CHECK(pid >= 0);
        if (pid == 0) {
            for (;;)
                pause();
        }
        MW_CHECK(mw_exec_finish(pid, -1, NULL, 0, NULL, 120, &status) ==
                 MW_ERR_TIMEOUT);
        MW_CHECK(mw_mono_ms() - start < 1500);
    }

    /* Pipe output is drained up to cap-1 and overflow is reported. */
    {
        int fds[2];
        pid_t pid;
        char out[8];
        int overflow = 0;

        MW_CHECK(pipe(fds) == 0);
        pid = fork();
        if (pid == 0) {
            (void)close(fds[0]);
            if (write(fds[1], "hello", 5) != 5)
                _exit(2);
            _exit(0);
        }
        (void)close(fds[1]);
        MW_CHECK(pid > 0);
        MW_CHECK(mw_exec_finish(pid, fds[0], out, sizeof out, &overflow,
                                1000, &status) == MW_OK);
        MW_CHECK(overflow == 0);
        MW_CHECK_STR(out, "hello");
    }
    {
        int fds[2];
        pid_t pid;
        char out[8];
        int overflow = 0;

        MW_CHECK(pipe(fds) == 0);
        pid = fork();
        if (pid == 0) {
            (void)close(fds[0]);
            if (write(fds[1], "0123456789", 10) != 10)
                _exit(2);
            _exit(0);
        }
        (void)close(fds[1]);
        MW_CHECK(pid > 0);
        MW_CHECK(mw_exec_finish(pid, fds[0], out, sizeof out, &overflow,
                                1000, &status) == MW_OK);
        MW_CHECK(overflow == 1);
        MW_CHECK_STR(out, "0123456");
    }

    /* A child holding its stdout pipe open is also bounded. */
    {
        int fds[2];
        int64_t start = mw_mono_ms();
        pid_t pid;
        char out[8];
        int overflow = 0;

        MW_CHECK(pipe(fds) == 0);
        pid = fork();
        if (pid == 0) {
            (void)close(fds[0]);
            for (;;)
                pause();
        }
        (void)close(fds[1]);
        MW_CHECK(pid > 0);
        MW_CHECK(mw_exec_finish(pid, fds[0], out, sizeof out, &overflow,
                                120, &status) == MW_ERR_TIMEOUT);
        MW_CHECK(mw_mono_ms() - start < 1500);
    }
    MW_CHECK(mw_exec_finish(0, -1, NULL, 0, NULL, 100, &status) ==
             MW_ERR_INVALID);
    {
        int fds[2];
        char out[4] = "xxx";
        int overflow = 77;

        MW_CHECK(pipe(fds) == 0);
        MW_CHECK(mw_exec_finish(0, fds[0], out, sizeof out, &overflow, 100,
                                &status) == MW_ERR_INVALID);
        MW_CHECK(out[0] == '\0' && overflow == 0);
        MW_CHECK(fcntl(fds[0], F_GETFD) == -1 && errno == EBADF);
        (void)close(fds[1]);
    }
    return mw_test_failures ? 1 : 0;
}
