#ifndef MW_EXEC_H
#define MW_EXEC_H

#include <mw/err.h>
#include <stddef.h>
#include <sys/types.h>

/* Bounded child-process finish shared by the daemon's small exec helpers.
 * If pipe_fd >= 0, drains it into out until EOF (truncating to cap-1 and
 * setting *overflow when needed) before reaping; the function always closes
 * pipe_fd. The child is reaped within timeout_ms; on timeout it is killed
 * with SIGKILL and reaped, and MW_ERR_TIMEOUT is returned. out/overflow may
 * be NULL when only waitpid is needed. */
#define MW_EXEC_DEFAULT_TIMEOUT_MS 5000
mw_err mw_exec_finish(pid_t pid, int pipe_fd, char *out, size_t cap,
                      int *overflow, int timeout_ms, int *status);

#endif /* MW_EXEC_H */
