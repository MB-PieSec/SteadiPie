#ifndef MW_WIN_PROC_H
#define MW_WIN_PROC_H

#include <mw/err.h>
#include <stddef.h>

/* Runs argv[0..argc-1] without a shell, quoting with the Windows command-line
 * rules (spaces, quotes, backslashes). The process starts suspended in a
 * kill-on-close Job Object, is resumed, and is bounded by timeout_ms. On
 * timeout the whole job is terminated and MW_ERR_TIMEOUT returned. On exit,
 * MW_OK is returned with *exit_code set. */
mw_err mw_win_proc_run(const char *const *argv, size_t argc,
                       unsigned timeout_ms, int *exit_code);

#endif /* MW_WIN_PROC_H */
