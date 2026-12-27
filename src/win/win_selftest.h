#ifndef MW_WIN_SELFTEST_H
#define MW_WIN_SELFTEST_H

#include <mw/err.h>
#include <mw/json.h>
#include <stddef.h>
#include <stdint.h>

struct mw_win_daemon;

/* Formats one paged self-test reply into out (JSON, NUL-terminated). */
mw_err mw_win_daemon_selftest_json(struct mw_win_daemon *d,
                                   const mw_json_obj *req, uint64_t id,
                                   char *out, size_t cap, size_t *out_len);

#endif /* MW_WIN_SELFTEST_H */
