#ifndef MW_FW_INTERNAL_H
#define MW_FW_INTERNAL_H

#include <mw/fw.h>
#include <stddef.h>

/* Backend interface. Each backend owns ctx and is single-threaded, like the
 * daemon that drives it. destroy() releases ctx; mw_fw_close frees the
 * backend struct itself. */
typedef struct mw_fw_ops {
    const char *name;
    mw_err (*apply)(void *ctx, const char *ruleset);
    mw_err (*clear)(void *ctx);
    mw_err (*armed)(const void *ctx, int *out);
    /* D5d-2: see mw_fw_read_live(). Read-only. */
    mw_err (*read_live)(const void *ctx, char *out, size_t cap);
    /* Backend-neutral policy apply and live-fact read (WP9a). */
    mw_err (*apply_policy)(void *ctx, const mw_fw_policy *policy, int armed,
                           const mw_fw_user_rules *user_rules);
    mw_err (*live_facts)(const void *ctx, mw_fw_live *out);
    void (*destroy)(void *ctx);
} mw_fw_ops;

struct mw_fw_backend {
    const mw_fw_ops *ops;
    void *ctx;
};

/* Backends are created by the factory in fw.c. */
mw_err mw_fw_mock_create(mw_fw_backend **out);
#ifdef _WIN32
mw_err mw_fw_wfp_create(mw_fw_backend **out);
#else
mw_err mw_fw_nft_create(mw_fw_backend **out);
#endif

#endif /* MW_FW_INTERNAL_H */
