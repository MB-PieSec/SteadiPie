#ifndef MW_WIN_DAEMON_INTERNAL_H
#define MW_WIN_DAEMON_INTERNAL_H

#include <mw/dns.h>
#include <mw/err.h>
#include <mw/geo.h>
#include <mw/gwmon.h>
#include <mw/ipcheck.h>
#include <mw/reputation.h>
#include <mw/tz.h>
#include <mw/win_daemon.h>
#include <mw/win_dns.h>
#include <stddef.h>
#include <stdint.h>

/* Injectable platform backend used by the Windows daemon and its Wine tests.
 * The production table in daemon_win32.c calls the real modules; tests use
 * fakes so no firewall, socket, DNS or timezone changes touch the host. */
typedef struct mw_win_daemon_ops {
    const char *fw_backend; /* "wfp" production, "mock" tests */

    mw_err (*fetch_ip)(void *ctx, const char *const *urls, size_t count,
                       mw_public_ip *out);
    mw_err (*gw_lookup)(void *ctx, mw_ip_family family, mw_gw_state *out);
    int (*tunnel_present)(void *ctx);
    const mw_tz_backend *tz;
    uint64_t (*mono_ms)(void *ctx);
    uint64_t (*wall_s)(void *ctx);

    mw_err (*dns_open)(void *ctx, const char *listen, int mode,
                       const char *upstream, const char *doh, const char *dot,
                       void **out);
    void (*dns_close)(void *ctx, void *dns);
    mw_err (*dns_nameserver)(void *ctx, const void *dns, char *out,
                             size_t cap);
    mw_err (*dns_handle_udp)(void *ctx, void *dns);
    mw_err (*dns_handle_tcp)(void *ctx, void *dns);

    mw_err (*dns_apply)(void *ctx, const char *data_dir, const char *v4,
                        const char *v6);
    mw_err (*dns_reapply)(void *ctx, const char *data_dir);
    mw_err (*dns_restore)(void *ctx, const char *data_dir);
    mw_err (*dns_truth)(void *ctx, const char *data_dir,
                        mw_win_dns_truth *out);
    mw_err (*dns_set_rules)(void *ctx, void *dns,
                            const mw_rule_set *rules,
                            const mw_profile_set *profiles, const char *ip,
                            const char *country);
    mw_err (*dns_set_exempt)(void *ctx, void *dns,
                             const char *const *hosts, size_t count);
    const char *(*dns_rules_truth)(void *ctx, void *dns,
                                   const mw_rule_set *rules,
                                   const mw_profile_set *profiles,
                                   const char *ip, const char *country);
    mw_err (*dns_set_history)(void *ctx, void *dns,
                              const mw_history *history, mw_dns_site_cb cb,
                              void *user);
    mw_err (*dns_set_allow)(void *ctx, void *dns, const char *const *hosts,
                            size_t count);
    mw_err (*geo_fetch)(void *ctx, const char *url_template, const char *ip,
                        mw_geo *out, mw_cancel_fn cancelled,
                        void *cancel_ctx);
    mw_err (*geo_db_open)(void *ctx, const char *path, void **out);
    void (*geo_db_close)(void *ctx, void *db);
    mw_err (*geo_db_lookup)(void *ctx, void *db, const char *ip,
                            mw_geo *out);
    mw_err (*reputation_check)(void *ctx, const char *const *templates,
                               size_t count, const char *ip,
                               mw_reputation_result *out,
                               mw_cancel_fn cancelled, void *cancel_ctx);
    void *ctx;
} mw_win_daemon_ops;

const mw_win_daemon_ops *mw_win_daemon_win32_ops(void);
mw_err mw_win_daemon_open_with_ops(const char *data_dir, mw_eventlog *log,
                                   const mw_win_daemon_ops *ops,
                                   mw_win_daemon **out);

#endif /* MW_WIN_DAEMON_INTERNAL_H */
