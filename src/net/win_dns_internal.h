#ifndef MW_WIN_DNS_INTERNAL_H
#define MW_WIN_DNS_INTERNAL_H

#include <mw/err.h>
#include <mw/win_dns.h>
#include <stddef.h>

#define MW_WIN_DNS_ORIG_MAX 512
#define MW_WIN_DNS_GUID_LEN 16
#define MW_WIN_DNS_LOCK_FILE "dns-takeover.lock"

/* Platform adapter backend. Exposed only for deterministic Wine tests: the
 * production implementation in dns_takeover_win32.c uses
 * Get/SetInterfaceDnsSettings and DnsFlushResolverCache. */
typedef struct mw_win_dns_iface_rt {
    unsigned char guid[MW_WIN_DNS_GUID_LEN];
    char eff_v4[MW_WIN_DNS_ORIG_MAX];
    char eff_v6[MW_WIN_DNS_ORIG_MAX];
} mw_win_dns_iface_rt;

typedef struct mw_win_dns_platform {
    mw_err (*list)(mw_win_dns_iface_rt *out, size_t max, size_t *count);
    mw_err (*get)(const unsigned char guid[MW_WIN_DNS_GUID_LEN], int v6,
                  char *name, size_t name_cap, char *profile,
                  size_t profile_cap);
    mw_err (*set)(const unsigned char guid[MW_WIN_DNS_GUID_LEN], int v6,
                  const char *name, const char *profile);
    mw_err (*flush)(void);
} mw_win_dns_platform;

const mw_win_dns_platform *mw_win_dns_platform_win32(void);

mw_err mw_win_dns_takeover_apply_plat(const mw_win_dns_platform *plat,
                                      const char *data_dir,
                                      const char *v4_server,
                                      const char *v6_server);
mw_err mw_win_dns_takeover_reapply_plat(const mw_win_dns_platform *plat,
                                        const char *data_dir);
mw_err mw_win_dns_takeover_restore_plat(const mw_win_dns_platform *plat,
                                        const char *data_dir);
mw_err mw_win_dns_takeover_truth_plat(const mw_win_dns_platform *plat,
                                      const char *data_dir,
                                      mw_win_dns_truth *out);

#endif /* MW_WIN_DNS_INTERNAL_H */
