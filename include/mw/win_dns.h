#ifndef MW_WIN_DNS_H
#define MW_WIN_DNS_H

#include <mw/err.h>
#include <stddef.h>

/* Windows system DNS takeover (WP10b). Per-interface static DNS settings are
 * captured with GetInterfaceDnsSettings and replaced with the caller's local
 * resolver address(es). The original values are written first to a durable,
 * private journal under %ProgramData%\<slug> so a crash, clean stop or
 * standalone recovery command can restore every interface. */

#define MW_WIN_DNS_JOURNAL_FILE "dns-takeover.state"
#define MW_WIN_DNS_MAX_INTERFACES 64
#define MW_WIN_DNS_SERVER_MAX 64

/* Read-only truth for the leak self-test/UI (WP11b/WP12). A valid journal is
 * not trusted by itself: `truth` enumerates the current active non-loopback
 * interfaces, checks their static and effective DNS servers against the
 * journal's takeover addresses, and counts unmanaged or mismatching
 * interfaces as leaks. `active` is true only when the journal is valid, at
 * least one live interface exists, and every live interface is managed and
 * points only at the takeover server(s). With no journal, or with a valid
 * journal but no live interfaces, active is 0 and leaks is 0. A corrupt
 * journal returns MW_ERR_PARSE with journal_present=1 and journal_valid=0. */
typedef struct mw_win_dns_truth {
    int journal_present;
    int journal_valid;
    int active;
    size_t recorded;
    size_t live;
    size_t managed;
    size_t applied;
    size_t leaks;
    char v4_server[MW_WIN_DNS_SERVER_MAX];
    char v6_server[MW_WIN_DNS_SERVER_MAX];
} mw_win_dns_truth;

/* Captures every active non-loopback interface's IPv4/IPv6 static adapter and
 * profile DNS settings, writes the journal atomically with a private DACL,
 * then sets each configured family to `v4_server` / `v6_server`. Both server
 * arguments are optional, but at least one is required and each must be a
 * literal address matching its family (normally the local forwarder's
 * 127.0.0.1 and/or ::1). If a journal already exists it is restored first, so
 * a crash-left takeover cannot be captured as the original. A failure while
 * applying rolls back the interfaces and removes the journal when possible;
 * if rollback itself fails the journal remains for recover(). `data_dir` is
 * an existing private product data directory (normally
 * %ProgramData%\<slug>). Returns MW_ERR_UNSUPPORTED when the Windows 10
 * 19041+ Get/SetInterfaceDnsSettings APIs are unavailable. */
mw_err mw_win_dns_takeover_apply(const char *data_dir,
                                 const char *v4_server,
                                 const char *v6_server);

/* Reapplies the active takeover after network events. Reads the journal (a
 * no-op MW_OK when none exists), captures and journals any newly appeared
 * interface before changing it, re-sets the takeover servers on live recorded
 * interfaces, and flushes the resolver cache. Original journal entries are
 * never overwritten. Failures keep the journal so recovery/retry is safe. */
mw_err mw_win_dns_takeover_reapply(const char *data_dir);

/* Restores every journaled interface to its captured original settings
 * (empty original clears static DNS back to DHCP), flushes the resolver cache
 * and removes the journal. A missing journal is a no-op MW_OK. Partial
 * failures or a cache-flush failure keep the journal intact for a retry;
 * interfaces that no longer exist are treated as already removed. Returns
 * MW_ERR_PARSE without touching DNS when the journal is corrupt. */
mw_err mw_win_dns_takeover_restore(const char *data_dir);

/* Startup/crash recovery entry point: same restore contract as
 * mw_win_dns_takeover_restore(). */
mw_err mw_win_dns_takeover_recover(const char *data_dir);

/* Leak-test truth; see mw_win_dns_truth above. */
mw_err mw_win_dns_takeover_truth(const char *data_dir, mw_win_dns_truth *out);

/* Flushes the Windows DNS resolver cache (DnsFlushResolverCache). */
mw_err mw_win_dns_flush_cache(void);

#endif /* MW_WIN_DNS_H */
