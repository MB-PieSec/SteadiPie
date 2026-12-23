#ifndef MW_RESOLVED_H
#define MW_RESOLVED_H

#include <mw/err.h>
#include <mw/netmon.h> /* MW_IFNAME_MAX */
#include <stddef.h>

/* systemd-resolved takeover (M4.2b), through the resolvectl CLI: no libsystemd
 * dependency, and the same exec-with-argv pattern as the nft backend.
 *
 * Only interfaces that currently carry a default route (or a non-main
 * policy-route table, such as a VPN split tunnel) are changed, because those
 * are the ones resolved uses for ordinary lookups. The setting is transient
 * ("resolvectl dns"). Before touching a link, the handle records its existing
 * DNS server list and restores exactly that list on the way out, so it does
 * not erase runtime DNS installed by a VPN client (Throne, wg-quick) the way
 * "resolvectl revert" would. /etc/systemd/resolved.conf and per-link static
 * config are never edited.
 *
 * Failures are returned for the daemon to log and retry; failed restores keep
 * their links recorded in the handle. */

#define MW_RESOLVED_MAX_LINKS 16
#define MW_RESOLVED_MAX_PRIOR 8
#define MW_RESOLVED_SERVER_MAX 128
#define MW_RESOLVED_STATE_FILE "resolved-dns"

typedef struct mw_resolved mw_resolved;

/* Prepares a takeover for nameserver, a literal address without a port (the
 * listener already has to be on port 53 for resolv.conf). Runs nothing yet. */
mw_err mw_resolved_open(const char *nameserver, mw_resolved **out);

/* Optionally binds the handle to a validated runtime-directory fd for crash
 * recovery. Any MW_RESOLVED_STATE_FILE left by a previous run is loaded as
 * recorded links (with their original DNS lists) before apply(); each change
 * is persisted before resolvectl is called so a crash cannot lose the prior
 * list. Passing no bind keeps the handle memory-only (used by unit tests). */
mw_err mw_resolved_bind_state(mw_resolved *r, int dir_fd);

/* Points every selected interface at the nameserver, again on each call (a
 * later DHCP or NetworkManager answer can replace it). *changed receives how
 * many links were new to this handle. The first failure is returned while the
 * successes stay recorded for revert(). */
mw_err mw_resolved_apply(mw_resolved *r, unsigned *changed);

/* mw_resolved_apply over caller-supplied table texts instead of /proc:
 * the same code path, so the apply loop (including its link cap) is
 * testable with crafted tables and a fake resolvectl. */
mw_err mw_resolved_apply_tables(mw_resolved *r, const char *v4_text,
                                const char *v6_text, unsigned *changed);

/* Restores the saved original DNS list of every interface apply() changed.
 * Links whose restore fails stay recorded so a later call retries them; the
 * first failure is returned. A link that no longer exists is dropped. */
mw_err mw_resolved_revert(mw_resolved *r);

/* Number of links currently recorded as changed and awaiting revert/retry.
 * Used for status reporting; 0 with a live handle means no default-route link
 * was touched (or all recorded links were reverted). */
size_t mw_resolved_link_count(const mw_resolved *r);

/* Interface names with a default route, from the contents of /proc/net/route
 * and /proc/net/ipv6_route (v6 may be NULL). Reads no files, so the parsing is
 * testable without a network. */
size_t mw_resolved_scan(const char *v4, const char *v6,
                        char names[][MW_IFNAME_MAX], size_t max);

/* Appends interfaces used by non-main/non-local universe/link-scope unicast
 * routes from an rtnetlink RTM_GETROUTE dump (covers policy-routed tunnels
 * such as Throne's table 2022 split routes). Loopback, main/local/default
 * tables, host/nowhere-scope routes and non-unicast route types are ignored;
 * names are deduplicated against `names`. */
size_t mw_resolved_scan_routes(const void *buf, size_t len,
                               char names[][MW_IFNAME_MAX], size_t max,
                               size_t count);

void mw_resolved_close(mw_resolved *r);

#endif /* MW_RESOLVED_H */
