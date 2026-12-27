#ifndef MW_DNSQUERY_H
#define MW_DNSQUERY_H

#include <mw/err.h>
#include <stddef.h>

#define MW_DNS_ADDR_MAX 46 /* longest IPv6 text plus NUL */
#define MW_DNS_MAX_ADDRS 4

/* Runtime-dir file holding the daemon's endpoint-query nameserver snapshot
 * while a DNS takeover rewrites /etc/resolv.conf and /run/systemd/resolve/
 * resolv.conf to point at the local UDP/TCP forwarder. */
#define MW_DNS_SNAPSHOT_FILE "dns-upstreams"

/* Copies the A/AAAA records out of one DNS response, skipping CNAMEs and
 * anything it does not understand. Returns the number found (0 for a reply
 * that is not a successful DNS response). Pure: safe to call with hostile
 * bytes, so it is tested directly. */
size_t mw_dns_answer_addrs(const unsigned char *pkt, size_t len,
                           char addrs[][MW_DNS_ADDR_MAX], size_t max);

/* Resolves host through the system nameservers over TCP, with the sockets
 * marked MW_FW_MARK so the query still leaves while the kill switch blocks
 * everything else. Uses systemd-resolved's upstream list when it exists,
 * because its 127.0.0.53 stub forwards over unmarked sockets. This is only for
 * the daemon's own endpoint lookups; user traffic goes to the forwarder in
 * mw/dns.h once the system is pointed at it (M4.2). All nameservers and
 * A/AAAA attempts share one bounded (~2s) query deadline, so a slow or
 * trickling server cannot stall the caller indefinitely. Returns MW_ERR_IO
 * when nothing answers; *count is then 0. */
mw_err mw_dns_query(const char *host, char addrs[][MW_DNS_ADDR_MAX],
                    size_t max, size_t *count);

/* Saves the current system nameservers (the same sources mw_dns_query uses,
 * before a DNS takeover rewrites them) to MW_DNS_SNAPSHOT_FILE under the
 * validated product runtime directory `dir_fd`. `exclude_addr` (may be NULL)
 * is the forwarder's own address and is never saved, so a crash-left marker
 * cannot become a self-query. An existing valid snapshot is kept so a
 * post-crash restart keeps using the pre-takeover upstreams. Writes a
 * root/euid-owned 0600 regular file via temp+rename; returns MW_ERR_NOTFOUND
 * when no usable non-excluded nameserver exists. */
mw_err mw_dns_query_save_snapshot(int dir_fd, const char *exclude_addr);

/* Removes the snapshot file; safe when absent or dir_fd < 0.
 * Windows uses the per-interface durable journal in
 * mw_win_dns_takeover_* (include/mw/win_dns.h); these POSIX dir_fd snapshot
 * helpers remain MW_ERR_UNSUPPORTED/no-op on Windows. */
void mw_dns_query_remove_snapshot(int dir_fd);

#endif /* MW_DNSQUERY_H */
