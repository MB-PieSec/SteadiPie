#ifndef MW_NETMON_INTERNAL_H
#define MW_NETMON_INTERNAL_H

#include <mw/err.h>
#include <mw/ipcheck.h>
#include <mw/netmon.h>
#include <stddef.h>

#ifdef _WIN32
/* Windows interface helpers shared by the network monitor and gateway
 * lookup. Both query the MIB interface table and classify using interface
 * metadata first, then name patterns. */
mw_iface_kind mw_win_iface_kind_for_index(unsigned index);
mw_err mw_win_iface_name_for_index(unsigned index, char *out, size_t cap);

/* Pure global-scope IPv6 address check used by mw_iface_public_ipv6 and its
 * test: rejects unspecified, loopback, link-local, multicast and IPv4-mapped
 * addresses. */
int mw_win_ipv6_usable(const unsigned char addr[16]);

/* True when addr is inside prefix/prefix_len (IPv4 32-bit or IPv6 128-bit
 * big-endian network address bytes). Used to exclude Windows connected
 * routes matching the tunnel interface's own address prefix. */
int mw_win_prefix_matches(mw_ip_family family, const void *prefix,
                          unsigned prefix_len, const void *addr);
#endif

#endif /* MW_NETMON_INTERNAL_H */
