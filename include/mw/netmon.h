#ifndef MW_NETMON_H
#define MW_NETMON_H

#include <mw/err.h>
#include <stddef.h>

#define MW_IFNAME_MAX 16

typedef enum mw_iface_kind {
    MW_IFACE_OTHER = 0, /* loopback, bridges, container links, unknown */
    MW_IFACE_PHYSICAL,
    MW_IFACE_TUNNEL
} mw_iface_kind;

typedef struct mw_iface {
    char name[MW_IFNAME_MAX]; /* NUL-terminated */
    unsigned index;
    mw_iface_kind kind;
} mw_iface;

/* Classifies an interface by its kernel rtnetlink link kind (when
 * available), then name prefixes/suffixes as fallback. Custom-named
 * TUN/TAP/WireGuard/tunnel devices are tunnels. */
mw_iface_kind mw_iface_classify(const char *name);

/* True for kernel rtnetlink link kinds that are tunnels (tun/tap, wireguard,
 * vti, gre, sit, ip6tnl, ipip). Exposed for unit tests. */
int mw_iface_link_kind_is_tunnel(const char *kind);

/* Snapshot of the current interfaces. Caller frees with mw_iface_list_free. */
mw_err mw_iface_list(mw_iface **out, size_t *count);
void mw_iface_list_free(mw_iface *list);

/* First global-scope IPv6 address outside loopback, read from
 * /proc/net/if_inet6. Returns 1 and fills the interface name and canonical
 * address when found, 0 when there is none (or the file cannot be read).
 * Link-local and host-scope addresses are not leaks and are skipped.
 * Tentative, optimistic, DADFAILED and deprecated addresses are unusable and
 * skipped; permanent and temporary usable addresses are accepted. */
int mw_iface_public_ipv6(char *ifname, size_t name_cap, char *addr,
                         size_t addr_cap);

/* Pure parser for /proc/net/if_inet6 contents, for tests. 1 when a match was
 * found. */
int mw_iface_ipv6_scan(const char *text, char *ifname, size_t name_cap,
                       char *addr, size_t addr_cap);

/* Netlink route monitor: link, address and route changes. The fd is
 * non-blocking and meant for the daemon's poll loop. */
#define MW_NET_EVENT_LINK  1u
#define MW_NET_EVENT_ADDR  2u
#define MW_NET_EVENT_ROUTE 4u

typedef struct mw_netmon mw_netmon;

mw_err mw_netmon_open(mw_netmon **out);
int mw_netmon_fd(const mw_netmon *mon);
/* Drains pending messages without blocking; ORs MW_NET_EVENT_* into events. */
mw_err mw_netmon_poll(mw_netmon *mon, unsigned *events);
void mw_netmon_close(mw_netmon *mon);

#endif /* MW_NETMON_H */
