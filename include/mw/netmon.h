#ifndef MW_NETMON_H
#define MW_NETMON_H

#include <mw/err.h>
#include <stddef.h>

#ifdef _WIN32
/* Windows adapter aliases are wide strings; this leaves room for the worst
 * case UTF-8 conversion of IF_MAX_STRING_SIZE code units plus the NUL. */
#define MW_IFNAME_MAX 1024
#else
#define MW_IFNAME_MAX 16
#endif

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

/* Classifies an interface by its platform metadata when available (Linux
 * rtnetlink link kind, Windows adapter type/hardware flag), then name
 * prefixes/suffixes and known tunnel-adapter names as fallback. Custom-named
 * TUN/TAP/WireGuard/tunnel devices are tunnels. The name-only form is used
 * for pure classification and tests; enumeration uses platform metadata. */
mw_iface_kind mw_iface_classify(const char *name);

/* True for kernel rtnetlink link kinds that are tunnels (tun/tap, wireguard,
 * vti, gre, sit, ip6tnl, ipip). Exposed for unit tests. */
int mw_iface_link_kind_is_tunnel(const char *kind);

/* Snapshot of the current interfaces. Caller frees with mw_iface_list_free. */
mw_err mw_iface_list(mw_iface **out, size_t *count);
void mw_iface_list_free(mw_iface *list);

/* First global-scope IPv6 address outside loopback (Linux /proc/net/if_inet6;
 * Windows GetAdaptersAddresses active preferred addresses). Returns 1 and
 * fills the interface name and canonical address when found, 0 when there is
 * none (or the platform query fails). Link-local/loopback/multicast addresses
 * are not leaks and are skipped. Tentative, optimistic, DADFAILED and
 * deprecated addresses are unusable and skipped; permanent and temporary
 * usable addresses are accepted. */
int mw_iface_public_ipv6(char *ifname, size_t name_cap, char *addr,
                         size_t addr_cap);

/* Linux pure parser for /proc/net/if_inet6 contents, for tests. 1 when a
 * match was found. */
int mw_iface_ipv6_scan(const char *text, char *ifname, size_t name_cap,
                       char *addr, size_t addr_cap);

/* Network change monitor: link, address and route changes. On Linux the fd
 * is non-blocking and meant for the daemon's poll loop. On Windows fd is -1
 * and mw_netmon_event() returns the waitable event handle. */
#define MW_NET_EVENT_LINK  1u
#define MW_NET_EVENT_ADDR  2u
#define MW_NET_EVENT_ROUTE 4u

typedef struct mw_netmon mw_netmon;

mw_err mw_netmon_open(mw_netmon **out);
int mw_netmon_fd(const mw_netmon *mon);
/* Drains pending messages without blocking; ORs MW_NET_EVENT_* into events. */
mw_err mw_netmon_poll(mw_netmon *mon, unsigned *events);
#ifdef _WIN32
/* Manual-reset event handle set when a notification is queued. Wait on it,
 * then call mw_netmon_poll() to collect the bits. */
void *mw_netmon_event(const mw_netmon *mon);
#endif
void mw_netmon_close(mw_netmon *mon);

#endif /* MW_NETMON_H */
