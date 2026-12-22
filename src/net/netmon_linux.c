/* Linux interface enumeration and netlink route monitoring. */
#define _GNU_SOURCE

#include <mw/mem.h>
#include <mw/netmon.h>
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define MW_NETMON_BUF 8192

struct mw_netmon {
    int fd;
};

static const char *const tunnel_prefixes[] = {
    "tun", "tap", "wg", "ppp", "ipsec", "vti", "gre", "sit",
    "nordlynx", "tailscale", "utun", "zt"
};

static const char *const physical_prefixes[] = {
    "eth", "en", "wl", "ww"
};

static int has_prefix(const char *name, const char *prefix)
{
    return strncmp(name, prefix, strlen(prefix)) == 0;
}

static int has_suffix(const char *name, const char *suffix)
{
    size_t n = strlen(name);
    size_t s = strlen(suffix);

    return n >= s && strcmp(name + n - s, suffix) == 0;
}

int mw_iface_link_kind_is_tunnel(const char *kind)
{
    static const char *const kinds[] = {
        "tun", "wireguard", "vti", "gre", "sit", "ip6tnl", "ipip"
    };
    size_t i;

    if (!kind)
        return 0;
    for (i = 0; i < sizeof kinds / sizeof kinds[0]; i++) {
        if (strcmp(kind, kinds[i]) == 0)
            return 1;
    }
    return 0;
}

/* Queries the kernel link kind so custom interface names (for example
 * throne-tun from xray/sing-box or vpn0 for WireGuard) classify as tunnels
 * without trusting a name prefix. Best effort: on any error fall back to the
 * name patterns. */
static int iface_link_kind_is_tunnel(const char *name)
{
    struct {
        struct nlmsghdr nlh;
        struct ifinfomsg ifm;
    } req;
    char buf[4096];
    struct sockaddr_nl sa;
    struct timeval tv = { 0, 200000 };
    struct nlmsghdr *nh;
    ssize_t n;
    unsigned idx;
    int fd;
    int found = 0;

    idx = if_nametoindex(name);
    if (idx == 0)
        return 0;
    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    memset(&sa, 0, sizeof sa);
    sa.nl_family = AF_NETLINK;
    memset(&req, 0, sizeof req);
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof req.ifm);
    req.nlh.nlmsg_type = RTM_GETLINK;
    req.nlh.nlmsg_flags = NLM_F_REQUEST;
    req.nlh.nlmsg_seq = 1;
    req.ifm.ifi_family = AF_UNSPEC;
    req.ifm.ifi_index = (int)idx;
    if (sendto(fd, &req, req.nlh.nlmsg_len, 0,
               (struct sockaddr *)&sa, sizeof sa) < 0) {
        (void)close(fd);
        return 0;
    }
    n = recv(fd, buf, sizeof buf, 0);
    (void)close(fd);
    if (n <= 0)
        return 0;
    for (nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, (unsigned)n);
         nh = NLMSG_NEXT(nh, n)) {
        struct ifinfomsg *ifm;
        struct rtattr *rta;
        int alen;

        if (nh->nlmsg_type != RTM_NEWLINK)
            continue;
        if (nh->nlmsg_len < NLMSG_LENGTH(sizeof *ifm))
            break;
        ifm = NLMSG_DATA(nh);
        alen = (int)(nh->nlmsg_len - NLMSG_LENGTH(sizeof *ifm));
        rta = (struct rtattr *)((char *)ifm + NLMSG_ALIGN(sizeof *ifm));
        for (; RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
            struct rtattr *li;
            int llen;

            if (rta->rta_type != IFLA_LINKINFO)
                continue;
            llen = (int)RTA_PAYLOAD(rta);
            for (li = RTA_DATA(rta); RTA_OK(li, llen);
                 li = RTA_NEXT(li, llen)) {
                if (li->rta_type == IFLA_INFO_KIND) {
                    char kind[32];
                    size_t klen = RTA_PAYLOAD(li);

                    if (klen >= sizeof kind)
                        klen = sizeof kind - 1;
                    memcpy(kind, RTA_DATA(li), klen);
                    kind[klen] = '\0';
                    if (mw_iface_link_kind_is_tunnel(kind))
                        found = 1;
                }
            }
        }
    }
    return found;
}

mw_iface_kind mw_iface_classify(const char *name)
{
    size_t i;

    if (!name || name[0] == '\0')
        return MW_IFACE_OTHER;
    for (i = 0; i < sizeof tunnel_prefixes / sizeof tunnel_prefixes[0]; i++) {
        if (has_prefix(name, tunnel_prefixes[i]))
            return MW_IFACE_TUNNEL;
    }
    if (has_suffix(name, "-tun") || has_suffix(name, "_tun") ||
        iface_link_kind_is_tunnel(name))
        return MW_IFACE_TUNNEL;
    for (i = 0; i < sizeof physical_prefixes / sizeof physical_prefixes[0];
         i++) {
        if (has_prefix(name, physical_prefixes[i]))
            return MW_IFACE_PHYSICAL;
    }
    return MW_IFACE_OTHER;
}

mw_err mw_iface_list(mw_iface **out, size_t *count)
{
    struct if_nameindex *list;
    struct if_nameindex *it;
    mw_iface *items;
    size_t n = 0;
    size_t i = 0;

    if (!out || !count)
        return MW_ERR_INVALID;
    *out = NULL;
    *count = 0;

    list = if_nameindex();
    if (!list)
        return MW_ERR_IO;
    for (it = list; it->if_index != 0; it++)
        n++;
    if (n == 0) {
        if_freenameindex(list);
        return MW_ERR_NOTFOUND;
    }

    items = mw_calloc(n, sizeof *items);
    if (!items) {
        if_freenameindex(list);
        return MW_ERR_NOMEM;
    }
    for (it = list; it->if_index != 0; it++) {
        size_t len = strlen(it->if_name);

        if (len >= sizeof items[i].name)
            continue; /* cannot happen with IFNAMSIZ, but never truncate */
        memcpy(items[i].name, it->if_name, len + 1);
        items[i].index = it->if_index;
        items[i].kind = mw_iface_classify(it->if_name);
        i++;
    }
    if_freenameindex(list);

    if (i == 0) {
        free(items);
        return MW_ERR_NOTFOUND;
    }
    *out = items;
    *count = i;
    return MW_OK;
}

void mw_iface_list_free(mw_iface *list)
{
    free(list);
}

int mw_iface_ipv6_scan(const char *text, char *ifname, size_t name_cap,
                       char *addr, size_t addr_cap)
{
    const char *line = text;

    if (!text)
        return 0;
    while (*line) {
        char hex[33];
        char dev[MW_IFNAME_MAX];
        char full[40];
        unsigned char raw[16];
        unsigned idx, plen, scope, flags;
        size_t pos = 0;
        int g;

        if (sscanf(line, "%32s %x %x %x %x %15s", hex, &idx, &plen, &scope,
                   &flags, dev) == 6 &&
            strlen(hex) == 32 && scope == 0 && strcmp(dev, "lo") != 0 &&
            (flags & (IFA_F_TENTATIVE | IFA_F_OPTIMISTIC |
                      IFA_F_DADFAILED | IFA_F_DEPRECATED)) == 0 &&
            name_cap > strlen(dev) && addr_cap >= 46) {
            for (g = 0; g < 8; g++) {
                if (g)
                    full[pos++] = ':';
                memcpy(full + pos, hex + (size_t)g * 4, 4);
                pos += 4;
            }
            full[pos] = '\0';
            if (inet_pton(AF_INET6, full, raw) != 1 ||
                !inet_ntop(AF_INET6, raw, addr, addr_cap))
                return 0;
            memcpy(ifname, dev, strlen(dev) + 1);
            return 1;
        }
        line = strchr(line, '\n');
        if (!line)
            break;
        line++;
    }
    return 0;
}

int mw_iface_public_ipv6(char *ifname, size_t name_cap, char *addr,
                         size_t addr_cap)
{
    char buf[4096];
    size_t len;
    FILE *fp;
    int found;

    if (!ifname || !addr || name_cap == 0 || addr_cap == 0)
        return 0;
    ifname[0] = '\0';
    addr[0] = '\0';
    fp = fopen("/proc/net/if_inet6", "r");
    if (!fp)
        return 0;
    len = fread(buf, 1, sizeof buf - 1, fp);
    fclose(fp);
    buf[len] = '\0';
    found = mw_iface_ipv6_scan(buf, ifname, name_cap, addr, addr_cap);
    return found;
}

mw_err mw_netmon_open(mw_netmon **out)
{
    struct sockaddr_nl addr;
    mw_netmon *mon;
    int fd;

    if (!out)
        return MW_ERR_INVALID;
    *out = NULL;

    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK,
                NETLINK_ROUTE);
    if (fd < 0)
        return MW_ERR_IO;

    memset(&addr, 0, sizeof addr);
    addr.nl_family = AF_NETLINK;
    addr.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR |
                     RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        close(fd);
        return MW_ERR_IO;
    }

    mon = mw_calloc(1, sizeof *mon);
    if (!mon) {
        close(fd);
        return MW_ERR_NOMEM;
    }
    mon->fd = fd;
    *out = mon;
    return MW_OK;
}

int mw_netmon_fd(const mw_netmon *mon)
{
    return mon ? mon->fd : -1;
}

mw_err mw_netmon_poll(mw_netmon *mon, unsigned *events)
{
    union {
        char bytes[MW_NETMON_BUF];
        unsigned long align;
    } buf;
    unsigned seen = 0;

    if (!mon || !events)
        return MW_ERR_INVALID;

    for (;;) {
        struct nlmsghdr *nh;
        ssize_t got;
        unsigned int rem;

        got = recv(mon->fd, buf.bytes, sizeof buf.bytes, 0);
        if (got < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            return MW_ERR_IO;
        }
        if (got == 0)
            break;

        rem = (unsigned int)got;
        for (nh = (struct nlmsghdr *)buf.bytes; NLMSG_OK(nh, rem);
             nh = NLMSG_NEXT(nh, rem)) {
            switch (nh->nlmsg_type) {
            case RTM_NEWLINK:
            case RTM_DELLINK:
                seen |= MW_NET_EVENT_LINK;
                break;
            case RTM_NEWADDR:
            case RTM_DELADDR:
                seen |= MW_NET_EVENT_ADDR;
                break;
            case RTM_NEWROUTE:
            case RTM_DELROUTE:
                seen |= MW_NET_EVENT_ROUTE;
                break;
            default:
                break; /* NLMSG_DONE, NLMSG_ERROR, uninteresting types */
            }
        }
    }

    *events = seen;
    return MW_OK;
}

void mw_netmon_close(mw_netmon *mon)
{
    if (!mon)
        return;
    if (mon->fd >= 0)
        close(mon->fd);
    free(mon);
}
