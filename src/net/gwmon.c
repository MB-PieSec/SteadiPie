/* Linux default-route gateway lookup (BUG-139 Fix-X). Mirrors
 * netmon_linux.c's plain-netlink style: no abstraction layer, direct
 * syscalls, a pure parser separated from the live socket I/O so the parsing
 * logic is unit-testable without root or real routes. */
#define _GNU_SOURCE

#include <mw/gwmon.h>
#include <mw/netmon.h>
#include <arpa/inet.h>
#include <errno.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/wireguard.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MW_GWMON_BUF 8192
#define MW_GWMON_MAX_READS 64 /* bounded: an oversized dump gives up instead
                               * of spinning forever; giving up never counts
                               * as a match (out->known stays 0). */
#define MW_GWMON_ROUTE_TIMEOUT_MS 500 /* total deadline for one route dump */
#define MW_GWMON_WG_TIMEOUT_MS 500 /* total deadline for the generic-netlink
                                    * WireGuard lookup; a missing/silent
                                    * kernel response fails closed promptly
                                    * instead of blocking the daemon loop. */

int mw_gwmon_parse(const void *buf, size_t len, mw_ip_family family,
                   unsigned *ifindex_out, char *addr, size_t addr_cap)
{
    const struct nlmsghdr *nh;
    unsigned int rem;
    int af = (family == MW_IP_V6) ? AF_INET6 : AF_INET;
    size_t gw_len = (family == MW_IP_V6) ? 16 : 4;

    if (!buf || !ifindex_out || !addr || addr_cap == 0)
        return 0;
    if (family != MW_IP_V4 && family != MW_IP_V6)
        return 0;
    rem = (unsigned int)len;

    for (nh = (const struct nlmsghdr *)buf; NLMSG_OK(nh, rem);
         nh = NLMSG_NEXT(nh, rem)) {
        const struct rtmsg *rtm;
        const struct rtattr *rta;
        unsigned int rta_len;
        unsigned char gw_raw[16];
        int found_gw = 0;
        int found_oif = 0;
        unsigned oif = 0;

        if (nh->nlmsg_type != RTM_NEWROUTE)
            continue;
        if (nh->nlmsg_len < NLMSG_LENGTH(sizeof *rtm))
            continue; /* truncated header: skip, do not misread garbage */
        rtm = (const struct rtmsg *)NLMSG_DATA(nh);
        if (rtm->rtm_family != af || rtm->rtm_dst_len != 0)
            continue; /* not this family's default route */
        if (rtm->rtm_table != RT_TABLE_MAIN)
            continue;

        rta = (const struct rtattr *)RTM_RTA(rtm);
        rta_len = (unsigned int)((const char *)nh + nh->nlmsg_len -
                                 (const char *)rta);
        for (; RTA_OK(rta, rta_len); rta = RTA_NEXT(rta, rta_len)) {
            if (rta->rta_type == RTA_GATEWAY &&
                RTA_PAYLOAD(rta) == gw_len) {
                memcpy(gw_raw, RTA_DATA(rta), gw_len);
                found_gw = 1;
            } else if (rta->rta_type == RTA_OIF &&
                      RTA_PAYLOAD(rta) == sizeof(unsigned int)) {
                unsigned int v;

                memcpy(&v, RTA_DATA(rta), sizeof v);
                oif = v;
                found_oif = 1;
            }
        }
        if (found_oif) {
            if (found_gw) {
                if (!inet_ntop(af, gw_raw, addr, (socklen_t)addr_cap))
                    return 0;
            } else {
                /* Gateway-less default route via a tunnel interface (e.g.
                 * WireGuard's `dev wg0`, no `via`): a point-to-point link
                 * carries no RTA_GATEWAY. Report known with an empty
                 * address; mw_gwmon_lookup() still requires the owning
                 * interface to classify as a tunnel, then reads the
                 * interface's WireGuard peer endpoints for ksctl's pin gate
                 * (BUG-147). */
                addr[0] = '\0';
            }
            *ifindex_out = oif;
            return 1;
        }
    }
    return 0;
}

int mw_gwmon_parse_policy(const void *buf, size_t len, mw_ip_family family,
                          unsigned *out, size_t cap, size_t *count)
{
    const struct nlmsghdr *nh;
    unsigned int rem;
    int af = (family == MW_IP_V6) ? AF_INET6 : AF_INET;
    size_t added = 0;

    if (!buf || !out || !count || cap == 0)
        return 0;
    if (family != MW_IP_V4 && family != MW_IP_V6)
        return 0;
    if (len > 0xffffffffu)
        return 0;
    if (*count > cap)
        *count = cap;
    rem = (unsigned int)len;
    for (nh = (const struct nlmsghdr *)buf; NLMSG_OK(nh, rem);
         nh = NLMSG_NEXT(nh, rem)) {
        const struct rtmsg *rtm;
        const struct rtattr *rta;
        unsigned int rta_len;
        unsigned table;
        unsigned oif = 0;
        int found_oif = 0;
        size_t i;

        if (nh->nlmsg_type != RTM_NEWROUTE)
            continue;
        if (nh->nlmsg_len < NLMSG_LENGTH(sizeof *rtm))
            continue;
        rtm = (const struct rtmsg *)NLMSG_DATA(nh);
        if (rtm->rtm_family != af)
            continue;
        table = rtm->rtm_table;
        rta = (const struct rtattr *)RTM_RTA(rtm);
        rta_len = (unsigned int)((const char *)nh + nh->nlmsg_len -
                                 (const char *)rta);
        for (; RTA_OK(rta, rta_len); rta = RTA_NEXT(rta, rta_len)) {
            if (rta->rta_type == RTA_TABLE &&
                RTA_PAYLOAD(rta) == sizeof(unsigned int)) {
                memcpy(&table, RTA_DATA(rta), sizeof table);
            } else if (rta->rta_type == RTA_OIF &&
                       RTA_PAYLOAD(rta) == sizeof(unsigned int)) {
                memcpy(&oif, RTA_DATA(rta), sizeof oif);
                found_oif = 1;
            }
        }
        if (!found_oif || oif == 0 || table == RT_TABLE_MAIN ||
            table == RT_TABLE_LOCAL || table == RT_TABLE_UNSPEC)
            continue;
        for (i = 0; i < *count; i++)
            if (out[i] == oif)
                break;
        if (i < *count)
            continue;
        if (*count >= cap)
            continue;
        out[(*count)++] = oif;
        added++;
    }
    return (int)added;
}

static int nla_ok(const struct nlattr *a, size_t rem)
{
    return rem >= (size_t)NLA_HDRLEN &&
           a->nla_len >= (size_t)NLA_HDRLEN &&
           (size_t)a->nla_len <= rem;
}

static const struct nlattr *nla_next(const struct nlattr *a, size_t *rem)
{
    size_t step = (size_t)NLA_ALIGN(a->nla_len);

    if (step > *rem)
        step = *rem;
    *rem -= step;
    return (const struct nlattr *)((const char *)a + step);
}

static void append_wg_endpoint(mw_gw_peer_list *out,
                                const mw_gw_endpoint *ep)
{
    size_t i;

    if (out->count >= MW_GW_MAX_PEERS)
        return;
    for (i = 0; i < out->count; i++) {
        if (out->peers[i].ip.family == ep->ip.family &&
            out->peers[i].port == ep->port &&
            strcmp(out->peers[i].ip.address, ep->ip.address) == 0)
            return;
    }
    out->peers[out->count++] = *ep;
}

static int parse_wg_endpoint_attr(const struct nlattr *a, mw_gw_endpoint *out)
{
    const void *data;
    size_t plen;
    sa_family_t family;

    if (!out || a->nla_len < NLA_HDRLEN)
        return 0;
    data = (const char *)a + NLA_HDRLEN;
    plen = (size_t)a->nla_len - (size_t)NLA_HDRLEN;
    if (plen < sizeof family)
        return 0;
    memcpy(&family, data, sizeof family);
    memset(out, 0, sizeof *out);
    if (family == AF_INET) {
        struct sockaddr_in sin;

        if (plen < sizeof sin)
            return 0;
        memcpy(&sin, data, sizeof sin);
        if (!inet_ntop(AF_INET, &sin.sin_addr, out->ip.address,
                       (socklen_t)sizeof out->ip.address))
            return 0;
        out->ip.family = MW_IP_V4;
        out->port = ntohs(sin.sin_port);
        return 1;
    }
    if (family == AF_INET6) {
        struct sockaddr_in6 sin6;

        if (plen < sizeof sin6)
            return 0;
        memcpy(&sin6, data, sizeof sin6);
        if (!inet_ntop(AF_INET6, &sin6.sin6_addr, out->ip.address,
                       (socklen_t)sizeof out->ip.address))
            return 0;
        out->ip.family = MW_IP_V6;
        out->port = ntohs(sin6.sin6_port);
        return 1;
    }
    return 0;
}

static void parse_wg_peer_attrs(const char *attrs, size_t rem,
                                mw_gw_peer_list *out)
{
    const struct nlattr *a = (const struct nlattr *)attrs;

    while (nla_ok(a, rem)) {
        unsigned type = (unsigned)(a->nla_type & NLA_TYPE_MASK);

        if (type == WGPEER_A_ENDPOINT) {
            mw_gw_endpoint ep;

            if (parse_wg_endpoint_attr(a, &ep))
                append_wg_endpoint(out, &ep);
        }
        a = nla_next(a, &rem);
    }
}

static void parse_wg_device_attrs(const char *attrs, size_t rem,
                                  mw_gw_peer_list *out)
{
    const struct nlattr *a = (const struct nlattr *)attrs;

    while (nla_ok(a, rem)) {
        unsigned type = (unsigned)(a->nla_type & NLA_TYPE_MASK);

        if (type == WGDEVICE_A_PEERS) {
            size_t plen = (size_t)a->nla_len - (size_t)NLA_HDRLEN;
            const char *peer = (const char *)a + NLA_HDRLEN;
            const struct nlattr *pa = (const struct nlattr *)peer;

            while (nla_ok(pa, plen)) {
                parse_wg_peer_attrs((const char *)pa + NLA_HDRLEN,
                                    (size_t)pa->nla_len - (size_t)NLA_HDRLEN,
                                    out);
                pa = nla_next(pa, &plen);
            }
        }
        a = nla_next(a, &rem);
    }
}

int mw_gwmon_parse_wg_peers(const void *buf, size_t len,
                            mw_gw_peer_list *out)
{
    const struct nlmsghdr *nh;
    size_t before;
    unsigned int rem;

    if (!buf || !out)
        return 0;
    if (len > 0xffffffffu)
        return 0;
    before = out->count;
    rem = (unsigned int)len;
    for (nh = (const struct nlmsghdr *)buf; NLMSG_OK(nh, rem);
         nh = NLMSG_NEXT(nh, rem)) {
        const struct genlmsghdr *gnl;
        const char *attrs;
        size_t alen;

        if (nh->nlmsg_type == NLMSG_ERROR || nh->nlmsg_type == NLMSG_DONE)
            continue;
        if (nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
            continue;
        gnl = (const struct genlmsghdr *)NLMSG_DATA(nh);
        if (gnl->cmd != WG_CMD_GET_DEVICE ||
            gnl->version != WG_GENL_VERSION)
            continue;
        attrs = (const char *)NLMSG_DATA(nh) + GENL_HDRLEN;
        alen = (size_t)nh->nlmsg_len - (size_t)NLMSG_LENGTH(GENL_HDRLEN);
        parse_wg_device_attrs(attrs, alen, out);
        if (out->count >= MW_GW_MAX_PEERS)
            break;
    }
    return out->count > before;
}

/* Builds and sends one generic-netlink request header + one optional attr. */
static int genl_send(int fd, unsigned short type, unsigned short flags,
                     unsigned seq, unsigned char cmd, unsigned char version,
                     unsigned short attr_type, const void *attr_data,
                     size_t attr_len)
{
    union {
        unsigned char bytes[256];
        unsigned long align;
    } req;
    struct nlmsghdr *nlh;
    struct genlmsghdr *gnl;
    size_t off;
    ssize_t sent;

    memset(&req, 0, sizeof req);
    nlh = (struct nlmsghdr *)req.bytes;
    nlh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    nlh->nlmsg_type = type;
    nlh->nlmsg_flags = flags;
    nlh->nlmsg_seq = seq;
    gnl = (struct genlmsghdr *)NLMSG_DATA(nlh);
    gnl->cmd = cmd;
    gnl->version = version;
    off = (size_t)nlh->nlmsg_len;
    if (attr_len + NLA_HDRLEN + off > sizeof req.bytes)
        return 0;
    if (attr_len > 0 && attr_data) {
        struct nlattr *a = (struct nlattr *)(req.bytes + off);

        a->nla_len = (unsigned short)(NLA_HDRLEN + attr_len);
        a->nla_type = attr_type;
        memcpy((char *)a + NLA_HDRLEN, attr_data, attr_len);
        off += NLA_ALIGN(a->nla_len);
    }
    nlh->nlmsg_len = (unsigned int)off;
    sent = send(fd, req.bytes, off, 0);
    return sent == (ssize_t)off;
}

static int wg_reply_error(const void *buf, size_t len, int *done)
{
    const struct nlmsghdr *nh;
    unsigned int rem;

    *done = 0;
    if (!buf || len > 0xffffffffu)
        return 1;
    rem = (unsigned int)len;
    for (nh = (const struct nlmsghdr *)buf; NLMSG_OK(nh, rem);
         nh = NLMSG_NEXT(nh, rem)) {
        if (nh->nlmsg_type == NLMSG_DONE) {
            int err = 0;

            if (nh->nlmsg_len >= NLMSG_LENGTH(sizeof(int)))
                memcpy(&err, NLMSG_DATA(nh), sizeof err);
            *done = 1;
            if (err != 0)
                return 1;
        } else if (nh->nlmsg_type == NLMSG_ERROR) {
            struct nlmsgerr err;

            if (nh->nlmsg_len < NLMSG_LENGTH(sizeof err))
                return 1;
            memcpy(&err, NLMSG_DATA(nh), sizeof err);
            if (err.error != 0)
                return 1;
        }
    }
    return 0;
}

int mw_gwmon_parse_genl_family(const void *buf, size_t len,
                               unsigned *family)
{
    const struct nlmsghdr *nh;
    unsigned int rem;
    int done = 0;

    if (!buf || !family)
        return 0;
    if (len > 0xffffffffu)
        return 0;
    if (wg_reply_error(buf, len, &done))
        return -1;
    rem = (unsigned int)len;
    for (nh = (const struct nlmsghdr *)buf; NLMSG_OK(nh, rem);
         nh = NLMSG_NEXT(nh, rem)) {
        const struct genlmsghdr *gnl;
        const struct nlattr *a;
        size_t alen;

        if (nh->nlmsg_type == NLMSG_ERROR || nh->nlmsg_type == NLMSG_DONE)
            continue;
        if (nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN))
            continue;
        gnl = (const struct genlmsghdr *)NLMSG_DATA(nh);
        if (gnl->cmd != CTRL_CMD_NEWFAMILY)
            continue;
        a = (const struct nlattr *)((const char *)NLMSG_DATA(nh) +
                                    GENL_HDRLEN);
        alen = (size_t)nh->nlmsg_len - (size_t)NLMSG_LENGTH(GENL_HDRLEN);
        while (nla_ok(a, alen)) {
            unsigned type = (unsigned)(a->nla_type & NLA_TYPE_MASK);

            if (type == CTRL_ATTR_FAMILY_ID &&
                (size_t)a->nla_len >= (size_t)NLA_HDRLEN +
                                           sizeof(unsigned short)) {
                unsigned short id;

                memcpy(&id, (const char *)a + NLA_HDRLEN, sizeof id);
                *family = id;
                return 1;
            }
            a = nla_next(a, &alen);
        }
    }
    return 0;
}

static long long wg_mono_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return -1;
    return (long long)ts.tv_sec * 1000 + (long long)(ts.tv_nsec / 1000000);
}

/* Waits until fd is readable or the overall deadline expires. */
static int wg_recv_ready(int fd, long long deadline)
{
    for (;;) {
        struct pollfd pfd;
        long long now;
        long long left;
        int rc;

        now = wg_mono_ms();
        if (now < 0 || now >= deadline)
            return 0;
        left = deadline - now;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        rc = poll(&pfd, 1, left > 0x7fffffff ? 0x7fffffff : (int)left);
        if (rc > 0)
            return (pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0;
        if (rc < 0 && errno == EINTR)
            continue;
        return 0;
    }
}

/* Reads the kernel WireGuard peer endpoint(s) for ifindex directly over
 * generic netlink (no shell, no userspace wg tool). Fails closed: returns 0
 * and leaves *out empty on any socket/kernel/parse error or timeout, so
 * ksctl can never treat an unverified tunnel as matching a configured pin. */
static int wg_peer_endpoints(unsigned ifindex, mw_gw_peer_list *out)
{
    union {
        char bytes[MW_GWMON_BUF];
        unsigned long align;
    } buf;
    struct sockaddr_nl addr;
    mw_gw_peer_list list;
    unsigned family = 0;
    long long deadline;
    int fd;
    int reads;
    int done = 0;
    int failed = 0;

    memset(out, 0, sizeof *out);
    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0)
        return 0;
    memset(&addr, 0, sizeof addr);
    addr.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        close(fd);
        return 0;
    }
    deadline = wg_mono_ms();
    if (deadline < 0) {
        close(fd);
        return 0;
    }
    deadline += MW_GWMON_WG_TIMEOUT_MS;

    if (!genl_send(fd, GENL_ID_CTRL, NLM_F_REQUEST, 10,
                   CTRL_CMD_GETFAMILY, 1, CTRL_ATTR_FAMILY_NAME,
                   WG_GENL_NAME, strlen(WG_GENL_NAME) + 1)) {
        close(fd);
        return 0;
    }
    for (reads = 0; reads < 4 && family == 0; reads++) {
        ssize_t got;
        int prc;

        if (!wg_recv_ready(fd, deadline)) {
            failed = 1;
            break;
        }
        got = recv(fd, buf.bytes, sizeof buf.bytes, 0);
        if (got < 0) {
            if (errno == EINTR) {
                reads--;
                continue;
            }
            failed = 1;
            break;
        }
        if (got == 0)
            break;
        prc = mw_gwmon_parse_genl_family(buf.bytes, (size_t)got, &family);
        if (prc < 0) {
            failed = 1;
            break;
        }
        if (prc > 0)
            break;
    }
    if (failed || family == 0) {
        close(fd);
        return 0;
    }

    {
        unsigned int idx = ifindex;

        if (!genl_send(fd, (unsigned short)family,
                       NLM_F_REQUEST | NLM_F_DUMP, 11,
                       WG_CMD_GET_DEVICE, WG_GENL_VERSION,
                       WGDEVICE_A_IFINDEX, &idx, sizeof idx)) {
            close(fd);
            return 0;
        }
    }
    memset(&list, 0, sizeof list);
    for (reads = 0; reads < MW_GWMON_MAX_READS; reads++) {
        ssize_t got;

        if (!wg_recv_ready(fd, deadline)) {
            failed = 1;
            break;
        }
        got = recv(fd, buf.bytes, sizeof buf.bytes, 0);
        if (got < 0) {
            if (errno == EINTR) {
                reads--;
                continue;
            }
            failed = 1;
            break;
        }
        if (got == 0)
            break;
        if (wg_reply_error(buf.bytes, (size_t)got, &done)) {
            failed = 1;
            break;
        }
        (void)mw_gwmon_parse_wg_peers(buf.bytes, (size_t)got, &list);
        if (done)
            break;
    }
    close(fd);
    if (failed)
        return 0;
    *out = list;
    return list.count > 0;
}

static int chunk_done(const void *buf, size_t len)
{
    const struct nlmsghdr *nh;
    unsigned int rem = (unsigned int)len;

    for (nh = (const struct nlmsghdr *)buf; NLMSG_OK(nh, rem);
         nh = NLMSG_NEXT(nh, rem)) {
        if (nh->nlmsg_type == NLMSG_DONE || nh->nlmsg_type == NLMSG_ERROR)
            return 1;
    }
    return 0;
}

mw_err mw_gwmon_lookup(mw_ip_family family, mw_gw_state *out)
{
    union {
        char bytes[MW_GWMON_BUF];
        unsigned long align;
    } buf;
    struct {
        struct nlmsghdr nlh;
        struct rtmsg rtm;
    } req;
    struct sockaddr_nl addr;
    unsigned ifindex = 0;
    char gwtext[MW_IP_TEXT_MAX];
    char ifname[IF_NAMESIZE];
    unsigned poifs[MW_GW_MAX_POLICY_OIFS];
    size_t pcount = 0;
    size_t pi;
    int fd;
    int reads;
    int found = 0;
    long long deadline;

    if (!out)
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);
    if (family != MW_IP_V4 && family != MW_IP_V6)
        return MW_ERR_INVALID;

    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return MW_ERR_IO;

    memset(&addr, 0, sizeof addr);
    addr.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        close(fd);
        return MW_ERR_IO;
    }

    memset(&req, 0, sizeof req);
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof req.rtm);
    req.nlh.nlmsg_type = RTM_GETROUTE;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = 1;
    req.rtm.rtm_family = (family == MW_IP_V6) ? AF_INET6 : AF_INET;

    if (send(fd, &req, req.nlh.nlmsg_len, 0) < 0) {
        close(fd);
        return MW_ERR_IO;
    }

    deadline = wg_mono_ms();
    if (deadline >= 0)
        deadline += MW_GWMON_ROUTE_TIMEOUT_MS;
    for (reads = 0; reads < MW_GWMON_MAX_READS; reads++) {
        ssize_t got;

        if (deadline < 0 || !wg_recv_ready(fd, deadline)) {
            close(fd);
            return MW_ERR_TIMEOUT;
        }
        got = recv(fd, buf.bytes, sizeof buf.bytes, 0);
        if (got < 0) {
            if (errno == EINTR) {
                reads--;
                continue;
            }
            close(fd);
            return MW_ERR_IO;
        }
        if (got == 0)
            break;

        (void)mw_gwmon_parse_policy(buf.bytes, (size_t)got, family, poifs,
                                    MW_GW_MAX_POLICY_OIFS, &pcount);
        if (!found &&
            mw_gwmon_parse(buf.bytes, (size_t)got, family, &ifindex,
                           gwtext, sizeof gwtext))
            found = 1;
        if (chunk_done(buf.bytes, (size_t)got))
            break;
    }
    close(fd);

    if (found && if_indextoname(ifindex, ifname) &&
        mw_iface_classify(ifname) == MW_IFACE_TUNNEL) {
        out->known = 1;
        out->gw.family = family;
        (void)snprintf(out->gw.address, sizeof out->gw.address, "%s",
                       gwtext);
        if (gwtext[0] == '\0')
            (void)wg_peer_endpoints(ifindex, &out->peers);
        return MW_OK;
    }

    /* BUG-158: no main default route through a tunnel (e.g. policy-routed
     * throne-tun via table 2022 while main default stays on Wi-Fi). Report
     * policy_routed only if at least one non-main route exits a recognized
     * tunnel interface. */
    for (pi = 0; pi < pcount; pi++) {
        if (if_indextoname(poifs[pi], ifname) &&
            mw_iface_classify(ifname) == MW_IFACE_TUNNEL) {
            out->policy_routed = 1;
            break;
        }
    }
    return MW_OK;
}

mw_err mw_gwmon_default_gateway_v4(char *out, size_t cap)
{
    union {
        char bytes[MW_GWMON_BUF];
        unsigned long align;
    } buf;
    struct {
        struct nlmsghdr nlh;
        struct rtmsg rtm;
    } req;
    struct sockaddr_nl addr;
    unsigned ifindex = 0;
    char gwtext[MW_IP_TEXT_MAX];
    char tmp[MW_IP_TEXT_MAX];
    int fd;
    int reads;
    int found = 0;
    long long deadline;

    if (!out || cap == 0)
        return MW_ERR_INVALID;
    out[0] = '\0';
    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return MW_ERR_IO;
    memset(&addr, 0, sizeof addr);
    addr.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        close(fd);
        return MW_ERR_IO;
    }
    memset(&req, 0, sizeof req);
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof req.rtm);
    req.nlh.nlmsg_type = RTM_GETROUTE;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = 2;
    req.rtm.rtm_family = AF_INET;
    if (send(fd, &req, req.nlh.nlmsg_len, 0) < 0) {
        close(fd);
        return MW_ERR_IO;
    }
    deadline = wg_mono_ms();
    if (deadline < 0) {
        close(fd);
        return MW_ERR_IO;
    }
    deadline += MW_GWMON_ROUTE_TIMEOUT_MS;
    for (reads = 0; reads < MW_GWMON_MAX_READS; reads++) {
        ssize_t got;

        if (!wg_recv_ready(fd, deadline)) {
            close(fd);
            return MW_ERR_TIMEOUT;
        }
        got = recv(fd, buf.bytes, sizeof buf.bytes, 0);
        if (got < 0) {
            if (errno == EINTR) {
                reads--;
                continue;
            }
            close(fd);
            return MW_ERR_IO;
        }
        if (got == 0)
            break;
        tmp[0] = '\0';
        if (mw_gwmon_parse(buf.bytes, (size_t)got, MW_IP_V4, &ifindex,
                           tmp, sizeof tmp) && tmp[0] != '\0') {
            found = 1;
            (void)snprintf(gwtext, sizeof gwtext, "%s", tmp);
            break;
        }
        if (chunk_done(buf.bytes, (size_t)got))
            break;
    }
    close(fd);
    if (!found) {
        out[0] = '\0';
        return MW_ERR_NOTFOUND;
    }
    if (strlen(gwtext) >= cap) {
        out[0] = '\0';
        return MW_ERR_RANGE;
    }
    (void)snprintf(out, cap, "%s", gwtext);
    return MW_OK;
}
