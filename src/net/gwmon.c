/* Linux default-route gateway lookup (BUG-139 Fix-X). Mirrors
 * netmon_linux.c's plain-netlink style: no abstraction layer, direct
 * syscalls, a pure parser separated from the live socket I/O so the parsing
 * logic is unit-testable without root or real routes. */
#define _GNU_SOURCE

#include <mw/gwmon.h>
#include <mw/netmon.h>
#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MW_GWMON_BUF 8192
#define MW_GWMON_MAX_READS 64 /* bounded: an oversized dump gives up instead
                               * of spinning forever; giving up never counts
                               * as a match (out->known stays 0). */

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
                 * interface to classify as a tunnel before trusting this,
                 * and mw_ksctl's pin gate (BUG-145, Fix-Y) treats an empty
                 * address as satisfied by any configured pin, since a
                 * point-to-point link exposes no real gateway to compare
                 * against. */
                addr[0] = '\0';
            }
            *ifindex_out = oif;
            return 1;
        }
    }
    return 0;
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
    int fd;
    int reads;
    int found = 0;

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

    for (reads = 0; reads < MW_GWMON_MAX_READS; reads++) {
        ssize_t got;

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

        if (!found &&
            mw_gwmon_parse(buf.bytes, (size_t)got, family, &ifindex,
                           gwtext, sizeof gwtext))
            found = 1;
        if (chunk_done(buf.bytes, (size_t)got))
            break;
    }
    close(fd);

    if (!found)
        return MW_OK; /* no default route via a tunnel: not an error */

    if (!if_indextoname(ifindex, ifname))
        return MW_OK; /* interface vanished mid-lookup: treat as unknown */
    if (mw_iface_classify(ifname) != MW_IFACE_TUNNEL)
        return MW_OK; /* only report tunnel-owned gateways (Fix-X design) */

    out->known = 1;
    out->gw.family = family;
    (void)snprintf(out->gw.address, sizeof out->gw.address, "%s", gwtext);
    return MW_OK;
}
