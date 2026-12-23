#include "mw_test.h"
#include <mw/gwmon.h>
#include <mw/netmon.h>
#include <arpa/inet.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/wireguard.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>

/* Unit tests for mw_gwmon_parse() and mw_gwmon_parse_wg_peers() against
 * hand-built netlink dump buffers -- no socket, no root, no real routes
 * (BUG-139 Fix-X, step 1; extended for BUG-145, Fix-Y and BUG-147). The live
 * mw_gwmon_lookup() socket/generic-netlink paths are exercised only by their
 * own argument validation here; their real netlink behavior is proven by the
 * lab matrix (tests/lab/killswitch_matrix.sh group 3), same split as
 * mw_iface_ipv6_scan()/mw_iface_public_ipv6() in test_netmon.c. */

#define BUF_MAX 1024

struct builder {
    unsigned char buf[BUF_MAX];
    size_t len;
};

static void reset(struct builder *b)
{
    memset(b->buf, 0, sizeof b->buf);
    b->len = 0;
}

/* Appends one rtattr (header + payload, padded to RTA_ALIGNTO) at p. Returns
 * the aligned length written. */
static size_t put_rtattr(unsigned char *p, unsigned short type,
                         const void *data, size_t data_len)
{
    struct rtattr *rta = (struct rtattr *)p;
    size_t rta_len = RTA_LENGTH(data_len);

    rta->rta_len = (unsigned short)rta_len;
    rta->rta_type = type;
    if (data_len > 0)
        memcpy(RTA_DATA(rta), data, data_len);
    return RTA_ALIGN(rta_len);
}

/* Appends one RTM_NEWROUTE message to b. gw == NULL omits RTA_GATEWAY;
 * has_oif selects whether RTA_OIF is emitted. */
static void add_route(struct builder *b, int family, unsigned char dst_len,
                      unsigned char table, const void *gw, size_t gw_len,
                      int has_oif, unsigned oif)
{
    unsigned char *base = b->buf + b->len;
    struct nlmsghdr *nh = (struct nlmsghdr *)base;
    struct rtmsg *rtm;
    unsigned char *p;
    size_t off = 0;

    MW_CHECK(b->len + 256 <= sizeof b->buf); /* test buffer sanity */
    memset(base, 0, 256);
    nh->nlmsg_type = RTM_NEWROUTE;
    nh->nlmsg_flags = NLM_F_MULTI;
    rtm = (struct rtmsg *)NLMSG_DATA(nh);
    rtm->rtm_family = (unsigned char)family;
    rtm->rtm_dst_len = dst_len;
    rtm->rtm_table = table;

    p = (unsigned char *)RTM_RTA(rtm);
    if (gw)
        off += put_rtattr(p + off, RTA_GATEWAY, gw, gw_len);
    if (has_oif) {
        unsigned v = oif;

        off += put_rtattr(p + off, RTA_OIF, &v, sizeof v);
    }

    nh->nlmsg_len = (unsigned int)(NLMSG_LENGTH(sizeof *rtm) + off);
    b->len += NLMSG_ALIGN(nh->nlmsg_len);
}

/* Appends an RTM_NEWROUTE with 32-bit RTA_TABLE + RTA_OIF, matching
 * policy-routed tunnels whose tables are above the 8-bit rtm_table range. */
static void add_policy_route(struct builder *b, int family,
                             unsigned char dst_len, unsigned table,
                             unsigned oif)
{
    unsigned char *base = b->buf + b->len;
    struct nlmsghdr *nh = (struct nlmsghdr *)base;
    struct rtmsg *rtm;
    unsigned char *p;
    size_t off = 0;

    MW_CHECK(b->len + 256 <= sizeof b->buf);
    memset(base, 0, 256);
    nh->nlmsg_type = RTM_NEWROUTE;
    nh->nlmsg_flags = NLM_F_MULTI;
    rtm = (struct rtmsg *)NLMSG_DATA(nh);
    rtm->rtm_family = (unsigned char)family;
    rtm->rtm_dst_len = dst_len;
    rtm->rtm_table = RT_TABLE_UNSPEC;
    p = (unsigned char *)RTM_RTA(rtm);
    off += put_rtattr(p + off, RTA_TABLE, &table, sizeof table);
    off += put_rtattr(p + off, RTA_OIF, &oif, sizeof oif);
    nh->nlmsg_len = (unsigned int)(NLMSG_LENGTH(sizeof *rtm) + off);
    b->len += NLMSG_ALIGN(nh->nlmsg_len);
}

static void add_done(struct builder *b)
{
    struct nlmsghdr *nh = (struct nlmsghdr *)(b->buf + b->len);

    memset(nh, 0, sizeof *nh);
    nh->nlmsg_type = NLMSG_DONE;
    nh->nlmsg_len = NLMSG_LENGTH(0);
    b->len += NLMSG_ALIGN(nh->nlmsg_len);
}

static size_t put_nla(unsigned char *p, unsigned short type,
                      const void *data, size_t data_len)
{
    struct nlattr *a = (struct nlattr *)p;
    size_t len = NLA_HDRLEN + data_len;

    a->nla_len = (unsigned short)len;
    a->nla_type = type;
    if (data_len > 0)
        memcpy((char *)a + NLA_HDRLEN, data, data_len);
    return NLA_ALIGN(len);
}

/* Appends one WG_CMD_GET_DEVICE generic-netlink message with one peer.
 * include_endpoint == 0 emits a peer without WGPEER_A_ENDPOINT. */
static void add_wg_device(struct builder *b, const void *endpoint,
                          size_t ep_len, int include_endpoint)
{
    unsigned char peer_attrs[128];
    unsigned char peers[160];
    unsigned char *base;
    struct nlmsghdr *nh;
    struct genlmsghdr *gnl;
    size_t peer_len = 0;
    size_t peers_len;
    size_t msg_len;

    MW_CHECK(b->len + 256 <= sizeof b->buf);
    base = b->buf + b->len;
    memset(base, 0, 256);
    memset(peer_attrs, 0, sizeof peer_attrs);
    memset(peers, 0, sizeof peers);
    if (include_endpoint)
        peer_len += put_nla(peer_attrs, WGPEER_A_ENDPOINT, endpoint, ep_len);
    peers_len = put_nla(peers, NLA_F_NESTED, peer_attrs, peer_len);

    nh = (struct nlmsghdr *)base;
    nh->nlmsg_type = 0x1c; /* arbitrary dynamic genl family id */
    nh->nlmsg_flags = NLM_F_MULTI;
    gnl = (struct genlmsghdr *)NLMSG_DATA(nh);
    gnl->cmd = WG_CMD_GET_DEVICE;
    gnl->version = WG_GENL_VERSION;
    msg_len = NLMSG_LENGTH(GENL_HDRLEN);
    msg_len += put_nla(base + msg_len,
                       NLA_F_NESTED | WGDEVICE_A_PEERS, peers, peers_len);
    nh->nlmsg_len = (unsigned int)msg_len;
    b->len += NLMSG_ALIGN(nh->nlmsg_len);
}

/* Appends one generic-netlink NLMSG_ERROR reply (e.g. -ENOENT for an
 * unloaded/absent WireGuard family). */
static void add_genl_error(struct builder *b, int error)
{
    unsigned char *base;
    struct nlmsghdr *nh;
    struct nlmsgerr ne;

    MW_CHECK(b->len + 256 <= sizeof b->buf);
    base = b->buf + b->len;
    memset(base, 0, 256);
    memset(&ne, 0, sizeof ne);
    ne.error = error;
    nh = (struct nlmsghdr *)base;
    nh->nlmsg_type = NLMSG_ERROR;
    nh->nlmsg_len = NLMSG_LENGTH(sizeof ne);
    memcpy(NLMSG_DATA(nh), &ne, sizeof ne);
    b->len += NLMSG_ALIGN(nh->nlmsg_len);
}

/* Appends one CTRL_CMD_GETFAMILY success reply carrying family id fid. */
static void add_family_reply(struct builder *b, unsigned short fid)
{
    unsigned char *base;
    struct nlmsghdr *nh;
    struct genlmsghdr *gnl;
    size_t msg_len;

    MW_CHECK(b->len + 256 <= sizeof b->buf);
    base = b->buf + b->len;
    memset(base, 0, 256);
    nh = (struct nlmsghdr *)base;
    nh->nlmsg_type = GENL_ID_CTRL;
    gnl = (struct genlmsghdr *)NLMSG_DATA(nh);
    gnl->cmd = CTRL_CMD_NEWFAMILY;
    gnl->version = 1;
    msg_len = NLMSG_LENGTH(GENL_HDRLEN);
    msg_len += put_nla(base + msg_len, CTRL_ATTR_FAMILY_ID, &fid,
                       sizeof fid);
    nh->nlmsg_len = (unsigned int)msg_len;
    b->len += NLMSG_ALIGN(nh->nlmsg_len);
}

int main(void)
{
    struct builder b;
    unsigned ifindex;
    char addr[64];

    /* NULL/invalid argument contract: never crash, never report a match. */
    MW_CHECK(mw_gwmon_parse(NULL, 10, MW_IP_V4, &ifindex, addr,
                            sizeof addr) == 0);
    {
        unsigned char dummy[4] = {0};

        MW_CHECK(mw_gwmon_parse(dummy, sizeof dummy, MW_IP_V4, NULL, addr,
                                sizeof addr) == 0);
        MW_CHECK(mw_gwmon_parse(dummy, sizeof dummy, MW_IP_V4, &ifindex, NULL,
                                sizeof addr) == 0);
        MW_CHECK(mw_gwmon_parse(dummy, sizeof dummy, MW_IP_V4, &ifindex, addr,
                                0) == 0);
    }

    /* A default route with gateway + oif in the main table is found. */
    {
        unsigned char gw4[4] = {10, 30, 0, 1};

        reset(&b);
        add_route(&b, AF_INET, 0, RT_TABLE_MAIN, gw4, sizeof gw4, 1, 7);
        ifindex = 0;
        addr[0] = '\0';
        MW_CHECK(mw_gwmon_parse(b.buf, b.len, MW_IP_V4, &ifindex, addr,
                                sizeof addr) == 1);
        MW_CHECK(ifindex == 7);
        MW_CHECK_STR(addr, "10.30.0.1");
    }

    /* A non-default route (dst_len != 0) is ignored even with gw+oif. */
    {
        unsigned char gw4[4] = {10, 30, 0, 1};

        reset(&b);
        add_route(&b, AF_INET, 24, RT_TABLE_MAIN, gw4, sizeof gw4, 1, 7);
        MW_CHECK(mw_gwmon_parse(b.buf, b.len, MW_IP_V4, &ifindex, addr,
                                sizeof addr) == 0);
    }

    /* A route outside the main table is ignored. */
    {
        unsigned char gw4[4] = {10, 30, 0, 1};

        reset(&b);
        add_route(&b, AF_INET, 0, 100, gw4, sizeof gw4, 1, 7);
        MW_CHECK(mw_gwmon_parse(b.buf, b.len, MW_IP_V4, &ifindex, addr,
                                sizeof addr) == 0);
    }

    /* Missing RTA_OIF (gateway only) is not a match. */
    {
        unsigned char gw4[4] = {10, 30, 0, 1};

        reset(&b);
        add_route(&b, AF_INET, 0, RT_TABLE_MAIN, gw4, sizeof gw4, 0, 0);
        MW_CHECK(mw_gwmon_parse(b.buf, b.len, MW_IP_V4, &ifindex, addr,
                                sizeof addr) == 0);
    }

    /* Missing RTA_GATEWAY (oif only) is a gateway-less tunnel match
     * (BUG-145, Fix-Y): still found, with ifindex set and an empty address
     * instead of a real gateway IP. */
    {
        reset(&b);
        add_route(&b, AF_INET, 0, RT_TABLE_MAIN, NULL, 0, 1, 7);
        ifindex = 0;
        strcpy(addr, "unset");
        MW_CHECK(mw_gwmon_parse(b.buf, b.len, MW_IP_V4, &ifindex, addr,
                                sizeof addr) == 1);
        MW_CHECK(ifindex == 7);
        MW_CHECK_STR(addr, "");
    }

    /* Querying for v6 while the message is v4 (family mismatch). */
    {
        unsigned char gw4[4] = {10, 30, 0, 1};

        reset(&b);
        add_route(&b, AF_INET, 0, RT_TABLE_MAIN, gw4, sizeof gw4, 1, 7);
        MW_CHECK(mw_gwmon_parse(b.buf, b.len, MW_IP_V6, &ifindex, addr,
                                sizeof addr) == 0);
    }

    /* IPv6 default route with a 16-byte gateway. */
    {
        unsigned char gw6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                 0,    0,    0,    0,    0, 0, 0, 1};

        reset(&b);
        add_route(&b, AF_INET6, 0, RT_TABLE_MAIN, gw6, sizeof gw6, 1, 9);
        ifindex = 0;
        addr[0] = '\0';
        MW_CHECK(mw_gwmon_parse(b.buf, b.len, MW_IP_V6, &ifindex, addr,
                                sizeof addr) == 1);
        MW_CHECK(ifindex == 9);
        MW_CHECK_STR(addr, "2001:db8::1");
    }

    /* Multiple messages: a non-default route first, the real default route
     * after it -- the parser must keep scanning past the first entry. */
    {
        unsigned char gw4[4] = {203, 0, 113, 9};

        reset(&b);
        add_route(&b, AF_INET, 8, RT_TABLE_MAIN, gw4, sizeof gw4, 1, 3);
        add_route(&b, AF_INET, 0, RT_TABLE_MAIN, gw4, sizeof gw4, 1, 5);
        ifindex = 0;
        MW_CHECK(mw_gwmon_parse(b.buf, b.len, MW_IP_V4, &ifindex, addr,
                                sizeof addr) == 1);
        MW_CHECK(ifindex == 5);
        MW_CHECK_STR(addr, "203.0.113.9");
    }

    /* A trailing NLMSG_DONE after a match does not confuse the parser. */
    {
        unsigned char gw4[4] = {10, 30, 0, 1};

        reset(&b);
        add_route(&b, AF_INET, 0, RT_TABLE_MAIN, gw4, sizeof gw4, 1, 7);
        add_done(&b);
        MW_CHECK(mw_gwmon_parse(b.buf, b.len, MW_IP_V4, &ifindex, addr,
                                sizeof addr) == 1);
    }

    /* Empty buffer, or only NLMSG_DONE: no match, no crash. */
    {
        reset(&b);
        add_done(&b);
        MW_CHECK(mw_gwmon_parse(b.buf, b.len, MW_IP_V4, &ifindex, addr,
                                sizeof addr) == 0);
        MW_CHECK(mw_gwmon_parse(b.buf, 0, MW_IP_V4, &ifindex, addr,
                                sizeof addr) == 0);
    }

    /* A corrupted nlmsg_len claiming more than the real buffer length must
     * not be read past -- NLMSG_OK rejects it, no crash, no match. */
    {
        struct nlmsghdr *nh;

        reset(&b);
        add_route(&b, AF_INET, 0, RT_TABLE_MAIN, NULL, 0, 0, 0);
        nh = (struct nlmsghdr *)b.buf;
        nh->nlmsg_len = 0xffff;
        MW_CHECK(mw_gwmon_parse(b.buf, b.len, MW_IP_V4, &ifindex, addr,
                                sizeof addr) == 0);
    }

    /* BUG-147: WireGuard generic-netlink peer endpoint parser fixtures. */
    {
        struct sockaddr_in sin;
        struct sockaddr_in6 sin6;
        mw_gw_peer_list list;

        memset(&list, 0, sizeof list);
        MW_CHECK(mw_gwmon_parse_wg_peers(NULL, 10, &list) == 0);
        MW_CHECK(mw_gwmon_parse_wg_peers(b.buf, 10, NULL) == 0);

        /* Peer with no endpoint attribute contributes nothing. */
        reset(&b);
        add_wg_device(&b, NULL, 0, 0);
        memset(&list, 0, sizeof list);
        MW_CHECK(mw_gwmon_parse_wg_peers(b.buf, b.len, &list) == 0);
        MW_CHECK(list.count == 0);

        /* IPv4 endpoint extracted with port in host order. */
        memset(&sin, 0, sizeof sin);
        sin.sin_family = AF_INET;
        sin.sin_port = htons(51820);
        MW_CHECK(inet_pton(AF_INET, "10.30.0.1", &sin.sin_addr) == 1);
        reset(&b);
        add_wg_device(&b, &sin, sizeof sin, 1);
        memset(&list, 0, sizeof list);
        MW_CHECK(mw_gwmon_parse_wg_peers(b.buf, b.len, &list) == 1);
        MW_CHECK(list.count == 1);
        MW_CHECK(list.peers[0].ip.family == MW_IP_V4);
        MW_CHECK_STR(list.peers[0].ip.address, "10.30.0.1");
        MW_CHECK(list.peers[0].port == 51820);

        /* Duplicate across dump messages is coalesced; a distinct IPv6
         * endpoint is appended. */
        add_wg_device(&b, &sin, sizeof sin, 1);
        MW_CHECK(mw_gwmon_parse_wg_peers(b.buf, b.len, &list) == 0);
        MW_CHECK(list.count == 1);
        memset(&sin6, 0, sizeof sin6);
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(443);
        MW_CHECK(inet_pton(AF_INET6, "2001:db8::1", &sin6.sin6_addr) == 1);
        reset(&b);
        add_wg_device(&b, &sin6, sizeof sin6, 1);
        MW_CHECK(mw_gwmon_parse_wg_peers(b.buf, b.len, &list) == 1);
        MW_CHECK(list.count == 2);
        MW_CHECK(list.peers[1].ip.family == MW_IP_V6);
        MW_CHECK_STR(list.peers[1].ip.address, "2001:db8::1");
        MW_CHECK(list.peers[1].port == 443);

        /* Truncated endpoint payload (family but no full sockaddr_in) is
         * skipped, not misread. */
        reset(&b);
        add_wg_device(&b, &sin, 4, 1);
        memset(&list, 0, sizeof list);
        MW_CHECK(mw_gwmon_parse_wg_peers(b.buf, b.len, &list) == 0);
        MW_CHECK(list.count == 0);

        /* A corrupt nlmsg_len or truncated buffer never reads past. */
        reset(&b);
        add_wg_device(&b, &sin, sizeof sin, 1);
        ((struct nlmsghdr *)b.buf)->nlmsg_len = 0xffff;
        memset(&list, 0, sizeof list);
        MW_CHECK(mw_gwmon_parse_wg_peers(b.buf, b.len, &list) == 0);
        MW_CHECK(list.count == 0);
        reset(&b);
        add_wg_device(&b, &sin, sizeof sin, 1);
        memset(&list, 0, sizeof list);
        MW_CHECK(mw_gwmon_parse_wg_peers(b.buf, b.len / 2, &list) == 0);
        MW_CHECK(list.count == 0);
    }

    /* BUG-147 regression: a missing WireGuard family returns NLMSG_ERROR;
     * the family reply parser must report the error so the live lookup
     * aborts promptly instead of calling blocking recv() again. */
    {
        unsigned family = 0;

        reset(&b);
        add_family_reply(&b, 0x1c);
        MW_CHECK(mw_gwmon_parse_genl_family(b.buf, b.len, &family) == 1);
        MW_CHECK(family == 0x1c);

        reset(&b);
        add_genl_error(&b, -ENOENT);
        MW_CHECK(mw_gwmon_parse_genl_family(b.buf, b.len, &family) == -1);

        /* Truncated NLMSG_ERROR is also fatal, not ignored. */
        reset(&b);
        add_genl_error(&b, -ENOENT);
        ((struct nlmsghdr *)b.buf)->nlmsg_len =
            NLMSG_LENGTH(sizeof(int));
        MW_CHECK(mw_gwmon_parse_genl_family(b.buf, b.len, &family) == -1);

        MW_CHECK(mw_gwmon_parse_genl_family(NULL, 10, &family) == 0);
        MW_CHECK(mw_gwmon_parse_genl_family(b.buf, b.len, NULL) == 0);
    }

    /* BUG-158: policy-routed tunnel parser. Non-main/non-local routes via
     * RTA_OIF are collected uniquely; main/local/malformed entries ignored. */
    {
        unsigned out[4];
        size_t count = 0;
        unsigned char gw4[4] = {192, 168, 100, 1};

        MW_CHECK(mw_gwmon_parse_policy(NULL, 10, MW_IP_V4, out, 4, &count) ==
                 0);
        MW_CHECK(mw_gwmon_parse_policy(b.buf, 10, MW_IP_V4, NULL, 4,
                                       &count) == 0);
        MW_CHECK(mw_gwmon_parse_policy(b.buf, 10, MW_IP_V4, out, 4,
                                       NULL) == 0);
        MW_CHECK(mw_gwmon_parse_policy(b.buf, 10, MW_IP_V4, out, 0,
                                       &count) == 0);
        MW_CHECK(mw_gwmon_parse_policy(b.buf, 10, MW_IP_V6, out, 4,
                                       &count) == 0);

        reset(&b);
        add_route(&b, AF_INET, 0, RT_TABLE_MAIN, gw4, sizeof gw4, 1, 7);
        add_route(&b, AF_INET, 24, RT_TABLE_LOCAL, NULL, 0, 1, 9);
        add_policy_route(&b, AF_INET, 2, 2022, 8);
        count = 0;
        MW_CHECK(mw_gwmon_parse_policy(b.buf, b.len, MW_IP_V4, out, 4,
                                       &count) == 1);
        MW_CHECK(count == 1 && out[0] == 8);

        /* Duplicate OIF across messages is coalesced; distinct OIF appended. */
        add_policy_route(&b, AF_INET, 1, 2022, 8);
        add_policy_route(&b, AF_INET, 1, 3000, 11);
        MW_CHECK(mw_gwmon_parse_policy(b.buf, b.len, MW_IP_V4, out, 4,
                                       &count) == 1);
        MW_CHECK(count == 2 && out[1] == 11);

        /* Family mismatch and malformed/truncated messages add nothing. */
        reset(&b);
        add_policy_route(&b, AF_INET6, 2, 2022, 8);
        count = 0;
        MW_CHECK(mw_gwmon_parse_policy(b.buf, b.len, MW_IP_V4, out, 4,
                                       &count) == 0);
        MW_CHECK(count == 0);
        reset(&b);
        add_policy_route(&b, AF_INET, 2, 2022, 8);
        ((struct nlmsghdr *)b.buf)->nlmsg_len = 0xffff;
        MW_CHECK(mw_gwmon_parse_policy(b.buf, b.len, MW_IP_V4, out, 4,
                                       &count) == 0);
        MW_CHECK(count == 0);
        reset(&b);
        add_policy_route(&b, AF_INET, 2, 2022, 8);
        MW_CHECK(mw_gwmon_parse_policy(b.buf, b.len / 2, MW_IP_V4, out, 4,
                                       &count) == 0);
        MW_CHECK(count == 0);
    }

    /* mw_gwmon_lookup()'s own argument/family validation needs no real
     * netlink socket. */
    {
        mw_gw_state gw;

        MW_CHECK(mw_gwmon_lookup(MW_IP_V4, NULL) == MW_ERR_INVALID);
        MW_CHECK(mw_gwmon_lookup((mw_ip_family)0, &gw) == MW_ERR_INVALID);
    }

    return mw_test_failures ? 1 : 0;
}
