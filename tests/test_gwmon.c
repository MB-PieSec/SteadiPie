#include "mw_test.h"
#include <mw/gwmon.h>
#include <mw/netmon.h>
#include <arpa/inet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <string.h>

/* Unit tests for mw_gwmon_parse() against hand-built netlink dump buffers --
 * no socket, no root, no real routes (BUG-139 Fix-X, step 1; extended for
 * BUG-145, Fix-Y). The live mw_gwmon_lookup() socket path is exercised only
 * by its own argument validation here; its real netlink behavior is proven
 * by the lab matrix (tests/lab/killswitch_matrix.sh group 3), same split as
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

static void add_done(struct builder *b)
{
    struct nlmsghdr *nh = (struct nlmsghdr *)(b->buf + b->len);

    memset(nh, 0, sizeof *nh);
    nh->nlmsg_type = NLMSG_DONE;
    nh->nlmsg_len = NLMSG_LENGTH(0);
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

    /* mw_gwmon_lookup()'s own argument/family validation needs no real
     * netlink socket. */
    {
        mw_gw_state gw;

        MW_CHECK(mw_gwmon_lookup(MW_IP_V4, NULL) == MW_ERR_INVALID);
        MW_CHECK(mw_gwmon_lookup((mw_ip_family)0, &gw) == MW_ERR_INVALID);
    }

    return mw_test_failures ? 1 : 0;
}
