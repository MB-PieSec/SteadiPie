#include "mw_test.h"
#include <mw/branding.h>
#include <mw/nft_rules.h>
#include <stdio.h>
#include <string.h>

static void expect(const char *text, const char *needle)
{
    MW_CHECK(strstr(text, needle) != NULL);
}

static void expect_order(const char *text, const char *first, const char *second)
{
    const char *a = strstr(text, first);
    const char *b = strstr(text, second);

    MW_CHECK(a != NULL);
    MW_CHECK(b != NULL);
    if (a && b)
        MW_CHECK(a < b);
}

int main(void)
{
    mw_nft_config cfg;
    char out[4096];

    memset(&cfg, 0, sizeof cfg);

    /* Default: everything blocked except loopback, and the table is replaced
     * as a whole so repeated applies cannot stack rules. */
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_OK);
    MW_CHECK_STR(out,
                 "# " MW_PRODUCT_SLUG ": generated kill-switch ruleset;"
                 " replaced as a whole, do not edit\n"
                 "table inet " MW_PRODUCT_SLUG " { }\n"
                 "delete table inet " MW_PRODUCT_SLUG "\n"
                 "table inet " MW_PRODUCT_SLUG " {\n"
                 "    chain output {\n"
                 "        type filter hook output priority 0;"
                 " policy drop;\n"
                 "        oifname \"lo\" accept\n"
                 "        ip daddr 127.0.0.0/8 accept\n"
                 "        ip6 daddr ::1 accept\n"
                 "        meta mark 0x4d570001 accept\n"
                 "        meta nfproto ipv4 udp sport 68 udp dport 67 accept\n"
                 "        ip6 daddr { fe80::/10, ff02::/16 } udp sport 546 udp dport 547 accept\n"
                 "        ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type {"
                 " nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }"
                 " accept\n"
                 "        meta nfproto ipv6 drop\n"
                 "    }\n"
                 "}\n");
    expect(out, "table inet " MW_PRODUCT_SLUG);
    expect(out, "delete table inet " MW_PRODUCT_SLUG);
    expect(out, "type filter hook output priority 0; policy drop;");
    expect(out, "oifname \"lo\" accept");
    MW_CHECK(strstr(out, "10.0.0.0/8") == NULL);
    {
        char mark[48];

        snprintf(mark, sizeof mark, "meta mark 0x%08x accept", MW_FW_MARK);
        expect(out, mark);
    }

    /* DNS takeover allows only the marked resolver path plus loopback; direct
     * DNS and DoT are not allowed to bypass the local forwarder. */
    cfg.dns_takeover = 1;
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_OK);
    expect(out, "udp dport 53 drop");
    expect(out, "tcp dport 53 drop");
    expect(out, "udp dport 853 drop");
    expect(out, "tcp dport 853 drop");

    /* Pinned endpoints are emitted canonically as tcp and udp. */
    cfg.pin_count = 2;
    snprintf(cfg.pins[0].addr, sizeof cfg.pins[0].addr, "%s", "203.0.113.9");
    cfg.pins[0].port = 51820;
    snprintf(cfg.pins[1].addr, sizeof cfg.pins[1].addr, "%s",
             "2001:0db8:0:0:0:0:0:0001");
    cfg.pins[1].port = 443;
    cfg.allow_lan = 1;
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_OK);
    expect(out, "ip daddr 203.0.113.9 tcp dport 51820 accept");
    expect(out, "ip daddr 203.0.113.9 udp dport 51820 accept");
    expect(out, "ip6 daddr 2001:db8::1 tcp dport 443 accept");
    expect(out, "ip6 daddr 2001:db8::1 udp dport 443 accept");
    expect(out, "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }"
                " accept");
    expect(out, "ip6 daddr { fc00::/7, fe80::/10 } accept");

    /* IPv6 is blocked by default. An opt-in tunnel exception is name-based,
     * so a newly-created VPN interface is covered without index updates. */
    cfg.dns_takeover = 0;
    cfg.ipv6_allow_tunnel = 0;
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_OK);
    expect(out, "meta nfproto ipv6 drop");
    MW_CHECK(strstr(out, "oifname { \"tun*\"") == NULL);

    cfg.ipv6_allow_tunnel = 1;
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_OK);
    expect(out, "meta nfproto ipv6 meta oifkind { \"tun\", \"wireguard\", \"vti\", \"gre\", \"sit\", \"ip6tnl\", \"ipip\" } accept");
    expect(out, "meta nfproto ipv6 oifname { \"tun*\", \"wg*\"");
    expect(out, "\"tailscale*\", \"utun*\", \"zt*\" } accept");

    /* Exempt interfaces are the only traffic let out beside loopback, pins and
     * LAN. Names are validated because they are pasted into nft text. */
    cfg.ipv6_allow_tunnel = 0;
    cfg.allow_lan = 0;
    cfg.pin_count = 0;
    cfg.exempt_count = 1;
    snprintf(cfg.exempt[0], sizeof cfg.exempt[0], "%s", "wg0");
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_OK);
    expect(out, "oifname { \"wg0\" } accept");
    cfg.exempt_count = 2;
    snprintf(cfg.exempt[1], sizeof cfg.exempt[1], "%s", "eth0.100");
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_OK);
    expect(out, "oifname { \"wg0\", \"eth0.100\" } accept");
    snprintf(cfg.exempt[1], sizeof cfg.exempt[1], "%s", "eth0\" accept\n");
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_ERR_INVALID);
    cfg.exempt_count = 0;
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_OK);
    MW_CHECK(strstr(out, "oifname {") == NULL);
    cfg.exempt_count = MW_NFT_MAX_EXEMPT + 1;
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_ERR_RANGE);
    cfg.exempt_count = 0;

    MW_CHECK(mw_nft_ifname_valid("wg0"));
    MW_CHECK(mw_nft_ifname_valid("eth0.100"));
    MW_CHECK(mw_nft_ifname_valid("123456789012345"));
    MW_CHECK(!mw_nft_ifname_valid("1234567890123456"));
    MW_CHECK(!mw_nft_ifname_valid(""));
    MW_CHECK(!mw_nft_ifname_valid("bad name"));
    MW_CHECK(!mw_nft_ifname_valid("bad\"name"));
    MW_CHECK(!mw_nft_ifname_valid(NULL));

    /* BUG-140/141 armed baseline: always a persistent policy-drop table,
     * even with empty user rules, with IPv4 tunnel pass-through only. */
    memset(&cfg, 0, sizeof cfg);
    MW_CHECK(mw_nft_ruleset_armed(&cfg, "", out, sizeof out) == MW_OK);
    MW_CHECK_STR(out,
                 "# " MW_PRODUCT_SLUG ": generated armed-baseline ruleset;"
                 " replaced as a whole, do not edit\n"
                 "table inet " MW_PRODUCT_SLUG " { }\n"
                 "delete table inet " MW_PRODUCT_SLUG "\n"
                 "table inet " MW_PRODUCT_SLUG " {\n"
                 "    chain output {\n"
                 "        type filter hook output priority 0;"
                 " policy drop;\n"
                 "        oifname \"lo\" accept\n"
                 "        ip daddr 127.0.0.0/8 accept\n"
                 "        ip6 daddr ::1 accept\n"
                 "        meta mark 0x4d570001 accept\n"
                 "        meta nfproto ipv4 udp sport 68 udp dport 67 accept\n"
                 "        ip6 daddr { fe80::/10, ff02::/16 } udp sport 546 udp dport 547 accept\n"
                 "        ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type {"
                 " nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }"
                 " accept\n"
                 "        meta nfproto ipv4 meta oifkind { \"tun\", \"wireguard\", \"vti\", \"gre\", \"sit\", \"ip6tnl\", \"ipip\" } accept\n"
                 "        meta nfproto ipv4 oifname { \"tun*\", \"wg*\","
                 " \"ppp*\", \"tap*\", \"ipsec*\", \"vti*\","
                 " \"gre*\", \"sit*\", \"nordlynx*\","
                 " \"tailscale*\", \"utun*\", \"zt*\" } accept\n"
                 "        meta nfproto ipv6 drop\n"
                 "    }\n"
                 "}\n");
    MW_CHECK(strstr(out, "policy accept") == NULL);
    MW_CHECK(strstr(out, "meta nfproto ipv6 oifname") == NULL);
    MW_CHECK(strstr(out, "meta nfproto ipv6 meta oifkind") == NULL);

    /* Armed baseline combined golden: pins, DNS drops, user rules, tunnel
     * pass-through, LAN and final IPv6 drop in first-match order. */
    memset(&cfg, 0, sizeof cfg);
    cfg.dns_takeover = 1;
    cfg.ipv6_allow_tunnel = 1;
    cfg.allow_lan = 1;
    cfg.pin_count = 2;
    snprintf(cfg.pins[0].addr, sizeof cfg.pins[0].addr, "%s", "203.0.113.5");
    cfg.pins[0].port = 51820;
    snprintf(cfg.pins[1].addr, sizeof cfg.pins[1].addr, "%s",
             "2001:db8::1");
    cfg.pins[1].port = 443;
    cfg.exempt_count = 1;
    snprintf(cfg.exempt[0], sizeof cfg.exempt[0], "%s", "wg0");
    MW_CHECK(mw_nft_ruleset_armed(
                 &cfg,
                 "        socket cgroupv2 level 2 \"a/b\" drop\n",
                 out, sizeof out) == MW_OK);
    MW_CHECK_STR(out,
                 "# " MW_PRODUCT_SLUG ": generated armed-baseline ruleset;"
                 " replaced as a whole, do not edit\n"
                 "table inet " MW_PRODUCT_SLUG " { }\n"
                 "delete table inet " MW_PRODUCT_SLUG "\n"
                 "table inet " MW_PRODUCT_SLUG " {\n"
                 "    chain output {\n"
                 "        type filter hook output priority 0;"
                 " policy drop;\n"
                 "        oifname \"lo\" accept\n"
                 "        ip daddr 127.0.0.0/8 accept\n"
                 "        ip6 daddr ::1 accept\n"
                 "        meta mark 0x4d570001 accept\n"
                 "        meta nfproto ipv4 udp sport 68 udp dport 67 accept\n"
                 "        ip6 daddr { fe80::/10, ff02::/16 } udp sport 546 udp dport 547 accept\n"
                 "        ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type {"
                 " nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }"
                 " accept\n"
                 "        oifname { \"wg0\" } accept\n"
                 "        ip daddr 203.0.113.5 tcp dport 51820 accept\n"
                 "        ip daddr 203.0.113.5 udp dport 51820 accept\n"
                 "        ip6 daddr 2001:db8::1 tcp dport 443 accept\n"
                 "        ip6 daddr 2001:db8::1 udp dport 443 accept\n"
                 "        udp dport 53 drop\n"
                 "        tcp dport 53 drop\n"
                 "        udp dport 853 drop\n"
                 "        tcp dport 853 drop\n"
                 "        socket cgroupv2 level 2 \"a/b\" drop\n"
                 "        meta nfproto ipv4 meta oifkind { \"tun\", \"wireguard\", \"vti\", \"gre\", \"sit\", \"ip6tnl\", \"ipip\" } accept\n"
                 "        meta nfproto ipv4 oifname { \"tun*\", \"wg*\","
                 " \"ppp*\", \"tap*\", \"ipsec*\", \"vti*\","
                 " \"gre*\", \"sit*\", \"nordlynx*\","
                 " \"tailscale*\", \"utun*\", \"zt*\" } accept\n"
                 "        meta nfproto ipv6 meta oifkind { \"tun\", \"wireguard\", \"vti\", \"gre\", \"sit\", \"ip6tnl\", \"ipip\" } accept\n"
                 "        meta nfproto ipv6 oifname { \"tun*\", \"wg*\","
                 " \"ppp*\", \"tap*\", \"ipsec*\", \"vti*\","
                 " \"gre*\", \"sit*\", \"nordlynx*\","
                 " \"tailscale*\", \"utun*\", \"zt*\" } accept\n"
                 "        ip daddr { 10.0.0.0/8, 172.16.0.0/12,"
                 " 192.168.0.0/16 } accept\n"
                 "        ip6 daddr { fc00::/7, fe80::/10 } accept\n"
                 "        meta nfproto ipv6 drop\n"
                 "    }\n"
                 "}\n");

    /* Direct cgroup accepts cannot bypass DNS-takeover drops: suppresses
     * those drops and the IPv6 tunnel line; IPv4 tunnel stays allowed. */
    cfg.ipv6_allow_tunnel = 0;
    MW_CHECK(mw_nft_ruleset_armed(
                 &cfg,
                 "        meta nfproto ipv4 socket cgroupv2 level 2 "
                 "\"a/b\" accept\n",
                 out, sizeof out) == MW_OK);
    expect_order(out, "ip daddr 203.0.113.5 udp dport 51820 accept",
                 "udp dport 53 drop");
    expect_order(out, "tcp dport 853 drop",
                 "meta nfproto ipv4 socket cgroupv2 level 2 \"a/b\" accept");
    expect_order(out, "meta nfproto ipv4 socket cgroupv2 level 2 \"a/b\" accept",
                 "meta nfproto ipv4 oifname");
    expect(out, "meta nfproto ipv4 meta oifkind");
    expect(out, "meta nfproto ipv4 oifname");
    MW_CHECK(strstr(out, "meta nfproto ipv6 oifname") == NULL);
    MW_CHECK(strstr(out, "meta nfproto ipv6 meta oifkind") == NULL);

    /* User statements are passed through verbatim (caller compiles them);
     * bad arguments/names/ranges/caps fail like the blocked ruleset. */
    MW_CHECK(mw_nft_ruleset_armed(NULL, "", out, sizeof out) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_nft_ruleset_armed(&cfg, NULL, out, sizeof out) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_nft_ruleset_armed(&cfg, "", NULL, 10) == MW_ERR_INVALID);
    MW_CHECK(mw_nft_ruleset_armed(&cfg, "", out, 0) == MW_ERR_INVALID);
    MW_CHECK(mw_nft_ruleset_armed(&cfg, "", out, 16) == MW_ERR_RANGE);

    /* First-match ordering: exception accepts must precede the blanket
     * drops they exempt, while DNS drops still precede allow-LAN. */
    memset(&cfg, 0, sizeof cfg);
    cfg.dns_takeover = 1;
    cfg.ipv6_allow_tunnel = 1;
    cfg.allow_lan = 1;
    cfg.pin_count = 4;
    snprintf(cfg.pins[0].addr, sizeof cfg.pins[0].addr, "%s", "10.10.0.2");
    cfg.pins[0].port = 53;
    snprintf(cfg.pins[1].addr, sizeof cfg.pins[1].addr, "%s",
             "2001:db8::2");
    cfg.pins[1].port = 443;
    snprintf(cfg.pins[2].addr, sizeof cfg.pins[2].addr, "%s", "10.10.0.4");
    cfg.pins[2].port = 853;
    snprintf(cfg.pins[3].addr, sizeof cfg.pins[3].addr, "%s",
             "2001:db8::3");
    cfg.pins[3].port = 53;
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_OK);
    expect_order(out, "ip daddr 10.10.0.2 tcp dport 53 accept",
                 "udp dport 53 drop");
    expect_order(out, "ip daddr 10.10.0.2 udp dport 53 accept",
                 "tcp dport 53 drop");
    expect_order(out, "ip6 daddr 2001:db8::2 tcp dport 443 accept",
                 "meta nfproto ipv6 drop");
    expect_order(out, "ip6 daddr 2001:db8::3 tcp dport 53 accept",
                 "udp dport 53 drop");
    expect_order(out, "ip6 daddr 2001:db8::3 udp dport 53 accept",
                 "tcp dport 53 drop");
    expect_order(out, "ip daddr 10.10.0.4 tcp dport 853 accept",
                 "udp dport 853 drop");
    expect_order(out, "ip daddr 10.10.0.4 udp dport 853 accept",
                 "tcp dport 853 drop");
    expect_order(out, "ip6 daddr { fc00::/7, fe80::/10 } accept",
                 "meta nfproto ipv6 drop");
    expect_order(out, "meta nfproto ipv6 meta oifkind { \"tun\", \"wireguard\", \"vti\", \"gre\", \"sit\", \"ip6tnl\", \"ipip\" }",
                 "meta nfproto ipv6 drop");
    expect_order(out, "meta nfproto ipv6 oifname { \"tun*\"",
                 "meta nfproto ipv6 drop");
    expect_order(out, "udp dport 53 drop",
                 "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }"
                 " accept");
    expect_order(out, "tcp dport 853 drop",
                 "ip6 daddr { fc00::/7, fe80::/10 } accept");
    {
        const char *pin_lines[] = {
            "ip daddr 10.10.0.2 tcp dport 53 accept",
            "ip daddr 10.10.0.2 udp dport 53 accept",
            "ip6 daddr 2001:db8::2 tcp dport 443 accept",
            "ip6 daddr 2001:db8::2 udp dport 443 accept",
            "ip daddr 10.10.0.4 tcp dport 853 accept",
            "ip daddr 10.10.0.4 udp dport 853 accept",
            "ip6 daddr 2001:db8::3 tcp dport 53 accept",
            "ip6 daddr 2001:db8::3 udp dport 53 accept"
        };
        const char *first_drop = strstr(out, "udp dport 53 drop");
        size_t pi;

        MW_CHECK(first_drop != NULL);
        for (pi = 0; pi < sizeof pin_lines / sizeof pin_lines[0]; pi++) {
            const char *line = strstr(out, pin_lines[pi]);

            MW_CHECK(line != NULL);
            if (line && first_drop)
                MW_CHECK(line < first_drop);
        }
    }

    /* Armed baseline shares the blocked generator's validation: invalid
     * pins/exempt names/counts and short buffers fail instead of emitting
     * unsafe or truncated nft text. */
    memset(&cfg, 0, sizeof cfg);
    cfg.pin_count = 1;
    snprintf(cfg.pins[0].addr, sizeof cfg.pins[0].addr, "%s", "203.0.113.9");
    cfg.pins[0].port = 0;
    MW_CHECK(mw_nft_ruleset_armed(&cfg, "", out, sizeof out) ==
             MW_ERR_INVALID);
    cfg.pins[0].port = 51820;
    snprintf(cfg.pins[0].addr, sizeof cfg.pins[0].addr, "%s",
             "203.0.113.9 accept\n");
    MW_CHECK(mw_nft_ruleset_armed(&cfg, "", out, sizeof out) ==
             MW_ERR_INVALID);
    memset(&cfg, 0, sizeof cfg);
    cfg.exempt_count = 1;
    snprintf(cfg.exempt[0], sizeof cfg.exempt[0], "%s", "bad name");
    MW_CHECK(mw_nft_ruleset_armed(&cfg, "", out, sizeof out) ==
             MW_ERR_INVALID);
    cfg.exempt_count = MW_NFT_MAX_EXEMPT + 1;
    MW_CHECK(mw_nft_ruleset_armed(&cfg, "", out, sizeof out) ==
             MW_ERR_RANGE);
    memset(&cfg, 0, sizeof cfg);
    cfg.pin_count = MW_NFT_MAX_PINS + 1;
    MW_CHECK(mw_nft_ruleset_armed(&cfg, "", out, sizeof out) ==
             MW_ERR_RANGE);
    memset(&cfg, 0, sizeof cfg);
    MW_CHECK(mw_nft_ruleset_armed(&cfg, "", out, 16) == MW_ERR_RANGE);

    /* Golden full text for a combined ruleset: pins, DNS drops, tunnel
     * exception, LAN and the IPv6 drop must appear in first-match order. */
    memset(&cfg, 0, sizeof cfg);
    cfg.dns_takeover = 1;
    cfg.ipv6_allow_tunnel = 1;
    cfg.allow_lan = 1;
    cfg.pin_count = 2;
    snprintf(cfg.pins[0].addr, sizeof cfg.pins[0].addr, "%s", "203.0.113.5");
    cfg.pins[0].port = 51820;
    snprintf(cfg.pins[1].addr, sizeof cfg.pins[1].addr, "%s",
             "2001:db8::1");
    cfg.pins[1].port = 443;
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_OK);
    MW_CHECK_STR(out,
                 "# " MW_PRODUCT_SLUG ": generated kill-switch ruleset;"
                 " replaced as a whole, do not edit\n"
                 "table inet " MW_PRODUCT_SLUG " { }\n"
                 "delete table inet " MW_PRODUCT_SLUG "\n"
                 "table inet " MW_PRODUCT_SLUG " {\n"
                 "    chain output {\n"
                 "        type filter hook output priority 0;"
                 " policy drop;\n"
                 "        oifname \"lo\" accept\n"
                 "        ip daddr 127.0.0.0/8 accept\n"
                 "        ip6 daddr ::1 accept\n"
                 "        meta mark 0x4d570001 accept\n"
                 "        meta nfproto ipv4 udp sport 68 udp dport 67 accept\n"
                 "        ip6 daddr { fe80::/10, ff02::/16 } udp sport 546 udp dport 547 accept\n"
                 "        ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type {"
                 " nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }"
                 " accept\n"
                 "        ip daddr 203.0.113.5 tcp dport 51820 accept\n"
                 "        ip daddr 203.0.113.5 udp dport 51820 accept\n"
                 "        ip6 daddr 2001:db8::1 tcp dport 443 accept\n"
                 "        ip6 daddr 2001:db8::1 udp dport 443 accept\n"
                 "        udp dport 53 drop\n"
                 "        tcp dport 53 drop\n"
                 "        udp dport 853 drop\n"
                 "        tcp dport 853 drop\n"
                 "        meta nfproto ipv6 meta oifkind { \"tun\", \"wireguard\", \"vti\", \"gre\", \"sit\", \"ip6tnl\", \"ipip\" } accept\n"
                 "        meta nfproto ipv6 oifname { \"tun*\", \"wg*\","
                 " \"ppp*\", \"tap*\", \"ipsec*\", \"vti*\","
                 " \"gre*\", \"sit*\", \"nordlynx*\","
                 " \"tailscale*\", \"utun*\", \"zt*\" } accept\n"
                 "        ip daddr { 10.0.0.0/8, 172.16.0.0/12,"
                 " 192.168.0.0/16 } accept\n"
                 "        ip6 daddr { fc00::/7, fe80::/10 } accept\n"
                 "        meta nfproto ipv6 drop\n"
                 "    }\n"
                 "}\n");

    /* Bad arguments. */
    MW_CHECK(mw_nft_ruleset(NULL, out, sizeof out) == MW_ERR_INVALID);
    MW_CHECK(mw_nft_ruleset(&cfg, NULL, 10) == MW_ERR_INVALID);
    MW_CHECK(mw_nft_ruleset(&cfg, out, 0) == MW_ERR_INVALID);
    cfg.pin_count = MW_NFT_MAX_PINS + 1;
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_ERR_RANGE);

    /* Bad pins never reach the ruleset text. */
    cfg.pin_count = 1;
    snprintf(cfg.pins[0].addr, sizeof cfg.pins[0].addr, "%s", "203.0.113.9");
    cfg.pins[0].port = 0;
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_ERR_INVALID);
    cfg.pins[0].port = 65536;
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_ERR_INVALID);
    cfg.pins[0].port = 51820;
    snprintf(cfg.pins[0].addr, sizeof cfg.pins[0].addr, "%s",
             "203.0.113.9 accept\n");
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_ERR_INVALID);
    snprintf(cfg.pins[0].addr, sizeof cfg.pins[0].addr, "%s",
             "vpn.example.com");
    MW_CHECK(mw_nft_ruleset(&cfg, out, sizeof out) == MW_ERR_INVALID);

    /* A short buffer fails instead of returning a truncated ruleset. */
    cfg.pin_count = 0;
    cfg.allow_lan = 0;
    MW_CHECK(mw_nft_ruleset(&cfg, out, 16) == MW_ERR_RANGE);

    /* Pin parsing: only literal addresses with a real port. */
    {
        mw_nft_pin pin;

        MW_CHECK(mw_nft_pin_parse("203.0.113.9:51820", &pin) == MW_OK);
        MW_CHECK_STR(pin.addr, "203.0.113.9");
        MW_CHECK(pin.port == 51820);
        MW_CHECK(mw_nft_pin_parse("[2001:db8::1]:443", &pin) == MW_OK);
        MW_CHECK_STR(pin.addr, "2001:db8::1");
        MW_CHECK(pin.port == 443);

        MW_CHECK(mw_nft_pin_parse("vpn.example.com:51820", &pin) ==
                 MW_ERR_INVALID);
        MW_CHECK(mw_nft_pin_parse("203.0.113.9:0", &pin) == MW_ERR_INVALID);
        MW_CHECK(mw_nft_pin_parse("203.0.113.9:65536", &pin) ==
                 MW_ERR_INVALID);
        MW_CHECK(mw_nft_pin_parse("203.0.113.9:", &pin) == MW_ERR_INVALID);
        MW_CHECK(mw_nft_pin_parse("203.0.113.9", &pin) == MW_ERR_INVALID);
        MW_CHECK(mw_nft_pin_parse("203.0.113.9:51820x", &pin) ==
                 MW_ERR_INVALID);
        MW_CHECK(mw_nft_pin_parse("[2001:db8::1]", &pin) == MW_ERR_INVALID);
        MW_CHECK(mw_nft_pin_parse(NULL, &pin) == MW_ERR_INVALID);
        MW_CHECK(mw_nft_pin_parse("203.0.113.9:51820", NULL) ==
                 MW_ERR_INVALID);

        /* Formatting round-trips, because that text is what the settings file
         * stores and the parser reads back on the next start. */
        {
            char text[64];

            MW_CHECK(mw_nft_pin_parse("203.0.113.9:51820", &pin) == MW_OK);
            MW_CHECK(mw_nft_pin_format(&pin, text, sizeof text) == MW_OK);
            MW_CHECK_STR(text, "203.0.113.9:51820");
            MW_CHECK(mw_nft_pin_parse("[2001:db8::1]:443", &pin) == MW_OK);
            MW_CHECK(mw_nft_pin_format(&pin, text, sizeof text) == MW_OK);
            MW_CHECK_STR(text, "[2001:db8::1]:443");
            MW_CHECK(mw_nft_pin_format(&pin, text, 8) == MW_ERR_RANGE);
            MW_CHECK(mw_nft_pin_format(NULL, text, sizeof text) ==
                     MW_ERR_INVALID);
        }
    }

    /* D5d-1: pure parser for live-ruleset facts (no I/O). Primary fixtures
     * are round-tripped through our own renderer, since no real `nft list`
     * capture has been taken from this host (none has been run here -- see
     * the D5d-1 completion report for why that matters). Hand-written
     * fixtures separately exercise the fail-closed paths directly. */
    {
        mw_nft_config lcfg;
        mw_nft_live live;
        char text[4096];

        /* Empty config, nothing to report but still a recognizable table. */
        memset(&lcfg, 0, sizeof lcfg);
        MW_CHECK(mw_nft_ruleset(&lcfg, text, sizeof text) == MW_OK);
        MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.exempt_count == 0);
        MW_CHECK(live.pin_count == 0);
        MW_CHECK(live.allow_lan == 0);
        MW_CHECK(live.dns_takeover == 0);
        MW_CHECK(live.ipv4_tunnel == 0);
        MW_CHECK(live.ipv6_allow_tunnel == 0);
        MW_CHECK(live.ipv6_drop == 1);

        /* Real canonical nft output prints the filter priority symbolically
         * ("priority filter"); that must parse identically to our renderer's
         * "priority 0", while a non-drop policy must fail closed. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        type filter hook output priority filter;"
                     " policy drop;\n"
                     "        oifname \"lo\" accept\n"
                     "        ip daddr 127.0.0.0/8 accept\n"
                     "        ip6 daddr ::1 accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.exempt_count == 0);
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        type filter hook output priority filter;"
                     " policy accept;\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        /* Exempt interfaces, two pins (v4 + v6), and LAN -- armed baseline,
         * so pins/exempt/LAN all render together with empty user rules. */
        memset(&lcfg, 0, sizeof lcfg);
        lcfg.allow_lan = 1;
        lcfg.exempt_count = 2;
        strcpy(lcfg.exempt[0], "eth0");
        strcpy(lcfg.exempt[1], "docker0");
        lcfg.pin_count = 2;
        strcpy(lcfg.pins[0].addr, "203.0.113.9");
        lcfg.pins[0].port = 51820;
        strcpy(lcfg.pins[1].addr, "2001:db8::1");
        lcfg.pins[1].port = 443;
        MW_CHECK(mw_nft_ruleset_armed(&lcfg, "", text, sizeof text) == MW_OK);
        MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.allow_lan == 1);
        MW_CHECK(live.exempt_count == 2);
        MW_CHECK_STR(live.exempt[0], "eth0");
        MW_CHECK_STR(live.exempt[1], "docker0");
        MW_CHECK(live.pin_count == 2);
        MW_CHECK_STR(live.pins[0].addr, "203.0.113.9");
        MW_CHECK(live.pins[0].port == 51820);
        MW_CHECK_STR(live.pins[1].addr, "2001:db8::1");
        MW_CHECK(live.pins[1].port == 443);
        MW_CHECK(live.ipv4_tunnel == 1);
        MW_CHECK(live.ipv6_allow_tunnel == 0);
        MW_CHECK(live.ipv6_drop == 1);

        /* The blocked ruleset renders the same three facts too. */
        MW_CHECK(mw_nft_ruleset(&lcfg, text, sizeof text) == MW_OK);
        MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.allow_lan == 1);
        MW_CHECK(live.exempt_count == 2);
        MW_CHECK(live.pin_count == 2);
        MW_CHECK(live.ipv4_tunnel == 0);
        MW_CHECK(live.ipv6_allow_tunnel == 0);
        MW_CHECK(live.ipv6_drop == 1);
        MW_CHECK(live.local_dns4[0] == '\0');

        /* Local DNS bootstrap to the IPv4 gateway is blocked-only and parsed
         * back as a ruleset fact. */
        (void)snprintf(lcfg.local_dns4, sizeof lcfg.local_dns4,
                       "192.168.100.1");
        MW_CHECK(mw_nft_ruleset(&lcfg, text, sizeof text) == MW_OK);
        MW_CHECK(strstr(text, "        ip daddr 192.168.100.1 udp dport"
                              " 53 accept comment"
                              " \"steadipie-dns-bootstrap\"\n") != NULL);
        MW_CHECK(strstr(text, "        ip daddr 192.168.100.1 tcp dport"
                              " 53 accept comment"
                              " \"steadipie-dns-bootstrap\"\n") != NULL);
        MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(strcmp(live.local_dns4, "192.168.100.1") == 0);
        MW_CHECK(mw_nft_ruleset_armed(&lcfg, "", text, sizeof text) == MW_OK);
        MW_CHECK(strstr(text, "steadipie-dns-bootstrap") == NULL);
        MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
        MW_CHECK(live.parsed == 1 && live.local_dns4[0] == '\0');
        MW_CHECK(mw_nft_ruleset(&lcfg, text, sizeof text) == MW_OK);
        {
            char *udp = strstr(text, "        ip daddr 192.168.100.1 udp dport"
                                     " 53 accept comment"
                                     " \"steadipie-dns-bootstrap\"\n");

            MW_CHECK(udp != NULL);
            if (udp) {
                char *nl = strchr(udp, '\n');

                if (nl)
                    memmove(udp, nl + 1, strlen(nl + 1) + 1);
            }
            MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
            MW_CHECK(live.parsed == 0);
        }
        (void)snprintf(lcfg.local_dns4, sizeof lcfg.local_dns4,
                       "not-an-ip");
        MW_CHECK(mw_nft_ruleset(&lcfg, text, sizeof text) == MW_ERR_INVALID);
        lcfg.local_dns4[0] = '\0';

        /* DNS-takeover drops are a ruleset fact; a partial set fails closed. */
        lcfg.dns_takeover = 1;
        MW_CHECK(mw_nft_ruleset_armed(&lcfg, "", text, sizeof text) == MW_OK);
        MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.dns_takeover == 1);
        {
            char *drop = strstr(text, "        udp dport 53 drop\n");

            MW_CHECK(drop != NULL);
            if (drop)
                memmove(drop, drop + 22, strlen(drop + 22) + 1);
            MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
            MW_CHECK(live.parsed == 0);
        }
        lcfg.dns_takeover = 0;

        /* IPv6 tunnel allowance and final IPv6 drop are ruleset facts too. */
        lcfg.ipv6_allow_tunnel = 1;
        MW_CHECK(mw_nft_ruleset_armed(&lcfg, "", text, sizeof text) == MW_OK);
        MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.ipv4_tunnel == 1);
        MW_CHECK(live.ipv6_allow_tunnel == 1);
        MW_CHECK(live.ipv6_drop == 1);
        MW_CHECK(mw_nft_ruleset(&lcfg, text, sizeof text) == MW_OK);
        MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.ipv4_tunnel == 0);
        MW_CHECK(live.ipv6_allow_tunnel == 1);
        MW_CHECK(live.ipv6_drop == 1);
        {
            char *kind = strstr(text,
                "        meta nfproto ipv6 meta oifkind { \"tun\", "
                "\"wireguard\", \"vti\", \"gre\", \"sit\", "
                "\"ip6tnl\", \"ipip\" } accept\n");

            MW_CHECK(kind != NULL);
            if (kind) {
                char *rest = strchr(kind, '\n');

                if (rest)
                    memmove(kind, rest + 1, strlen(rest + 1) + 1);
            }
            MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
            MW_CHECK(live.parsed == 0); /* only one tunnel pair line */
        }
        MW_CHECK(mw_nft_ruleset(&lcfg, text, sizeof text) == MW_OK);
        {
            char *drop = strstr(text, "        meta nfproto ipv6 drop\n");

            MW_CHECK(drop != NULL);
            if (drop)
                *drop = '\0';
            MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
            MW_CHECK(live.parsed == 1);
            MW_CHECK(live.ipv6_drop == 0);
        }
        lcfg.ipv6_allow_tunnel = 0;

        /* Canonical nft output may reorder set members; the matcher compares
         * sets unordered and rejects extra/duplicate/wrong members. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        type filter hook output priority filter;"
                     " policy drop;\n"
                     "        oifname \"lo\" accept\n"
                     "        ip daddr 127.0.0.0/8 accept\n"
                     "        ip6 daddr ::1 accept\n"
                     "        meta nfproto ipv4 meta oifkind { \"gre\", "
                     "\"tun\", \"wireguard\", \"vti\", \"sit\", "
                     "\"ipip\", \"ip6tnl\" } accept\n"
                     "        meta nfproto ipv4 oifname { \"zt*\", "
                     "\"wg*\", \"tun*\", \"tap*\", \"ppp*\", "
                     "\"ipsec*\", \"vti*\", \"gre*\", \"sit*\", "
                     "\"nordlynx*\", \"tailscale*\", \"utun*\" }"
                     " accept\n"
                     "        meta nfproto ipv6 meta oifkind { \"gre\", "
                     "\"tun\", \"wireguard\", \"vti\", \"sit\", "
                     "\"ipip\", \"ip6tnl\" } accept\n"
                     "        meta nfproto ipv6 oifname { \"zt*\", "
                     "\"wg*\", \"tun*\", \"tap*\", \"ppp*\", "
                     "\"ipsec*\", \"vti*\", \"gre*\", \"sit*\", "
                     "\"nordlynx*\", \"tailscale*\", \"utun*\" }"
                     " accept\n"
                     "        meta nfproto ipv6 drop\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.ipv4_tunnel == 1);
        MW_CHECK(live.ipv6_allow_tunnel == 1);
        MW_CHECK(live.ipv6_drop == 1);
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        type filter hook output priority 0;"
                     " policy drop;\n"
                     "        meta nfproto ipv6 meta oifkind { \"tun\", "
                     "\"wireguard\", \"vti\", \"gre\", \"sit\", "
                     "\"ip6tnl\", \"ipip\", \"eth0\" } accept\n"
                     "        meta nfproto ipv6 oifname { \"tun*\", "
                     "\"wg*\", \"ppp*\", \"tap*\", \"ipsec*\", "
                     "\"vti*\", \"gre*\", \"sit*\", \"nordlynx*\", "
                     "\"tailscale*\", \"utun*\", \"zt*\" } accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        type filter hook output priority 0;"
                     " policy drop;\n"
                     "        meta nfproto ipv6 meta oifkind { \"tun\", "
                     "\"tun\", \"wireguard\", \"vti\", \"gre\", "
                     "\"sit\", \"ip6tnl\", \"ipip\" } accept\n"
                     "        meta nfproto ipv6 oifname { \"tun*\", "
                     "\"wg*\", \"ppp*\", \"tap*\", \"ipsec*\", "
                     "\"vti*\", \"gre*\", \"sit*\", \"nordlynx*\", "
                     "\"tailscale*\", \"utun*\", \"zt*\" } accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        type filter hook output priority 0;"
                     " policy drop;\n"
                     "        meta nfproto ipv4 meta oifkind { \"tun\", "
                     "\"wireguard\", \"vti\", \"gre\", \"sit\", "
                     "\"ip6tnl\", \"ipip\" } accept\n"
                     "        meta nfproto ipv4 oifname { \"tun*\", "
                     "\"wg*\", \"ppp*\", \"tap*\", \"ipsec*\", "
                     "\"vti*\", \"gre*\", \"sit*\", \"nordlynx*\", "
                     "\"tailscale*\", \"utun*\", \"bad*\" } accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        /* Fail-closed paths: never guess. */
        MW_CHECK(mw_nft_parse_live(NULL, &live) == MW_ERR_INVALID);
        MW_CHECK(mw_nft_parse_live(text, NULL) == MW_ERR_INVALID);

        MW_CHECK(mw_nft_parse_live("", &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        MW_CHECK(mw_nft_parse_live("just some unrelated text\n", &live) ==
                 MW_OK);
        MW_CHECK(live.parsed == 0);

        /* Header present but chain header missing. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    oifname \"lo\" accept\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        /* Policy line missing: a chain without the default-drop policy must
         * not parse as this product's kill-switch table. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        oifname \"lo\" accept\n"
                     "        ip daddr 127.0.0.0/8 accept\n"
                     "        ip6 daddr ::1 accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        /* An extra single-name interface allow is recorded as exempt, not
         * silently skipped, so an extra wg0 allow cannot hide. "lo" alone
         * remains boilerplate. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        type filter hook output priority 0;"
                     " policy drop;\n"
                     "        oifname \"lo\" accept\n"
                     "        ip daddr 127.0.0.0/8 accept\n"
                     "        ip6 daddr ::1 accept\n"
                     "        oifname \"wg0\" accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.exempt_count == 1);
        MW_CHECK_STR(live.exempt[0], "wg0");

        /* Truncated exempt set (missing closing brace/accept). */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        oifname { \"eth0\", \"docker0\"\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        /* Pin line with an invalid address never becomes a false pin. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        ip daddr not-an-address tcp dport 51820"
                     " accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        /* Address-family mismatch: an IPv6 literal under the v4 "ip"
         * keyword must not be accepted as a valid pin. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        ip daddr 2001:db8::1 tcp dport 443 accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        /* Pin line with an out-of-range port. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        ip daddr 203.0.113.9 tcp dport 70000"
                     " accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        /* Pin line with a non-numeric port. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        ip daddr 203.0.113.9 tcp dport abc"
                     " accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        /* Single-sided LAN block (only the ipv4 half) is inconsistent, not
         * a confident \"LAN not allowed\". */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        ip daddr { 10.0.0.0/8, 172.16.0.0/12,"
                     " 192.168.0.0/16 } accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        /* Single-sided LAN block (only the ipv6 half). */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        ip6 daddr { fc00::/7, fe80::/10 } accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        /* More exempt names than MW_NFT_MAX_EXEMPT in one set. */
        {
            char big[4096];
            size_t i, used = 0;
            int n;

            n = snprintf(big, sizeof big,
                         "table inet " MW_PRODUCT_SLUG " {\n"
                         "    chain output {\n"
                         "        oifname { ");
            used = (size_t)n;
            for (i = 0; i < MW_NFT_MAX_EXEMPT + 1; i++) {
                n = snprintf(big + used, sizeof big - used, "%s\"if%zu\"",
                             i > 0 ? ", " : "", i);
                used += (size_t)n;
            }
            n = snprintf(big + used, sizeof big - used,
                         " } accept\n    }\n}\n");
            used += (size_t)n;
            MW_CHECK(used < sizeof big);
            MW_CHECK(mw_nft_parse_live(big, &live) == MW_OK);
            MW_CHECK(live.parsed == 0);
        }

        /* More distinct pins than MW_NFT_MAX_PINS. */
        {
            char big[4096];
            size_t i, used = 0;
            int n;

            n = snprintf(big, sizeof big,
                         "table inet " MW_PRODUCT_SLUG " {\n"
                         "    chain output {\n");
            used = (size_t)n;
            for (i = 0; i < MW_NFT_MAX_PINS + 1; i++) {
                n = snprintf(big + used, sizeof big - used,
                             "        ip daddr 203.0.113.%zu tcp dport 51820"
                             " accept\n",
                             i + 1);
                used += (size_t)n;
            }
            n = snprintf(big + used, sizeof big - used, "    }\n}\n");
            used += (size_t)n;
            MW_CHECK(used < sizeof big);
            MW_CHECK(mw_nft_parse_live(big, &live) == MW_OK);
            MW_CHECK(live.parsed == 0);
        }

        /* Two exempt-set lines merge into one set; the second does not wipe
         * the first. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        type filter hook output priority 0;"
                     " policy drop;\n"
                     "        oifname { \"eth0\" } accept\n"
                     "        oifname { \"docker0\" } accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.exempt_count == 2);
        MW_CHECK_STR(live.exempt[0], "eth0");
        MW_CHECK_STR(live.exempt[1], "docker0");

        /* A tcp line and a udp line for the SAME addr+port collapse into one
         * pin, not two. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        type filter hook output priority 0;"
                     " policy drop;\n"
                     "        ip daddr 203.0.113.9 tcp dport 51820"
                     " accept\n"
                     "        ip daddr 203.0.113.9 udp dport 51820"
                     " accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.pin_count == 1);
        MW_CHECK_STR(live.pins[0].addr, "203.0.113.9");
        MW_CHECK(live.pins[0].port == 51820);

        /* Two DIFFERENT pins (different ports) are not conflated. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        type filter hook output priority 0;"
                     " policy drop;\n"
                     "        ip daddr 203.0.113.9 tcp dport 51820"
                     " accept\n"
                     "        ip daddr 203.0.113.9 tcp dport 443"
                     " accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.pin_count == 2);

        /* A near-miss line that looks almost like the exempt-set pattern but
         * is missing the trailing " accept" must not be silently matched. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        oifname { \"eth0\" } reject\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        /* Extra single-interface accept is now parsed as an exempt entry;
         * malformed single-name syntax fails closed. */
        MW_CHECK(mw_nft_parse_live(
                     "table inet " MW_PRODUCT_SLUG " {\n"
                     "    chain output {\n"
                     "        type filter hook output priority 0;"
                     " policy drop;\n"
                     "        oifname \"lo\" accept\n"
                     "        ip daddr 127.0.0.0/8 accept\n"
                     "        ip6 daddr ::1 accept\n"
                     "        oifname \"bad name\" accept\n"
                     "    }\n"
                     "}\n",
                     &live) == MW_OK);
        MW_CHECK(live.parsed == 0);

        /* Embedded user cgroup rules parse into neutral block/direct rules
         * in order; a wrong level or bad path fails closed. */
        memset(&lcfg, 0, sizeof lcfg);
        MW_CHECK(mw_nft_ruleset_armed(
                     &lcfg,
                     "        socket cgroupv2 level 2 \"a/b\" drop\n"
                     "        meta nfproto ipv4 socket cgroupv2 level 3"
                     " \"c/d/e\" accept\n",
                     text, sizeof text) == MW_OK);
        MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.user_rules.count == 2);
        MW_CHECK(live.user_rules.items[0].direct == 0);
        MW_CHECK_STR(live.user_rules.items[0].cgroup, "a/b");
        MW_CHECK(live.user_rules.items[1].direct == 1);
        MW_CHECK_STR(live.user_rules.items[1].cgroup, "c/d/e");

        MW_CHECK(mw_nft_ruleset_armed(
                     &lcfg,
                     "        socket cgroupv2 level 9 \"a/b\" drop\n",
                     text, sizeof text) == MW_OK);
        MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
        MW_CHECK(live.parsed == 0);
        MW_CHECK(mw_nft_ruleset_armed(
                     &lcfg,
                     "        socket cgroupv2 level 2 \"a/../b\" drop\n",
                     text, sizeof text) == MW_OK);
        MW_CHECK(mw_nft_parse_live(text, &live) == MW_OK);
        MW_CHECK(live.parsed == 0);
    }

    /* Live truth parser must fail closed on unknown lines and on rule
     * reordering that changes policy semantics. */
    {
        const char *base =
            "table inet " MW_PRODUCT_SLUG " {\n"
            "    chain output {\n"
            "        type filter hook output priority 0; policy drop;\n"
            "        oifname \"lo\" accept\n"
            "        ip daddr 127.0.0.0/8 accept\n"
            "        ip6 daddr ::1 accept\n"
            "        meta nfproto ipv6 drop\n"
            "    }\n"
            "}\n";
        char bad[1024];
        mw_nft_live live;

        MW_CHECK(mw_nft_parse_live(base, &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        (void)snprintf(bad, sizeof bad,
                       "table inet " MW_PRODUCT_SLUG " {\n"
                       "    chain output {\n"
                       "        type filter hook output priority 0;"
                       " policy drop;\n"
                       "        oifname \"lo\" accept\n"
                       "        ip daddr 127.0.0.0/8 accept\n"
                       "        ip6 daddr ::1 accept\n"
                       "        tcp dport 22 accept\n"
                       "        meta nfproto ipv6 drop\n"
                       "    }\n"
                       "}\n");
        MW_CHECK(mw_nft_parse_live(bad, &live) == MW_OK);
        MW_CHECK(live.parsed == 0);
        (void)snprintf(bad, sizeof bad,
                       "table inet " MW_PRODUCT_SLUG " {\n"
                       "    chain output {\n"
                       "        type filter hook output priority 0;"
                       " policy drop;\n"
                       "        meta nfproto ipv6 drop\n"
                       "        oifname \"lo\" accept\n"
                       "        ip daddr 127.0.0.0/8 accept\n"
                       "        ip6 daddr ::1 accept\n"
                       "    }\n"
                       "}\n");
        MW_CHECK(mw_nft_parse_live(bad, &live) == MW_OK);
        MW_CHECK(live.parsed == 0);
    }

    return mw_test_failures ? 1 : 0;
}
