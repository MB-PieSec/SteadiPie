#define _DEFAULT_SOURCE /* SO_MARK is behind __USE_MISC under strict C99 */
#include <mw/nft_rules.h>
#include <mw/branding.h>
#include <mw/priv.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void mw_nft_mark_socket(int fd)
{
#if defined(_WIN32)
    (void)fd;
#elif defined(SO_MARK)
    (void)mw_priv_net_mark_socket(fd, (int)MW_FW_MARK);
#else
    (void)fd;
#endif
}

int mw_nft_ifname_valid(const char *name)
{
    size_t i, len;

    if (!name)
        return 0;
    len = strlen(name);
    if (len == 0 || len >= MW_NFT_IFNAME_MAX)
        return 0;
    for (i = 0; i < len; i++) {
        char c = name[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' ||
              c == ':'))
            return 0;
    }
    return 1;
}

mw_err mw_nft_pin_parse(const char *s, mw_nft_pin *out)
{
    return mw_fw_pin_parse(s, out);
}

mw_err mw_nft_pin_format(const mw_nft_pin *pin, char *out, size_t cap)
{
    return mw_fw_pin_format(pin, out, cap);
}

/* Bounded appender: once anything does not fit, the whole render fails
 * instead of returning a silently truncated ruleset. */
struct out {
    char *p;
    size_t left;
    int full;
};

static void put(struct out *o, const char *s)
{
    size_t n = strlen(s);

    if (o->full)
        return;
    if (n >= o->left) {
        o->full = 1;
        return;
    }
    memcpy(o->p, s, n + 1);
    o->p += n;
    o->left -= n;
}

/* Validates a pin and appends its tcp and udp lines. The address is
 * re-emitted from inet_ntop, so caller text can never inject nft syntax. */
static mw_err put_pin(struct out *o, const mw_nft_pin *pin)
{
    char canon[INET6_ADDRSTRLEN];
    char line[128];
    struct in_addr a4;
    struct in6_addr a6;
    const char *kw;

    if (pin->port < 1 || pin->port > 65535)
        return MW_ERR_INVALID;
    if (inet_pton(AF_INET, pin->addr, &a4) == 1) {
        kw = "ip";
        if (!inet_ntop(AF_INET, &a4, canon, sizeof canon))
            return MW_ERR_INVALID;
    } else if (inet_pton(AF_INET6, pin->addr, &a6) == 1) {
        kw = "ip6";
        if (!inet_ntop(AF_INET6, &a6, canon, sizeof canon))
            return MW_ERR_INVALID;
    } else {
        return MW_ERR_INVALID;
    }

    snprintf(line, sizeof line,
             "        %s daddr %s tcp dport %u accept\n", kw, canon,
             pin->port);
    put(o, line);
    snprintf(line, sizeof line,
             "        %s daddr %s udp dport %u accept\n", kw, canon,
             pin->port);
    put(o, line);
    return MW_OK;
}

/* Narrow VPN-reconnect bootstrap: permit DNS to the current IPv4 default
 * gateway only while the ruleset is blocked, so VPN clients that resolve a
 * server hostname can start without enabling all LAN traffic. */
static mw_err put_local_dns(struct out *o, const char *addr)
{
    char canon[INET_ADDRSTRLEN];
    char line[160];
    struct in_addr a;

    if (!addr || addr[0] == '\0')
        return MW_OK;
    if (inet_pton(AF_INET, addr, &a) != 1 ||
        !inet_ntop(AF_INET, &a, canon, sizeof canon))
        return MW_ERR_INVALID;
    snprintf(line, sizeof line,
             "        ip daddr %s udp dport 53 accept"
             " comment \"steadipie-dns-bootstrap\"\n", canon);
    put(o, line);
    snprintf(line, sizeof line,
             "        ip daddr %s tcp dport 53 accept"
             " comment \"steadipie-dns-bootstrap\"\n", canon);
    put(o, line);
    return MW_OK;
}

/* Tunnel interface name patterns recognized across backends (WireGuard,
 * OpenVPN/generic tun, PPP, TAP, IPsec, Tailscale, NordVPN, generic
 * utun/zt). Shared by the IPv6-over-tunnel allowance in the blocked
 * ruleset and the general tunnel pass-through in the ARMED_OK baseline. */
static const char mw_nft_tunnel_oifnames[] =
    "\"tun*\", \"wg*\", \"ppp*\", \"tap*\", \"ipsec*\", \"vti*\", \"gre*\","
    " \"sit*\", \"nordlynx*\", \"tailscale*\", \"utun*\", \"zt*\"";

/* Kernel link kinds for TUN/TAP and WireGuard devices. Unlike the name
 * patterns this also admits custom-named interfaces created by xray/
 * sing-box/Throne and similar tools. */
static const char mw_nft_tunnel_oifkinds[] =
    "\"tun\", \"wireguard\", \"vti\", \"gre\", \"sit\", \"ip6tnl\","
    " \"ipip\"";

mw_err mw_nft_ruleset(const mw_nft_config *cfg, char *out, size_t cap)
{
    struct out o;
    size_t i;

    if (!cfg || !out || cap == 0)
        return MW_ERR_INVALID;
    if (cfg->pin_count > MW_NFT_MAX_PINS)
        return MW_ERR_RANGE;
    if (cfg->exempt_count > MW_NFT_MAX_EXEMPT)
        return MW_ERR_RANGE;

    out[0] = '\0';
    o.p = out;
    o.left = cap;
    o.full = 0;

    put(&o, "# " MW_PRODUCT_SLUG
            ": generated kill-switch ruleset; replaced as a whole, do not"
            " edit\n"
            "table inet " MW_PRODUCT_SLUG " { }\n"
            "delete table inet " MW_PRODUCT_SLUG "\n"
            "table inet " MW_PRODUCT_SLUG " {\n"
            "    chain output {\n"
            "        type filter hook output priority 0; policy drop;\n"
            "        oifname \"lo\" accept\n"
            "        ip daddr 127.0.0.0/8 accept\n"
            "        ip6 daddr ::1 accept\n");
    {
        char line[64];

        snprintf(line, sizeof line, "        meta mark 0x%08x accept\n",
                 MW_FW_MARK);
        put(&o, line);
    }

    /* Link bootstrap must survive the kill switch or a fresh boot cannot
     * renew a lease or bring up IPv6; all three rules are link-scoped. */
    put(&o, "        meta nfproto ipv4 udp sport 68 udp dport 67 accept\n"
            "        ip6 daddr { fe80::/10, ff02::/16 } udp sport 546 udp dport 547 accept\n"
            "        ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type {"
            " nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }"
            " accept\n");

    if (cfg->exempt_count > 0) {
        put(&o, "        oifname { ");
        for (i = 0; i < cfg->exempt_count; i++) {
            if (!mw_nft_ifname_valid(cfg->exempt[i]))
                return MW_ERR_INVALID;
            if (i > 0)
                put(&o, ", ");
            put(&o, "\"");
            put(&o, cfg->exempt[i]);
            put(&o, "\"");
        }
        put(&o, " } accept\n");
    }

    /* First-match chain: explicit accepts (pins and LAN) must precede the
     * blanket IPv6 drop; pins must precede the DNS-takeover drops so a
     * pinned endpoint on 53/853 stays reachable. DNS drops stay before
     * allow-LAN so direct DNS to a LAN resolver remains blocked. */
    for (i = 0; i < cfg->pin_count; i++) {
        mw_err rc = put_pin(&o, &cfg->pins[i]);

        if (rc != MW_OK)
            return rc;
    }

    if (cfg->dns_takeover) {
        put(&o, "        udp dport 53 drop\n");
        put(&o, "        tcp dport 53 drop\n");
        put(&o, "        udp dport 853 drop\n");
        put(&o, "        tcp dport 853 drop\n");
    }

    if (put_local_dns(&o, cfg->local_dns4) != MW_OK)
        return MW_ERR_INVALID;

    if (cfg->ipv6_allow_tunnel) {
        put(&o, "        meta nfproto ipv6 meta oifkind { ");
        put(&o, mw_nft_tunnel_oifkinds);
        put(&o, " } accept\n");
        put(&o, "        meta nfproto ipv6 oifname { ");
        put(&o, mw_nft_tunnel_oifnames);
        put(&o, " } accept\n");
    }

    if (cfg->allow_lan)
        put(&o, "        ip daddr { 10.0.0.0/8, 172.16.0.0/12,"
                " 192.168.0.0/16 } accept\n"
                "        ip6 daddr { fc00::/7, fe80::/10 } accept\n");

    put(&o, "        meta nfproto ipv6 drop\n");

    put(&o, "    }\n}\n");

    return o.full ? MW_ERR_RANGE : MW_OK;
}

/* D5d-1 pure parser helpers (no I/O): see mw_nft_parse_live below. */

static const char *const nft_tunnel_kind_names[] = {
    "tun", "wireguard", "vti", "gre", "sit", "ip6tnl", "ipip"
};

static const char *const nft_tunnel_iface_names[] = {
    "tun*", "wg*", "ppp*", "tap*", "ipsec*", "vti*", "gre*", "sit*",
    "nordlynx*", "tailscale*", "utun*", "zt*"
};

/* Matches one generated `{ "a", "b", ... } accept` line against the expected
 * unordered quoted-name set, rejecting missing/extra/duplicate members. */
static int nft_quoted_set_matches(const char *s, size_t len,
                                  const char *prefix, const char *suffix,
                                  const char *const *names, size_t count)
{
    size_t plen = strlen(prefix);
    size_t slen = strlen(suffix);
    const char *cur;
    const char *end;
    unsigned seen = 0;

    if (!s || !prefix || !suffix || !names || count == 0 || count >= 31 ||
        len < plen + slen || memcmp(s, prefix, plen) != 0 ||
        memcmp(s + len - slen, suffix, slen) != 0)
        return 0;
    cur = s + plen;
    end = s + len - slen;
    while (cur < end) {
        const char *q;
        size_t tlen;
        size_t i;

        if (*cur != '"')
            return 0;
        cur++;
        q = memchr(cur, '"', (size_t)(end - cur));
        if (!q)
            return 0;
        tlen = (size_t)(q - cur);
        for (i = 0; i < count; i++) {
            if (strlen(names[i]) == tlen &&
                memcmp(names[i], cur, tlen) == 0)
                break;
        }
        if (i == count || (seen & (1u << i)) != 0)
            return 0;
        seen |= 1u << i;
        cur = q + 1;
        if (cur == end)
            break;
        if ((size_t)(end - cur) < 2 || cur[0] != ',' || cur[1] != ' ')
            return 0;
        cur += 2;
    }
    return seen == ((1u << count) - 1u);
}

static void nft_line_trim(const char *s, size_t len, const char **out_s,
                          size_t *out_len)
{
    const char *e = s + len;

    while (s < e && (*s == ' ' || *s == '\t' || *s == '\r'))
        s++;
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r'))
        e--;
    *out_s = s;
    *out_len = (size_t)(e - s);
}

static int nft_line_is(const char *s, size_t len, const char *lit)
{
    size_t n = strlen(lit);

    return len == n && memcmp(s, lit, n) == 0;
}

static int nft_line_starts(const char *s, size_t len, const char *lit)
{
    size_t n = strlen(lit);

    return len >= n && memcmp(s, lit, n) == 0;
}

/* D5e-1: like nft_line_starts, but anchored at the end of the line. */
static int nft_line_ends(const char *s, size_t len, const char *lit)
{
    size_t n = strlen(lit);

    return len >= n && memcmp(s + len - n, lit, n) == 0;
}

/* D5e-1: parses one recognized embedded user-cgroup-rule line (the caller
 * has already matched the direct or block line shape) into the neutral live
 * user-rules list. The cgroup level must match the path and the path must be
 * canonical, otherwise the line is treated as malformed. */
static int nft_live_add_app_rule(mw_fw_live *out, const char *body,
                                 size_t body_len, int direct)
{
    char num[16], path[MW_FW_CGROUP_MAX];
    size_t i = 0, n = body_len;
    unsigned long level;
    char *end;
    mw_fw_user_rule *r;

    while (i < n && body[i] >= '0' && body[i] <= '9') {
        if (i >= sizeof num - 1)
            return -1;
        num[i] = body[i];
        i++;
    }
    if (i == 0 || i >= n || body[i] != ' ')
        return -1;
    num[i] = '\0';
    i++;
    if (n - i < 3 || body[i] != '"' || body[n - 1] != '"')
        return -1;
    i++;
    if (n - i - 1 == 0 || n - i - 1 >= sizeof path)
        return -1;
    memcpy(path, body + i, n - i - 1);
    path[n - i - 1] = '\0';
#ifdef _WIN32
    /* The Windows test/mock backend reuses the nft text fixture; neutral
     * Windows app-path rules use forward-slash executable paths. */
    if (!mw_fw_win_exec_path_valid(path))
        return -1;
#else
    if (!mw_fw_cgroup_path_valid(path))
        return -1;
#endif
    errno = 0;
    level = strtoul(num, &end, 10);
    if (errno != 0 || *end != '\0' || level != mw_fw_cgroup_level(path))
        return -1;
    if (out->user_rules.count >= MW_FW_MAX_USER_RULES)
        return -1;
    r = &out->user_rules.items[out->user_rules.count++];
    r->direct = direct;
    memcpy(r->cgroup, path, strlen(path) + 1);
    return 1;
}

static int nft_live_add_exempt(mw_nft_live *out, const char *name, size_t n)
{
    char tmp[MW_NFT_IFNAME_MAX];
    size_t i;

    if (n == 0 || n >= MW_NFT_IFNAME_MAX)
        return -1;
    memcpy(tmp, name, n);
    tmp[n] = '\0';
    if (!mw_nft_ifname_valid(tmp))
        return -1;
    for (i = 0; i < out->exempt_count; i++) {
        if (strcmp(out->exempt[i], tmp) == 0)
            return 1; /* same interface listed twice: one set member */
    }
    if (out->exempt_count >= MW_NFT_MAX_EXEMPT)
        return -1;
    memcpy(out->exempt[out->exempt_count], tmp, n + 1);
    out->exempt_count++;
    return 1;
}

/* "oifname { \"a\", \"b\" } accept" -> exempt set. Returns 1 on success, -1
 * on a recognized-prefix line that fails to parse cleanly. Caller only
 * invokes this once the "oifname { " prefix already matched. */
static int nft_parse_exempt(const char *s, size_t len, mw_nft_live *out)
{
    static const char pre[] = "oifname { ";
    static const char suf[] = " } accept";
    size_t prelen = sizeof pre - 1, suflen = sizeof suf - 1;
    const char *p, *end;
    size_t added = 0;

    if (len < prelen + suflen || memcmp(s + len - suflen, suf, suflen) != 0)
        return -1;
    p = s + prelen;
    end = s + len - suflen;
    while (p < end) {
        const char *q;
        size_t n;

        if (*p != '"')
            return -1;
        p++;
        q = memchr(p, '"', (size_t)(end - p));
        if (!q)
            return -1;
        n = (size_t)(q - p);
        if (nft_live_add_exempt(out, p, n) < 0)
            return -1;
        added++;
        p = q + 1;
        if (p == end)
            break;
        if ((size_t)(end - p) < 2 || p[0] != ',' || p[1] != ' ')
            return -1;
        p += 2;
    }
    return added > 0 ? 1 : -1;
}

/* Canonical nft output may serialize a one-member interface set as
 * `oifname "eth0" accept` instead of braces. "lo" is the renderer's own
 * loopback boilerplate; any other single-name accept is an allowed interface
 * and must be recorded so an extra allow cannot hide behind a zero-exempt
 * config. */
static int nft_parse_exempt_single(const char *s, size_t len,
                                   mw_nft_live *out)
{
    static const char pre[] = "oifname \"";
    static const char suf[] = "\" accept";
    size_t prelen = sizeof pre - 1, suflen = sizeof suf - 1;
    const char *name;
    size_t n;

    if (len < prelen + suflen || memcmp(s, pre, prelen) != 0 ||
        memcmp(s + len - suflen, suf, suflen) != 0)
        return -1;
    name = s + prelen;
    n = len - prelen - suflen;
    if (n == 2 && memcmp(name, "lo", 2) == 0)
        return 1;
    return nft_live_add_exempt(out, name, n);
}

/* "<kw> daddr <addr> tcp|udp dport <port> accept" -> one pin. kw is "ip" or
 * "ip6"; the address family must match. Returns 1 on success, -1 on a
 * recognized-prefix line that fails to parse cleanly. */
static int nft_parse_pin(const char *s, size_t len, const char *kw,
                         mw_nft_pin *pin_out)
{
    static const char daddr[] = "daddr ";
    static const char dport[] = "dport ";
    static const char tail[] = " accept";
    size_t kwlen = strlen(kw);
    const char *p = s, *end = s + len;
    const char *addr_start, *addr_end;
    char addrbuf[MW_NFT_ADDR_MAX];
    char numbuf[8];
    char *numend;
    unsigned long port;
    struct in_addr a4;
    struct in6_addr a6;

    if (len < kwlen + 1 || p[kwlen] != ' ')
        return -1;
    p += kwlen + 1;
    if ((size_t)(end - p) < sizeof daddr - 1 ||
        memcmp(p, daddr, sizeof daddr - 1) != 0)
        return -1;
    p += sizeof daddr - 1;
    addr_start = p;
    addr_end = memchr(p, ' ', (size_t)(end - p));
    if (!addr_end || (size_t)(addr_end - addr_start) == 0 ||
        (size_t)(addr_end - addr_start) >= sizeof addrbuf)
        return -1;
    memcpy(addrbuf, addr_start, (size_t)(addr_end - addr_start));
    addrbuf[addr_end - addr_start] = '\0';
    p = addr_end + 1;
    if ((size_t)(end - p) > 4 && memcmp(p, "tcp ", 4) == 0)
        p += 4;
    else if ((size_t)(end - p) > 4 && memcmp(p, "udp ", 4) == 0)
        p += 4;
    else
        return -1;
    if ((size_t)(end - p) < sizeof dport - 1 ||
        memcmp(p, dport, sizeof dport - 1) != 0)
        return -1;
    p += sizeof dport - 1;
    {
        const char *num_end = p;

        while (num_end < end && *num_end >= '0' && *num_end <= '9')
            num_end++;
        if (num_end == p || (size_t)(num_end - p) >= sizeof numbuf)
            return -1;
        memcpy(numbuf, p, (size_t)(num_end - p));
        numbuf[num_end - p] = '\0';
        p = num_end;
    }
    if ((size_t)(end - p) != sizeof tail - 1 ||
        memcmp(p, tail, sizeof tail - 1) != 0)
        return -1;
    errno = 0;
    port = strtoul(numbuf, &numend, 10);
    if (errno != 0 || *numend != '\0' || port < 1 || port > 65535)
        return -1;
    if (strcmp(kw, "ip") == 0) {
        if (inet_pton(AF_INET, addrbuf, &a4) != 1)
            return -1;
    } else {
        if (inet_pton(AF_INET6, addrbuf, &a6) != 1)
            return -1;
    }
    memcpy(pin_out->addr, addrbuf, strlen(addrbuf) + 1);
    pin_out->port = (unsigned)port;
    return 1;
}

/* Real nft canonical output prints the filter priority symbolically
 * (`priority filter`), while our renderer writes `priority 0`; both mean the
 * same output chain with default drop. Any other priority/policy line is a
 * recognized mismatch and must fail closed. */
static int nft_line_policy(const char *s, size_t len)
{
    static const char pre[] = "type filter hook output priority ";
    static const char suf[] = "; policy drop;";
    size_t prelen = sizeof pre - 1, suflen = sizeof suf - 1;
    size_t midlen;
    const char *mid;

    if (len < prelen + suflen || memcmp(s, pre, prelen) != 0 ||
        memcmp(s + len - suflen, suf, suflen) != 0)
        return 0;
    mid = s + prelen;
    midlen = len - prelen - suflen;
    if ((midlen == 1 && mid[0] == '0') ||
        (midlen == 6 && memcmp(mid, "filter", 6) == 0))
        return 1;
    return 0;
}

static int nft_live_add_pin(mw_nft_live *out, const mw_nft_pin *pin)
{
    size_t i;

    for (i = 0; i < out->pin_count; i++) {
        if (strcmp(out->pins[i].addr, pin->addr) == 0 &&
            out->pins[i].port == pin->port)
            return 1; /* tcp+udp pair for the same pin: already counted */
    }
    if (out->pin_count >= MW_NFT_MAX_PINS)
        return -1;
    out->pins[out->pin_count] = *pin;
    out->pin_count++;
    return 1;
}

static int nft_take_rank(int *last, int rank)
{
    if (rank < *last)
        return 0;
    *last = rank;
    return 1;
}

mw_err mw_nft_parse_live(const char *text, mw_nft_live *out)
{
    static const char hdr[] = "table inet " MW_PRODUCT_SLUG " {";
    static const char chain_hdr[] = "chain output {";
    static const char lan4[] =
        "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept";
    static const char lan6[] = "ip6 daddr { fc00::/7, fe80::/10 } accept";
    const char *p;
    int found_header = 0, found_chain = 0, found_policy = 0, malformed = 0;
    int lan_v4 = 0, lan_v6 = 0;
    int boot_udp = 0, boot_tcp = 0;
    char boot_addr[MW_FW_ADDR_MAX] = "";
    int v4_tunnel_kind = 0, v4_tunnel_name = 0;
    int v6_tunnel_kind = 0, v6_tunnel_name = 0;
    int ipv6_drop = 0;
    unsigned dns_drops = 0;
    int last_rank = 0;
    char mark_line[64], empty_table[64], delete_table[64];
    static const char v4kind_pre[] = "meta nfproto ipv4 meta oifkind { ";
    static const char v4name_pre[] = "meta nfproto ipv4 oifname { ";
    static const char v6kind_pre[] = "meta nfproto ipv6 meta oifkind { ";
    static const char v6name_pre[] = "meta nfproto ipv6 oifname { ";
    static const char set_suf[] = " } accept";

    if (!text || !out)
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);
    (void)snprintf(mark_line, sizeof mark_line, "meta mark 0x%08x accept",
                   MW_FW_MARK);
    (void)snprintf(empty_table, sizeof empty_table,
                   "table inet " MW_PRODUCT_SLUG " { }");
    (void)snprintf(delete_table, sizeof delete_table,
                   "delete table inet " MW_PRODUCT_SLUG);

    p = text;
    while (*p != '\0') {
        const char *raw = p;
        const char *nl = strchr(p, '\n');
        size_t rawlen = nl ? (size_t)(nl - raw) : strlen(raw);
        const char *s;
        size_t len;

        p = nl ? nl + 1 : raw + rawlen;
        nft_line_trim(raw, rawlen, &s, &len);
        if (len == 0 || s[0] == '#')
            continue;
        if (nft_line_is(s, len, "}"))
            continue;

        if (nft_line_is(s, len, hdr)) {
            found_header = 1;
            if (!nft_take_rank(&last_rank, 0))
                malformed = 1;
            continue;
        }
        if (nft_line_is(s, len, empty_table) ||
            nft_line_is(s, len, delete_table)) {
            if (!nft_take_rank(&last_rank, 0))
                malformed = 1;
            continue;
        }
        if (nft_line_is(s, len, chain_hdr)) {
            found_chain = 1;
            if (!nft_take_rank(&last_rank, 0))
                malformed = 1;
            continue;
        }
        if (nft_line_starts(s, len, "type filter hook output")) {
            if (nft_line_policy(s, len)) {
                found_policy = 1;
                if (!nft_take_rank(&last_rank, 0))
                    malformed = 1;
            } else {
                malformed = 1;
            }
            continue;
        }
        if (nft_line_is(s, len, "oifname \"lo\" accept") ||
            nft_line_is(s, len, "ip daddr 127.0.0.0/8 accept") ||
            nft_line_is(s, len, "ip6 daddr ::1 accept")) {
            if (!nft_take_rank(&last_rank, 1))
                malformed = 1;
            continue;
        }
        if (nft_line_is(s, len, mark_line)) {
            if (!nft_take_rank(&last_rank, 2))
                malformed = 1;
            continue;
        }
        if (nft_line_is(s, len, "meta nfproto ipv4 udp sport 68 udp dport 67 accept") ||
            nft_line_is(s, len, "ip6 daddr { fe80::/10, ff02::/16 } udp sport 546 udp dport 547 accept") ||
            nft_line_is(s, len, "ip6 daddr { fe80::/10, ff02::/16 }"
                              " icmpv6 type { nd-router-solicit,"
                              " nd-neighbor-solicit, nd-neighbor-advert }"
                              " accept")) {
            if (!nft_take_rank(&last_rank, 2))
                malformed = 1;
            continue;
        }
        if (nft_line_starts(s, len, "oifname { ")) {
            if (!nft_take_rank(&last_rank, 3))
                malformed = 1;
            if (nft_parse_exempt(s, len, out) < 0)
                malformed = 1;
            continue;
        }
        if (nft_line_starts(s, len, "oifname \"")) {
            if (!nft_take_rank(&last_rank, 3))
                malformed = 1;
            if (nft_parse_exempt_single(s, len, out) < 0)
                malformed = 1;
            continue;
        }
        if (nft_line_is(s, len, lan4)) {
            if (!nft_take_rank(&last_rank, 8))
                malformed = 1;
            lan_v4 = 1;
            continue;
        }
        if (nft_line_is(s, len, lan6)) {
            if (!nft_take_rank(&last_rank, 8))
                malformed = 1;
            lan_v6 = 1;
            continue;
        }
        if (nft_line_starts(s, len, "ip daddr ") &&
            (nft_line_ends(s, len,
                           " udp dport 53 accept"
                           " comment \"steadipie-dns-bootstrap\"") ||
             nft_line_ends(s, len,
                           " tcp dport 53 accept"
                           " comment \"steadipie-dns-bootstrap\""))) {
            static const char bpre[] = "ip daddr ";
            static const char bsuf_u[] =
                " udp dport 53 accept comment \"steadipie-dns-bootstrap\"";
            static const char bsuf_t[] =
                " tcp dport 53 accept comment \"steadipie-dns-bootstrap\"";
            const char *suf = NULL;
            int *flag = NULL;
            size_t slen = 0, alen;
            char addrbuf[MW_FW_ADDR_MAX];
            struct in_addr a4;
            char canon[INET_ADDRSTRLEN];

            if (nft_line_ends(s, len, bsuf_u)) {
                suf = bsuf_u;
                flag = &boot_udp;
            } else if (nft_line_ends(s, len, bsuf_t)) {
                suf = bsuf_t;
                flag = &boot_tcp;
            }
            if (!suf) {
                malformed = 1;
                continue;
            }
            slen = strlen(suf);
            alen = len - (sizeof bpre - 1) - slen;
            if (len <= (sizeof bpre - 1) + slen || alen == 0 ||
                alen >= sizeof addrbuf) {
                malformed = 1;
                continue;
            }
            memcpy(addrbuf, s + (sizeof bpre - 1), alen);
            addrbuf[alen] = '\0';
            if (inet_pton(AF_INET, addrbuf, &a4) != 1 ||
                !inet_ntop(AF_INET, &a4, canon, sizeof canon)) {
                malformed = 1;
                continue;
            }
            if (boot_addr[0] == '\0')
                (void)snprintf(boot_addr, sizeof boot_addr, "%s", canon);
            else if (strcmp(boot_addr, canon) != 0)
                malformed = 1;
            *flag = 1;
            if (!nft_take_rank(&last_rank, 5))
                malformed = 1;
            continue;
        }
        if (nft_line_starts(s, len, "ip daddr { ")) {
            malformed = 1;
            continue;
        }
        if (nft_line_starts(s, len, "ip6 daddr ")) {
            mw_nft_pin pin;

            if (!nft_take_rank(&last_rank, 4))
                malformed = 1;
            if (nft_parse_pin(s, len, "ip6", &pin) < 0 ||
                nft_live_add_pin(out, &pin) < 0)
                malformed = 1;
            continue;
        }
        if (nft_line_starts(s, len, "ip daddr ")) {
            mw_nft_pin pin;

            if (!nft_take_rank(&last_rank, 4))
                malformed = 1;
            if (nft_parse_pin(s, len, "ip", &pin) < 0 ||
                nft_live_add_pin(out, &pin) < 0)
                malformed = 1;
            continue;
        }
        if (nft_line_is(s, len, "udp dport 53 drop") ||
            nft_line_is(s, len, "tcp dport 53 drop") ||
            nft_line_is(s, len, "udp dport 853 drop") ||
            nft_line_is(s, len, "tcp dport 853 drop")) {
            if (!nft_take_rank(&last_rank, 5))
                malformed = 1;
            if (nft_line_is(s, len, "udp dport 53 drop"))
                dns_drops |= 1u;
            else if (nft_line_is(s, len, "tcp dport 53 drop"))
                dns_drops |= 2u;
            else if (nft_line_is(s, len, "udp dport 853 drop"))
                dns_drops |= 4u;
            else
                dns_drops |= 8u;
            continue;
        }
        /* D5e-1: the embedded user cgroup block/direct statements
         * (mw_nft_compile_policy's own fixed output shapes). The direct
         * ("meta nfproto ipv4 socket cgroupv2 ...") shape is checked first
         * since it is the longer, more specific prefix. */
        {
            static const char direct_pre[] =
                "meta nfproto ipv4 socket cgroupv2 level ";
            static const char block_pre[] = "socket cgroupv2 level ";

            if (nft_line_starts(s, len, direct_pre) &&
                nft_line_ends(s, len, " accept")) {
                size_t pre = sizeof direct_pre - 1;
                size_t suf = sizeof " accept" - 1;

                if (!nft_take_rank(&last_rank, 6))
                    malformed = 1;
                if (len < pre + suf ||
                    nft_live_add_app_rule(out, s + pre, len - pre - suf,
                                          1) < 0)
                    malformed = 1;
                continue;
            }
            if (nft_line_starts(s, len, block_pre) &&
                nft_line_ends(s, len, " drop")) {
                size_t pre = sizeof block_pre - 1;
                size_t suf = sizeof " drop" - 1;

                if (!nft_take_rank(&last_rank, 6))
                    malformed = 1;
                if (len < pre + suf ||
                    nft_live_add_app_rule(out, s + pre, len - pre - suf,
                                          0) < 0)
                    malformed = 1;
                continue;
            }
        }
        if (nft_line_starts(s, len, v4kind_pre)) {
            if (!nft_take_rank(&last_rank, 7))
                malformed = 1;
            if (nft_quoted_set_matches(s, len, v4kind_pre, set_suf,
                                       nft_tunnel_kind_names,
                                       sizeof nft_tunnel_kind_names /
                                           sizeof nft_tunnel_kind_names[0]))
                v4_tunnel_kind = 1;
            else
                malformed = 1;
            continue;
        }
        if (nft_line_starts(s, len, v4name_pre)) {
            if (!nft_take_rank(&last_rank, 7))
                malformed = 1;
            if (nft_quoted_set_matches(s, len, v4name_pre, set_suf,
                                       nft_tunnel_iface_names,
                                       sizeof nft_tunnel_iface_names /
                                           sizeof nft_tunnel_iface_names[0]))
                v4_tunnel_name = 1;
            else
                malformed = 1;
            continue;
        }
        if (nft_line_starts(s, len, v6kind_pre)) {
            if (!nft_take_rank(&last_rank, 7))
                malformed = 1;
            if (nft_quoted_set_matches(s, len, v6kind_pre, set_suf,
                                       nft_tunnel_kind_names,
                                       sizeof nft_tunnel_kind_names /
                                           sizeof nft_tunnel_kind_names[0]))
                v6_tunnel_kind = 1;
            else
                malformed = 1;
            continue;
        }
        if (nft_line_starts(s, len, v6name_pre)) {
            if (!nft_take_rank(&last_rank, 7))
                malformed = 1;
            if (nft_quoted_set_matches(s, len, v6name_pre, set_suf,
                                       nft_tunnel_iface_names,
                                       sizeof nft_tunnel_iface_names /
                                           sizeof nft_tunnel_iface_names[0]))
                v6_tunnel_name = 1;
            else
                malformed = 1;
            continue;
        }
        if (nft_line_is(s, len, "meta nfproto ipv6 drop")) {
            if (!nft_take_rank(&last_rank, 9))
                malformed = 1;
            ipv6_drop = 1;
            continue;
        }
        /* Unknown lines are not boilerplate: fail closed rather than claim
         * the live ruleset matches the expected policy. */
        malformed = 1;
    }

    if (dns_drops != 0 && dns_drops != 15u)
        malformed = 1;
    if (v4_tunnel_kind != v4_tunnel_name || v6_tunnel_kind != v6_tunnel_name)
        malformed = 1;
    if (malformed || !found_header || !found_chain || !found_policy ||
        lan_v4 != lan_v6 || (boot_udp != boot_tcp)) {
        memset(out, 0, sizeof *out);
        out->parsed = 0;
        return MW_OK;
    }
    out->parsed = 1;
    out->allow_lan = lan_v4 && lan_v6;
    if (boot_udp && boot_tcp)
        (void)snprintf(out->local_dns4, sizeof out->local_dns4, "%s",
                       boot_addr);
    out->dns_takeover = dns_drops == 15u;
    out->ipv4_tunnel = v4_tunnel_kind && v4_tunnel_name;
    out->ipv6_allow_tunnel = v6_tunnel_kind && v6_tunnel_name;
    out->ipv6_drop = ipv6_drop;
    return MW_OK;
}

mw_err mw_nft_ruleset_armed(const mw_nft_config *cfg, const char *lines,
                            char *out, size_t cap)
{
    struct out o;
    size_t i;

    if (!cfg || !lines || !out || cap == 0)
        return MW_ERR_INVALID;
    if (cfg->pin_count > MW_NFT_MAX_PINS)
        return MW_ERR_RANGE;
    if (cfg->exempt_count > MW_NFT_MAX_EXEMPT)
        return MW_ERR_RANGE;

    out[0] = '\0';
    o.p = out;
    o.left = cap;
    o.full = 0;

    put(&o, "# " MW_PRODUCT_SLUG
            ": generated armed-baseline ruleset; replaced as a whole, do"
            " not edit\n"
            "table inet " MW_PRODUCT_SLUG " { }\n"
            "delete table inet " MW_PRODUCT_SLUG "\n"
            "table inet " MW_PRODUCT_SLUG " {\n"
            "    chain output {\n"
            "        type filter hook output priority 0; policy drop;\n"
            "        oifname \"lo\" accept\n"
            "        ip daddr 127.0.0.0/8 accept\n"
            "        ip6 daddr ::1 accept\n");
    {
        char line[64];

        snprintf(line, sizeof line, "        meta mark 0x%08x accept\n",
                 MW_FW_MARK);
        put(&o, line);
    }

    /* Same link bootstrap as the blocked ruleset: DHCP renewals and NDP
     * must keep working while protection is armed. */
    put(&o, "        meta nfproto ipv4 udp sport 68 udp dport 67 accept\n"
            "        ip6 daddr { fe80::/10, ff02::/16 } udp sport 546 udp dport 547 accept\n"
            "        ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type {"
            " nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }"
            " accept\n");

    if (cfg->exempt_count > 0) {
        put(&o, "        oifname { ");
        for (i = 0; i < cfg->exempt_count; i++) {
            if (!mw_nft_ifname_valid(cfg->exempt[i]))
                return MW_ERR_INVALID;
            if (i > 0)
                put(&o, ", ");
            put(&o, "\"");
            put(&o, cfg->exempt[i]);
            put(&o, "\"");
        }
        put(&o, " } accept\n");
    }

    /* Pins keep the tunnel's own underlying handshake/data reachable: that
     * traffic leaves on the physical interface, not the tunnel interface
     * matched below, so without this the tunnel itself could never carry
     * anything once this baseline is in place. Pins stay before DNS drops
     * so a pinned endpoint on 53/853 remains reachable. */
    for (i = 0; i < cfg->pin_count; i++) {
        mw_err rc = put_pin(&o, &cfg->pins[i]);

        if (rc != MW_OK)
            return rc;
    }

    /* DNS-takeover drops are kill-switch invariants, so they come before
     * user cgroup rules: a "direct" cgroup accept must not bypass them. */
    if (cfg->dns_takeover) {
        put(&o, "        udp dport 53 drop\n");
        put(&o, "        tcp dport 53 drop\n");
        put(&o, "        udp dport 853 drop\n");
        put(&o, "        tcp dport 853 drop\n");
    }

    /* Caller text from mw_nft_compile_policy()/mw_rules_compile_nft()
     * (validated): ordered cgroup block/direct verdicts. Keep them before
     * the tunnel accepts so a user block can still drop cgroup traffic before
     * the baseline admits it. */
    put(&o, lines);

    /* Unlike the blocked ruleset, ARMED_OK generally trusts the recognized
     * tunnel interface: this is what keeps ordinary use working while
     * armed. IPv6 over the tunnel stays gated by ipv6_allow_tunnel. */
    put(&o, "        meta nfproto ipv4 meta oifkind { ");
    put(&o, mw_nft_tunnel_oifkinds);
    put(&o, " } accept\n");
    put(&o, "        meta nfproto ipv4 oifname { ");
    put(&o, mw_nft_tunnel_oifnames);
    put(&o, " } accept\n");
    if (cfg->ipv6_allow_tunnel) {
        put(&o, "        meta nfproto ipv6 meta oifkind { ");
        put(&o, mw_nft_tunnel_oifkinds);
        put(&o, " } accept\n");
        put(&o, "        meta nfproto ipv6 oifname { ");
        put(&o, mw_nft_tunnel_oifnames);
        put(&o, " } accept\n");
    }

    if (cfg->allow_lan)
        put(&o, "        ip daddr { 10.0.0.0/8, 172.16.0.0/12,"
                " 192.168.0.0/16 } accept\n"
                "        ip6 daddr { fc00::/7, fe80::/10 } accept\n");

    put(&o, "        meta nfproto ipv6 drop\n");

    put(&o, "    }\n}\n");

    return o.full ? MW_ERR_RANGE : MW_OK;
}

static mw_err nft_render_user_rules(const mw_fw_user_rules *rules, char *out,
                                    size_t cap)
{
    size_t i, off = 0;

    out[0] = '\0';
    if (!rules)
        return MW_OK;
    if (!mw_fw_user_rules_valid(rules))
        return MW_ERR_INVALID;
    for (i = 0; i < rules->count; i++) {
        const mw_fw_user_rule *r = &rules->items[i];
        int n;

        if (r->direct) {
            n = snprintf(out + off, cap - off,
                         "        meta nfproto ipv4 socket cgroupv2 level %llu"
                         " \"%s\" accept\n",
                         (unsigned long long)mw_fw_cgroup_level(r->cgroup),
                         r->cgroup);
        } else {
            n = snprintf(out + off, cap - off,
                         "        socket cgroupv2 level %llu \"%s\" drop\n",
                         (unsigned long long)mw_fw_cgroup_level(r->cgroup),
                         r->cgroup);
        }
        if (n < 0 || (size_t)n >= cap - off)
            return MW_ERR_RANGE;
        off += (size_t)n;
    }
    return MW_OK;
}

mw_err mw_nft_compile_policy(const mw_fw_policy *cfg, int armed,
                             const mw_fw_user_rules *user_rules,
                             char *out, size_t cap)
{
    char lines[MW_RULE_TEXT_MAX];
    mw_err rc;

    if (!cfg || !out || cap == 0 || (armed != 0 && armed != 1))
        return MW_ERR_INVALID;
    if (user_rules && !mw_fw_user_rules_valid(user_rules))
        return MW_ERR_INVALID;
    if (!armed)
        return mw_nft_ruleset(cfg, out, cap);
    rc = nft_render_user_rules(user_rules, lines, sizeof lines);
    if (rc != MW_OK)
        return rc;
    return mw_nft_ruleset_armed(cfg, lines, out, cap);
}
