#ifndef MW_NFT_RULES_H
#define MW_NFT_RULES_H

#include <mw/err.h>
#include <mw/ipc_proto.h>
#include <mw/rules.h>
#include <stddef.h>

/* The kill-switch ruleset is generated as text and applied as one nft
 * transaction (M3.2b). This header only renders text; nothing here touches
 * the system. */

#define MW_NFT_MAX_PINS MW_IPC_NFT_MAX_PINS
#define MW_NFT_MAX_EXEMPT MW_IPC_NFT_MAX_EXEMPT
#define MW_NFT_IFNAME_MAX MW_IPC_NFT_IFNAME_MAX
#define MW_NFT_ADDR_MAX MW_IPC_NFT_ADDR_MAX

/* Firewall mark on the daemon's own resolver/check sockets (SO_MARK). The
 * blocked and ARMED_OK baseline rulesets allow exactly this mark, so protected
 * requests can proceed. */
#define MW_FW_MARK 0x4d570001u

/* Best-effort SO_MARK on one daemon socket; errors are ignored (without
 * CAP_NET_ADMIN the mark is not set, which only matters while our ruleset
 * is applied). */
void mw_nft_mark_socket(int fd);

typedef struct mw_nft_pin {
    char addr[MW_NFT_ADDR_MAX]; /* IPv4 or IPv6, validated on generate */
    unsigned port;              /* 1..65535, matched for both tcp and udp */
} mw_nft_pin;

typedef struct mw_nft_config {
    int allow_lan;
    int dns_takeover; /* M4.3: blocked/baseline rulesets drop direct 53/853 */
    int ipv6_allow_tunnel; /* M4.4: allow ip6 only via recognized tunnel names */
    size_t pin_count;
    mw_nft_pin pins[MW_NFT_MAX_PINS];
    /* Interfaces exempted from the kill switch (M5.6). Empty means every
     * interface is protected, which is the fail-closed default: a new
     * adapter is covered until the user explicitly exempts it by name. */
    size_t exempt_count;
    char exempt[MW_NFT_MAX_EXEMPT][MW_NFT_IFNAME_MAX];
} mw_nft_config;

/* Linux interface name that is safe to embed in nft text: non-empty, shorter
 * than MW_NFT_IFNAME_MAX, and only [A-Za-z0-9_.:-]. */
int mw_nft_ifname_valid(const char *name);

/* Parses "1.2.3.4:51820" or "[2001:db8::1]:51820" into a pin. Hostnames and
 * port 0 are rejected: the kill-switch exception must be a literal address,
 * or resolving it would need the network the kill switch is controlling. */
mw_err mw_nft_pin_parse(const char *text, mw_nft_pin *out);

/* Formats a parsed pin back as "1.2.3.4:51820" or "[2001:db8::1]:51820", the
 * text mw_nft_pin_parse() accepts. MW_ERR_RANGE when out is too small. */
mw_err mw_nft_pin_format(const mw_nft_pin *pin, char *out, size_t cap);

/* Renders the "blocked" ruleset: drop all output except loopback, the pinned
 * endpoints, exempt interfaces, and (optionally) LAN ranges. The text replaces
 * the product's table as a whole. MW_ERR_INVALID for bad arguments/pins/names,
 * MW_ERR_RANGE when out is too small. */
mw_err mw_nft_ruleset(const mw_nft_config *cfg, char *out, size_t cap);

/* Renders the persistent ARMED_OK baseline (BUG-140/141 fix): a default-deny
 * table like the blocked ruleset (loopback, the daemon's marked sockets,
 * exempt interfaces, and the pinned tunnel endpoints), the DNS-takeover
 * drops when enabled, any compiled user cgroup block/direct statements
 * (lines, possibly empty), and -- unlike the blocked ruleset -- a general
 * accept for IPv4 traffic over the recognized tunnel interface names (IPv6
 * tunnel traffic only when ipv6_allow_tunnel is set), plus optional LAN, so
 * ordinary use continues while healthy but nothing persists past a crash
 * except what is already confined to the tunnel, loopback, marks,
 * exemptions, and pins. DNS-takeover drops precede user rules so a direct
 * cgroup accept cannot bypass them. MW_ERR_INVALID for bad
 * arguments/pins/names, MW_ERR_RANGE when out is too small. */
mw_err mw_nft_ruleset_armed(const mw_nft_config *cfg, const char *lines,
                            char *out, size_t cap);

/* D5d-1: live-ruleset facts extracted by mw_nft_parse_live(), only what the
 * ruleset-truth check needs. parsed == 0 means the text was not confidently
 * recognized as this product's table (absent, malformed, or a
 * recognized-prefix line that failed to parse cleanly) -- callers must
 * treat that as "unknown", never as "no exempt/pins/lan". */
typedef struct mw_nft_live {
    int parsed;
    int allow_lan;
    int dns_takeover; /* all four DNS-takeover drop lines are present */
    int ipv4_tunnel; /* both IPv4 tunnel pass-through lines are present */
    int ipv6_allow_tunnel; /* both IPv6 tunnel pass-through lines present */
    int ipv6_drop; /* final blanket meta nfproto ipv6 drop is present */
    size_t exempt_count;
    char exempt[MW_NFT_MAX_EXEMPT][MW_NFT_IFNAME_MAX];
    size_t pin_count;
    mw_nft_pin pins[MW_NFT_MAX_PINS];
    /* D5e-1: the embedded user cgroup block/direct statements found in the
     * live ruleset (the region mw_nft_ruleset_armed() embeds from its
     * `lines` parameter), reconstructed verbatim in the same fixed shape
     * and order mw_rules_compile_nft() emits them in, newline-terminated,
     * "" when none. Only meaningful when parsed == 1; compare against the
     * compiled text directly (mw_ksctl_app_rules_truth). */
    char app_rules[MW_RULE_TEXT_MAX];
    size_t app_rules_len;
} mw_nft_live;

/* Parses canonical `nft list table inet <slug>` output (or an equivalent
 * live-read backend's text) extracting only the exempt-interface set, pin
 * endpoints, LAN-accept presence, DNS-takeover drop presence, IPv4/IPv6
 * tunnel pass-through presence and the final IPv6 drop -- the facts the D5d
 * ruleset-truth check compares against mw_nft_config/armed state -- and
 * (D5e-1) the embedded user cgroup block/direct statements, verbatim, for
 * the app-rules-truth check.
 * Pure function: no I/O, never executes anything. Recognizes exactly the
 * fixed line shapes mw_nft_ruleset()/mw_nft_ruleset_armed()/
 * mw_rules_compile_nft() themselves emit for these facts (an oifname set,
 * ip/ip6 daddr+dport pin accepts, the literal LAN CIDR accept pair, the four
 * "udp/tcp dport 53/853 drop" lines, and the "socket cgroupv2 level N
 * \"pattern\" drop"/"meta nfproto ipv4 socket cgroupv2 level N
 * \"pattern\" accept" statement shapes); any other line is skipped as
 * boilerplate it does not need to understand. A recognized-prefix line that
 * fails to parse cleanly, only a subset of the four DNS drop lines, only one
 * of a tunnel oifkind/oifname pair, unrecognized IPv4/IPv6 tunnel lines, an
 * inconsistent single-sided LAN block (only the ipv4 or only the ipv6 LAN
 * line present), or a missing
 * "table inet <slug> {" / "chain output {" header line leaves
 * out->parsed == 0 -- it never guesses. MW_ERR_INVALID only for NULL
 * arguments; a parse failure is reported via out->parsed, not an error
 * return. */
mw_err mw_nft_parse_live(const char *text, mw_nft_live *out);

#endif /* MW_NFT_RULES_H */
