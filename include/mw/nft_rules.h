#ifndef MW_NFT_RULES_H
#define MW_NFT_RULES_H

#include <mw/err.h>
#include <mw/fw_policy.h>
#include <mw/ipc_proto.h>
#include <mw/rules.h>
#include <stddef.h>

/* Linux nftables compiler and live parser for the backend-neutral policy in
 * fw_policy.h. Rendering and parsing are pure text; nothing here touches the
 * system. The old mw_nft_* names are compatibility aliases for the shared
 * policy types. */

#define MW_NFT_MAX_PINS MW_FW_MAX_PINS
#define MW_NFT_MAX_EXEMPT MW_FW_MAX_EXEMPT
#define MW_NFT_IFNAME_MAX MW_FW_IFNAME_MAX
#define MW_NFT_ADDR_MAX MW_FW_ADDR_MAX

typedef mw_fw_pin mw_nft_pin;
typedef mw_fw_policy mw_nft_config;
typedef mw_fw_live mw_nft_live;

/* Firewall mark on the daemon's own resolver/check sockets (SO_MARK). The
 * blocked and ARMED_OK baseline rulesets allow exactly this mark, so protected
 * requests can proceed. */
#define MW_FW_MARK 0x4d570001u

/* Best-effort SO_MARK on one daemon socket; errors are ignored (without
 * CAP_NET_ADMIN the mark is not set, which only matters while our ruleset
 * is applied). */
void mw_nft_mark_socket(int fd);

/* Linux interface name that is safe to embed in nft text: non-empty, shorter
 * than MW_NFT_IFNAME_MAX, and only [A-Za-z0-9_.:-]. */
int mw_nft_ifname_valid(const char *name);

/* Compatibility wrappers around mw_fw_pin_parse()/mw_fw_pin_format(). */
mw_err mw_nft_pin_parse(const char *text, mw_nft_pin *out);
mw_err mw_nft_pin_format(const mw_nft_pin *pin, char *out, size_t cap);

/* Renders the "blocked" ruleset: drop all output except loopback, DHCP and
 * link-local neighbor discovery bootstrap, the pinned endpoints, local DNS
 * to the current IPv4 gateway when set (for VPN reconnect bootstrap), exempt
 * interfaces, and (optionally) LAN ranges. The text replaces the product's
 * table as a whole. MW_ERR_INVALID for bad arguments/pins/names, MW_ERR_RANGE
 * when out is too small. */
mw_err mw_nft_ruleset(const mw_nft_config *cfg, char *out, size_t cap);

/* Renders the persistent ARMED_OK baseline (BUG-140/141 fix): a default-deny
 * table like the blocked ruleset (loopback, the daemon's marked sockets,
 * DHCP/NDP bootstrap, exempt interfaces, and the pinned tunnel endpoints), the
 * DNS-takeover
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

/* Compiles the backend-neutral policy into nft text. armed == 0 renders the
 * blocked ruleset (user_rules ignored); armed == 1 renders the armed baseline
 * with user_rules embedded in order. MW_ERR_INVALID for an invalid policy or
 * rule list, MW_ERR_RANGE when out is too small. */
mw_err mw_nft_compile_policy(const mw_fw_policy *cfg, int armed,
                             const mw_fw_user_rules *user_rules,
                             char *out, size_t cap);

/* D5d-1: live-ruleset facts extracted by mw_nft_parse_live(), only what the
 * ruleset-truth check needs. parsed == 0 means the text was not confidently
 * recognized as this product's table (absent, malformed, or a
 * recognized-prefix line that failed to parse cleanly) -- callers must
 * treat that as "unknown", never as "no exempt/pins/lan". */
/* (mw_nft_live is an alias of mw_fw_live from fw_policy.h.) */

/* Parses canonical `nft list table inet <slug>` output (or an equivalent
 * live-read backend's text) extracting only the exempt-interface set, pin
 * endpoints, LAN-accept presence, DNS-takeover drop presence, IPv4/IPv6
 * tunnel pass-through presence, the final IPv6 drop -- the facts the D5d
 * ruleset-truth check compares against mw_fw_policy/armed state -- and
 * (D5e-1) the embedded user cgroup block/direct rules in rule order for the
 * app-rules-truth check.
 * Pure function: no I/O, never executes anything. Recognizes exactly the
 * fixed line shapes mw_nft_ruleset()/mw_nft_ruleset_armed()/
 * mw_nft_compile_policy() themselves emit for these facts (an oifname set,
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
