#ifndef MW_RULES_H
#define MW_RULES_H

#include <mw/err.h>
#include <mw/fw_policy.h>
#include <mw/ipc_proto.h>
#include <mw/profile.h>
#include <stddef.h>

/* Ordered match rules (F7). A rule says what a site, domain or cgroup is
 * allowed to do. Order matters: the first rule that matches a name wins, so
 * the set is a list, not a map.
 *
 * File and IPC format, one rule per line:
 *
 *     match|pattern|action|target
 *
 * '#' starts a comment line and blank lines are skipped. Fields are printable
 * ASCII without '|', '"' or '\', so the same bytes are the file and the IPC
 * string (the profile format works the same way).
 *
 *   match    site | domain | cgroup
 *   pattern  site:    one hostname, lower case after parsing
 *            domain:  one hostname, optionally with a leading "*."
 *            cgroup:  cgroup v2 path relative to the root, for example
 *                     "steadipie.slice/mw-home.scope"
 *   action   profile | ip | block | direct
 *   target   profile: profile name (existence is the caller's check)
 *            ip:      one IPv4/IPv6 literal (canonicalized) or a two-letter
 *                     country code (upper case after parsing)
 *            block/direct: empty
 *
 * The firewall can only enforce cgroup rules with the block and direct
 * actions; everything else is enforced by the resolver (site/domain policy,
 * M6.4/M7.3) or the extension (M10). `app` match rules are not supported:
 * the parser rejects them rather than storing a rule that does nothing. Use
 * a cgroup rule for Tier-2 apps launched through steadipie-run. The compiler
 * below is honest about that and skips what it cannot express.
 */

#define MW_RULE_MAX MW_IPC_RULE_MAX
#define MW_RULE_PATTERN_MAX MW_IPC_RULE_PATTERN_MAX
#define MW_RULE_TARGET_MAX MW_IPC_RULE_TARGET_MAX
/* Bounds one formatted set (64 lines of at most ~210 bytes); the IPC layer
 * sizes its buffers from it. */
#define MW_RULE_TEXT_MAX MW_IPC_RULE_TEXT_MAX

typedef enum mw_rule_match {
    MW_RULE_SITE = 0,
    MW_RULE_DOMAIN,
    MW_RULE_CGROUP
} mw_rule_match;

typedef enum mw_rule_action {
    MW_RULE_REQUIRE_PROFILE = 0,
    MW_RULE_REQUIRE_IP,
    MW_RULE_BLOCK,
    MW_RULE_DIRECT
} mw_rule_action;

typedef struct mw_rule {
    mw_rule_match match;
    char pattern[MW_RULE_PATTERN_MAX];
    mw_rule_action action;
    char target[MW_RULE_TARGET_MAX];
} mw_rule;

typedef struct mw_rule_set {
    mw_rule items[MW_RULE_MAX];
    size_t count;
} mw_rule_set;

/* Parses text into out. Everything is validated before out is touched, so a
 * rejected text leaves the previous set intact. */
mw_err mw_rules_parse(mw_rule_set *out, const char *text, size_t len);

/* Writes set as text (the file format) and stores the length in used.
 * MW_ERR_RANGE when cap is too small. */
mw_err mw_rules_format(const mw_rule_set *set, char *out, size_t cap,
                       size_t *used);

/* Loads path into out. A missing file is an empty set, not an error.
 * Legacy `app` match lines are discarded so older files keep their valid
 * site/domain/cgroup rules. */
mw_err mw_rules_load(const char *path, mw_rule_set *out);

/* Writes set to path atomically (temp file + fsync + rename + parent fsync),
 * mode 0600. MW_ERR_DURABILITY means committed but durability unconfirmed. */
mw_err mw_rules_save(const char *path, const mw_rule_set *set);

/* Compiles the cgroup block/direct rules into backend-neutral firewall user
 * rules in rule order; site/domain and profile/ip rules are skipped. The
 * result is validated and ready for mw_fw_apply_policy(). MW_ERR_INVALID for
 * a bad rule, MW_ERR_RANGE when the set exceeds MW_RULE_MAX. */
mw_err mw_rules_compile_fw(const mw_rule_set *set, mw_fw_user_rules *out);

/* Renders the nftables statements for the rules the firewall can enforce:
 * cgroup matches with block ("drop") or direct (IPv4 "meta nfproto ipv4 ...
 * accept", so IPv6 stays blocked outside the tunnel), in rule order,
 * indented for the product table's output chain. Site/domain rules and the
 * profile/ip actions are skipped because nftables cannot express them;
 * an empty result is a valid outcome, not an error. MW_ERR_INVALID for a bad
 * rule, MW_ERR_RANGE when out is too small. */
mw_err mw_rules_compile_nft(const mw_rule_set *set, char *out, size_t cap,
                            size_t *used);

typedef enum mw_rules_dns_decision {
    MW_RULES_DNS_ALLOW = 0,  /* forward the query upstream */
    MW_RULES_DNS_REFUSE      /* answer REFUSED, never forward */
} mw_rules_dns_decision;

/* Resolver-plane decision for one query name (already lower case), against
 * the current public IP ("" when unknown) and country ("" when unknown).
 * Only site/domain rules are visible here; cgroup rules belong to the
 * firewall. The first matching site/domain rule decides:
 * block refuses, direct allows, and require-profile / require-ip refuse
 * unless the current IP/country satisfy the target (an unknown current IP
 * or country never satisfies a pinned expectation). No match allows, which
 * preserves the forwarder's default behaviour. A require-profile rule whose
 * profile no longer exists refuses: dangling references fail closed. NULL
 * arguments are invalid and fail closed (REFUSE). */
mw_rules_dns_decision mw_rules_dns_decide(const mw_rule_set *set,
                                          const mw_profile_set *profiles,
                                          const char *qname,
                                          const char *current_ip,
                                          const char *country);

/* The first site/domain rule matching qname (already lower case), or NULL.
 * The browser extension's context lookup (M10.3) uses the same first-match
 * order as the resolver decision above. */
const mw_rule *mw_rules_site_match(const mw_rule_set *set, const char *qname);

#endif /* MW_RULES_H */
