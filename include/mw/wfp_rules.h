#ifndef MW_WFP_RULES_H
#define MW_WFP_RULES_H

#include <mw/err.h>
#include <stddef.h>

/* Windows Filtering Platform rules (M12.2, app rules M12.4). The backend
 * takes a plain-text ruleset, one directive per line:
 *
 *   block                 drop all traffic (exactly once)
 *   allow loopback        permit loopback traffic
 *   allow lan             permit LAN ranges
 *   allow IP:PORT         permit one pinned endpoint (TCP and UDP)
 *   allow-if ALIAS        permit traffic on a Windows interface alias
 *   block-app PATH        drop traffic of one executable
 *   allow-app PATH        permit traffic of one executable
 *
 * A ruleset is either the kill-switch form (block and its exceptions) or the
 * Tier-2 app form (one or more app rules, no block): the two are never mixed,
 * so a user app rule can never pierce a triggered kill switch. PATH is an
 * absolute Windows path (drive letter or UNC). Blank lines and lines starting
 * with '#' are ignored. Everything here is portable and only renders/parses
 * text; nothing touches the system. */

#define MW_WFP_MAX_PINS 4
#define MW_WFP_MAX_EXEMPT 16
#define MW_WFP_MAX_APPS 32
#define MW_WFP_MAX_RULES 96
#define MW_WFP_ADDR_MAX 46
#define MW_WFP_IFNAME_MAX 256
#define MW_WFP_APP_MAX 260 /* MAX_PATH */
/* Worst-case rendered/parsed ruleset: all 32 app rules at the longest valid
 * path (block-app/allow-app prefix, newline) plus the NUL terminator. This
 * also covers the kill-switch form's four pins and sixteen interface names. */
#define MW_WFP_RULESET_MAX (MW_WFP_MAX_APPS * (MW_WFP_APP_MAX + 16))

typedef struct mw_wfp_pin {
    char addr[MW_WFP_ADDR_MAX];
    unsigned port;
} mw_wfp_pin;

typedef struct mw_wfp_app {
    int allow; /* 1: allow-app, 0: block-app */
    char path[MW_WFP_APP_MAX];
} mw_wfp_app;

typedef struct mw_wfp_config {
    int allow_lan;
    int no_block; /* render the Tier-2 app form: app rules only, no block */
    size_t pin_count;
    mw_wfp_pin pins[MW_WFP_MAX_PINS];
    size_t exempt_count;
    char exempt[MW_WFP_MAX_EXEMPT][MW_WFP_IFNAME_MAX];
    size_t app_count;
    mw_wfp_app apps[MW_WFP_MAX_APPS];
} mw_wfp_config;

typedef enum mw_wfp_rule_type {
    MW_WFP_RULE_BLOCK,
    MW_WFP_RULE_LOOPBACK,
    MW_WFP_RULE_LAN,
    MW_WFP_RULE_PIN,
    MW_WFP_RULE_IF,
    MW_WFP_RULE_APP_BLOCK,
    MW_WFP_RULE_APP_ALLOW
} mw_wfp_rule_type;

typedef struct mw_wfp_rule {
    mw_wfp_rule_type type;
    int ipv6;
    char addr[MW_WFP_ADDR_MAX];
    unsigned port;
    char ifname[MW_WFP_IFNAME_MAX];
    char app[MW_WFP_APP_MAX];
} mw_wfp_rule;

typedef struct mw_wfp_rules {
    size_t count;
    mw_wfp_rule rules[MW_WFP_MAX_RULES];
} mw_wfp_rules;

/* "1.2.3.4:51820" or "[2001:db8::1]:51820"; hostnames and port 0 rejected. */
mw_err mw_wfp_pin_parse(const char *text, mw_wfp_pin *out);
mw_err mw_wfp_pin_format(const mw_wfp_pin *pin, char *out, size_t cap);

/* An absolute Windows executable path (drive letter or UNC), printable and
 * shorter than MW_WFP_APP_MAX. */
int mw_wfp_app_path_valid(const char *path);

/* Renders a blocked ruleset. With app rules and no block it renders the
 * Tier-2 app form instead. MW_ERR_INVALID for bad pins/names/arguments or an
 * app-only ruleset without app rules, MW_ERR_RANGE when out is too small. */
mw_err mw_wfp_ruleset(const mw_wfp_config *cfg, char *out, size_t cap);

/* Parses a ruleset produced by mw_wfp_ruleset() (or hand-written in the same
 * grammar). MW_ERR_INVALID for unknown directives, bad addresses or paths,
 * a missing or duplicate "block", mixed kill-switch and app rules, or too
 * many rules. */
mw_err mw_wfp_rules_parse(const char *text, mw_wfp_rules *out);

#endif /* MW_WFP_RULES_H */
