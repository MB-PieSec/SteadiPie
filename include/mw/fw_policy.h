#ifndef MW_FW_POLICY_H
#define MW_FW_POLICY_H

#include <mw/err.h>
#include <mw/ipc_proto.h>
#include <stddef.h>

/* Backend-neutral firewall policy. ksctl builds this policy and each firewall
 * backend compiles it into its own native ruleset (nftables text, WFP filters,
 * ...). Nothing here contains backend syntax. */

#define MW_FW_MAX_PINS MW_IPC_NFT_MAX_PINS
#define MW_FW_MAX_EXEMPT MW_IPC_NFT_MAX_EXEMPT
#ifdef _WIN32
/* Windows adapter aliases can be much longer than Linux IFNAMSIZ; the IPC
 * protocol limit is widened separately in WP12. */
#define MW_FW_IFNAME_MAX 256
#else
#define MW_FW_IFNAME_MAX MW_IPC_NFT_IFNAME_MAX
#endif
#define MW_FW_ADDR_MAX MW_IPC_NFT_ADDR_MAX
#define MW_FW_MAX_USER_RULES MW_IPC_RULE_MAX
#define MW_FW_CGROUP_MAX MW_IPC_RULE_PATTERN_MAX

typedef struct mw_fw_pin {
    char addr[MW_FW_ADDR_MAX]; /* IPv4 or IPv6 literal */
    unsigned port;             /* 1..65535, matched for tcp and udp */
} mw_fw_pin;

typedef struct mw_fw_policy {
    int allow_lan;
    int dns_takeover;      /* drop direct 53/853 outside the tunnel */
    int ipv6_allow_tunnel; /* permit IPv6 only over recognized tunnels */
    /* IPv4 default-route gateway allowed on UDP/TCP 53 in the blocked
     * ruleset so a VPN client can resolve its server hostname while the kill
     * switch is fail-closed (Throne/sing-box, etc.). Empty disables. */
    char local_dns4[MW_FW_ADDR_MAX];
    size_t pin_count;
    mw_fw_pin pins[MW_FW_MAX_PINS];
    /* Interfaces exempted from the kill switch. Empty protects every
     * interface, the fail-closed default. */
    size_t exempt_count;
    char exempt[MW_FW_MAX_EXEMPT][MW_FW_IFNAME_MAX];
} mw_fw_policy;

/* One compiled user cgroup rule (block = drop, direct = IPv4 accept). */
typedef struct mw_fw_user_rule {
    int direct;
    char cgroup[MW_FW_CGROUP_MAX];
} mw_fw_user_rule;

typedef struct mw_fw_user_rules {
    size_t count;
    mw_fw_user_rule items[MW_FW_MAX_USER_RULES];
} mw_fw_user_rules;

/* Live backend facts used by the rules-truth checks. parsed == 0 means the
 * live ruleset was not confidently recognized; callers must treat that as
 * "unknown", never as an empty or matching policy. */
typedef struct mw_fw_live {
    int parsed;
    int allow_lan;
    int dns_takeover;
    int ipv4_tunnel;
    int ipv6_allow_tunnel;
    int ipv6_drop;
    char local_dns4[MW_FW_ADDR_MAX];
    size_t exempt_count;
    char exempt[MW_FW_MAX_EXEMPT][MW_FW_IFNAME_MAX];
    size_t pin_count;
    mw_fw_pin pins[MW_FW_MAX_PINS];
    mw_fw_user_rules user_rules;
} mw_fw_live;

/* Parses "1.2.3.4:51820" or "[2001:db8::1]:51820"; hostnames and port 0 are
 * rejected, so the exception never needs DNS while the kill switch is on. */
mw_err mw_fw_pin_parse(const char *text, mw_fw_pin *out);

/* Formats a parsed pin back as "1.2.3.4:51820" or "[2001:db8::1]:51820".
 * MW_ERR_RANGE when out is too small. */
mw_err mw_fw_pin_format(const mw_fw_pin *pin, char *out, size_t cap);

/* Relative cgroup v2 path rules shared by rule parsing and backend renderers:
 * non-empty, components of [A-Za-z0-9_.:-], no leading/trailing '/', no empty,
 * "." or ".." component. */
int mw_fw_cgroup_path_valid(const char *path);
size_t mw_fw_cgroup_level(const char *path);

/* Windows executable path accepted in persisted Windows rules/apps after
 * backslashes are stored as '/': drive or UNC, printable, no wildcard or
 * shell metacharacters, non-empty components, shorter than MW_FW_CGROUP_MAX. */
int mw_fw_win_exec_path_valid(const char *path);

/* Validates count, direct flag and target paths (cgroup paths everywhere;
 * cgroup or Windows executable paths on Windows). */
int mw_fw_user_rules_valid(const mw_fw_user_rules *rules);

/* Exact order/flag/path equality (NULL is equal only to NULL). */
int mw_fw_user_rules_equal(const mw_fw_user_rules *a,
                           const mw_fw_user_rules *b);

#endif /* MW_FW_POLICY_H */
