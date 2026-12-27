#ifndef MW_WFP_PLAN_H
#define MW_WFP_PLAN_H

#include <mw/err.h>
#include <mw/fw_policy.h>
#include <mw/wfp_rules.h>
#include <stddef.h>
#include <stdint.h>

/* Portable WFP filter plan (WP9b). The policy compiler produces typed filter
 * entries with fixed keys, weights, layer/action and persistence; the Windows
 * backend translates them into WFP filters. Tests run the compiler on Linux.
 * Layer order matches the backend's layer table: v4 connect, v6 connect,
 * v4 accept, v6 accept. */

#define MW_WFP_MAX_FILTERS 246
#define MW_WFP_MAX_TUNNEL_IF 16

#define MW_WFP_PLAN_KEY_BASE_BLOCK    0   /* 4 */
#define MW_WFP_PLAN_KEY_LOOPBACK      4   /* 4 */
#define MW_WFP_PLAN_KEY_PIN           8   /* 4 pins * 4 family/proto slots */
#define MW_WFP_PLAN_KEY_DNS           24  /* 8 drops: udp/tcp 53/853 * v4/v6 */
#define MW_WFP_PLAN_KEY_IPV6_DROP     32  /* 2: connect + accept */
#define MW_WFP_PLAN_KEY_DAEMON        34  /* 4 layers */
#define MW_WFP_PLAN_KEY_EXEMPT        38  /* 16 interfaces * 4 layers */
#define MW_WFP_PLAN_KEY_TUNNEL        102 /* 16 interfaces * 4 layers */
#define MW_WFP_PLAN_KEY_LAN           166 /* 4 v4 + 2 v6 ranges * 2 layers */
#define MW_WFP_PLAN_KEY_BLOCKED_BLOCK 178 /* 4 layers, blocked state only */
#define MW_WFP_PLAN_KEY_APP           182 /* 32 rules * 2 connect layers */

/* Weight bands (higher wins). The planner and live truth share these. */
#define MW_WFP_W_LOOPBACK      0x7F0000000000ULL
#define MW_WFP_W_DAEMON        0x7E0000000000ULL
#define MW_WFP_W_EXEMPT        0x7D0000000000ULL
#define MW_WFP_W_PIN           0x7C0000000000ULL
#define MW_WFP_W_DNS_DROP      0x7B0000000000ULL
#define MW_WFP_W_BLOCKED_TUN   0x7AF000000000ULL
#define MW_WFP_W_BLOCKED_BLOCK 0x7A8000000000ULL
#define MW_WFP_W_APP_BASE      0x7A0000000000ULL
#define MW_WFP_W_APP_STEP      0x00000001000000ULL
#define MW_WFP_W_ARMED_TUN     0x700000000000ULL
#define MW_WFP_W_IPV6_DROP     0x600000000000ULL
#define MW_WFP_W_BASE_BLOCK    0x100000000000ULL

typedef enum mw_wfp_plan_layer {
    MW_WFP_LAYER_V4_CONNECT = 0,
    MW_WFP_LAYER_V6_CONNECT = 1,
    MW_WFP_LAYER_V4_ACCEPT = 2,
    MW_WFP_LAYER_V6_ACCEPT = 3
} mw_wfp_plan_layer;

typedef enum mw_wfp_plan_kind {
    MW_WFP_PLAN_BLOCK_ALL = 0,
    MW_WFP_PLAN_LOOPBACK,
    MW_WFP_PLAN_PIN,
    MW_WFP_PLAN_DNS_DROP,
    MW_WFP_PLAN_IPV6_DROP,
    MW_WFP_PLAN_DAEMON,
    MW_WFP_PLAN_EXEMPT_IF,
    MW_WFP_PLAN_TUNNEL_IF,
    MW_WFP_PLAN_LAN,
    MW_WFP_PLAN_BLOCKED_BLOCK,
    MW_WFP_PLAN_APP
} mw_wfp_plan_kind;

typedef struct mw_wfp_iface_luid {
    char alias[MW_WFP_IFNAME_MAX];
    uint64_t luid;
    int tunnel;
} mw_wfp_iface_luid;

typedef struct mw_wfp_plan_entry {
    unsigned key;
    unsigned layer;
    mw_wfp_plan_kind kind;
    int block;      /* 1 block, 0 permit */
    int persistent;
    int proto;      /* 6 tcp, 17 udp, 0 any */
    unsigned port;
    unsigned app_index;
    uint64_t weight;
    uint64_t luid;
    uint32_t lan_addr;
    uint32_t lan_mask;
    unsigned char lan6_addr[16];
    unsigned char lan6_mask;
    char addr[MW_FW_ADDR_MAX]; /* pins */
} mw_wfp_plan_entry;

typedef struct mw_wfp_plan {
    size_t count;
    mw_wfp_plan_entry entries[MW_WFP_MAX_FILTERS];
    char daemon_path[MW_WFP_APP_MAX];
    size_t app_count;
    char apps[MW_WFP_MAX_APPS][MW_WFP_APP_MAX];
    char metadata[96];
} mw_wfp_plan;

/* Compiles the kill-switch policy into a WFP filter plan. ifaces supplies the
 * current interface aliases/LUIDs and tunnel classification. armed selects
 * the persistent armed baseline (1) or blocked baseline (0); daemon_path is
 * the service executable exempted by app id. Exempt aliases match
 * case-insensitively and an absent alias is skipped (fail-closed, no permit);
 * MW_ERR_INVALID for bad arguments/pins/paths, MW_ERR_RANGE if the plan
 * bounds are exceeded. */
mw_err mw_wfp_plan_policy(const mw_fw_policy *policy, int armed,
                          const char *daemon_path,
                          const mw_wfp_iface_luid *ifaces,
                          size_t iface_count, mw_wfp_plan *out);

/* Compiles the app-rule subset of a parsed text ruleset into the reserved
 * app key range. Block-app rules cover v4+v6 connect; allow-app rules cover
 * v4 connect only (parity with Linux cgroup "direct"). Block rules persist;
 * allow rules are runtime-only so a reboot fails closed. */
mw_err mw_wfp_plan_apps(const mw_wfp_rules *rules, mw_wfp_plan *out);

/* Windows WP15: compile neutral user rules (cgroup entries carrying Windows
 * executable paths) into the same reserved app-id plan: block -> v4+v6
 * persistent app block; direct -> v4-only runtime app allow. */
mw_err mw_wfp_plan_user_apps(const mw_fw_user_rules *rules, mw_wfp_plan *out);

/* Expected LAN ranges used by the planner and live-truth validation. */
int mw_wfp_plan_lan_v4(unsigned index, uint32_t *addr, uint32_t *mask);
int mw_wfp_plan_lan_v6(unsigned index, unsigned char addr[16],
                       unsigned char *prefix);

#endif /* MW_WFP_PLAN_H */
