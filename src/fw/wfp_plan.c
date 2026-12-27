#include <mw/wfp_plan.h>
#include <stdio.h>
#include <string.h>

typedef char mw_wfp_app_weight_check[
    (MW_WFP_W_APP_BASE -
     (uint64_t)(MW_WFP_MAX_APPS - 1) * MW_WFP_W_APP_STEP) >
            MW_WFP_W_ARMED_TUN
        ? 1
        : -1];

static int alias_eq_ci(const char *a, const char *b)
{
    size_t i;

    for (i = 0;; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];

        if (ca >= 'A' && ca <= 'Z')
            ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb)
            return 0;
        if (ca == '\0')
            return 1;
    }
}

/* Weight bands (defined in wfp_plan.h) preserve Linux first-match order on
 * WFP. App rules sit between DNS drops and armed tunnel/LAN permits; the
 * blocked override block sits above the app band so app allows cannot pierce
 * a triggered kill switch, while blocked-state tunnel/LAN permits sit above
 * that override. Only the persistent fail-closed base and static permits
 * survive a reboot; LUID/app dynamic permits are rebuilt at runtime. */

static mw_wfp_plan_entry *push(mw_wfp_plan *out, unsigned key,
                               unsigned layer, mw_wfp_plan_kind kind,
                               int block, int persistent, uint64_t weight)
{
    mw_wfp_plan_entry *e;

    if (out->count >= MW_WFP_MAX_FILTERS || key >= MW_WFP_MAX_FILTERS)
        return NULL;
    e = &out->entries[out->count++];
    memset(e, 0, sizeof *e);
    e->key = key;
    e->layer = layer;
    e->kind = kind;
    e->block = block;
    e->persistent = persistent;
    e->weight = weight;
    return e;
}

static mw_err add_pins(mw_wfp_plan *out, const mw_fw_policy *policy)
{
    size_t i;
    static const unsigned v4_layers[2] = {
        MW_WFP_LAYER_V4_CONNECT, MW_WFP_LAYER_V4_CONNECT
    };
    static const unsigned v6_layers[2] = {
        MW_WFP_LAYER_V6_CONNECT, MW_WFP_LAYER_V6_CONNECT
    };

    for (i = 0; i < policy->pin_count; i++) {
        char text[MW_FW_ADDR_MAX + 16];
        mw_fw_pin parsed;
        unsigned base = MW_WFP_PLAN_KEY_PIN + (unsigned)i * 4u;
        int v6;
        unsigned p;

        if (mw_fw_pin_format(&policy->pins[i], text, sizeof text) != MW_OK ||
            mw_fw_pin_parse(text, &parsed) != MW_OK)
            return MW_ERR_INVALID;
        v6 = strchr(parsed.addr, ':') != NULL;
        for (p = 0; p < 2; p++) {
            mw_wfp_plan_entry *e = push(
                out, base + (v6 ? 2u : 0u) + p,
                v6 ? v6_layers[p] : v4_layers[p], MW_WFP_PLAN_PIN, 0, 1,
                MW_WFP_W_PIN);

            if (!e)
                return MW_ERR_RANGE;
            e->proto = p == 0 ? 6 : 17;
            e->port = parsed.port;
            memcpy(e->addr, parsed.addr, strlen(parsed.addr) + 1);
        }
    }
    return MW_OK;
}

static mw_err add_exempt(mw_wfp_plan *out, const mw_fw_policy *policy,
                         const mw_wfp_iface_luid *ifaces, size_t iface_count)
{
    size_t i, j;
    unsigned slot = 0;
    const char *seen[MW_FW_MAX_EXEMPT];

    for (i = 0; i < policy->exempt_count; i++) {
        const char *name = policy->exempt[i];
        const mw_wfp_iface_luid *match = NULL;
        unsigned l;
        int duplicate = 0;

        if (!mw_wfp_ifname_valid(name))
            return MW_ERR_INVALID;
        for (j = 0; j < slot; j++) {
            if (alias_eq_ci(seen[j], name)) {
                duplicate = 1;
                break;
            }
        }
        if (duplicate)
            continue;
        for (j = 0; j < iface_count; j++) {
            if (alias_eq_ci(ifaces[j].alias, name)) {
                match = &ifaces[j];
                break;
            }
        }
        if (!match)
            continue; /* absent adapter stays blocked until it appears */
        if (slot >= MW_FW_MAX_EXEMPT)
            return MW_ERR_RANGE;
        seen[slot] = name;
        for (l = 0; l < 4; l++) {
            mw_wfp_plan_entry *e = push(
                out, MW_WFP_PLAN_KEY_EXEMPT + slot * 4u + l, l,
                MW_WFP_PLAN_EXEMPT_IF, 0, 0, MW_WFP_W_EXEMPT);

            if (!e)
                return MW_ERR_RANGE;
            e->luid = match->luid;
        }
        slot++;
    }
    return MW_OK;
}

static mw_err add_tunnels(mw_wfp_plan *out, const mw_fw_policy *policy,
                          int armed, const mw_wfp_iface_luid *ifaces,
                          size_t iface_count)
{
    const mw_wfp_iface_luid *tun[MW_WFP_MAX_TUNNEL_IF];
    size_t n = 0, i;
    uint64_t weight = armed ? MW_WFP_W_ARMED_TUN : MW_WFP_W_BLOCKED_TUN;

    /* Keep the 16 lowest-LUID tunnel interfaces, independent of table order. */
    for (i = 0; i < iface_count; i++) {
        const mw_wfp_iface_luid *key = &ifaces[i];
        size_t pos;

        if (!key->tunnel)
            continue;
        pos = n;
        if (n == MW_WFP_MAX_TUNNEL_IF) {
            const mw_wfp_iface_luid *last = tun[n - 1];

            if (last->luid < key->luid ||
                (last->luid == key->luid &&
                 strcmp(last->alias, key->alias) <= 0))
                continue;
            pos = n - 1;
        } else {
            n++;
        }
        while (pos > 0 &&
               (tun[pos - 1]->luid > key->luid ||
                (tun[pos - 1]->luid == key->luid &&
                 strcmp(tun[pos - 1]->alias, key->alias) > 0))) {
            tun[pos] = tun[pos - 1];
            pos--;
        }
        tun[pos] = key;
    }
    for (i = 0; i < n; i++) {
        unsigned base = MW_WFP_PLAN_KEY_TUNNEL + (unsigned)i * 4u;
        unsigned l;

        if (armed) {
            for (l = 0; l < 2; l++) {
                mw_wfp_plan_entry *e = push(
                    out, base + l, l == 0 ? MW_WFP_LAYER_V4_CONNECT
                                          : MW_WFP_LAYER_V4_ACCEPT,
                    MW_WFP_PLAN_TUNNEL_IF, 0, 0, weight);

                if (!e)
                    return MW_ERR_RANGE;
                e->luid = tun[i]->luid;
            }
        }
        if (policy->ipv6_allow_tunnel) {
            for (l = 0; l < 2; l++) {
                mw_wfp_plan_entry *e = push(
                    out, base + 2u + l,
                    l == 0 ? MW_WFP_LAYER_V6_CONNECT
                           : MW_WFP_LAYER_V6_ACCEPT,
                    MW_WFP_PLAN_TUNNEL_IF, 0, 0, weight);

                if (!e)
                    return MW_ERR_RANGE;
                e->luid = tun[i]->luid;
            }
        }
    }
    return MW_OK;
}

static const struct {
    uint32_t addr, mask;
} wfp_lan4[] = {
    {0x0A000000u, 0xFF000000u}, /* 10.0.0.0/8 */
    {0xAC100000u, 0xFFF00000u}, /* 172.16.0.0/12 */
    {0xC0A80000u, 0xFFFF0000u}, /* 192.168.0.0/16 */
    {0xA9FE0000u, 0xFFFF0000u}, /* 169.254.0.0/16 */
};
static const unsigned char wfp_lan6[][16] = {
    {0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
    {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
};
static const unsigned char wfp_lan6mask[] = {7, 10};

int mw_wfp_plan_lan_v4(unsigned index, uint32_t *addr, uint32_t *mask)
{
    if (index >= sizeof wfp_lan4 / sizeof wfp_lan4[0] || !addr || !mask)
        return 0;
    *addr = wfp_lan4[index].addr;
    *mask = wfp_lan4[index].mask;
    return 1;
}

int mw_wfp_plan_lan_v6(unsigned index, unsigned char addr[16],
                       unsigned char *prefix)
{
    if (index >= sizeof wfp_lan6mask / sizeof wfp_lan6mask[0] || !addr ||
        !prefix)
        return 0;
    memcpy(addr, wfp_lan6[index], 16);
    *prefix = wfp_lan6mask[index];
    return 1;
}

static mw_err add_lan(mw_wfp_plan *out, int armed)
{
    uint64_t weight = armed ? MW_WFP_W_ARMED_TUN : MW_WFP_W_BLOCKED_TUN;
    size_t i;
    unsigned l;

    for (i = 0; i < sizeof wfp_lan4 / sizeof wfp_lan4[0]; i++) {
        for (l = 0; l < 2; l++) {
            mw_wfp_plan_entry *e = push(
                out, MW_WFP_PLAN_KEY_LAN + (unsigned)i * 2u + l,
                l == 0 ? MW_WFP_LAYER_V4_CONNECT
                       : MW_WFP_LAYER_V4_ACCEPT,
                MW_WFP_PLAN_LAN, 0, 1, weight);

            if (!e)
                return MW_ERR_RANGE;
            e->lan_addr = wfp_lan4[i].addr;
            e->lan_mask = wfp_lan4[i].mask;
        }
    }
    for (i = 0; i < sizeof wfp_lan6mask / sizeof wfp_lan6mask[0]; i++) {
        for (l = 0; l < 2; l++) {
            mw_wfp_plan_entry *e = push(
                out, MW_WFP_PLAN_KEY_LAN + 8u + (unsigned)i * 2u + l,
                l == 0 ? MW_WFP_LAYER_V6_CONNECT
                       : MW_WFP_LAYER_V6_ACCEPT,
                MW_WFP_PLAN_LAN, 0, 1, weight);

            if (!e)
                return MW_ERR_RANGE;
            memcpy(e->lan6_addr, wfp_lan6[i], 16);
            e->lan6_mask = wfp_lan6mask[i];
        }
    }
    return MW_OK;
}

mw_err mw_wfp_plan_policy(const mw_fw_policy *policy, int armed,
                          const char *daemon_path,
                          const mw_wfp_iface_luid *ifaces,
                          size_t iface_count, mw_wfp_plan *out)
{
    unsigned i, p;
    int n;
    mw_err rc;

    if (!policy || !daemon_path || !out || !mw_wfp_app_path_valid(daemon_path))
        return MW_ERR_INVALID;
    if (armed != 0 && armed != 1)
        return MW_ERR_INVALID;
    if ((!ifaces && iface_count != 0) ||
        policy->pin_count > MW_FW_MAX_PINS ||
        policy->exempt_count > MW_FW_MAX_EXEMPT)
        return MW_ERR_RANGE;
    for (i = 0; i < iface_count; i++) {
        if (!mw_wfp_ifname_valid(ifaces[i].alias))
            return MW_ERR_INVALID;
    }
    memset(out, 0, sizeof *out);

    for (i = 0; i < 4; i++) {
        mw_wfp_plan_entry *e = push(out, MW_WFP_PLAN_KEY_BASE_BLOCK + i, i,
                                    MW_WFP_PLAN_BLOCK_ALL, 1, 1,
                                    MW_WFP_W_BASE_BLOCK);
        if (!e)
            return MW_ERR_RANGE;
    }
    for (i = 0; i < 4; i++) {
        mw_wfp_plan_entry *e = push(out, MW_WFP_PLAN_KEY_LOOPBACK + i, i,
                                    MW_WFP_PLAN_LOOPBACK, 0, 1,
                                    MW_WFP_W_LOOPBACK);
        if (!e)
            return MW_ERR_RANGE;
    }
    rc = add_pins(out, policy);
    if (rc != MW_OK)
        return rc;

    if (policy->dns_takeover) {
        static const struct {
            unsigned port, proto;
        } drops[] = {{53, 17}, {53, 6}, {853, 17}, {853, 6}};
        size_t d;

        for (d = 0; d < 4; d++) {
            for (p = 0; p < 2; p++) {
                unsigned key = MW_WFP_PLAN_KEY_DNS + (unsigned)d * 2u + p;
                mw_wfp_plan_entry *e = push(
                    out, key, p == 0 ? MW_WFP_LAYER_V4_CONNECT
                                     : MW_WFP_LAYER_V6_CONNECT,
                    MW_WFP_PLAN_DNS_DROP, 1, 1, MW_WFP_W_DNS_DROP);

                if (!e)
                    return MW_ERR_RANGE;
                e->port = drops[d].port;
                e->proto = (int)drops[d].proto;
            }
        }
    }
    for (p = 0; p < 2; p++) {
        mw_wfp_plan_entry *e = push(
            out, MW_WFP_PLAN_KEY_IPV6_DROP + p,
            p == 0 ? MW_WFP_LAYER_V6_CONNECT : MW_WFP_LAYER_V6_ACCEPT,
            MW_WFP_PLAN_IPV6_DROP, 1, 1, MW_WFP_W_IPV6_DROP);
        if (!e)
            return MW_ERR_RANGE;
    }

    memcpy(out->daemon_path, daemon_path, strlen(daemon_path) + 1);
    for (i = 0; i < 4; i++) {
        mw_wfp_plan_entry *e = push(out, MW_WFP_PLAN_KEY_DAEMON + i, i,
                                    MW_WFP_PLAN_DAEMON, 0, 0,
                                    MW_WFP_W_DAEMON);
        if (!e)
            return MW_ERR_RANGE;
    }

    rc = add_exempt(out, policy, ifaces, iface_count);
    if (rc != MW_OK)
        return rc;
    rc = add_tunnels(out, policy, armed, ifaces, iface_count);
    if (rc != MW_OK)
        return rc;
    if (policy->allow_lan) {
        rc = add_lan(out, armed);
        if (rc != MW_OK)
            return rc;
    }
    if (!armed) {
        for (i = 0; i < 4; i++) {
            mw_wfp_plan_entry *e = push(
                out, MW_WFP_PLAN_KEY_BLOCKED_BLOCK + i, i,
                MW_WFP_PLAN_BLOCKED_BLOCK, 1, 1, MW_WFP_W_BLOCKED_BLOCK);
            if (!e)
                return MW_ERR_RANGE;
        }
    }

    n = snprintf(out->metadata, sizeof out->metadata,
                 "mw-wfp-policy:v1:armed=%d:lan=%d:dns=%d:v6tun=%d", armed,
                 policy->allow_lan ? 1 : 0, policy->dns_takeover ? 1 : 0,
                 policy->ipv6_allow_tunnel ? 1 : 0);
    if (n < 0 || (size_t)n >= sizeof out->metadata)
        return MW_ERR_RANGE;
    return MW_OK;
}

mw_err mw_wfp_plan_apps(const mw_wfp_rules *rules, mw_wfp_plan *out)
{
    size_t i;
    size_t app_count = 0;

    if (!rules || !out)
        return MW_ERR_INVALID;
    for (i = 0; i < rules->count; i++) {
        if (rules->rules[i].type == MW_WFP_RULE_APP_BLOCK ||
            rules->rules[i].type == MW_WFP_RULE_APP_ALLOW)
            app_count++;
    }
    if (app_count == 0)
        return MW_ERR_INVALID;
    if (app_count > MW_WFP_MAX_APPS)
        return MW_ERR_RANGE;
    memset(out, 0, sizeof *out);
    app_count = 0;
    for (i = 0; i < rules->count; i++) {
        const mw_wfp_rule *r = &rules->rules[i];
        unsigned base;
        uint64_t weight;
        mw_wfp_plan_entry *e;

        if (r->type != MW_WFP_RULE_APP_BLOCK &&
            r->type != MW_WFP_RULE_APP_ALLOW)
            continue;
        if (!mw_wfp_app_path_valid(r->app))
            return MW_ERR_INVALID;
        base = MW_WFP_PLAN_KEY_APP + (unsigned)app_count * 2u;
        weight = MW_WFP_W_APP_BASE - (uint64_t)app_count * MW_WFP_W_APP_STEP;
        memcpy(out->apps[app_count], r->app, strlen(r->app) + 1);
        e = push(out, base, MW_WFP_LAYER_V4_CONNECT, MW_WFP_PLAN_APP,
                 r->type == MW_WFP_RULE_APP_BLOCK,
                 r->type == MW_WFP_RULE_APP_BLOCK, weight);
        if (!e)
            return MW_ERR_RANGE;
        e->app_index = (unsigned)app_count;
        if (r->type == MW_WFP_RULE_APP_BLOCK) {
            e = push(out, base + 1u, MW_WFP_LAYER_V6_CONNECT,
                     MW_WFP_PLAN_APP, 1, 1, weight);
            if (!e)
                return MW_ERR_RANGE;
            e->app_index = (unsigned)app_count;
        }
        app_count++;
    }
    out->app_count = app_count;
    return MW_OK;
}

mw_err mw_wfp_plan_user_apps(const mw_fw_user_rules *rules,
                             mw_wfp_plan *out)
{
    mw_wfp_rules text;
    size_t i;

    if (!rules || !out)
        return MW_ERR_INVALID;
    if (rules->count == 0)
        return MW_ERR_INVALID;
    if (rules->count > MW_WFP_MAX_APPS)
        return MW_ERR_RANGE;
    memset(&text, 0, sizeof text);
    for (i = 0; i < rules->count; i++) {
        const mw_fw_user_rule *r = &rules->items[i];
        mw_wfp_rule *dst = &text.rules[text.count];
        size_t n;

        if ((r->direct != 0 && r->direct != 1) ||
            !mw_fw_win_exec_path_valid(r->cgroup))
            return MW_ERR_INVALID;
        n = strlen(r->cgroup);
        if (n >= sizeof dst->app)
            return MW_ERR_RANGE;
        for (size_t j = 0; j < n; j++)
            dst->app[j] = r->cgroup[j] == '/' ? '\\' : r->cgroup[j];
        dst->app[n] = '\0';
        if (!mw_wfp_app_path_valid(dst->app))
            return MW_ERR_INVALID;
        dst->type = r->direct ? MW_WFP_RULE_APP_ALLOW
                              : MW_WFP_RULE_APP_BLOCK;
        text.count++;
    }
    return mw_wfp_plan_apps(&text, out);
}
