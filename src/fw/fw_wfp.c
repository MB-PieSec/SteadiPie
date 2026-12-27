/* Windows Filtering Platform backend (M12.2). Every object is added with the
 * persistent flag inside one transaction, so the ruleset replaces the old one
 * atomically and is restored by BFE at boot before the network is up. Only
 * this product's provider, sublayer and deterministic filter keys are touched. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "fw_internal.h"
#include <mw/branding.h>
#include <mw/wfp_rules.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <netioapi.h>
#include <stdlib.h>
#include <string.h>

/* Documented SDK values missing from the MinGW headers. */
#define MW_WFP_PROVIDER_FLAG_PERSISTENT 0x00000001u
#define MW_WFP_SUBLAYER_FLAG_PERSISTENT 0x00000001u
#define MW_WFP_FILTER_FLAG_PERSISTENT 0x00000001u
#define MW_WFP_E_FILTER_NOT_FOUND 0x80320003u
#define MW_WFP_E_NOT_FOUND 0x80320008u
#define MW_WFP_E_ALREADY_EXISTS 0x80320009u
/* Four layer filters per app rule, plus filter key 0 kept as the kill-switch
 * marker (and included in the deletion sweep). */
#define MW_WFP_FILTERS_PER_APP 4
#define MW_WFP_MAX_FILTERS (MW_WFP_MAX_APPS * MW_WFP_FILTERS_PER_APP + 1)
/* filter_key() stores index + 1 in the last GUID byte. */
typedef char mw_wfp_filter_key_space_check[
    MW_WFP_MAX_FILTERS <= 255 ? 1 : -1];

static const GUID mw_layer_connect_v4 = {
    0xc38d57d1, 0x05a7, 0x4c33,
    {0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}};
static const GUID mw_layer_connect_v6 = {
    0x4a72393b, 0x319f, 0x44bc,
    {0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}};
static const GUID mw_layer_accept_v4 = {
    0xe1cd9fe7, 0xf4b5, 0x4273,
    {0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}};
static const GUID mw_layer_accept_v6 = {
    0xa3b42c97, 0x9f04, 0x4672,
    {0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}};
static const GUID mw_cond_remote_addr = {
    0xb235ae9a, 0x1d64, 0x49b8,
    {0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}};
static const GUID mw_cond_protocol = {
    0x3971ef2b, 0x22e1, 0x4c2a,
    {0x8c, 0x5b, 0x6f, 0xbf, 0xfa, 0x18, 0x9f, 0xec}};
static const GUID mw_cond_remote_port = {
    0xc35a604d, 0xd22b, 0x4e1a,
    {0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}};
static const GUID mw_cond_flags = {
    0x632ce23b, 0x5167, 0x435c,
    {0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}};
static const GUID mw_cond_local_if = {
    0x4cd62a49, 0x59c3, 0x4969,
    {0xb7, 0xf5, 0xbd, 0x37, 0xe7, 0x68, 0xc9, 0x1f}};
/* {d78e1e87-8644-4ea5-9437-d809ecefc971}, FWPM_CONDITION_ALE_APP_ID; the
 * MinGW headers declare FwpmGetAppIdFromFileName0 but not this condition. */
static const GUID mw_cond_ale_app_id = {
    0xd78e1e87, 0x8644, 0x4ea5,
    {0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}};
static const GUID mw_provider_key = {
    0x8f4d2a10, 0x6b7c, 0x4e21,
    {0x9a, 0x3d, 0x52, 0x71, 0xc0, 0x1f, 0x64, 0x00}};
static const GUID mw_sublayer_key = {
    0x8f4d2a11, 0x6b7c, 0x4e21,
    {0x9a, 0x3d, 0x52, 0x71, 0xc0, 0x1f, 0x64, 0x00}};
static const GUID mw_filter_key_base = {
    0x8f4d2a12, 0x6b7c, 0x4e21,
    {0x9a, 0x3d, 0x52, 0x71, 0xc0, 0x1f, 0x64, 0x00}};

struct wfp_ctx {
    HANDLE engine;
    wchar_t name[128];
};

static GUID filter_key(unsigned index)
{
    GUID key = mw_filter_key_base;

    key.Data4[7] = (unsigned char)(index + 1);
    return key;
}

static int not_found(DWORD rc)
{
    return rc == MW_WFP_E_FILTER_NOT_FOUND || rc == MW_WFP_E_NOT_FOUND;
}

struct build {
    HANDLE engine;
    const wchar_t *name;
    unsigned next;
    int failed;
};

static DWORD add_filter(struct build *b, const GUID *layer,
                        FWP_ACTION_TYPE action, UINT64 weight,
                        const FWPM_FILTER_CONDITION0 *conds, UINT32 count)
{
    FWPM_FILTER0 f;
    GUID key;
    DWORD rc;

    if (b->next >= MW_WFP_MAX_FILTERS) {
        b->failed = 1;
        return ERROR_INVALID_PARAMETER;
    }
    memset(&f, 0, sizeof f);
    key = filter_key(b->next++);
    f.filterKey = key;
    f.displayData.name = (wchar_t *)b->name;
    f.flags = MW_WFP_FILTER_FLAG_PERSISTENT;
    f.providerKey = (GUID *)&mw_provider_key;
    f.layerKey = *layer;
    f.subLayerKey = mw_sublayer_key;
    f.weight.type = FWP_UINT64;
    f.weight.uint64 = &weight;
    f.numFilterConditions = count;
    f.filterCondition = (FWPM_FILTER_CONDITION0 *)conds;
    f.action.type = action;
    rc = FwpmFilterAdd0(b->engine, &f, NULL, NULL);
    if (rc != ERROR_SUCCESS)
        b->failed = 1;
    return rc;
}

static const GUID *layer_pair[2][2] = {
    {&mw_layer_connect_v4, &mw_layer_connect_v6},
    {&mw_layer_accept_v4, &mw_layer_accept_v6},
};

static void add_block_all(struct build *b)
{
    unsigned l;

    for (l = 0; l < 4; l++)
        (void)add_filter(b, layer_pair[l / 2][l % 2], FWP_ACTION_BLOCK,
                         0x100000000ULL, NULL, 0);
}

static void add_loopback(struct build *b)
{
    unsigned l;

    for (l = 0; l < 4; l++) {
        FWPM_FILTER_CONDITION0 c;

        memset(&c, 0, sizeof c);
        c.fieldKey = mw_cond_flags;
        c.matchType = FWP_MATCH_FLAGS_ALL_SET;
        c.conditionValue.type = FWP_UINT32;
        c.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
        (void)add_filter(b, layer_pair[l / 2][l % 2], FWP_ACTION_PERMIT,
                         0x300000000ULL, &c, 1);
    }
}

struct cidr4 {
    UINT32 addr;
    UINT32 mask;
};

static const struct cidr4 lan4[] = {
    {0x0A000000u, 0xFF000000u}, /* 10.0.0.0/8 */
    {0xAC100000u, 0xFFF00000u}, /* 172.16.0.0/12 */
    {0xC0A80000u, 0xFFFF0000u}, /* 192.168.0.0/16 */
    {0xA9FE0000u, 0xFFFF0000u}, /* 169.254.0.0/16 */
};

static void add_lan(struct build *b)
{
    size_t i;
    unsigned l;
    static const FWP_V6_ADDR_AND_MASK lan6[2] = {
        {{0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 7},
        {{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 10},
    };

    for (i = 0; i < sizeof lan4 / sizeof lan4[0]; i++) {
        FWP_V4_ADDR_AND_MASK m = {lan4[i].addr, lan4[i].mask};
        FWPM_FILTER_CONDITION0 c;

        memset(&c, 0, sizeof c);
        c.fieldKey = mw_cond_remote_addr;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_V4_ADDR_MASK;
        c.conditionValue.v4AddrMask = &m;
        for (l = 0; l < 2; l++)
            (void)add_filter(b, layer_pair[l][0], FWP_ACTION_PERMIT,
                             0x200000000ULL, &c, 1);
    }
    for (i = 0; i < 2; i++) {
        FWP_V6_ADDR_AND_MASK m = lan6[i];
        FWPM_FILTER_CONDITION0 c;

        memset(&c, 0, sizeof c);
        c.fieldKey = mw_cond_remote_addr;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_V6_ADDR_MASK;
        c.conditionValue.v6AddrMask = &m;
        for (l = 0; l < 2; l++)
            (void)add_filter(b, layer_pair[l][1], FWP_ACTION_PERMIT,
                             0x200000000ULL, &c, 1);
    }
}

static void add_pin(struct build *b, const mw_wfp_rule *r, UINT8 proto)
{
    FWP_BYTE_ARRAY16 v6;
    UINT32 v4 = 0;
    UINT16 port = (UINT16)r->port;
    UINT8 pr = proto;
    FWPM_FILTER_CONDITION0 c[3];

    memset(c, 0, sizeof c);
    if (r->ipv6) {
        struct in6_addr a;

        if (inet_pton(AF_INET6, r->addr, &a) != 1) {
            b->failed = 1;
            return;
        }
        memcpy(v6.byteArray16, &a, sizeof v6.byteArray16);
        c[0].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
        c[0].conditionValue.byteArray16 = &v6;
    } else {
        struct in_addr a;

        if (inet_pton(AF_INET, r->addr, &a) != 1) {
            b->failed = 1;
            return;
        }
        v4 = ntohl(a.s_addr);
        c[0].conditionValue.type = FWP_UINT32;
        c[0].conditionValue.uint32 = v4;
    }
    c[0].fieldKey = mw_cond_remote_addr;
    c[0].matchType = FWP_MATCH_EQUAL;
    c[1].fieldKey = mw_cond_remote_port;
    c[1].matchType = FWP_MATCH_EQUAL;
    c[1].conditionValue.type = FWP_UINT16;
    c[1].conditionValue.uint16 = port;
    c[2].fieldKey = mw_cond_protocol;
    c[2].matchType = FWP_MATCH_EQUAL;
    c[2].conditionValue.type = FWP_UINT8;
    c[2].conditionValue.uint8 = pr;
    (void)add_filter(b, r->ipv6 ? &mw_layer_connect_v6 : &mw_layer_connect_v4,
                     FWP_ACTION_PERMIT, 0x400000000ULL, c, 3);
}

static mw_err add_interface(struct build *b, const mw_wfp_rule *r)
{
    wchar_t wide[MW_WFP_IFNAME_MAX];
    NET_LUID luid;
    UINT64 luid64;
    unsigned l;

    if (MultiByteToWideChar(CP_UTF8, 0, r->ifname, -1, wide,
                            (int)(sizeof wide / sizeof wide[0])) == 0)
        return MW_ERR_INVALID;
    if (ConvertInterfaceAliasToLuid(wide, &luid) != NO_ERROR)
        return MW_ERR_NOTFOUND;
    luid64 = luid.Value;
    for (l = 0; l < 4; l++) {
        FWPM_FILTER_CONDITION0 c;

        memset(&c, 0, sizeof c);
        c.fieldKey = mw_cond_local_if;
        c.matchType = FWP_MATCH_EQUAL;
        c.conditionValue.type = FWP_UINT64;
        c.conditionValue.uint64 = &luid64;
        (void)add_filter(b, layer_pair[l / 2][l % 2], FWP_ACTION_PERMIT,
                         0x500000000ULL, &c, 1);
    }
    return MW_OK;
}

/* App rules keep the product's first-match order: an earlier rule gets a
 * higher weight, so WFP picks it over a later one. */
#define MW_WFP_APP_WEIGHT_BASE 0x800000000ULL
#define MW_WFP_APP_WEIGHT_STEP 0x01000000ULL

static void add_app(struct build *b, const mw_wfp_rule *r, unsigned index)
{
    wchar_t wide[MW_WFP_APP_MAX];
    FWP_BYTE_BLOB *app_id = NULL;
    FWPM_FILTER_CONDITION0 c;
    UINT64 weight =
        MW_WFP_APP_WEIGHT_BASE - (UINT64)index * MW_WFP_APP_WEIGHT_STEP;
    FWP_ACTION_TYPE action = r->type == MW_WFP_RULE_APP_ALLOW
                                 ? FWP_ACTION_PERMIT
                                 : FWP_ACTION_BLOCK;
    unsigned l;

    if (MultiByteToWideChar(CP_UTF8, 0, r->app, -1, wide,
                            (int)(sizeof wide / sizeof wide[0])) == 0 ||
        FwpmGetAppIdFromFileName0(wide, &app_id) != ERROR_SUCCESS) {
        b->failed = 1;
        return;
    }
    memset(&c, 0, sizeof c);
    c.fieldKey = mw_cond_ale_app_id;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    c.conditionValue.byteBlob = app_id;
    for (l = 0; l < MW_WFP_FILTERS_PER_APP; l++)
        (void)add_filter(b, layer_pair[l / 2][l % 2], action, weight, &c, 1);
    FwpmFreeMemory0((void **)&app_id);
}

static mw_err build_filters(HANDLE engine, const wchar_t *name,
                            const mw_wfp_rules *rules)
{
    struct build b;
    size_t i;
    unsigned app_index = 0;
    int has_block = 0;
    mw_err rc = MW_OK;

    memset(&b, 0, sizeof b);
    b.engine = engine;
    b.name = name;
    for (i = 0; i < rules->count; i++) {
        if (rules->rules[i].type == MW_WFP_RULE_BLOCK)
            has_block = 1;
    }
    if (has_block)
        add_block_all(&b);
    else
        b.next = 1; /* filter key 0 stays the kill-switch marker */
    for (i = 0; i < rules->count && !b.failed; i++) {
        const mw_wfp_rule *r = &rules->rules[i];

        switch (r->type) {
        case MW_WFP_RULE_BLOCK:
            break;
        case MW_WFP_RULE_LOOPBACK:
            add_loopback(&b);
            break;
        case MW_WFP_RULE_LAN:
            add_lan(&b);
            break;
        case MW_WFP_RULE_PIN:
            add_pin(&b, r, 6);
            add_pin(&b, r, 17);
            break;
        case MW_WFP_RULE_IF:
            rc = add_interface(&b, r);
            if (rc != MW_OK)
                return rc;
            break;
        case MW_WFP_RULE_APP_BLOCK:
        case MW_WFP_RULE_APP_ALLOW:
            add_app(&b, r, app_index++);
            break;
        }
    }
    return b.failed ? MW_ERR_IO : MW_OK;
}

static mw_err delete_old_filters(HANDLE engine)
{
    unsigned i;

    for (i = 0; i < MW_WFP_MAX_FILTERS; i++) {
        GUID key = filter_key(i);
        DWORD rc = FwpmFilterDeleteByKey0(engine, &key);

        if (rc != ERROR_SUCCESS && !not_found(rc))
            return MW_ERR_IO;
    }
    return MW_OK;
}

static mw_err ensure_provider(HANDLE engine, const wchar_t *name)
{
    FWPM_PROVIDER0 p;
    FWPM_SUBLAYER0 sl;
    GUID pkey = mw_provider_key;
    DWORD rc;

    memset(&p, 0, sizeof p);
    p.providerKey = mw_provider_key;
    p.displayData.name = (wchar_t *)name;
    p.flags = MW_WFP_PROVIDER_FLAG_PERSISTENT;
    rc = FwpmProviderAdd0(engine, &p, NULL);
    if (rc != ERROR_SUCCESS && rc != MW_WFP_E_ALREADY_EXISTS)
        return MW_ERR_IO;

    memset(&sl, 0, sizeof sl);
    sl.subLayerKey = mw_sublayer_key;
    sl.displayData.name = (wchar_t *)name;
    sl.flags = MW_WFP_SUBLAYER_FLAG_PERSISTENT;
    sl.providerKey = &pkey;
    sl.weight = 0xFFFF;
    rc = FwpmSubLayerAdd0(engine, &sl, NULL);
    if (rc != ERROR_SUCCESS && rc != MW_WFP_E_ALREADY_EXISTS)
        return MW_ERR_IO;
    return MW_OK;
}

static mw_err wfp_apply(void *ctx, const char *ruleset)
{
    struct wfp_ctx *w = ctx;
    mw_wfp_rules rules;
    mw_err rc;
    DWORD trc;

    if (mw_wfp_rules_parse(ruleset, &rules) != MW_OK)
        return MW_ERR_INVALID;
    if (FwpmTransactionBegin0(w->engine, 0) != ERROR_SUCCESS)
        return MW_ERR_IO;
    rc = delete_old_filters(w->engine);
    if (rc == MW_OK)
        rc = ensure_provider(w->engine, w->name);
    if (rc == MW_OK)
        rc = build_filters(w->engine, w->name, &rules);
    if (rc != MW_OK) {
        (void)FwpmTransactionAbort0(w->engine);
        return rc;
    }
    trc = FwpmTransactionCommit0(w->engine);
    if (trc != ERROR_SUCCESS) {
        (void)FwpmTransactionAbort0(w->engine);
        return MW_ERR_IO;
    }
    return MW_OK;
}

static mw_err wfp_clear(void *ctx)
{
    struct wfp_ctx *w = ctx;
    mw_err rc;
    DWORD trc;

    if (FwpmTransactionBegin0(w->engine, 0) != ERROR_SUCCESS)
        return MW_ERR_IO;
    rc = delete_old_filters(w->engine);
    if (rc == MW_OK) {
        DWORD d = FwpmSubLayerDeleteByKey0(w->engine, &mw_sublayer_key);

        if (d != ERROR_SUCCESS && !not_found(d))
            rc = MW_ERR_IO;
    }
    if (rc == MW_OK) {
        DWORD d = FwpmProviderDeleteByKey0(w->engine, &mw_provider_key);

        if (d != ERROR_SUCCESS && !not_found(d))
            rc = MW_ERR_IO;
    }
    if (rc != MW_OK) {
        (void)FwpmTransactionAbort0(w->engine);
        return rc;
    }
    trc = FwpmTransactionCommit0(w->engine);
    if (trc != ERROR_SUCCESS) {
        (void)FwpmTransactionAbort0(w->engine);
        return MW_ERR_IO;
    }
    return MW_OK;
}

static mw_err wfp_armed(const void *ctx, int *out)
{
    const struct wfp_ctx *w = ctx;
    GUID key = filter_key(0);
    FWPM_FILTER0 *filter = NULL;
    DWORD rc = FwpmFilterGetByKey0(w->engine, &key, &filter);

    if (rc == ERROR_SUCCESS) {
        FwpmFreeMemory0((void **)&filter);
        *out = 1;
        return MW_OK;
    }
    if (not_found(rc)) {
        *out = 0;
        return MW_OK;
    }
    return MW_ERR_IO;
}

/* D5d-2: WFP has no text ruleset to read back (and this truth check is
 * currently nft/mock only); report unsupported so the caller hides the card
 * instead of claiming a false unknown/mismatch. */
static mw_err wfp_read_live(const void *ctx, char *out, size_t cap)
{
    (void)ctx;
    (void)out;
    (void)cap;
    return MW_ERR_UNSUPPORTED;
}

/* Backend-neutral policy compilation and live facts are completed with the
 * full WFP parity work (WP9b). The text CLI path above remains available and
 * no incomplete policy is silently applied here. */
static mw_err wfp_apply_policy(void *ctx, const mw_fw_policy *policy,
                               int armed,
                               const mw_fw_user_rules *user_rules)
{
    (void)ctx;
    (void)policy;
    (void)armed;
    (void)user_rules;
    return MW_ERR_UNSUPPORTED;
}

static mw_err wfp_live_facts(const void *ctx, mw_fw_live *out)
{
    (void)ctx;
    (void)out;
    return MW_ERR_UNSUPPORTED;
}

static void wfp_destroy(void *ctx)
{
    struct wfp_ctx *w = ctx;

    if (w->engine)
        (void)FwpmEngineClose0(w->engine);
    free(w);
}

static const mw_fw_ops wfp_ops = {
    "wfp",
    wfp_apply,
    wfp_clear,
    wfp_armed,
    wfp_read_live,
    wfp_apply_policy,
    wfp_live_facts,
    wfp_destroy,
};

mw_err mw_fw_wfp_create(mw_fw_backend **out)
{
    mw_fw_backend *fw;
    struct wfp_ctx *ctx;
    FWPM_SESSION0 session;
    DWORD rc;
    int n;

    if (!out)
        return MW_ERR_INVALID;
    *out = NULL;
    fw = calloc(1, sizeof *fw);
    ctx = calloc(1, sizeof *ctx);
    if (!fw || !ctx) {
        free(fw);
        free(ctx);
        return MW_ERR_NOMEM;
    }
    n = MultiByteToWideChar(CP_UTF8, 0, MW_PRODUCT_NAME, -1, ctx->name,
                            (int)(sizeof ctx->name / sizeof ctx->name[0]));
    if (n == 0) {
        free(fw);
        free(ctx);
        return MW_ERR_IO;
    }
    memset(&session, 0, sizeof session);
    session.txnWaitTimeoutInMSec = 5000;
    /* A non-dynamic session is required for persistent objects. */
    rc = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session,
                         &ctx->engine);
    if (rc != ERROR_SUCCESS) {
        free(fw);
        free(ctx);
        return MW_ERR_IO;
    }
    fw->ops = &wfp_ops;
    fw->ctx = ctx;
    *out = fw;
    return MW_OK;
}
