/* Windows Filtering Platform backend (M12.2, WP9b parity). Every object is
 * added inside one transaction so a ruleset replaces the old one atomically.
 * Policy keys are deterministic: a persistent fail-closed base survives boot,
 * while LUID/app dynamic permits are runtime-only and rebuilt by the daemon.
 * Only this product's provider, sublayer and deterministic filter keys are
 * touched. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "fw_internal.h"
#include <mw/branding.h>
#include <mw/wfp_plan.h>
#include <mw/wfp_rules.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <netioapi.h>
#include <sddl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Documented SDK values missing from the MinGW headers. */
#define MW_WFP_PROVIDER_FLAG_PERSISTENT 0x00000001u
#define MW_WFP_SUBLAYER_FLAG_PERSISTENT 0x00000001u
#define MW_WFP_FILTER_FLAG_PERSISTENT 0x00000001u
#define MW_WFP_E_FILTER_NOT_FOUND 0x80320003u
#define MW_WFP_E_NOT_FOUND 0x80320008u
#define MW_WFP_E_ALREADY_EXISTS 0x80320009u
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
    HANDLE mutex;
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

static const GUID *layer_guid(unsigned layer)
{
    switch (layer) {
    case MW_WFP_LAYER_V6_CONNECT:
        return &mw_layer_connect_v6;
    case MW_WFP_LAYER_V4_ACCEPT:
        return &mw_layer_accept_v4;
    case MW_WFP_LAYER_V6_ACCEPT:
        return &mw_layer_accept_v6;
    case MW_WFP_LAYER_V4_CONNECT:
    default:
        return &mw_layer_connect_v4;
    }
}

static int lock_ctx(struct wfp_ctx *w)
{
    DWORD rc;

    if (!w || !w->mutex)
        return 0;
    rc = WaitForSingleObject(w->mutex, 10000);
    return rc == WAIT_OBJECT_0 || rc == WAIT_ABANDONED;
}

static void unlock_ctx(struct wfp_ctx *w)
{
    if (w && w->mutex)
        (void)ReleaseMutex(w->mutex);
}

static mw_err wide_to_utf8(const wchar_t *wide, char *out, size_t cap)
{
    int n;

    if (!wide || !out || cap == 0 || cap > (size_t)INT_MAX)
        return MW_ERR_INVALID;
    n = WideCharToMultiByte(CP_UTF8, 0, wide, -1, out, (int)cap, NULL, NULL);
    if (n <= 0)
        return MW_ERR_IO;
    return MW_OK;
}

static mw_err utf8_to_wide(const char *text, wchar_t *out, size_t cap)
{
    int n;

    if (!text || !out || cap == 0 || cap > (size_t)INT_MAX)
        return MW_ERR_INVALID;
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, out,
                            (int)cap);
    if (n <= 0)
        return MW_ERR_IO;
    return MW_OK;
}

static mw_err self_path(char *out, size_t cap)
{
    wchar_t wide[1024];
    DWORD n = GetModuleFileNameW(NULL, wide,
                                 (DWORD)(sizeof wide / sizeof wide[0]));

    if (n == 0 || n >= sizeof wide / sizeof wide[0])
        return MW_ERR_IO;
    return wide_to_utf8(wide, out, cap);
}

static char ascii_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static int ci_prefix(const char *s, const char *prefix)
{
    size_t i;

    if (!s || !prefix)
        return 0;
    for (i = 0; prefix[i]; i++) {
        if (!s[i] || ascii_lower(s[i]) != ascii_lower(prefix[i]))
            return 0;
    }
    return 1;
}

static int ci_suffix(const char *s, const char *suffix)
{
    size_t n = strlen(s), m = strlen(suffix), i;

    if (n < m)
        return 0;
    for (i = 0; i < m; i++) {
        if (ascii_lower(s[n - m + i]) != ascii_lower(suffix[i]))
            return 0;
    }
    return 1;
}

static int ci_contains(const char *s, const char *needle)
{
    size_t i, j;

    if (!s || !needle || !needle[0])
        return 0;
    for (i = 0; s[i]; i++) {
        for (j = 0; needle[j]; j++) {
            if (!s[i + j] ||
                ascii_lower(s[i + j]) != ascii_lower(needle[j]))
                break;
        }
        if (!needle[j])
            return 1;
    }
    return 0;
}

/* Mirrors the tunnel name fallback in src/net/netmon_win32.c. */
static int tunnel_name(const char *name)
{
    static const char *const prefixes[] = {
        "tun", "tap", "wg", "ppp", "ipsec", "vti", "gre", "sit",
        "nordlynx", "tailscale", "utun", "zt"
    };
    static const char *const words[] = {
        "wireguard", "wintun", "openvpn", "tap-windows", "tap adapter",
        "tunnel", "zerotier", "anyconnect", "globalprotect"
    };
    size_t i;

    if (!name || !name[0])
        return 0;
    for (i = 0; i < sizeof prefixes / sizeof prefixes[0]; i++) {
        if (ci_prefix(name, prefixes[i]))
            return 1;
    }
    if (ci_suffix(name, "-tun") || ci_suffix(name, "_tun"))
        return 1;
    for (i = 0; i < sizeof words / sizeof words[0]; i++) {
        if (ci_contains(name, words[i]))
            return 1;
    }
    return 0;
}

static int row_tunnel(const MIB_IF_ROW2 *row)
{
    char alias[MW_WFP_IFNAME_MAX];
    char desc[MW_WFP_IFNAME_MAX];

    if (row->Type == IF_TYPE_TUNNEL || row->Type == IF_TYPE_PPP)
        return 1;
    if (wide_to_utf8(row->Alias, alias, sizeof alias) != MW_OK)
        alias[0] = '\0';
    if (wide_to_utf8(row->Description, desc, sizeof desc) != MW_OK)
        desc[0] = '\0';
    return tunnel_name(alias) || tunnel_name(desc);
}

static mw_err iface_list(mw_wfp_iface_luid **out, size_t *count)
{
    PMIB_IF_TABLE2 table = NULL;
    mw_wfp_iface_luid *list;
    ULONG i;
    size_t n = 0;
    NETIO_STATUS rc;

    if (!out || !count)
        return MW_ERR_INVALID;
    *out = NULL;
    *count = 0;
    rc = GetIfTable2(&table);
    if (rc != NO_ERROR || !table)
        return MW_ERR_IO;
    if (table->NumEntries == 0) {
        FreeMibTable(table);
        return MW_OK;
    }
    list = calloc(table->NumEntries, sizeof *list);
    if (!list) {
        FreeMibTable(table);
        return MW_ERR_NOMEM;
    }
    for (i = 0; i < table->NumEntries; i++) {
        const MIB_IF_ROW2 *row = &table->Table[i];
        const WCHAR *wide = row->Alias[0] ? row->Alias : row->Description;

        if (row->InterfaceIndex == 0 ||
            row->InterfaceAndOperStatusFlags.FilterInterface || !wide[0])
            continue;
        if (wide_to_utf8(wide, list[n].alias, sizeof list[n].alias) !=
            MW_OK)
            continue;
        list[n].luid = row->InterfaceLuid.Value;
        list[n].tunnel = row_tunnel(row);
        n++;
    }
    FreeMibTable(table);
    if (n == 0) {
        free(list);
        return MW_OK;
    }
    /* Deterministic order makes tunnel permit slots/live checks stable even
     * if the table enumerates adapters differently between calls. */
    for (i = 1; i < n; i++) {
        mw_wfp_iface_luid key = list[i];
        size_t j = i;

        while (j > 0 &&
               (list[j - 1].luid > key.luid ||
                (list[j - 1].luid == key.luid &&
                 strcmp(list[j - 1].alias, key.alias) > 0))) {
            list[j] = list[j - 1];
            j--;
        }
        list[j] = key;
    }
    *out = list;
    *count = n;
    return MW_OK;
}

static mw_err alias_from_luid(uint64_t value, char *out, size_t cap)
{
    wchar_t wide[MW_WFP_IFNAME_MAX];
    NET_LUID luid;

    luid.Value = value;
    if (ConvertInterfaceLuidToAlias(&luid, wide,
                                    sizeof wide / sizeof wide[0]) != NO_ERROR)
        return MW_ERR_NOTFOUND;
    return wide_to_utf8(wide, out, cap);
}

static HANDLE create_backend_mutex(void)
{
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR sd = NULL;
    HANDLE h;

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(
            "D:(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, NULL))
        return NULL;
    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = sd;
    h = CreateMutexA(&sa, FALSE, "Global\\" MW_PRODUCT_SLUG "-wfp");
    LocalFree(sd);
    return h;
}

struct build {
    HANDLE engine;
    const wchar_t *name;
    int failed;
};

static DWORD add_filter(struct build *b, unsigned key, unsigned layer,
                        int block, UINT64 weight, int persistent,
                        const wchar_t *description,
                        const FWPM_FILTER_CONDITION0 *conds, UINT32 count)
{
    FWPM_FILTER0 f;
    DWORD rc;

    if (key >= MW_WFP_MAX_FILTERS) {
        b->failed = 1;
        return ERROR_INVALID_PARAMETER;
    }
    memset(&f, 0, sizeof f);
    f.filterKey = filter_key(key);
    f.displayData.name = (wchar_t *)b->name;
    f.displayData.description = (wchar_t *)description;
    f.flags = persistent ? MW_WFP_FILTER_FLAG_PERSISTENT : 0;
    f.providerKey = (GUID *)&mw_provider_key;
    f.layerKey = *layer_guid(layer);
    f.subLayerKey = mw_sublayer_key;
    f.weight.type = FWP_UINT64;
    f.weight.uint64 = &weight;
    f.numFilterConditions = count;
    f.filterCondition = (FWPM_FILTER_CONDITION0 *)conds;
    f.action.type = block ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT;
    rc = FwpmFilterAdd0(b->engine, &f, NULL, NULL);
    if (rc != ERROR_SUCCESS)
        b->failed = 1;
    return rc;
}

static int add_pin_conditions(struct build *b, const mw_wfp_plan_entry *e,
                              FWPM_FILTER_CONDITION0 c[3])
{
    FWP_BYTE_ARRAY16 v6;
    UINT32 v4 = 0;
    UINT16 port = (UINT16)e->port;
    UINT8 proto = (UINT8)e->proto;

    memset(c, 0, sizeof(FWPM_FILTER_CONDITION0) * 3);
    if (e->layer == MW_WFP_LAYER_V6_CONNECT) {
        struct in6_addr a;

        if (inet_pton(AF_INET6, e->addr, &a) != 1)
            return 0;
        memcpy(v6.byteArray16, &a, sizeof v6.byteArray16);
        c[0].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
        c[0].conditionValue.byteArray16 = &v6;
    } else {
        struct in_addr a;

        if (inet_pton(AF_INET, e->addr, &a) != 1)
            return 0;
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
    c[2].conditionValue.uint8 = proto;
    (void)b;
    return 1;
}

static void add_plan_entry(struct build *b, const mw_wfp_plan *plan,
                           const mw_wfp_plan_entry *e)
{
    FWPM_FILTER_CONDITION0 c[3];
    wchar_t meta[96];
    const wchar_t *desc = NULL;
    FWP_BYTE_BLOB *app_id = NULL;
    wchar_t wide_app[MW_WFP_APP_MAX];
    const char *app_path = NULL;

    if (e->key == 0 && plan->metadata[0] != '\0') {
        if (utf8_to_wide(plan->metadata, meta,
                         sizeof meta / sizeof meta[0]) != MW_OK) {
            b->failed = 1;
            return;
        }
        desc = meta;
    }
    switch (e->kind) {
    case MW_WFP_PLAN_BLOCK_ALL:
    case MW_WFP_PLAN_BLOCKED_BLOCK:
    case MW_WFP_PLAN_IPV6_DROP:
        (void)add_filter(b, e->key, e->layer, e->block, e->weight,
                         e->persistent, desc, NULL, 0);
        return;
    case MW_WFP_PLAN_LOOPBACK:
        memset(c, 0, sizeof c[0]);
        c[0].fieldKey = mw_cond_flags;
        c[0].matchType = FWP_MATCH_FLAGS_ALL_SET;
        c[0].conditionValue.type = FWP_UINT32;
        c[0].conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
        (void)add_filter(b, e->key, e->layer, e->block, e->weight,
                         e->persistent, desc, c, 1);
        return;
    case MW_WFP_PLAN_PIN:
        if (!add_pin_conditions(b, e, c)) {
            b->failed = 1;
            return;
        }
        (void)add_filter(b, e->key, e->layer, e->block, e->weight,
                         e->persistent, desc, c, 3);
        return;
    case MW_WFP_PLAN_DNS_DROP:
        memset(c, 0, sizeof c);
        c[0].fieldKey = mw_cond_remote_port;
        c[0].matchType = FWP_MATCH_EQUAL;
        c[0].conditionValue.type = FWP_UINT16;
        c[0].conditionValue.uint16 = (UINT16)e->port;
        c[1].fieldKey = mw_cond_protocol;
        c[1].matchType = FWP_MATCH_EQUAL;
        c[1].conditionValue.type = FWP_UINT8;
        c[1].conditionValue.uint8 = (UINT8)e->proto;
        (void)add_filter(b, e->key, e->layer, e->block, e->weight,
                         e->persistent, desc, c, 2);
        return;
    case MW_WFP_PLAN_DAEMON:
        app_path = plan->daemon_path;
        break;
    case MW_WFP_PLAN_APP:
        if (e->app_index >= plan->app_count) {
            b->failed = 1;
            return;
        }
        app_path = plan->apps[e->app_index];
        break;
    case MW_WFP_PLAN_EXEMPT_IF:
    case MW_WFP_PLAN_TUNNEL_IF: {
        UINT64 luid = e->luid;

        memset(c, 0, sizeof c[0]);
        c[0].fieldKey = mw_cond_local_if;
        c[0].matchType = FWP_MATCH_EQUAL;
        c[0].conditionValue.type = FWP_UINT64;
        c[0].conditionValue.uint64 = &luid;
        (void)add_filter(b, e->key, e->layer, e->block, e->weight,
                         e->persistent, desc, c, 1);
        return;
    }
    case MW_WFP_PLAN_LAN:
        memset(c, 0, sizeof c[0]);
        c[0].fieldKey = mw_cond_remote_addr;
        c[0].matchType = FWP_MATCH_EQUAL;
        if (e->layer == MW_WFP_LAYER_V4_CONNECT ||
            e->layer == MW_WFP_LAYER_V4_ACCEPT) {
            FWP_V4_ADDR_AND_MASK m = {e->lan_addr, e->lan_mask};

            c[0].conditionValue.type = FWP_V4_ADDR_MASK;
            c[0].conditionValue.v4AddrMask = &m;
            (void)add_filter(b, e->key, e->layer, e->block, e->weight,
                             e->persistent, desc, c, 1);
        } else {
            FWP_V6_ADDR_AND_MASK m;

            memset(&m, 0, sizeof m);
            memcpy(m.addr, e->lan6_addr, sizeof m.addr);
            m.prefixLength = e->lan6_mask;
            c[0].conditionValue.type = FWP_V6_ADDR_MASK;
            c[0].conditionValue.v6AddrMask = &m;
            (void)add_filter(b, e->key, e->layer, e->block, e->weight,
                             e->persistent, desc, c, 1);
        }
        return;
    }

    /* APP and DAEMON share the ALE_APP_ID condition. App filters carry the
     * path in their description so live truth can report neutral user rules
     * (WFP has no reverse app-id-to-file API). */
    if (!app_path || !app_path[0] ||
        utf8_to_wide(app_path, wide_app,
                     sizeof wide_app / sizeof wide_app[0]) != MW_OK ||
        FwpmGetAppIdFromFileName0(wide_app, &app_id) != ERROR_SUCCESS) {
        b->failed = 1;
        return;
    }
    if (e->kind == MW_WFP_PLAN_APP)
        desc = wide_app;
    memset(c, 0, sizeof c[0]);
    c[0].fieldKey = mw_cond_ale_app_id;
    c[0].matchType = FWP_MATCH_EQUAL;
    c[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    c[0].conditionValue.byteBlob = app_id;
    (void)add_filter(b, e->key, e->layer, e->block, e->weight,
                     e->persistent, desc, c, 1);
    FwpmFreeMemory0((void **)&app_id);
}

static mw_err build_plan_filters(HANDLE engine, const wchar_t *name,
                                 const mw_wfp_plan *plan)
{
    struct build b;
    size_t i;

    memset(&b, 0, sizeof b);
    b.engine = engine;
    b.name = name;
    for (i = 0; i < plan->count && !b.failed; i++)
        add_plan_entry(&b, plan, &plan->entries[i]);
    return b.failed ? MW_ERR_IO : MW_OK;
}

static mw_err delete_key_range(HANDLE engine, unsigned first, unsigned end)
{
    unsigned i;

    for (i = first; i < end && i < MW_WFP_MAX_FILTERS; i++) {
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

static int key0_present(HANDLE engine)
{
    GUID key = filter_key(0);
    FWPM_FILTER0 *filter = NULL;
    DWORD rc = FwpmFilterGetByKey0(engine, &key, &filter);

    if (rc == ERROR_SUCCESS) {
        FwpmFreeMemory0((void **)&filter);
        return 1;
    }
    return not_found(rc) ? 0 : -1;
}

static mw_err apply_plans(struct wfp_ctx *w, const mw_wfp_plan *policy_plan,
                          const mw_wfp_plan *app_plan, int reset_apps)
{
    mw_err rc = MW_OK;
    DWORD trc;

    if (!lock_ctx(w))
        return MW_ERR_IO;
    if (FwpmTransactionBegin0(w->engine, 0) != ERROR_SUCCESS) {
        unlock_ctx(w);
        return MW_ERR_IO;
    }
    if (policy_plan) {
        rc = delete_key_range(w->engine, 0, MW_WFP_PLAN_KEY_APP);
    } else if (app_plan) {
        int k0 = key0_present(w->engine);

        if (k0 < 0)
            rc = MW_ERR_IO;
        else if (!k0) {
            /* Pre-WP9b app-only rules used keys 1..128 with no key 0. */
            rc = delete_key_range(w->engine, 1, 129);
        }
    }
    if (rc == MW_OK && (app_plan || reset_apps))
        rc = delete_key_range(w->engine, MW_WFP_PLAN_KEY_APP,
                              MW_WFP_MAX_FILTERS);
    if (rc == MW_OK && !ensure_provider(w->engine, w->name))
        rc = MW_ERR_IO;
    if (rc == MW_OK && policy_plan)
        rc = build_plan_filters(w->engine, w->name, policy_plan);
    if (rc == MW_OK && app_plan)
        rc = build_plan_filters(w->engine, w->name, app_plan);
    if (rc != MW_OK) {
        (void)FwpmTransactionAbort0(w->engine);
        unlock_ctx(w);
        return rc;
    }
    trc = FwpmTransactionCommit0(w->engine);
    if (trc != ERROR_SUCCESS) {
        (void)FwpmTransactionAbort0(w->engine);
        rc = MW_ERR_IO;
    }
    unlock_ctx(w);
    return rc;
}

static mw_err rules_to_policy(const mw_wfp_rules *rules, mw_fw_policy *pol,
                              int *armed, int *has_block, int *has_app)
{
    size_t i;

    memset(pol, 0, sizeof *pol);
    *armed = 0;
    *has_block = 0;
    *has_app = 0;
    for (i = 0; i < rules->count; i++) {
        const mw_wfp_rule *r = &rules->rules[i];

        switch (r->type) {
        case MW_WFP_RULE_BLOCK:
            *has_block = 1;
            break;
        case MW_WFP_RULE_ARMED:
            *armed = 1;
            break;
        case MW_WFP_RULE_DNS_TAKEOVER:
            pol->dns_takeover = 1;
            break;
        case MW_WFP_RULE_IPV6_ALLOW_TUNNEL:
            pol->ipv6_allow_tunnel = 1;
            break;
        case MW_WFP_RULE_LOOPBACK:
            break;
        case MW_WFP_RULE_LAN:
            pol->allow_lan = 1;
            break;
        case MW_WFP_RULE_PIN:
            if (pol->pin_count >= MW_FW_MAX_PINS)
                return MW_ERR_RANGE;
            memcpy(pol->pins[pol->pin_count].addr, r->addr,
                   strlen(r->addr) + 1);
            pol->pins[pol->pin_count].port = r->port;
            pol->pin_count++;
            break;
        case MW_WFP_RULE_IF:
            if (pol->exempt_count >= MW_FW_MAX_EXEMPT ||
                strlen(r->ifname) >= MW_FW_IFNAME_MAX)
                return MW_ERR_RANGE;
            memcpy(pol->exempt[pol->exempt_count], r->ifname,
                   strlen(r->ifname) + 1);
            pol->exempt_count++;
            break;
        case MW_WFP_RULE_APP_BLOCK:
        case MW_WFP_RULE_APP_ALLOW:
            *has_app = 1;
            break;
        }
    }
    return MW_OK;
}

static mw_err build_policy_from_text(const char *self,
                                     const mw_wfp_iface_luid *ifaces,
                                     size_t iface_count,
                                     const mw_wfp_rules *rules, int armed,
                                     mw_wfp_plan **out)
{
    mw_fw_policy pol;
    int dummy_armed = 0, has_block = 0, has_app = 0;
    mw_wfp_plan *plan;
    mw_err rc;

    rc = rules_to_policy(rules, &pol, &dummy_armed, &has_block, &has_app);
    if (rc != MW_OK)
        return rc;
    (void)dummy_armed;
    (void)has_block;
    (void)has_app;
    plan = calloc(1, sizeof *plan);
    if (!plan)
        return MW_ERR_NOMEM;
    rc = mw_wfp_plan_policy(&pol, armed, self, ifaces, iface_count, plan);
    if (rc != MW_OK) {
        free(plan);
        return rc;
    }
    *out = plan;
    return MW_OK;
}

static mw_err wfp_apply(void *ctx, const char *ruleset)
{
    struct wfp_ctx *w = ctx;
    mw_wfp_rules rules;
    mw_wfp_iface_luid *ifaces = NULL;
    size_t iface_count = 0;
    mw_wfp_plan *policy_plan = NULL;
    mw_wfp_plan *app_plan = NULL;
    char self[MW_WFP_APP_MAX];
    int has_block = 0, has_app = 0;
    size_t i;
    mw_err rc;

    if (!ruleset || mw_wfp_rules_parse(ruleset, &rules) != MW_OK)
        return MW_ERR_INVALID;
    for (i = 0; i < rules.count; i++) {
        if (rules.rules[i].type == MW_WFP_RULE_BLOCK)
            has_block = 1;
        if (rules.rules[i].type == MW_WFP_RULE_APP_BLOCK ||
            rules.rules[i].type == MW_WFP_RULE_APP_ALLOW)
            has_app = 1;
    }
    if (has_block) {
        int armed = 0;

        for (i = 0; i < rules.count; i++) {
            if (rules.rules[i].type == MW_WFP_RULE_ARMED)
                armed = 1;
        }
        rc = self_path(self, sizeof self);
        if (rc != MW_OK)
            return rc;
        rc = iface_list(&ifaces, &iface_count);
        if (rc != MW_OK)
            return rc;
        rc = build_policy_from_text(self, ifaces, iface_count, &rules, armed,
                                    &policy_plan);
        free(ifaces);
        if (rc != MW_OK)
            return rc;
    }
    if (has_app) {
        app_plan = calloc(1, sizeof *app_plan);
        if (!app_plan) {
            free(policy_plan);
            return MW_ERR_NOMEM;
        }
        rc = mw_wfp_plan_apps(&rules, app_plan);
        if (rc != MW_OK) {
            free(policy_plan);
            free(app_plan);
            return rc;
        }
    }
    if (!policy_plan && !app_plan)
        return MW_ERR_INVALID;
    /* A text ruleset is a complete replacement: even when it has no app
     * rules, stale app-key filters from a previous apply must be removed. */
    rc = apply_plans(w, policy_plan, app_plan, 1);
    free(policy_plan);
    free(app_plan);
    return rc;
}

static mw_err wfp_apply_policy(void *ctx, const mw_fw_policy *policy,
                               int armed,
                               const mw_fw_user_rules *user_rules)
{
    struct wfp_ctx *w = ctx;
    mw_wfp_iface_luid *ifaces = NULL;
    size_t iface_count = 0;
    mw_wfp_plan *plan = NULL, *app_plan = NULL;
    char self[MW_WFP_APP_MAX];
    mw_err rc;

    rc = self_path(self, sizeof self);
    if (rc != MW_OK)
        return rc;
    rc = iface_list(&ifaces, &iface_count);
    if (rc != MW_OK)
        return rc;
    plan = calloc(1, sizeof *plan);
    if (!plan) {
        free(ifaces);
        return MW_ERR_NOMEM;
    }
    rc = mw_wfp_plan_policy(policy, armed, self, ifaces, iface_count, plan);
    free(ifaces);
    if (rc == MW_OK && user_rules && user_rules->count != 0) {
        app_plan = calloc(1, sizeof *app_plan);
        if (!app_plan)
            rc = MW_ERR_NOMEM;
        else
            rc = mw_wfp_plan_user_apps(user_rules, app_plan);
    }
    if (rc == MW_OK)
        rc = apply_plans(w, plan, app_plan, 1);
    free(plan);
    free(app_plan);
    return rc;
}

static mw_err wfp_clear(void *ctx)
{
    struct wfp_ctx *w = ctx;
    mw_err rc;
    DWORD trc, d;

    if (!lock_ctx(w))
        return MW_ERR_IO;
    if (FwpmTransactionBegin0(w->engine, 0) != ERROR_SUCCESS) {
        unlock_ctx(w);
        return MW_ERR_IO;
    }
    rc = delete_key_range(w->engine, 0, MW_WFP_MAX_FILTERS);
    if (rc == MW_OK) {
        d = FwpmSubLayerDeleteByKey0(w->engine, &mw_sublayer_key);
        if (d != ERROR_SUCCESS && !not_found(d))
            rc = MW_ERR_IO;
    }
    if (rc == MW_OK) {
        d = FwpmProviderDeleteByKey0(w->engine, &mw_provider_key);
        if (d != ERROR_SUCCESS && !not_found(d))
            rc = MW_ERR_IO;
    }
    if (rc != MW_OK) {
        (void)FwpmTransactionAbort0(w->engine);
        unlock_ctx(w);
        return rc;
    }
    trc = FwpmTransactionCommit0(w->engine);
    if (trc != ERROR_SUCCESS) {
        (void)FwpmTransactionAbort0(w->engine);
        rc = MW_ERR_IO;
    }
    unlock_ctx(w);
    return rc;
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

static mw_err wfp_read_live(const void *ctx, char *out, size_t cap)
{
    (void)ctx;
    (void)out;
    (void)cap;
    return MW_ERR_UNSUPPORTED;
}

/* ---- live truth reconstruction ---- */

static int fetch_filter(HANDLE engine, unsigned key, FWPM_FILTER0 **out)
{
    GUID k = filter_key(key);
    DWORD rc;

    *out = NULL;
    if (key >= MW_WFP_MAX_FILTERS)
        return -1;
    rc = FwpmFilterGetByKey0(engine, &k, out);
    if (not_found(rc))
        return 0;
    if (rc != ERROR_SUCCESS || !*out)
        return -1;
    if (!(*out)->providerKey ||
        memcmp((*out)->providerKey, &mw_provider_key, sizeof(GUID)) != 0 ||
        memcmp(&(*out)->subLayerKey, &mw_sublayer_key, sizeof(GUID)) != 0) {
        FwpmFreeMemory0((void **)out);
        *out = NULL;
        return -1;
    }
    return 1;
}

static void drop_filter(FWPM_FILTER0 **f)
{
    if (f && *f) {
        FwpmFreeMemory0((void **)f);
        *f = NULL;
    }
}

static int filter_shape(const FWPM_FILTER0 *f, unsigned layer, int block)
{
    if (!f || memcmp(&f->layerKey, layer_guid(layer), sizeof(GUID)) != 0)
        return 0;
    return f->action.type ==
           (block ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT);
}

static int filter_persistent(const FWPM_FILTER0 *f)
{
    return f && (f->flags & MW_WFP_FILTER_FLAG_PERSISTENT) != 0;
}

static int filter_weight_is(const FWPM_FILTER0 *f, UINT64 expected)
{
    return f && f->weight.type == FWP_UINT64 && f->weight.uint64 &&
           *f->weight.uint64 == expected;
}

static int filter_is(const FWPM_FILTER0 *f, unsigned layer, int block,
                     int persistent, UINT64 weight)
{
    return filter_shape(f, layer, block) &&
           (persistent ? filter_persistent(f) : !filter_persistent(f)) &&
           filter_weight_is(f, weight);
}

static const FWPM_FILTER_CONDITION0 *find_cond(const FWPM_FILTER0 *f,
                                               const GUID *field)
{
    UINT32 i;

    if (!f || !f->filterCondition)
        return NULL;
    for (i = 0; i < f->numFilterConditions; i++) {
        if (memcmp(&f->filterCondition[i].fieldKey, field, sizeof *field) ==
            0)
            return &f->filterCondition[i];
    }
    return NULL;
}

static int cond_u64(const FWPM_FILTER0 *f, const GUID *field, uint64_t *out)
{
    const FWPM_FILTER_CONDITION0 *c = find_cond(f, field);

    if (!c || c->matchType != FWP_MATCH_EQUAL ||
        c->conditionValue.type != FWP_UINT64 || !c->conditionValue.uint64)
        return 0;
    *out = *c->conditionValue.uint64;
    return 1;
}

static int cond_uint16(const FWPM_FILTER0 *f, const GUID *field, UINT16 *out)
{
    const FWPM_FILTER_CONDITION0 *c = find_cond(f, field);

    if (!c || c->matchType != FWP_MATCH_EQUAL ||
        c->conditionValue.type != FWP_UINT16)
        return 0;
    *out = c->conditionValue.uint16;
    return 1;
}

static int cond_uint8(const FWPM_FILTER0 *f, const GUID *field, UINT8 *out)
{
    const FWPM_FILTER_CONDITION0 *c = find_cond(f, field);

    if (!c || c->matchType != FWP_MATCH_EQUAL ||
        c->conditionValue.type != FWP_UINT8)
        return 0;
    *out = c->conditionValue.uint8;
    return 1;
}

static int cond_app_id(const FWPM_FILTER0 *f)
{
    const FWPM_FILTER_CONDITION0 *c = find_cond(f, &mw_cond_ale_app_id);

    return f && f->numFilterConditions == 1 && c &&
           c->matchType == FWP_MATCH_EQUAL &&
           c->conditionValue.type == FWP_BYTE_BLOB_TYPE &&
           c->conditionValue.byteBlob &&
           c->conditionValue.byteBlob->size > 0;
}

static int check_plain(HANDLE engine, unsigned key, unsigned layer, int block,
                       int persistent, UINT64 weight)
{
    FWPM_FILTER0 *f = NULL;
    int r = fetch_filter(engine, key, &f);

    if (r != 1)
        return r;
    r = filter_is(f, layer, block, persistent, weight) &&
        f->numFilterConditions == 0;
    drop_filter(&f);
    return r ? 1 : -1;
}

static int check_loopback(HANDLE engine, unsigned key, unsigned layer)
{
    FWPM_FILTER0 *f = NULL;
    const FWPM_FILTER_CONDITION0 *c;
    int r = fetch_filter(engine, key, &f);

    if (r != 1)
        return r;
    c = find_cond(f, &mw_cond_flags);
    r = filter_is(f, layer, 0, 1, MW_WFP_W_LOOPBACK) &&
        f->numFilterConditions == 1 && c &&
        c->matchType == FWP_MATCH_FLAGS_ALL_SET &&
        c->conditionValue.type == FWP_UINT32 &&
        c->conditionValue.uint32 == FWP_CONDITION_FLAG_IS_LOOPBACK;
    drop_filter(&f);
    return r ? 1 : -1;
}

static int check_daemon(HANDLE engine, unsigned key, unsigned layer)
{
    FWPM_FILTER0 *f = NULL;
    int r = fetch_filter(engine, key, &f);

    if (r != 1)
        return r;
    r = filter_is(f, layer, 0, 0, MW_WFP_W_DAEMON) && cond_app_id(f);
    drop_filter(&f);
    return r ? 1 : -1;
}

static int addr_to_text(int v6, const void *addr, char *out, size_t cap)
{
    WSADATA wsa;
    int ok = 0;

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 0;
    if (InetNtopA(v6 ? AF_INET6 : AF_INET, addr, out, (DWORD)cap) != NULL)
        ok = 1;
    WSACleanup();
    return ok;
}

static int cond_pin_addr(const FWPM_FILTER0 *f, int v6, char *out,
                         size_t cap)
{
    const FWPM_FILTER_CONDITION0 *c = find_cond(f, &mw_cond_remote_addr);

    if (!c || c->matchType != FWP_MATCH_EQUAL)
        return 0;
    if (!v6) {
        struct in_addr a;
        UINT32 host;

        if (c->conditionValue.type != FWP_UINT32)
            return 0;
        host = c->conditionValue.uint32;
        a.s_addr = htonl(host);
        return addr_to_text(0, &a, out, cap);
    }
    if (c->conditionValue.type != FWP_BYTE_ARRAY16_TYPE ||
        !c->conditionValue.byteArray16)
        return 0;
    return addr_to_text(1, c->conditionValue.byteArray16->byteArray16, out,
                        cap);
}

static int meta_field(const char *p, const char *field, int *val,
                      const char **next)
{
    size_t n = strlen(field);

    if (strncmp(p, field, n) != 0)
        return 0;
    p += n;
    if (*p != '0' && *p != '1')
        return 0;
    *val = *p - '0';
    p++;
    if (*p != '\0' && *p != ':')
        return 0;
    *next = p;
    return 1;
}

static int parse_metadata(const char *text, int *armed, int *lan, int *dns,
                          int *v6tun)
{
    static const char prefix[] = "mw-wfp-policy:v1:";
    const char *p = text;

    if (strncmp(p, prefix, sizeof prefix - 1) != 0)
        return 0;
    p += sizeof prefix - 1;
    if (!meta_field(p, "armed=", armed, &p))
        return 0;
    if (*p != ':')
        return 0;
    if (!meta_field(p + 1, "lan=", lan, &p))
        return 0;
    if (*p != ':')
        return 0;
    if (!meta_field(p + 1, "dns=", dns, &p))
        return 0;
    if (*p != ':')
        return 0;
    if (!meta_field(p + 1, "v6tun=", v6tun, &p))
        return 0;
    return *p == '\0';
}

static int read_metadata(HANDLE engine, int *armed, int *lan, int *dns,
                         int *v6tun)
{
    FWPM_FILTER0 *f = NULL;
    char text[128];
    int r, ok = 0;

    r = fetch_filter(engine, 0, &f);
    if (r != 1)
        return r;
    if (filter_shape(f, MW_WFP_LAYER_V4_CONNECT, 1) &&
        filter_persistent(f) && f->numFilterConditions == 0 &&
        f->weight.type == FWP_UINT64 && f->weight.uint64 &&
        *f->weight.uint64 == MW_WFP_W_BASE_BLOCK &&
        f->displayData.description &&
        wide_to_utf8(f->displayData.description, text, sizeof text) ==
            MW_OK &&
        parse_metadata(text, armed, lan, dns, v6tun))
        ok = 1;
    drop_filter(&f);
    return ok ? 1 : 0;
}

static int check_dns_filter(HANDLE engine, unsigned key, unsigned layer,
                            unsigned port, int proto)
{
    FWPM_FILTER0 *f = NULL;
    UINT16 got_port = 0;
    UINT8 got_proto = 0;
    int r = fetch_filter(engine, key, &f);

    if (r != 1)
        return r;
    r = filter_is(f, layer, 1, 1, MW_WFP_W_DNS_DROP) &&
        f->numFilterConditions == 2 &&
        cond_uint16(f, &mw_cond_remote_port, &got_port) &&
        cond_uint8(f, &mw_cond_protocol, &got_proto) &&
        got_port == (UINT16)port && got_proto == (UINT8)proto;
    drop_filter(&f);
    return r ? 1 : -1;
}

static int extract_pins(HANDLE engine, mw_fw_live *out)
{
    unsigned p, k;

    for (p = 0; p < MW_FW_MAX_PINS; p++) {
        unsigned base = MW_WFP_PLAN_KEY_PIN + p * 4u;
        int present[4] = {0, 0, 0, 0};
        int valid[4] = {1, 1, 1, 1};
        char addr[4][MW_FW_ADDR_MAX];
        unsigned ports[4] = {0, 0, 0, 0};
        int v4_any = 0, v6_any = 0, v4_ok = 1, v6_ok = 1;

        memset(addr, 0, sizeof addr);
        for (k = 0; k < 4; k++) {
            FWPM_FILTER0 *f = NULL;
            int r = fetch_filter(engine, base + k, &f);
            UINT16 port = 0;
            UINT8 proto = 0;

            if (r < 0)
                return 0;
            if (r == 0)
                continue;
            present[k] = 1;
            if (k < 2)
                v4_any = 1;
            else
                v6_any = 1;
            if (!filter_is(f,
                           k < 2 ? MW_WFP_LAYER_V4_CONNECT
                                 : MW_WFP_LAYER_V6_CONNECT,
                           0, 1, MW_WFP_W_PIN) ||
                f->numFilterConditions != 3 ||
                !cond_uint16(f, &mw_cond_remote_port, &port) ||
                !cond_uint8(f, &mw_cond_protocol, &proto) ||
                proto != ((k & 1) ? 17 : 6) ||
                !cond_pin_addr(f, k >= 2, addr[k], sizeof addr[k])) {
                valid[k] = 0;
            } else {
                ports[k] = port;
            }
            if (k < 2 && !valid[k])
                v4_ok = 0;
            if (k >= 2 && !valid[k])
                v6_ok = 0;
            drop_filter(&f);
        }
        if (!v4_any && !v6_any)
            continue;
        if ((v4_any && v6_any) || (v4_any && !v4_ok) || (v6_any && !v6_ok))
            return 0;
        if (v4_any && (!present[0] || !present[1]))
            return 0;
        if (v6_any && (!present[2] || !present[3]))
            return 0;
        if (out->pin_count >= MW_FW_MAX_PINS)
            return 0;
        {
            unsigned a = v4_any ? 0u : 2u;

            if (ports[a] == 0 || ports[a] != ports[a + 1] ||
                strcmp(addr[a], addr[a + 1]) != 0)
                return 0;
            memcpy(out->pins[out->pin_count].addr, addr[a],
                   strlen(addr[a]) + 1);
            out->pins[out->pin_count].port = ports[a];
            out->pin_count++;
        }
    }
    return 1;
}

static int extract_exempt(HANDLE engine, mw_fw_live *out)
{
    unsigned s, l;

    for (s = 0; s < MW_FW_MAX_EXEMPT; s++) {
        unsigned base = MW_WFP_PLAN_KEY_EXEMPT + s * 4u;
        uint64_t luid = 0;
        int present = 0;

        for (l = 0; l < 4; l++) {
            FWPM_FILTER0 *f = NULL;
            uint64_t got = 0;
            int r = fetch_filter(engine, base + l, &f);

            if (r < 0)
                return 0;
            if (r == 0)
                continue;
            present++;
            if (!filter_is(f, l, 0, 0, MW_WFP_W_EXEMPT) ||
                f->numFilterConditions != 1 ||
                !cond_u64(f, &mw_cond_local_if, &got) ||
                (luid != 0 && got != luid)) {
                drop_filter(&f);
                return 0;
            }
            luid = got;
            drop_filter(&f);
        }
        if (present == 0)
            continue;
        if (present != 4 || out->exempt_count >= MW_FW_MAX_EXEMPT)
            return 0;
        if (alias_from_luid(luid, out->exempt[out->exempt_count],
                            sizeof out->exempt[0]) != MW_OK)
            return 0;
        out->exempt_count++;
    }
    return 1;
}

static int extract_lan(HANDLE engine, int armed, int *allow_lan)
{
    unsigned i, present = 0;
    UINT64 weight = armed ? MW_WFP_W_ARMED_TUN : MW_WFP_W_BLOCKED_TUN;

    for (i = 0; i < 12; i++) {
        FWPM_FILTER0 *f = NULL;
        const FWPM_FILTER_CONDITION0 *c;
        int r = fetch_filter(engine, MW_WFP_PLAN_KEY_LAN + i, &f);
        unsigned layer = i < 8 ? (i % 2 == 0 ? MW_WFP_LAYER_V4_CONNECT
                                             : MW_WFP_LAYER_V4_ACCEPT)
                               : ((i - 8) % 2 == 0
                                      ? MW_WFP_LAYER_V6_CONNECT
                                      : MW_WFP_LAYER_V6_ACCEPT);
        int ok = 0;

        if (r < 0)
            return 0;
        if (r == 0)
            continue;
        present++;
        c = find_cond(f, &mw_cond_remote_addr);
        if (filter_is(f, layer, 0, 1, weight) && f->numFilterConditions == 1 &&
            c && c->matchType == FWP_MATCH_EQUAL) {
            if (i < 8) {
                uint32_t ea = 0, em = 0;

                ok = mw_wfp_plan_lan_v4(i / 2, &ea, &em) &&
                     c->conditionValue.type == FWP_V4_ADDR_MASK &&
                     c->conditionValue.v4AddrMask != NULL &&
                     c->conditionValue.v4AddrMask->addr == ea &&
                     c->conditionValue.v4AddrMask->mask == em;
            } else {
                unsigned char ea[16], ep = 0;

                ok = mw_wfp_plan_lan_v6((i - 8) / 2, ea, &ep) &&
                     c->conditionValue.type == FWP_V6_ADDR_MASK &&
                     c->conditionValue.v6AddrMask != NULL &&
                     c->conditionValue.v6AddrMask->prefixLength == ep &&
                     memcmp(c->conditionValue.v6AddrMask->addr, ea, 16) == 0;
            }
        }
        drop_filter(&f);
        if (!ok)
            return 0;
    }
    if (present != 0 && present != 12)
        return 0;
    *allow_lan = present == 12;
    return 1;
}

static int extract_tunnels(HANDLE engine, int armed, int v6tun,
                           const mw_wfp_iface_luid *ifaces, size_t iface_count,
                           mw_fw_live *out)
{
    uint64_t tun[MW_WFP_MAX_TUNNEL_IF];
    size_t n = 0, i, j;
    int v4_all = 1, v6_all = 1, any_v4 = 0, any_v6 = 0;
    unsigned s;

    for (i = 0; i < iface_count && n < MW_WFP_MAX_TUNNEL_IF; i++) {
        if (!ifaces[i].tunnel)
            continue;
        tun[n++] = ifaces[i].luid;
    }
    for (i = 1; i < n; i++) {
        uint64_t key = tun[i];

        j = i;
        while (j > 0 && tun[j - 1] > key) {
            tun[j] = tun[j - 1];
            j--;
        }
        tun[j] = key;
    }
    for (s = 0; s < MW_WFP_MAX_TUNNEL_IF; s++) {
        unsigned base = MW_WFP_PLAN_KEY_TUNNEL + s * 4u;
        unsigned k;

        for (k = 0; k < 4; k++) {
            FWPM_FILTER0 *f = NULL;
            uint64_t got = 0;
            int r = fetch_filter(engine, base + k, &f);
            int want_v4 = k < 2;
            unsigned want_layer =
                k == 0 ? MW_WFP_LAYER_V4_CONNECT
                : k == 1 ? MW_WFP_LAYER_V4_ACCEPT
                : k == 2 ? MW_WFP_LAYER_V6_CONNECT
                         : MW_WFP_LAYER_V6_ACCEPT;

            if (r < 0)
                return 0;
            if (r == 0) {
                if (s < n) {
                    if (want_v4 && armed)
                        v4_all = 0;
                    if (!want_v4 && v6tun)
                        v6_all = 0;
                }
                continue;
            }
            if (!filter_is(f, want_layer, 0, 0,
                           armed ? MW_WFP_W_ARMED_TUN
                                 : MW_WFP_W_BLOCKED_TUN) ||
                f->numFilterConditions != 1 ||
                !cond_u64(f, &mw_cond_local_if, &got)) {
                drop_filter(&f);
                return 0;
            }
            drop_filter(&f);
            if (s >= n || got != tun[s])
                return 0;
            if (want_v4)
                any_v4 = 1;
            else
                any_v6 = 1;
        }
    }
    if (armed)
        out->ipv4_tunnel = v4_all ? 1 : 0;
    else
        out->ipv4_tunnel = any_v4 ? 1 : 0;
    out->ipv6_allow_tunnel =
        v6tun ? (v6_all ? 1 : 0) : (any_v6 ? 1 : 0);
    return 1;
}

static int app_filter_path(const FWPM_FILTER0 *f, char *out, size_t cap)
{
    char utf8[MW_WFP_APP_MAX], normalized[MW_WFP_APP_MAX];
    wchar_t wide[MW_WFP_APP_MAX];
    const FWPM_FILTER_CONDITION0 *c;
    FWP_BYTE_BLOB *app_id = NULL;
    size_t i, len;

    if (!f || !cond_app_id(f) || !f->displayData.description)
        return 0;
    if (wide_to_utf8(f->displayData.description, utf8, sizeof utf8) !=
        MW_OK)
        return 0;
    if (!mw_wfp_app_path_valid(utf8) ||
        utf8_to_wide(utf8, wide, sizeof wide / sizeof wide[0]) != MW_OK)
        return 0;
    if (FwpmGetAppIdFromFileName0(wide, &app_id) != ERROR_SUCCESS)
        return 0;
    c = find_cond(f, &mw_cond_ale_app_id);
    if (!c || !c->conditionValue.byteBlob ||
        c->conditionValue.byteBlob->size != app_id->size ||
        (app_id->size != 0 &&
         memcmp(c->conditionValue.byteBlob->data, app_id->data,
                app_id->size) != 0)) {
        FwpmFreeMemory0((void **)&app_id);
        return 0;
    }
    FwpmFreeMemory0((void **)&app_id);
    len = strlen(utf8);
    if (len >= sizeof normalized)
        return 0;
    for (i = 0; i < len; i++)
        normalized[i] = utf8[i] == '\\' ? '/' : utf8[i];
    normalized[len] = '\0';
    if (len == 0 || len >= cap || !mw_fw_win_exec_path_valid(normalized))
        return 0;
    memcpy(out, normalized, len + 1);
    return 1;
}

/* Reconstructs the neutral user app rules from the reserved app key range.
 * Any malformed, incomplete or out-of-order filter pair fails the whole live
 * parse so truth reports unknown instead of a false match. */
static int extract_user_apps(HANDLE engine, mw_fw_live *out)
{
    unsigned i;
    int gap = 0;

    for (i = 0; i < MW_WFP_MAX_APPS; i++) {
        unsigned base = MW_WFP_PLAN_KEY_APP + i * 2u;
        uint64_t weight = MW_WFP_W_APP_BASE -
                          (uint64_t)i * MW_WFP_W_APP_STEP;
        FWPM_FILTER0 *f4 = NULL, *f6 = NULL;
        int r4 = fetch_filter(engine, base, &f4);
        int r6 = fetch_filter(engine, base + 1u, &f6);
        char p[MW_FW_CGROUP_MAX];

        if (r4 < 0 || r6 < 0) {
            drop_filter(&f4);
            drop_filter(&f6);
            return 0;
        }
        if (r4 == 0 && r6 == 0) {
            gap = 1;
            continue;
        }
        if (gap || out->user_rules.count >= MW_FW_MAX_USER_RULES) {
            drop_filter(&f4);
            drop_filter(&f6);
            return 0;
        }
        if (r4 == 1 && r6 == 1) {
            char p6[MW_FW_CGROUP_MAX];
            mw_fw_user_rule *ur;

            if (!filter_is(f4, MW_WFP_LAYER_V4_CONNECT, 1, 1, weight) ||
                !filter_is(f6, MW_WFP_LAYER_V6_CONNECT, 1, 1, weight) ||
                !app_filter_path(f4, p, sizeof p) ||
                !app_filter_path(f6, p6, sizeof p6) ||
                strcmp(p, p6) != 0) {
                drop_filter(&f4);
                drop_filter(&f6);
                return 0;
            }
            ur = &out->user_rules.items[out->user_rules.count++];
            ur->direct = 0;
            memcpy(ur->cgroup, p, strlen(p) + 1);
        } else if (r4 == 1 && r6 == 0) {
            mw_fw_user_rule *ur;

            if (!filter_is(f4, MW_WFP_LAYER_V4_CONNECT, 0, 0, weight) ||
                !app_filter_path(f4, p, sizeof p)) {
                drop_filter(&f4);
                drop_filter(&f6);
                return 0;
            }
            ur = &out->user_rules.items[out->user_rules.count++];
            ur->direct = 1;
            memcpy(ur->cgroup, p, strlen(p) + 1);
        } else {
            drop_filter(&f4);
            drop_filter(&f6);
            return 0;
        }
        drop_filter(&f4);
        drop_filter(&f6);
    }
    return 1;
}

static mw_err live_facts_locked(struct wfp_ctx *w, mw_fw_live *out)
{
    int armed = 0, lan = 0, dns = 0, v6tun = 0;
    int allow_lan = 0, dns_takeover = 0;
    mw_wfp_iface_luid *ifaces = NULL;
    size_t iface_count = 0;
    unsigned i;
    int r;
    mw_err rc;

    memset(out, 0, sizeof *out);
    r = read_metadata(w->engine, &armed, &lan, &dns, &v6tun);
    if (r != 1)
        return r < 0 ? MW_ERR_IO : MW_OK;
    for (i = 0; i < 4; i++) {
        if (check_plain(w->engine, MW_WFP_PLAN_KEY_BASE_BLOCK + i, i, 1, 1,
                        MW_WFP_W_BASE_BLOCK) != 1)
            return MW_OK;
        if (check_loopback(w->engine, MW_WFP_PLAN_KEY_LOOPBACK + i, i) != 1)
            return MW_OK;
        if (check_daemon(w->engine, MW_WFP_PLAN_KEY_DAEMON + i, i) != 1)
            return MW_OK;
    }
    for (i = 0; i < 4; i++) {
        int rr = check_plain(w->engine, MW_WFP_PLAN_KEY_BLOCKED_BLOCK + i,
                             i, 1, 1, MW_WFP_W_BLOCKED_BLOCK);

        if (rr < 0 || (armed && rr == 1) || (!armed && rr != 1))
            return MW_OK;
    }
    (void)lan;
    (void)dns;

    /* DNS drops: all eight or none. */
    {
        static const struct {
            unsigned port;
            int proto;
        } drops[] = {{53, 17}, {53, 6}, {853, 17}, {853, 6}};
        unsigned present = 0;
        size_t d;

        for (d = 0; d < 4; d++) {
            unsigned p;

            for (p = 0; p < 2; p++) {
                unsigned key = MW_WFP_PLAN_KEY_DNS + (unsigned)d * 2u + p;
                unsigned layer = p == 0 ? MW_WFP_LAYER_V4_CONNECT
                                        : MW_WFP_LAYER_V6_CONNECT;
                int cr = check_dns_filter(w->engine, key, layer,
                                          drops[d].port, drops[d].proto);

                if (cr < 0)
                    return MW_OK;
                present += (unsigned)cr;
            }
        }
        if (present != 0 && present != 8)
            return MW_OK;
        dns_takeover = present == 8;
        (void)dns;
    }
    if (!extract_lan(w->engine, armed, &allow_lan))
        return MW_OK;

    /* IPv6 blanket drop: both connect/accept or absent. */
    {
        int v6c = check_plain(w->engine, MW_WFP_PLAN_KEY_IPV6_DROP,
                              MW_WFP_LAYER_V6_CONNECT, 1, 1,
                              MW_WFP_W_IPV6_DROP);
        int v6a = check_plain(w->engine, MW_WFP_PLAN_KEY_IPV6_DROP + 1,
                              MW_WFP_LAYER_V6_ACCEPT, 1, 1,
                              MW_WFP_W_IPV6_DROP);

        if (v6c != v6a || v6c < 0 || v6a < 0)
            return MW_OK;
        out->ipv6_drop = v6c == 1;
    }
    if (!extract_pins(w->engine, out))
        return MW_OK;
    if (!extract_exempt(w->engine, out))
        return MW_OK;
    rc = iface_list(&ifaces, &iface_count);
    if (rc != MW_OK)
        return rc;
    if (!extract_tunnels(w->engine, armed, v6tun, ifaces, iface_count, out)) {
        free(ifaces);
        return MW_OK;
    }
    free(ifaces);
    if (!extract_user_apps(w->engine, out))
        return MW_OK;
    out->allow_lan = allow_lan;
    out->dns_takeover = dns_takeover;
    out->parsed = 1;
    return MW_OK;
}

static mw_err wfp_live_facts(const void *ctx, mw_fw_live *out)
{
    const struct wfp_ctx *cw = ctx;
    struct wfp_ctx *w = (struct wfp_ctx *)cw;
    mw_err rc;

    if (!lock_ctx(w))
        return MW_ERR_IO;
    rc = live_facts_locked(w, out);
    unlock_ctx(w);
    return rc;
}

static void wfp_destroy(void *ctx)
{
    struct wfp_ctx *w = ctx;

    if (!w)
        return;
    if (w->engine)
        (void)FwpmEngineClose0(w->engine);
    if (w->mutex)
        (void)CloseHandle(w->mutex);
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
    ctx->mutex = create_backend_mutex();
    if (!ctx->mutex) {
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
        wfp_destroy(ctx);
        free(fw);
        return MW_ERR_IO;
    }
    fw->ops = &wfp_ops;
    fw->ctx = ctx;
    *out = fw;
    return MW_OK;
}
