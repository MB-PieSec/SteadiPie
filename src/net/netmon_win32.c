/* Windows interface enumeration, classification and network change monitor. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "netmon_internal.h"
#include <mw/mem.h>
#include <mw/netmon.h>
#include <mw/win_path.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct mw_netmon {
    HANDLE iface_notify;
    HANDLE addr_notify;
    HANDLE route_notify;
    HANDLE event;
    volatile LONG pending;
};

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
    size_t n = strlen(s);
    size_t m = strlen(suffix);
    size_t i;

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

int mw_iface_link_kind_is_tunnel(const char *kind)
{
    static const char *const kinds[] = {
        "tun", "wireguard", "vti", "gre", "sit", "ip6tnl", "ipip"
    };
    size_t i;

    if (!kind)
        return 0;
    for (i = 0; i < sizeof kinds / sizeof kinds[0]; i++) {
        if (strcmp(kind, kinds[i]) == 0)
            return 1;
    }
    return 0;
}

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

static int physical_name(const char *name)
{
    static const char *const prefixes[] = {
        "eth", "en", "wl", "ww", "wi", "wireless", "wlan", "ethernet",
        "local area"
    };
    size_t i;

    if (!name || !name[0])
        return 0;
    for (i = 0; i < sizeof prefixes / sizeof prefixes[0]; i++) {
        if (ci_prefix(name, prefixes[i]))
            return 1;
    }
    return 0;
}

static int virtual_name(const char *name)
{
    static const char *const words[] = {
        "virbr", "veth", "docker", "vmnet", "vboxnet", "vethernet",
        "hyper-v", "virtual", "loopback", "npcap", "bluetooth"
    };
    size_t i;

    if (!name || !name[0])
        return 0;
    for (i = 0; i < sizeof words / sizeof words[0]; i++) {
        if (ci_contains(name, words[i]))
            return 1;
    }
    return 0;
}

mw_iface_kind mw_iface_classify(const char *name)
{
    if (!name || name[0] == '\0')
        return MW_IFACE_OTHER;
    if (tunnel_name(name))
        return MW_IFACE_TUNNEL;
    if (physical_name(name))
        return MW_IFACE_PHYSICAL;
    return MW_IFACE_OTHER;
}

static mw_err row_name(const MIB_IF_ROW2 *row, char *out, size_t cap)
{
    const WCHAR *wide = row->Alias[0] ? row->Alias : row->Description;

    if (!out || cap == 0)
        return MW_ERR_INVALID;
    out[0] = '\0';
    if (!wide[0])
        return MW_ERR_NOTFOUND;
    return mw_win_wide_to_utf8(wide, out, cap);
}

static mw_iface_kind classify_row(const MIB_IF_ROW2 *row)
{
    char alias[MW_IFNAME_MAX];
    char desc[MW_IFNAME_MAX];

    if (row->Type == IF_TYPE_SOFTWARE_LOOPBACK)
        return MW_IFACE_OTHER;
    if (row->Type == IF_TYPE_TUNNEL || row->Type == IF_TYPE_PPP)
        return MW_IFACE_TUNNEL;
    if (row_name(row, alias, sizeof alias) != MW_OK)
        alias[0] = '\0';
    if (mw_win_wide_to_utf8(row->Description, desc, sizeof desc) != MW_OK)
        desc[0] = '\0';
    if (tunnel_name(alias) || tunnel_name(desc))
        return MW_IFACE_TUNNEL;
    if (row->InterfaceAndOperStatusFlags.HardwareInterface &&
        (row->Type == IF_TYPE_ETHERNET_CSMACD ||
         row->Type == IF_TYPE_IEEE80211) &&
        !virtual_name(alias) && !virtual_name(desc))
        return MW_IFACE_PHYSICAL;
    return MW_IFACE_OTHER;
}

static mw_err row_for_index(unsigned index, MIB_IF_ROW2 *out)
{
    PMIB_IF_TABLE2 table = NULL;
    NETIO_STATUS rc;
    ULONG i;

    if (!out || index == 0)
        return MW_ERR_INVALID;
    rc = GetIfTable2(&table);
    if (rc != NO_ERROR || !table)
        return MW_ERR_IO;
    for (i = 0; i < table->NumEntries; i++) {
        if (table->Table[i].InterfaceIndex == index) {
            *out = table->Table[i];
            FreeMibTable(table);
            return MW_OK;
        }
    }
    FreeMibTable(table);
    return MW_ERR_NOTFOUND;
}

mw_iface_kind mw_win_iface_kind_for_index(unsigned index)
{
    MIB_IF_ROW2 row;

    if (row_for_index(index, &row) != MW_OK)
        return MW_IFACE_OTHER;
    return classify_row(&row);
}

mw_err mw_win_iface_name_for_index(unsigned index, char *out, size_t cap)
{
    MIB_IF_ROW2 row;
    mw_err rc;

    if (!out || cap == 0)
        return MW_ERR_INVALID;
    out[0] = '\0';
    rc = row_for_index(index, &row);
    if (rc != MW_OK)
        return rc;
    return row_name(&row, out, cap);
}

mw_err mw_iface_list(mw_iface **out, size_t *count)
{
    PMIB_IF_TABLE2 table = NULL;
    mw_iface *items;
    NETIO_STATUS rc;
    size_t i = 0;
    ULONG n;

    if (!out || !count)
        return MW_ERR_INVALID;
    *out = NULL;
    *count = 0;
    rc = GetIfTable2(&table);
    if (rc != NO_ERROR || !table)
        return MW_ERR_IO;
    if (table->NumEntries == 0) {
        FreeMibTable(table);
        return MW_ERR_NOTFOUND;
    }
    items = mw_calloc(table->NumEntries, sizeof *items);
    if (!items) {
        FreeMibTable(table);
        return MW_ERR_NOMEM;
    }
    for (n = 0; n < table->NumEntries; n++) {
        const MIB_IF_ROW2 *row = &table->Table[n];

        if (row->InterfaceIndex == 0 ||
            row->InterfaceAndOperStatusFlags.FilterInterface)
            continue;
        if (row_name(row, items[i].name, sizeof items[i].name) != MW_OK)
            continue;
        items[i].index = row->InterfaceIndex;
        items[i].kind = classify_row(row);
        i++;
    }
    FreeMibTable(table);
    if (i == 0) {
        free(items);
        return MW_ERR_NOTFOUND;
    }
    *out = items;
    *count = i;
    return MW_OK;
}

void mw_iface_list_free(mw_iface *list)
{
    free(list);
}

static int inet6_text(const struct in6_addr *addr, char *out, size_t cap)
{
    WSADATA wsa;
    wchar_t wide[64];
    mw_err rc;
    int ok = 0;

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 0;
    if (InetNtopW(AF_INET6, (PVOID)addr, wide,
                  (DWORD)(sizeof wide / sizeof wide[0])) != NULL)
        rc = mw_win_wide_to_utf8(wide, out, cap);
    else
        rc = MW_ERR_IO;
    if (rc == MW_OK)
        ok = 1;
    WSACleanup();
    return ok;
}

int mw_win_ipv6_usable(const unsigned char addr[16])
{
    static const unsigned char loopback[16] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    static const unsigned char v4mapped_prefix[12] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
    };
    unsigned char nonzero = 0;
    size_t i;

    if (!addr)
        return 0;
    for (i = 0; i < 16; i++)
        nonzero |= addr[i];
    if (nonzero == 0)
        return 0;
    if (memcmp(addr, loopback, sizeof loopback) == 0)
        return 0;
    if (addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80)
        return 0; /* link-local fe80::/10 */
    if (addr[0] == 0xfe && (addr[1] & 0xc0) == 0xc0)
        return 0; /* deprecated site-local fec0::/10 */
    if (addr[0] == 0xff)
        return 0;
    if (memcmp(addr, v4mapped_prefix, sizeof v4mapped_prefix) == 0)
        return 0;
    return 1;
}

int mw_iface_public_ipv6(char *ifname, size_t name_cap, char *addr,
                         size_t addr_cap)
{
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                  GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_ALL_INTERFACES;
    PIP_ADAPTER_ADDRESSES list = NULL;
    ULONG size = 0;
    DWORD rc;
    int attempt;
    int found = 0;
    int have = 0;

    if (!ifname || !addr || name_cap == 0 || addr_cap == 0)
        return 0;
    ifname[0] = '\0';
    addr[0] = '\0';

    for (attempt = 0; attempt < 3; attempt++) {
        rc = GetAdaptersAddresses(AF_INET6, flags, NULL, list, &size);
        if (rc == ERROR_SUCCESS && list) {
            have = 1;
            break;
        }
        if (rc != ERROR_BUFFER_OVERFLOW || size == 0) {
            free(list);
            return 0;
        }
        free(list);
        list = (PIP_ADAPTER_ADDRESSES)malloc(size);
        if (!list)
            return 0;
    }
    if (!have) {
        free(list);
        return 0;
    }

    for (PIP_ADAPTER_ADDRESSES a = list; a && !found; a = a->Next) {
        PIP_ADAPTER_UNICAST_ADDRESS ua;
        char name[MW_IFNAME_MAX];
        const WCHAR *wide_name;

        if (a->OperStatus != IfOperStatusUp ||
            a->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
            continue;
        wide_name = a->FriendlyName && a->FriendlyName[0]
                        ? a->FriendlyName
                        : a->Description;
        if (!wide_name || !wide_name[0] ||
            mw_win_wide_to_utf8(wide_name, name, sizeof name) != MW_OK)
            continue;
        for (ua = a->FirstUnicastAddress; ua; ua = ua->Next) {
            const SOCKADDR_INET *sa = (const SOCKADDR_INET *)ua->Address.lpSockaddr;

            if (!sa || sa->si_family != AF_INET6)
                continue;
            if (ua->DadState != IpDadStatePreferred)
                continue;
            if (!mw_win_ipv6_usable(
                    (const unsigned char *)&sa->Ipv6.sin6_addr))
                continue;
            if (!inet6_text(&sa->Ipv6.sin6_addr, addr, addr_cap))
                continue;
            if (strlen(name) >= name_cap)
                continue;
            memcpy(ifname, name, strlen(name) + 1);
            found = 1;
            break;
        }
    }
    free(list);
    return found;
}

static VOID NETIOAPI_API_ on_iface(PVOID ctx, PMIB_IPINTERFACE_ROW row,
                                   MIB_NOTIFICATION_TYPE type)
{
    mw_netmon *mon = (mw_netmon *)ctx;

    (void)row;
    (void)type;
    if (!mon || !mon->event)
        return;
    (void)InterlockedOr(&mon->pending, (LONG)MW_NET_EVENT_LINK);
    (void)SetEvent(mon->event);
}

static VOID NETIOAPI_API_ on_addr(PVOID ctx, PMIB_UNICASTIPADDRESS_ROW row,
                                  MIB_NOTIFICATION_TYPE type)
{
    mw_netmon *mon = (mw_netmon *)ctx;

    (void)row;
    (void)type;
    if (!mon || !mon->event)
        return;
    (void)InterlockedOr(&mon->pending, (LONG)MW_NET_EVENT_ADDR);
    (void)SetEvent(mon->event);
}

static VOID NETIOAPI_API_ on_route(PVOID ctx, PMIB_IPFORWARD_ROW2 row,
                                   MIB_NOTIFICATION_TYPE type)
{
    mw_netmon *mon = (mw_netmon *)ctx;

    (void)row;
    (void)type;
    if (!mon || !mon->event)
        return;
    (void)InterlockedOr(&mon->pending, (LONG)MW_NET_EVENT_ROUTE);
    (void)SetEvent(mon->event);
}

static void close_netmon_handles(mw_netmon *mon)
{
    if (mon->iface_notify)
        (void)CancelMibChangeNotify2(mon->iface_notify);
    if (mon->addr_notify)
        (void)CancelMibChangeNotify2(mon->addr_notify);
    if (mon->route_notify)
        (void)CancelMibChangeNotify2(mon->route_notify);
    if (mon->event)
        (void)CloseHandle(mon->event);
}

mw_err mw_netmon_open(mw_netmon **out)
{
    mw_netmon *mon;
    NETIO_STATUS rc;

    if (!out)
        return MW_ERR_INVALID;
    *out = NULL;
    mon = mw_calloc(1, sizeof *mon);
    if (!mon)
        return MW_ERR_NOMEM;
    mon->event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!mon->event) {
        free(mon);
        return MW_ERR_IO;
    }
    rc = NotifyIpInterfaceChange(AF_UNSPEC, on_iface, mon, FALSE,
                                 &mon->iface_notify);
    if (rc != NO_ERROR) {
        close_netmon_handles(mon);
        free(mon);
        return MW_ERR_IO;
    }
    rc = NotifyUnicastIpAddressChange(AF_UNSPEC, on_addr, mon, FALSE,
                                      &mon->addr_notify);
    if (rc != NO_ERROR) {
        close_netmon_handles(mon);
        free(mon);
        return MW_ERR_IO;
    }
    rc = NotifyRouteChange2(AF_UNSPEC, on_route, mon, FALSE,
                            &mon->route_notify);
    if (rc != NO_ERROR) {
        close_netmon_handles(mon);
        free(mon);
        return MW_ERR_IO;
    }
    *out = mon;
    return MW_OK;
}

int mw_netmon_fd(const mw_netmon *mon)
{
    (void)mon;
    return -1;
}

void *mw_netmon_event(const mw_netmon *mon)
{
    return mon ? (void *)mon->event : NULL;
}

mw_err mw_netmon_poll(mw_netmon *mon, unsigned *events)
{
    unsigned seen;

    if (!mon || !events)
        return MW_ERR_INVALID;
    if (!ResetEvent(mon->event))
        return MW_ERR_IO;
    seen = (unsigned)InterlockedExchange(&mon->pending, 0);
    *events = seen;
    return MW_OK;
}

void mw_netmon_close(mw_netmon *mon)
{
    if (!mon)
        return;
    close_netmon_handles(mon);
    free(mon);
}
