/* Windows default-route gateway lookup. Uses the IP Helper route table; the
 * netlink dump parsers in gwmon.c remain Linux-only. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "netmon_internal.h"
#include <mw/gwmon.h>
#include <mw/netmon.h>
#include <mw/win_path.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <string.h>

static int sockaddr_unspecified(const SOCKADDR_INET *sa, ADDRESS_FAMILY af)
{
    if (!sa || sa->si_family != af)
        return 1;
    if (af == AF_INET)
        return sa->Ipv4.sin_addr.S_un.S_addr == 0;
    {
        const unsigned char *b = (const unsigned char *)&sa->Ipv6.sin6_addr;

        for (size_t i = 0; i < sizeof sa->Ipv6.sin6_addr; i++) {
            if (b[i] != 0)
                return 0;
        }
        return 1;
    }
}

static mw_err sockaddr_text(const SOCKADDR_INET *sa, ADDRESS_FAMILY af,
                            char *out, size_t cap)
{
    const void *addr;
    wchar_t wide[64];

    if (!sa || !out || cap == 0 || sa->si_family != af)
        return MW_ERR_INVALID;
    addr = (af == AF_INET) ? (const void *)&sa->Ipv4.sin_addr
                           : (const void *)&sa->Ipv6.sin6_addr;
    if (!InetNtopW(af, (PVOID)addr, wide,
                   (DWORD)(sizeof wide / sizeof wide[0])))
        return MW_ERR_IO;
    return mw_win_wide_to_utf8(wide, out, cap);
}

static void fill_gateway(mw_ip_family family, ADDRESS_FAMILY af,
                         const MIB_IPFORWARD_ROW2 *row, mw_gw_state *out)
{
    out->known = 1;
    out->policy_routed = 0;
    out->gw.family = family;
    out->gw.address[0] = '\0';
    if (!sockaddr_unspecified(&row->NextHop, af))
        (void)sockaddr_text(&row->NextHop, af, out->gw.address,
                            sizeof out->gw.address);
}

int mw_win_prefix_matches(mw_ip_family family, const void *prefix,
                          unsigned prefix_len, const void *addr)
{
    const unsigned char *p = (const unsigned char *)prefix;
    const unsigned char *a = (const unsigned char *)addr;
    unsigned max_bits = (family == MW_IP_V4) ? 32u : 128u;
    unsigned full_bytes;
    unsigned rem_bits;
    unsigned char mask;

    if (!p || !a || (family != MW_IP_V4 && family != MW_IP_V6) ||
        prefix_len > max_bits)
        return 0;
    full_bytes = prefix_len / 8;
    rem_bits = prefix_len % 8;
    if (full_bytes > 0 && memcmp(p, a, full_bytes) != 0)
        return 0;
    if (rem_bits == 0)
        return 1;
    mask = (unsigned char)(0xffu << (8 - rem_bits));
    return (p[full_bytes] & mask) == (a[full_bytes] & mask);
}

static int route_is_connected(const MIB_IPFORWARD_ROW2 *row,
                              const MIB_UNICASTIPADDRESS_TABLE *unicast)
{
    const void *dst;
    ULONG i;

    if (!row || !unicast)
        return 0;
    dst = (row->DestinationPrefix.Prefix.si_family == AF_INET)
              ? (const void *)&row->DestinationPrefix.Prefix.Ipv4.sin_addr
              : (const void *)&row->DestinationPrefix.Prefix.Ipv6.sin6_addr;
    for (i = 0; i < unicast->NumEntries; i++) {
        const MIB_UNICASTIPADDRESS_ROW *u = &unicast->Table[i];
        const void *a;

        if (u->InterfaceIndex != row->InterfaceIndex ||
            u->Address.si_family != row->DestinationPrefix.Prefix.si_family)
            continue;
        if (row->DestinationPrefix.PrefixLength < u->OnLinkPrefixLength)
            continue;
        a = (u->Address.si_family == AF_INET)
                ? (const void *)&u->Address.Ipv4.sin_addr
                : (const void *)&u->Address.Ipv6.sin6_addr;
        if (mw_win_prefix_matches(
                u->Address.si_family == AF_INET ? MW_IP_V4 : MW_IP_V6, dst,
                row->DestinationPrefix.PrefixLength, a))
            return 1;
    }
    return 0;
}

static int policy_prefix_meaningful(mw_ip_family family,
                                    const MIB_IPFORWARD_ROW2 *row)
{
    if (row->DestinationPrefix.PrefixLength == 0)
        return 0;
    if (family == MW_IP_V4) {
        const unsigned char *b =
            (const unsigned char *)&row->DestinationPrefix.Prefix.Ipv4.sin_addr;

        if (b[0] == 127 || b[0] >= 224 ||
            (b[0] == 169 && b[1] == 254))
            return 0;
        return 1;
    }
    {
        static const unsigned char loopback[16] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        };
        static const unsigned char v4mapped_prefix[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
        };
        const unsigned char *b = (const unsigned char *)
            &row->DestinationPrefix.Prefix.Ipv6.sin6_addr;

        /* Keep split-default prefixes such as ::/1 (all-zero network
         * address); only skip loopback, link-local, multicast and mapped
         * destinations. */
        if (memcmp(b, loopback, sizeof loopback) == 0 ||
            (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) || b[0] == 0xff ||
            memcmp(b, v4mapped_prefix, sizeof v4mapped_prefix) == 0)
            return 0;
        return 1;
    }
}

mw_err mw_gwmon_lookup(mw_ip_family family, mw_gw_state *out)
{
    ADDRESS_FAMILY af;
    WSADATA wsa;
    SOCKADDR_INET dest;
    MIB_IPFORWARD_ROW2 best;
    SOCKADDR_INET source;
    PMIB_IPFORWARD_TABLE2 table = NULL;
    PMIB_UNICASTIPADDRESS_TABLE unicast = NULL;
    NETIO_STATUS rc;
    ULONG i;

    if (!out)
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);
    if (family != MW_IP_V4 && family != MW_IP_V6)
        return MW_ERR_INVALID;
    af = (family == MW_IP_V6) ? AF_INET6 : AF_INET;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return MW_ERR_IO;

    memset(&dest, 0, sizeof dest);
    dest.si_family = af;
    memset(&best, 0, sizeof best);
    memset(&source, 0, sizeof source);
    rc = GetBestRoute2(NULL, 0, NULL, &dest, 0, &best, &source);
    if (rc == NO_ERROR && best.InterfaceIndex != 0 &&
        best.DestinationPrefix.Prefix.si_family == af &&
        best.DestinationPrefix.PrefixLength == 0 &&
        mw_win_iface_kind_for_index(best.InterfaceIndex) == MW_IFACE_TUNNEL) {
        fill_gateway(family, af, &best, out);
        WSACleanup();
        return MW_OK;
    }

    rc = GetIpForwardTable2(af, &table);
    if (rc == ERROR_NOT_FOUND || rc == ERROR_NO_DATA) {
        WSACleanup();
        return MW_OK;
    }
    if (rc != NO_ERROR || !table) {
        WSACleanup();
        return MW_ERR_IO;
    }
    rc = GetUnicastIpAddressTable(af, &unicast);
    if (rc != NO_ERROR || !unicast) {
        FreeMibTable(table);
        WSACleanup();
        return MW_ERR_IO;
    }
    for (i = 0; i < table->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2 *row = &table->Table[i];

        if (row->InterfaceIndex == 0 || row->Loopback ||
            row->DestinationPrefix.Prefix.si_family != af)
            continue;
        if (mw_win_iface_kind_for_index(row->InterfaceIndex) !=
            MW_IFACE_TUNNEL)
            continue;
        if (row->DestinationPrefix.PrefixLength == 0) {
            fill_gateway(family, af, row, out);
            break;
        }
        if (policy_prefix_meaningful(family, row) &&
            !route_is_connected(row, unicast))
            out->policy_routed = 1;
    }
    FreeMibTable(unicast);
    FreeMibTable(table);
    WSACleanup();
    return MW_OK;
}

mw_err mw_gwmon_default_gateway_v4(char *out, size_t cap)
{
    if (!out || cap == 0)
        return MW_ERR_INVALID;
    out[0] = '\0';
    /* Bootstrap DNS is currently a Linux ruleset exception; the Windows WFP
     * plan does not expose a local-DNS bypass yet. */
    return MW_ERR_NOTFOUND;
}
