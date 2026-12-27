/* Windows DNS client used for upstream bootstrap (DoT hostname resolution):
 * queries the system nameservers over TCP using the shared DNS wire parser,
 * bounded by one query deadline. */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "net_sock.h"
#include "dns_wire.h"
#include "dnsquery_win32.h"
#include <mw/dnsquery.h>
#include <mw/mono.h>
#include <mw/random.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MW_DNS_NS_MAX_WIN 8
#define MW_DNS_QUERY_BUDGET_MS 2000
#define MW_DNS_QUERY_MAX 512
#define MW_DNS_ANSWER_MAX 1400

static uint16_t query_id(void)
{
    unsigned char b[2];

    if (mw_random_bytes(b, sizeof b) == MW_OK)
        return (uint16_t)(b[0] << 8 | b[1]);
    return (uint16_t)(GetTickCount() ^ GetCurrentProcessId());
}

static int parse_server(const char *text, struct sockaddr_storage *ss,
                        socklen_t *len)
{
    const char *host = text;
    const char *colon;
    char hostbuf[MW_DNS_ADDR_MAX];
    size_t hlen;
    unsigned long port;
    char *end;
    struct sockaddr_in *v4 = (struct sockaddr_in *)ss;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)ss;

    if (!text || !ss || !len)
        return 0;
    if (text[0] == '[') {
        const char *close = strchr(text, ']');

        if (!close || close[1] != ':')
            return 0;
        host = text + 1;
        hlen = (size_t)(close - host);
        colon = close + 1;
    } else {
        colon = strrchr(text, ':');
        if (!colon)
            return 0;
        hlen = (size_t)(colon - text);
    }
    if (hlen == 0 || hlen >= sizeof hostbuf)
        return 0;
    memcpy(hostbuf, host, hlen);
    hostbuf[hlen] = '\0';
    errno = 0;
    port = strtoul(colon + 1, &end, 10);
    if (errno != 0 || *end != '\0' || port < 1 || port > 65535)
        return 0;
    memset(ss, 0, sizeof *ss);
    if (inet_pton(AF_INET, hostbuf, &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons((uint16_t)port);
        *len = sizeof *v4;
        return 1;
    }
    if (inet_pton(AF_INET6, hostbuf, &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons((uint16_t)port);
        *len = sizeof *v6;
        return 1;
    }
    return 0;
}

static int server_add(const struct sockaddr *sa, size_t salen,
                      struct sockaddr_storage *list, socklen_t *lens,
                      size_t max, size_t *count)
{
    struct sockaddr_storage ss;
    size_t i;
    size_t need;

    if (!sa || !list || !lens || !count || *count >= max)
        return 0;
    memset(&ss, 0, sizeof ss);
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)sa;
        uint32_t a;

        need = sizeof(struct sockaddr_in);
        if (salen < need)
            return 0;
        memcpy(&ss, sa, need);
        a = ntohl(v4->sin_addr.s_addr);
        ((struct sockaddr_in *)&ss)->sin_port = htons(53);
        if ((a >> 24) == 127 || a == 0) /* never bootstrap into ourselves */
            return 0;
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)sa;
        static const unsigned char zero[16] = {0};
        static const unsigned char loop[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};

        need = sizeof(struct sockaddr_in6);
        if (salen < need)
            return 0;
        memcpy(&ss, sa, need);
        ((struct sockaddr_in6 *)&ss)->sin6_port = htons(53);
        if (memcmp(&v6->sin6_addr, zero, 16) == 0 ||
            memcmp(&v6->sin6_addr, loop, 16) == 0)
            return 0;
    } else {
        return 0;
    }
    for (i = 0; i < *count; i++) {
        if (lens[i] != (socklen_t)need)
            continue;
        if (ss.ss_family == AF_INET) {
            const struct sockaddr_in *a = (const struct sockaddr_in *)&list[i];
            const struct sockaddr_in *b = (const struct sockaddr_in *)&ss;

            if (a->sin_addr.s_addr == b->sin_addr.s_addr)
                return 0;
        } else {
            const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&list[i];
            const struct sockaddr_in6 *b = (const struct sockaddr_in6 *)&ss;

            if (memcmp(&a->sin6_addr, &b->sin6_addr, 16) == 0)
                return 0;
        }
    }
    list[*count] = ss;
    lens[*count] = (socklen_t)need;
    (*count)++;
    return 1;
}

static size_t system_servers(struct sockaddr_storage *list, socklen_t *lens,
                             size_t max)
{
    size_t n = 0;
    ULONG size = 0;
    DWORD rc;
    PIP_ADAPTER_ADDRESSES addrs = NULL;

    rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST |
                                           GAA_FLAG_SKIP_MULTICAST |
                                           GAA_FLAG_SKIP_FRIENDLY_NAME,
                              NULL, NULL, &size);
    if (rc == ERROR_BUFFER_OVERFLOW && size > 0)
        addrs = (PIP_ADAPTER_ADDRESSES)malloc(size);
    if (addrs &&
        GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST |
                                          GAA_FLAG_SKIP_MULTICAST |
                                          GAA_FLAG_SKIP_FRIENDLY_NAME,
                             NULL, addrs, &size) == NO_ERROR) {
        PIP_ADAPTER_ADDRESSES a;

        for (a = addrs; a && n < max; a = a->Next) {
            PIP_ADAPTER_DNS_SERVER_ADDRESS dns;

            for (dns = a->FirstDnsServerAddress; dns && n < max;
                 dns = dns->Next) {
                if (dns->Address.lpSockaddr &&
                    dns->Address.iSockaddrLength > 0)
                    (void)server_add(dns->Address.lpSockaddr,
                                     (size_t)dns->Address.iSockaddrLength,
                                     list, lens, max, &n);
            }
        }
    }
    free(addrs);
    if (n == 0) {
        FIXED_INFO *fi;
        ULONG fsize = 0;

        if (GetNetworkParams(NULL, &fsize) == ERROR_BUFFER_OVERFLOW &&
            (fi = (FIXED_INFO *)malloc(fsize)) != NULL) {
            if (GetNetworkParams(fi, &fsize) == NO_ERROR) {
                IP_ADDR_STRING *ip = &fi->DnsServerList;

                while (ip && ip->IpAddress.String[0] && n < max) {
                    struct sockaddr_in v4;

                    memset(&v4, 0, sizeof v4);
                    v4.sin_family = AF_INET;
                    if (inet_pton(AF_INET, ip->IpAddress.String,
                                  &v4.sin_addr) == 1)
                        (void)server_add((const struct sockaddr *)&v4,
                                         sizeof v4, list, lens, max, &n);
                    ip = ip->Next;
                }
            }
            free(fi);
        }
    }
    return n;
}

static mw_err query_tcp(const struct sockaddr *ns, socklen_t nslen,
                        const unsigned char *q, size_t qlen,
                        unsigned char *ans, size_t cap, size_t *alen,
                        uint64_t deadline)
{
    unsigned char frame[2 + MW_DNS_QUERY_MAX];
    unsigned char header[2];
    mw_sock_t fd;
    mw_err rc;
    size_t len;

    if (qlen + 2 > sizeof frame)
        return MW_ERR_RANGE;
    fd = net_sock_socket(ns->sa_family, SOCK_STREAM, 0);
    if (fd == MW_SOCK_INVALID)
        return MW_ERR_IO;
    rc = net_sock_connect(fd, ns, nslen, deadline);
    if (rc != MW_OK)
        goto done;
    frame[0] = (unsigned char)(qlen >> 8);
    frame[1] = (unsigned char)qlen;
    memcpy(frame + 2, q, qlen);
    rc = net_sock_send_all(fd, frame, qlen + 2, deadline);
    if (rc != MW_OK)
        goto done;
    rc = net_sock_recv_exact(fd, header, sizeof header, deadline);
    if (rc != MW_OK)
        goto done;
    len = (size_t)(header[0] << 8 | header[1]);
    if (len < 12 || len > cap) {
        rc = MW_ERR_RANGE;
        goto done;
    }
    rc = net_sock_recv_exact(fd, ans, len, deadline);
    if (rc != MW_OK)
        goto done;
    if (ans[0] != q[0] || ans[1] != q[1] || !(ans[2] & 0x80) ||
        ((ans[2] >> 3) & 0x0f) != 0) {
        rc = MW_ERR_PARSE;
        goto done;
    }
    *alen = len;
    rc = MW_OK;

done:
    net_sock_close(fd);
    return rc;
}

static mw_err query_servers(const char *host, const struct sockaddr_storage *srv,
                            const socklen_t *slen, size_t nsrv,
                            char addrs[][MW_DNS_ADDR_MAX], size_t max,
                            size_t *count)
{
    static const unsigned types[2] = { MW_DNS_WIRE_TYPE_A,
                                       MW_DNS_WIRE_TYPE_AAAA };
    unsigned char q[MW_DNS_QUERY_MAX], ans[MW_DNS_ANSWER_MAX];
    uint64_t deadline;
    uint16_t id;
    size_t i, t, got = 0;

    *count = 0;
    if (max > MW_DNS_MAX_ADDRS)
        max = MW_DNS_MAX_ADDRS;
    deadline = mw_mono_ms() + MW_DNS_QUERY_BUDGET_MS;
    id = query_id();
    for (t = 0; t < 2 && got == 0; t++) {
        size_t qlen = mw_dns_wire_build_query(q, sizeof q, id, host,
                                              types[t]);

        if (qlen == 0)
            return MW_ERR_INVALID;
        for (i = 0; i < nsrv && got == 0; i++) {
            size_t alen = 0;
            mw_err rc;

            if (mw_mono_ms() >= deadline)
                return MW_ERR_IO;
            rc = query_tcp((const struct sockaddr *)&srv[i], slen[i], q,
                           qlen, ans, sizeof ans, &alen, deadline);
            if (rc != MW_OK)
                continue;
            got = mw_dns_answer_addrs(ans, alen, addrs, max);
        }
    }
    *count = got;
    return got > 0 ? MW_OK : MW_ERR_IO;
}

mw_err mw_dns_query_server(const char *host, const char *server_spec,
                           char addrs[][MW_DNS_ADDR_MAX], size_t max,
                           size_t *count)
{
    struct sockaddr_storage srv[1];
    socklen_t slen[1];
    mw_err rc;

    if (!host || !server_spec || !addrs || max == 0 || !count)
        return MW_ERR_INVALID;
    *count = 0;
    if (!parse_server(server_spec, &srv[0], &slen[0]))
        return MW_ERR_INVALID;
    rc = net_sock_start();
    if (rc != MW_OK)
        return rc;
    rc = query_servers(host, srv, slen, 1, addrs, max, count);
    net_sock_stop();
    return rc;
}

mw_err mw_dns_query(const char *host, char addrs[][MW_DNS_ADDR_MAX],
                    size_t max, size_t *count)
{
    struct sockaddr_storage srv[MW_DNS_NS_MAX_WIN];
    socklen_t slen[MW_DNS_NS_MAX_WIN];
    size_t n;
    mw_err rc;

    if (!host || !addrs || max == 0 || !count)
        return MW_ERR_INVALID;
    *count = 0;
    n = system_servers(srv, slen, MW_DNS_NS_MAX_WIN);
    if (n == 0)
        return MW_ERR_IO;
    rc = net_sock_start();
    if (rc != MW_OK)
        return rc;
    rc = query_servers(host, srv, slen, n, addrs, max, count);
    net_sock_stop();
    return rc;
}

mw_err mw_dns_query_save_snapshot(int dir_fd, const char *exclude_addr)
{
    (void)dir_fd;
    (void)exclude_addr;
    return MW_ERR_UNSUPPORTED; /* Windows uses mw_win_dns_takeover_* journal */
}

void mw_dns_query_remove_snapshot(int dir_fd)
{
    (void)dir_fd;
}
