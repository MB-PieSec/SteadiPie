#include "dns_wire.h"
#include <mw/dnsquery.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include <string.h>

static const unsigned char *skip_name(const unsigned char *p,
                                      const unsigned char *end)
{
    for (;;) {
        unsigned char c;

        if (p >= end)
            return NULL;
        c = *p++;
        if (c == 0)
            return p;
        if ((c & 0xc0) == 0xc0)
            return (size_t)(end - p) >= 1 ? p + 1 : NULL; /* pointer */
        if ((c & 0xc0) != 0 || (size_t)(end - p) < c)
            return NULL; /* reserved label type or truncated label */
        p += c;
    }
}

size_t mw_dns_answer_addrs(const unsigned char *pkt, size_t len,
                           char addrs[][MW_DNS_ADDR_MAX], size_t max)
{
    const unsigned char *p;
    const unsigned char *end;
    size_t qd, an, i, count = 0;

    if (!pkt || !addrs || max == 0 || len < 12)
        return 0;
    if (!(pkt[2] & 0x80) || (pkt[3] & 0x0f) != 0)
        return 0; /* not a response, or an error code */
    qd = (size_t)(pkt[4] << 8 | pkt[5]);
    an = (size_t)(pkt[6] << 8 | pkt[7]);
    p = pkt + 12;
    end = pkt + len;

    for (i = 0; i < qd; i++) {
        p = skip_name(p, end);
        if (!p || (size_t)(end - p) < 4)
            return 0;
        p += 4;
    }
    for (i = 0; i < an && count < max; i++) {
        unsigned type, rclass, rdlen;

        p = skip_name(p, end);
        if (!p || (size_t)(end - p) < 10)
            break;
        type = (unsigned)(p[0] << 8 | p[1]);
        rclass = (unsigned)(p[2] << 8 | p[3]);
        rdlen = (unsigned)(p[8] << 8 | p[9]);
        p += 10;
        if ((size_t)(end - p) < rdlen)
            break;
        if (rclass == 1 && rdlen == 4 && type == MW_DNS_WIRE_TYPE_A) {
            if (inet_ntop(AF_INET, p, addrs[count], MW_DNS_ADDR_MAX))
                count++;
        } else if (rclass == 1 && rdlen == 16 && type == MW_DNS_WIRE_TYPE_AAAA) {
            if (inet_ntop(AF_INET6, p, addrs[count], MW_DNS_ADDR_MAX))
                count++;
        }
        p += rdlen;
    }
    return count;
}

size_t mw_dns_wire_build_query(unsigned char *buf, size_t cap, uint16_t id,
                               const char *host, unsigned qtype)
{
    const char *label = host;
    size_t n = 12;

    if (cap < 12)
        return 0;
    buf[0] = (unsigned char)(id >> 8);
    buf[1] = (unsigned char)(id & 0xff);
    buf[2] = 0x01; /* recursion desired */
    buf[3] = 0x00;
    buf[4] = 0x00;
    buf[5] = 0x01; /* one question */
    memset(buf + 6, 0, 6);

    while (*label) {
        const char *dot = strchr(label, '.');
        size_t l = dot ? (size_t)(dot - label) : strlen(label);

        if (l == 0 || l > 63 || n + 1 + l >= cap)
            return 0;
        buf[n++] = (unsigned char)l;
        memcpy(buf + n, label, l);
        n += l;
        if (!dot)
            break;
        label = dot + 1;
    }
    if (n + 5 > cap)
        return 0;
    buf[n++] = 0;
    buf[n++] = (unsigned char)(qtype >> 8);
    buf[n++] = (unsigned char)(qtype & 0xff);
    buf[n++] = 0x00;
    buf[n++] = 0x01; /* IN */
    return n;
}
