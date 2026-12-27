#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mw_test.h"
#include <mw/dns.h>
#include <mw/dnsquery.h>
#include "../src/net/dnsquery_win32.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

struct fake_dns {
    SOCKET udp;
    SOCKET tcp;
    unsigned port;
    int tc;
    volatile LONG stop;
    HANDLE udp_thread;
    HANDLE tcp_thread;
};

static size_t make_query(unsigned char *b, unsigned id, const char *name)
{
    size_t n = 12;

    memset(b, 0, 12);
    b[0] = (unsigned char)(id >> 8);
    b[1] = (unsigned char)(id & 0xff);
    b[2] = 0x01;
    b[5] = 1;
    for (;;) {
        const char *dot = strchr(name, '.');
        size_t len = dot ? (size_t)(dot - name) : strlen(name);

        b[n++] = (unsigned char)len;
        memcpy(b + n, name, len);
        n += len;
        if (!dot)
            break;
        name = dot + 1;
    }
    b[n++] = 0;
    b[n++] = 0;
    b[n++] = 1;
    b[n++] = 0;
    b[n++] = 1;
    return n;
}

static size_t make_reply(const unsigned char *q, size_t qlen,
                         unsigned char *out, size_t cap, int tc)
{
    size_t n;

    if (qlen + 16 > cap)
        return 0;
    memcpy(out, q, qlen);
    out[2] = (unsigned char)((q[2] & 0x01) | 0x80 | (tc ? 0x02 : 0));
    out[3] = 0;
    out[6] = 0;
    out[7] = tc ? 0 : 1;
    out[8] = out[9] = out[10] = out[11] = 0;
    n = qlen;
    if (!tc) {
        static const unsigned char ans[16] = {
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x3c, 0x00, 0x04, 0xc0, 0x00, 0x02, 0x07
        };

        memcpy(out + n, ans, sizeof ans);
        n += sizeof ans;
    }
    return n;
}

static int recv_exact(SOCKET s, unsigned char *buf, size_t len)
{
    size_t got = 0;

    while (got < len) {
        int n = recv(s, (char *)buf + got, (int)(len - got), 0);

        if (n <= 0)
            return 0;
        got += (size_t)n;
    }
    return 1;
}

static int send_exact(SOCKET s, const unsigned char *buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        int n = send(s, (const char *)buf + off, (int)(len - off), 0);

        if (n <= 0)
            return 0;
        off += (size_t)n;
    }
    return 1;
}

static DWORD WINAPI udp_loop(LPVOID arg)
{
    struct fake_dns *f = arg;

    while (!InterlockedCompareExchange(&f->stop, 0, 0)) {
        fd_set rd;
        struct timeval tv = {0, 100000};
        unsigned char q[512], reply[600];
        struct sockaddr_storage from;
        int flen = sizeof from;

        FD_ZERO(&rd);
        FD_SET(f->udp, &rd);
        if (select(0, &rd, NULL, NULL, &tv) <= 0)
            continue;
        {
            int n = recvfrom(f->udp, (char *)q, sizeof q, 0,
                             (struct sockaddr *)&from, &flen);

            if (n >= 12) {
                size_t rl = make_reply(q, (size_t)n, reply, sizeof reply,
                                       f->tc);

                if (rl)
                    (void)sendto(f->udp, (const char *)reply, (int)rl, 0,
                                 (struct sockaddr *)&from, flen);
                if (!f->tc && f->tcp == INVALID_SOCKET) {
                    /* Keep serving one-shot-style requests until stopped. */
                }
            }
        }
    }
    return 0;
}

static DWORD WINAPI tcp_loop(LPVOID arg)
{
    struct fake_dns *f = arg;

    while (!InterlockedCompareExchange(&f->stop, 0, 0)) {
        fd_set rd;
        struct timeval tv = {0, 100000};
        SOCKET c;
        unsigned char hdr[2], q[512], reply[600];
        size_t qlen, rlen;

        FD_ZERO(&rd);
        FD_SET(f->tcp, &rd);
        if (select(0, &rd, NULL, NULL, &tv) <= 0)
            continue;
        c = accept(f->tcp, NULL, NULL);
        if (c == INVALID_SOCKET)
            continue;
        {
            DWORD timeout = 2000;
            (void)setsockopt(c, SOL_SOCKET, SO_RCVTIMEO,
                             (const char *)&timeout, sizeof timeout);
        }
        if (!recv_exact(c, hdr, 2))
            goto next;
        qlen = (size_t)(hdr[0] << 8 | hdr[1]);
        if (qlen < 12 || qlen > sizeof q || !recv_exact(c, q, qlen))
            goto next;
        rlen = make_reply(q, qlen, reply, sizeof reply, 0);
        if (rlen) {
            hdr[0] = (unsigned char)(rlen >> 8);
            hdr[1] = (unsigned char)rlen;
            (void)send_exact(c, hdr, 2);
            (void)send_exact(c, reply, rlen);
        }
next:
        closesocket(c);
    }
    return 0;
}

static void fake_close_sockets(struct fake_dns *f)
{
    if (f->udp != INVALID_SOCKET) {
        closesocket(f->udp);
        f->udp = INVALID_SOCKET;
    }
    if (f->tcp != INVALID_SOCKET) {
        closesocket(f->tcp);
        f->tcp = INVALID_SOCKET;
    }
}

static int fake_start(struct fake_dns *f, int with_udp, int with_tcp, int tc)
{
    struct sockaddr_in sa;
    int attempt, slen;

    memset(f, 0, sizeof *f);
    f->udp = INVALID_SOCKET;
    f->tcp = INVALID_SOCKET;
    f->tc = tc;
    for (attempt = 0; attempt < 20; attempt++) {
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        slen = sizeof sa;
        if (with_tcp) {
            f->tcp = socket(AF_INET, SOCK_STREAM, 0);
            if (f->tcp == INVALID_SOCKET)
                return 0;
            if (bind(f->tcp, (struct sockaddr *)&sa, sizeof sa) != 0 ||
                getsockname(f->tcp, (struct sockaddr *)&sa, &slen) != 0 ||
                listen(f->tcp, 8) != 0) {
                fake_close_sockets(f);
                return 0;
            }
        } else {
            f->udp = socket(AF_INET, SOCK_DGRAM, 0);
            if (f->udp == INVALID_SOCKET)
                return 0;
            if (bind(f->udp, (struct sockaddr *)&sa, sizeof sa) != 0 ||
                getsockname(f->udp, (struct sockaddr *)&sa, &slen) != 0) {
                fake_close_sockets(f);
                return 0;
            }
        }
        if (with_udp && f->udp == INVALID_SOCKET) {
            f->udp = socket(AF_INET, SOCK_DGRAM, 0);
            if (f->udp == INVALID_SOCKET ||
                bind(f->udp, (struct sockaddr *)&sa, sizeof sa) != 0) {
                fake_close_sockets(f);
                continue;
            }
        }
        f->port = ntohs(sa.sin_port);
        break;
    }
    if (attempt == 20)
        return 0;
    if (with_udp) {
        f->udp_thread = CreateThread(NULL, 0, udp_loop, f, 0, NULL);
        if (!f->udp_thread) {
            fake_close_sockets(f);
            return 0;
        }
    }
    if (with_tcp) {
        f->tcp_thread = CreateThread(NULL, 0, tcp_loop, f, 0, NULL);
        if (!f->tcp_thread) {
            InterlockedExchange(&f->stop, 1);
            if (f->udp_thread) {
                (void)WaitForSingleObject(f->udp_thread, 2000);
                CloseHandle(f->udp_thread);
            }
            fake_close_sockets(f);
            return 0;
        }
    }
    return 1;
}

static int fake_stop(struct fake_dns *f)
{
    int ok = 1;

    InterlockedExchange(&f->stop, 1);
    if (f->udp_thread) {
        if (WaitForSingleObject(f->udp_thread, 5000) != WAIT_OBJECT_0) {
            ok = 0;
            fake_close_sockets(f);
            (void)WaitForSingleObject(f->udp_thread, 1000);
        }
        CloseHandle(f->udp_thread);
        f->udp_thread = NULL;
    }
    if (f->tcp_thread) {
        if (WaitForSingleObject(f->tcp_thread, 5000) != WAIT_OBJECT_0) {
            ok = 0;
            fake_close_sockets(f);
            (void)WaitForSingleObject(f->tcp_thread, 1000);
        }
        CloseHandle(f->tcp_thread);
        f->tcp_thread = NULL;
    }
    fake_close_sockets(f);
    return ok;
}

static int set_recv_timeout(SOCKET s, DWORD ms)
{
    return setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms,
                      sizeof ms) == 0;
}

static int make_loop_port(SOCKET *out, int type)
{
    struct sockaddr_in sa;
    int slen = sizeof sa;

    *out = socket(AF_INET, type, 0);
    if (*out == INVALID_SOCKET)
        return 0;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(*out, (struct sockaddr *)&sa, sizeof sa) != 0 ||
        getsockname(*out, (struct sockaddr *)&sa, &slen) != 0)
        return 0;
    if (type == SOCK_STREAM && listen(*out, 4) != 0)
        return 0;
    return ntohs(sa.sin_port);
}

int main(void)
{
    WSADATA wsa;
    mw_dns *dns = NULL;
    char spec[64];

    MW_CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    /* Argument and spec validation. */
    MW_CHECK(mw_dns_open(NULL, "127.0.0.1:53", &dns) == MW_ERR_INVALID);
    MW_CHECK(mw_dns_open("127.0.0.1:0", "localhost:53", &dns) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_dns_open("127.0.0.1:0", "127.0.0.1:53", &dns) == MW_OK);
    if (dns) {
        MW_CHECK(mw_dns_udp_handle(dns) != MW_DNS_HANDLE_INVALID);
        MW_CHECK(mw_dns_tcp_handle(dns) != MW_DNS_HANDLE_INVALID);
        MW_CHECK(mw_dns_port(dns) != 0);
        MW_CHECK(mw_dns_handle_tcp(dns) == MW_OK); /* no pending client */
        {
            char ns[64];

            MW_CHECK(mw_dns_nameserver(dns, ns, sizeof ns) ==
                     MW_ERR_INVALID); /* non-53 port */
        }
        mw_dns_close(dns);
        dns = NULL;
    }

    /* Port conflicts: UDP/TCP pair, TCP-only occupant, UDP-only occupant. */
    {
        SOCKET held = INVALID_SOCKET;
        unsigned port;

        MW_CHECK(mw_dns_open("127.0.0.1:0", "127.0.0.1:53", &dns) == MW_OK);
        if (dns) {
            port = mw_dns_port(dns);
            (void)snprintf(spec, sizeof spec, "127.0.0.1:%u", port);
            {
                mw_dns *second = NULL;

                MW_CHECK(mw_dns_open(spec, "127.0.0.1:53", &second) ==
                         MW_ERR_INUSE);
                MW_CHECK(second == NULL);
            }
            mw_dns_close(dns);
            dns = NULL;
        }
        port = (unsigned)make_loop_port(&held, SOCK_STREAM);
        MW_CHECK(port != 0);
        if (port) {
            (void)snprintf(spec, sizeof spec, "127.0.0.1:%u", port);
            MW_CHECK(mw_dns_open(spec, "127.0.0.1:53", &dns) ==
                     MW_ERR_INUSE);
        }
        closesocket(held);
        port = (unsigned)make_loop_port(&held, SOCK_DGRAM);
        MW_CHECK(port != 0);
        if (port) {
            (void)snprintf(spec, sizeof spec, "127.0.0.1:%u", port);
            MW_CHECK(mw_dns_open(spec, "127.0.0.1:53", &dns) ==
                     MW_ERR_INUSE);
        }
        closesocket(held);
    }

    /* Plain UDP upstream over UDP client and TCP client transports. */
    {
        struct fake_dns fake;
        SOCKET client;
        unsigned char q[512], reply[600];
        size_t qlen, rlen;
        int n;

        MW_CHECK(fake_start(&fake, 1, 0, 0));
        (void)snprintf(spec, sizeof spec, "127.0.0.1:%u", fake.port);
        MW_CHECK(mw_dns_open("127.0.0.1:0", spec, &dns) == MW_OK);
        if (dns) {
            client = socket(AF_INET, SOCK_DGRAM, 0);
            MW_CHECK(client != INVALID_SOCKET);
            if (client != INVALID_SOCKET) {
                struct sockaddr_in to;

                memset(&to, 0, sizeof to);
                to.sin_family = AF_INET;
                to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                to.sin_port = htons((u_short)mw_dns_port(dns));
                qlen = make_query(q, 0x1234, "a.test");
                MW_CHECK(set_recv_timeout(client, 3000));
                MW_CHECK(sendto(client, (const char *)q, (int)qlen, 0,
                                (struct sockaddr *)&to, sizeof to) ==
                         (int)qlen);
                MW_CHECK(mw_dns_handle(dns) == MW_OK);
                n = recv(client, (char *)reply, sizeof reply, 0);
                MW_CHECK(n == (int)(qlen + 16));
                if (n == (int)(qlen + 16))
                    MW_CHECK(reply[0] == 0x12 && reply[1] == 0x34 &&
                             (reply[2] & 0x80) && reply[7] == 1);
                closesocket(client);
            }

            /* TCP client query: framed request/reply. */
            {
                SOCKET c = socket(AF_INET, SOCK_STREAM, 0);
                struct sockaddr_in to;
                unsigned char hdr[2], rbuf[1024];

                MW_CHECK(c != INVALID_SOCKET);
                if (c != INVALID_SOCKET) {
                    memset(&to, 0, sizeof to);
                    to.sin_family = AF_INET;
                    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                    to.sin_port = htons((u_short)mw_dns_port(dns));
                    MW_CHECK(set_recv_timeout(c, 3000));
                    MW_CHECK(connect(c, (struct sockaddr *)&to,
                                     sizeof to) == 0);
                    qlen = make_query(q, 0x2345, "a.test");
                    hdr[0] = (unsigned char)(qlen >> 8);
                    hdr[1] = (unsigned char)qlen;
                    MW_CHECK(send_exact(c, hdr, 2));
                    MW_CHECK(send_exact(c, q, qlen));
                    MW_CHECK(mw_dns_handle_tcp(dns) == MW_OK);
                    MW_CHECK(recv_exact(c, hdr, 2));
                    rlen = (size_t)(hdr[0] << 8 | hdr[1]);
                    MW_CHECK(rlen == qlen + 16 && rlen <= sizeof rbuf);
                    if (rlen <= sizeof rbuf)
                        MW_CHECK(recv_exact(c, rbuf, rlen));
                    if (rlen <= sizeof rbuf && rlen >= 12)
                        MW_CHECK(rbuf[0] == 0x23 && rbuf[1] == 0x45 &&
                                 (rbuf[2] & 0x80));
                    closesocket(c);
                }
            }
            mw_dns_close(dns);
            dns = NULL;
        }
        MW_CHECK(fake_stop(&fake));
    }

    /* Truncated UDP reply falls back to TCP upstream. */
    {
        struct fake_dns fake;
        SOCKET client;
        unsigned char q[512], reply[600];
        size_t qlen;
        int n;

        MW_CHECK(fake_start(&fake, 1, 1, 1));
        (void)snprintf(spec, sizeof spec, "127.0.0.1:%u", fake.port);
        MW_CHECK(mw_dns_open("127.0.0.1:0", spec, &dns) == MW_OK);
        if (dns) {
            struct sockaddr_in to;

            client = socket(AF_INET, SOCK_DGRAM, 0);
            MW_CHECK(client != INVALID_SOCKET);
            if (client != INVALID_SOCKET) {
                memset(&to, 0, sizeof to);
                to.sin_family = AF_INET;
                to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                to.sin_port = htons((u_short)mw_dns_port(dns));
                qlen = make_query(q, 0x3456, "a.test");
                MW_CHECK(set_recv_timeout(client, 3000));
                MW_CHECK(sendto(client, (const char *)q, (int)qlen, 0,
                                (struct sockaddr *)&to, sizeof to) ==
                         (int)qlen);
                MW_CHECK(mw_dns_handle(dns) == MW_OK);
                n = recv(client, (char *)reply, sizeof reply, 0);
                MW_CHECK(n == (int)(qlen + 16)); /* full TCP answer */
                if (n == (int)(qlen + 16))
                    MW_CHECK((reply[2] & 0x82) == 0x80 && reply[7] == 1);
                closesocket(client);
            }
            mw_dns_close(dns);
            dns = NULL;
        }
        MW_CHECK(fake_stop(&fake));
    }

    /* Upstream bootstrap helper: TCP query against an explicit server. */
    {
        struct fake_dns fake;
        char addrs[MW_DNS_MAX_ADDRS][MW_DNS_ADDR_MAX];
        size_t count = 0;

        MW_CHECK(fake_start(&fake, 0, 1, 0));
        (void)snprintf(spec, sizeof spec, "127.0.0.1:%u", fake.port);
        MW_CHECK(mw_dns_query_server("a.test", spec, addrs,
                                     MW_DNS_MAX_ADDRS, &count) == MW_OK);
        MW_CHECK(count == 1);
        if (count == 1)
            MW_CHECK_STR(addrs[0], "192.0.2.7");
        MW_CHECK(mw_dns_query_server("a.test", "bad", addrs,
                                     MW_DNS_MAX_ADDRS, &count) ==
                 MW_ERR_INVALID);
        MW_CHECK(fake_stop(&fake));
    }

    WSACleanup();
    return mw_test_failures ? 1 : 0;
}
