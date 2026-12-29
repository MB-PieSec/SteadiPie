/* The forwarder's data path, exercised over loopback with a fake upstream in a
 * forked child. No root and no outside network: two ephemeral UDP sockets on
 * 127.0.0.1 and one real query/response pair. */

#define _DEFAULT_SOURCE

#include "mw_test.h"
#include <mw/dns.h>
#include <mw/history.h>
#include <mw/rules.h>
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MW_TEST_TMP_DIR
#error MW_TEST_TMP_DIR must name a writable test directory
#endif

/* What the site hook reported, so the test can tell a visit from a block. */
typedef struct site_log {
    int visits;
    int mismatches;
    char site[128];
    char seen_ip[64];
    char now_ip[64];
} site_log;

static void note_site(void *user, const char *site, const char *seen_ip,
                      const char *now_ip)
{
    site_log *log = user;

    if (seen_ip) {
        log->mismatches++;
        (void)snprintf(log->seen_ip, sizeof log->seen_ip, "%s", seen_ip);
    } else {
        log->visits++;
    }
    (void)snprintf(log->site, sizeof log->site, "%s", site);
    (void)snprintf(log->now_ip, sizeof log->now_ip, "%s", now_ip);
}

static int open_udp_at(const char *addr, unsigned *port)
{
    struct sockaddr_in sa;
    socklen_t len = sizeof sa;
    int fd;

    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1)
        return -1;
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0 ||
        getsockname(fd, (struct sockaddr *)&sa, &len) != 0) {
        close(fd);
        return -1;
    }
    *port = ntohs(sa.sin_port);
    return fd;
}

static int open_udp(unsigned *port)
{
    return open_udp_at("127.0.0.1", port);
}

/* A minimal valid query: one A question for name. */
static size_t make_named_query(unsigned char *b, unsigned id, const char *name)
{
    size_t n = 12;

    memset(b, 0, 12);
    b[0] = (unsigned char)(id >> 8);
    b[1] = (unsigned char)(id & 0xff);
    b[2] = 0x01; /* recursion desired, a query */
    b[5] = 1;    /* one question */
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
    b[n++] = 1; /* A */
    b[n++] = 0;
    b[n++] = 1; /* IN */
    return n;
}

static size_t make_query(unsigned char *b, unsigned id)
{
    return make_named_query(b, id, "a.test");
}

static unsigned long long mono_ms(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000ULL +
           (unsigned long long)ts.tv_nsec / 1000000ULL;
}

/* Forked fake upstream: mode 0 answers validly, 1 corrupts the transaction
 * ID, 2 stays silent and 3 sets a non-QUERY opcode. */
static pid_t fake_upstream(int fd, int mode)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    {
        unsigned char buf[8192];
        struct sockaddr_storage from;
        socklen_t from_len = sizeof from;
        struct timeval tv;
        ssize_t n;

        /* Never let a broken forwarder hang the test on waitpid. */
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        n = recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&from,
                     &from_len);

        if (n >= 12 && mode != 2) {
            buf[2] = (unsigned char)(buf[2] | 0x80);
            if (mode == 1)
                buf[0] = (unsigned char)(buf[0] ^ 0xff);
            else if (mode == 3)
                buf[2] = (unsigned char)(buf[2] | 0x08);
            else if (mode == 4) {
                buf[2] = (unsigned char)(buf[2] | 0x02); /* TC only */
                buf[6] = buf[7] = 0;
                buf[8] = buf[9] = buf[10] = buf[11] = 0;
            }
            (void)sendto(fd, buf, (size_t)n, 0, (struct sockaddr *)&from,
                         from_len);
        }
    }
    _exit(0);
}

/* UDP answers truncated (TC), then a TCP connection on the same port answers
 * fully unless tcp_ok is 0 (failure disposition tests). */
static pid_t fake_upstream_tc(int udp_fd, unsigned port, int tcp_ok)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    {
        unsigned char buf[512], frame[2 + 512];
        struct sockaddr_in sa;
        struct sockaddr_storage from;
        socklen_t from_len = sizeof from;
        struct timeval tv = { 5, 0 };
        int tfd = -1, cfd = -1;
        ssize_t n;

        if (tcp_ok) {
            /* Listen before sending TC so the client cannot race the bind. */
            int one = 1;

            tfd = socket(AF_INET, SOCK_STREAM, 0);
            if (tfd < 0)
                _exit(1);
            (void)setsockopt(tfd, SOL_SOCKET, SO_REUSEADDR, &one,
                             sizeof one);
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = htons((uint16_t)port);
            if (bind(tfd, (struct sockaddr *)&sa, sizeof sa) != 0 ||
                listen(tfd, 2) != 0)
                _exit(1);
        }
        (void)setsockopt(udp_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        n = recvfrom(udp_fd, buf, sizeof buf, 0,
                     (struct sockaddr *)&from, &from_len);
        if (n < 12)
            _exit(1);
        buf[2] = (unsigned char)(buf[2] | 0x82);
        buf[3] = 0;
        buf[6] = buf[7] = 0;
        buf[8] = buf[9] = buf[10] = buf[11] = 0;
        (void)sendto(udp_fd, buf, (size_t)n, 0,
                     (struct sockaddr *)&from, from_len);
        if (!tcp_ok)
            _exit(0);
        cfd = accept(tfd, NULL, NULL);
        if (cfd < 0)
            _exit(1);
        {
            size_t got = 0, qlen;
            unsigned char rpl[600];

            while (got < 2) {
                ssize_t r = recv(cfd, frame + got, 2 - got, 0);

                if (r <= 0)
                    _exit(1);
                got += (size_t)r;
            }
            qlen = (size_t)(frame[0] << 8 | frame[1]);
            if (qlen < 12 || qlen > 512)
                _exit(1);
            got = 0;
            while (got < qlen) {
                ssize_t r = recv(cfd, buf + got, qlen - got, 0);

                if (r <= 0)
                    _exit(1);
                got += (size_t)r;
            }
            memcpy(rpl, buf, qlen);
            rpl[2] = (unsigned char)(rpl[2] | 0x80);
            rpl[6] = 0;
            rpl[7] = 1;
            memcpy(rpl + qlen,
                   "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c"
                   "\x00\x04\xc0\x00\x02\x07", 16);
            frame[0] = (unsigned char)((qlen + 16) >> 8);
            frame[1] = (unsigned char)(qlen + 16);
            if (send(cfd, frame, 2, 0) != 2 ||
                send(cfd, rpl, qlen + 16, 0) != (ssize_t)(qlen + 16))
                _exit(1);
        }
        close(cfd);
        close(tfd);
    }
    _exit(0);
}

static int wait_ok(pid_t pid)
{
    int status = 0;

    if (pid < 0 || waitpid(pid, &status, 0) != pid)
        return 0;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main(void)
{
    mw_dns *dns = NULL;
    unsigned up_port = 0, listen_port = 0;
    int up = -1, client = -1;
    char up_spec[64];
    unsigned char q[512], reply[512];
    struct sockaddr_in to;
    size_t qlen;
    ssize_t n;
    pid_t pid;

    /* Argument and spec validation. */
    MW_CHECK(mw_dns_open(NULL, "127.0.0.1:53", &dns) == MW_ERR_INVALID);
    MW_CHECK(mw_dns_open("127.0.0.1:0", NULL, &dns) == MW_ERR_INVALID);
    MW_CHECK(mw_dns_open("127.0.0.1:0", "localhost:53", &dns) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_dns_open("127.0.0.1:0", "10.0.0.1:0", &dns) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_dns_open("127.0.0.1", "10.0.0.1:53", &dns) == MW_ERR_INVALID);
    MW_CHECK(mw_dns_open("127.0.0.1:0", "10.0.0.1:53", &dns) == MW_OK);
    if (dns) {
        char ns[64];

        MW_CHECK(mw_dns_fd(dns) >= 0);
        MW_CHECK(mw_dns_port(dns) != 0);
        /* resolv.conf has no port field: a non-53 listener has no usable
         * nameserver line (BUG-142 / takeover contract). */
        MW_CHECK(mw_dns_nameserver(NULL, ns, sizeof ns) == MW_ERR_INVALID);
        MW_CHECK(mw_dns_nameserver(dns, NULL, sizeof ns) == MW_ERR_INVALID);
        MW_CHECK(mw_dns_nameserver(dns, ns, 8) == MW_ERR_INVALID);
        MW_CHECK(mw_dns_nameserver(dns, ns, sizeof ns) == MW_ERR_INVALID);
        mw_dns_close(dns);
        dns = NULL;
    }

    MW_CHECK(mw_dns_open_doh(NULL, "https://resolver.test/dns-query", &dns) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_dns_open_doh("127.0.0.1:0", "http://resolver.test/dns-query",
                             &dns) == MW_ERR_INVALID);
    MW_CHECK(mw_dns_open_doh("127.0.0.1", "https://resolver.test/dns-query",
                             &dns) == MW_ERR_INVALID);
    MW_CHECK(mw_dns_open_doh("127.0.0.1:0", "https://resolver.test/dns-query",
                             &dns) == MW_OK);
    if (dns) {
        MW_CHECK(mw_dns_fd(dns) >= 0);
        MW_CHECK(mw_dns_port(dns) != 0);
        mw_dns_close(dns);
        dns = NULL;
    }

    MW_CHECK(mw_dns_open_dot(NULL, "resolver.test:853", &dns) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_dns_open_dot("127.0.0.1:0", "resolver.test", &dns) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_dns_open_dot("127.0.0.1:0", "resolver.test:0", &dns) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_dns_open_dot("127.0.0.1:0", "127.0.0.1:853", &dns) ==
             MW_OK);
    if (dns) {
        MW_CHECK(mw_dns_fd(dns) >= 0);
        MW_CHECK(mw_dns_port(dns) != 0);
        mw_dns_close(dns);
        dns = NULL;
    }

    up = open_udp(&up_port);
    client = open_udp(&listen_port);
    MW_CHECK(up >= 0 && client >= 0);
    if (up < 0 || client < 0)
        return 1;

    (void)snprintf(up_spec, sizeof up_spec, "127.0.0.1:%u", up_port);
    MW_CHECK(mw_dns_open("127.0.0.1:0", up_spec, &dns) == MW_OK);
    if (!dns)
        return 1;
    MW_CHECK(mw_dns_port(dns) != up_port);

    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    to.sin_port = htons((uint16_t)mw_dns_port(dns));

    /* A valid query is forwarded and the reply comes back byte for byte. */
    qlen = make_query(q, 0xabcd);
    MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to, sizeof to) ==
             (ssize_t)qlen);
    pid = fake_upstream(up, 0);
    MW_CHECK(mw_dns_handle(dns) == MW_OK);
    MW_CHECK(wait_ok(pid));
    n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    MW_CHECK(n == (ssize_t)qlen);
    if (n > 0) {
        MW_CHECK((reply[2] & 0x80) != 0); /* came back as a response */
        reply[2] = q[2];                  /* ignore the bit the fake set */
        MW_CHECK(memcmp(reply, q, (size_t)n) == 0);
    }

    /* TCP listener: same query forwarded to the UDP upstream and framed back. */
    {
        int tcp = socket(AF_INET, SOCK_STREAM, 0);
        unsigned char hdr[2], treply[512];
        struct timeval tv = { 3, 0 };
        size_t got = 0, need;

        MW_CHECK(tcp >= 0);
        if (tcp >= 0) {
            MW_CHECK(setsockopt(tcp, SOL_SOCKET, SO_RCVTIMEO, &tv,
                                sizeof tv) == 0);
            MW_CHECK(connect(tcp, (struct sockaddr *)&to, sizeof to) == 0);
            qlen = make_named_query(q, 0xbeef, "a.test");
            hdr[0] = (unsigned char)(qlen >> 8);
            hdr[1] = (unsigned char)qlen;
            MW_CHECK(send(tcp, hdr, 2, 0) == 2);
            MW_CHECK(send(tcp, q, qlen, 0) == (ssize_t)qlen);
            pid = fake_upstream(up, 0);
            MW_CHECK(mw_dns_handle_tcp(dns) == MW_OK);
            MW_CHECK(wait_ok(pid));
            while (got < 2) {
                n = recv(tcp, hdr + got, 2 - got, 0);
                MW_CHECK(n > 0);
                if (n <= 0)
                    break;
                got += (size_t)n;
            }
            need = (size_t)(hdr[0] << 8 | hdr[1]);
            MW_CHECK(need == qlen);
            got = 0;
            while (got < need) {
                n = recv(tcp, treply + got, need - got, 0);
                MW_CHECK(n > 0);
                if (n <= 0)
                    break;
                got += (size_t)n;
            }
            if (got == need) {
                MW_CHECK(treply[0] == 0xbe && treply[1] == 0xef);
                MW_CHECK((treply[2] & 0x80) != 0);
            }
            close(tcp);
        }
    }

    /* TCP/DoH DNS paths accept valid messages beyond 4 KiB (DNSSEC-sized
     * responses) instead of imposing the old 4096-byte shared cap. */
    {
        unsigned char bigq[5000], bigreply[5000], bhdr[2];
        size_t base, need, got = 0;
        int tcp = socket(AF_INET, SOCK_STREAM, 0);
        struct timeval tv = { 3, 0 };

        MW_CHECK(tcp >= 0);
        memset(bigq, 0, sizeof bigq);
        base = make_query(bigq, 0x7a7a);
        MW_CHECK(base < sizeof bigq);
        qlen = sizeof bigq;
        if (tcp >= 0) {
            MW_CHECK(setsockopt(tcp, SOL_SOCKET, SO_RCVTIMEO, &tv,
                                sizeof tv) == 0);
            MW_CHECK(connect(tcp, (struct sockaddr *)&to, sizeof to) == 0);
            bhdr[0] = (unsigned char)(qlen >> 8);
            bhdr[1] = (unsigned char)(qlen & 0xff);
            MW_CHECK(send(tcp, bhdr, 2, 0) == 2);
            MW_CHECK(send(tcp, bigq, qlen, 0) == (ssize_t)qlen);
            pid = fake_upstream(up, 0);
            MW_CHECK(mw_dns_handle_tcp(dns) == MW_OK);
            MW_CHECK(wait_ok(pid));
            while (got < 2) {
                n = recv(tcp, bhdr + got, 2 - got, 0);
                if (n <= 0)
                    break;
                got += (size_t)n;
            }
            need = got == 2 ? (size_t)(bhdr[0] << 8 | bhdr[1]) : 0;
            MW_CHECK(need == qlen);
            got = 0;
            while (need > 0 && got < need) {
                n = recv(tcp, bigreply + got, need - got, 0);
                if (n <= 0)
                    break;
                got += (size_t)n;
            }
            MW_CHECK(got == need);
            if (got == need) {
                MW_CHECK(bigreply[0] == 0x7a && bigreply[1] == 0x7a);
                MW_CHECK((bigreply[2] & 0x80) != 0);
            }
            close(tcp);
        }
    }

    /* UDP/TCP listener conflict reports MW_ERR_INUSE. */
    {
        mw_dns *dup = NULL;
        char spec[64];

        (void)snprintf(spec, sizeof spec, "127.0.0.1:%u", mw_dns_port(dns));
        MW_CHECK(mw_dns_open(spec, "127.0.0.1:53", &dup) == MW_ERR_INUSE);
        MW_CHECK(dup == NULL);
    }

    /* Truncated UDP upstream reply retries over TCP and returns the full
     * answer. */
    {
        unsigned char hbuf[2];
        size_t got;

        qlen = make_query(q, 0x4c4c);
        MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to,
                        sizeof to) == (ssize_t)qlen);
        pid = fake_upstream_tc(up, up_port, 1);
        MW_CHECK(mw_dns_handle(dns) == MW_OK);
        MW_CHECK(wait_ok(pid));
        n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
        MW_CHECK(n == (ssize_t)(qlen + 16));
        if (n == (ssize_t)(qlen + 16)) {
            MW_CHECK(reply[0] == 0x4c && reply[1] == 0x4c);
            MW_CHECK((reply[2] & 0x82) == 0x80 && reply[7] == 1);
        }

        /* Fallback failure for a UDP client keeps the truncated reply. */
        qlen = make_query(q, 0x5d5d);
        MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to,
                        sizeof to) == (ssize_t)qlen);
        pid = fake_upstream_tc(up, up_port, 0);
        MW_CHECK(mw_dns_handle(dns) == MW_OK);
        MW_CHECK(wait_ok(pid));
        n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
        MW_CHECK(n == (ssize_t)qlen);
        if (n == (ssize_t)qlen)
            MW_CHECK((reply[2] & 0x82) == 0x82 && reply[7] == 0);

        /* Fallback failure for a TCP client is an error, not a truncated
         * answer over TCP. */
        {
            int tcp = socket(AF_INET, SOCK_STREAM, 0);

            MW_CHECK(tcp >= 0);
            if (tcp >= 0) {
                MW_CHECK(connect(tcp, (struct sockaddr *)&to, sizeof to) ==
                         0);
                qlen = make_query(q, 0x6e6e);
                hbuf[0] = (unsigned char)(qlen >> 8);
                hbuf[1] = (unsigned char)qlen;
                MW_CHECK(send(tcp, hbuf, 2, 0) == 2);
                MW_CHECK(send(tcp, q, qlen, 0) == (ssize_t)qlen);
                pid = fake_upstream_tc(up, up_port, 0);
                MW_CHECK(mw_dns_handle_tcp(dns) == MW_ERR_IO);
                MW_CHECK(wait_ok(pid));
                got = (size_t)recv(tcp, reply, sizeof reply, MSG_DONTWAIT);
                MW_CHECK(got == 0 || (got == (size_t)-1 &&
                                      (errno == EAGAIN ||
                                       errno == EWOULDBLOCK)));
                close(tcp);
            }
        }
    }

    /* A reply with the wrong transaction ID is discarded, not passed on. */
    qlen = make_query(q, 0x1234);
    MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to, sizeof to) ==
             (ssize_t)qlen);
    pid = fake_upstream(up, 1);
    MW_CHECK(mw_dns_handle(dns) == MW_ERR_PARSE);
    MW_CHECK(wait_ok(pid));
    n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    MW_CHECK(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));

    /* A non-standard reply opcode is rejected by the shared validator. */
    qlen = make_query(q, 0x1abc);
    MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to, sizeof to) ==
             (ssize_t)qlen);
    pid = fake_upstream(up, 3);
    MW_CHECK(mw_dns_handle(dns) == MW_ERR_PARSE);
    MW_CHECK(wait_ok(pid));
    n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
    MW_CHECK(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));

    /* A silent UDP upstream is bounded by the per-query deadline. */
    {
        unsigned long long start, elapsed;

        qlen = make_query(q, 0x2bcd);
        MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to,
                        sizeof to) == (ssize_t)qlen);
        pid = fake_upstream(up, 2);
        start = mono_ms();
        MW_CHECK(mw_dns_handle(dns) == MW_ERR_TIMEOUT);
        elapsed = mono_ms() - start;
        MW_CHECK(elapsed < 5000);
        MW_CHECK(wait_ok(pid));
        n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
        MW_CHECK(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    }

    /* Responses, short packets and oversized ones are dropped without being
     * forwarded: the fake upstream must never see them. */
    q[2] = (unsigned char)(q[2] | 0x80);
    MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to, sizeof to) ==
             (ssize_t)qlen);
    MW_CHECK(mw_dns_handle(dns) == MW_OK);
    MW_CHECK(sendto(client, "abc", 3, 0, (struct sockaddr *)&to, sizeof to) ==
             3);
    MW_CHECK(mw_dns_handle(dns) == MW_OK);
    {
        struct pollfd p;

        p.fd = up;
        p.events = POLLIN;
        p.revents = 0;
        MW_CHECK(poll(&p, 1, 100) == 0);
    }

    /* Resolver policy (M6.4): a refused name gets REFUSED and never reaches
     * the upstream; an allowed name is still forwarded. */
    {
        mw_rule_set rules;
        mw_profile_set profiles;
        unsigned char small_q[512];
        size_t slen;

        MW_CHECK(mw_dns_set_rules(NULL, NULL, NULL, NULL, NULL) ==
                 MW_ERR_INVALID);
        memset(&rules, 0, sizeof rules);
        memset(&profiles, 0, sizeof profiles);
        MW_CHECK(mw_rules_parse(&rules, "site|blocked.test|block|\n",
                                sizeof("site|blocked.test|block|\n") - 1) ==
                 MW_OK);
        MW_CHECK(mw_dns_set_rules(dns, &rules, &profiles, "", "") == MW_OK);

        /* "blocked.test": build the query by hand (a.test helper is fixed). */
        memset(small_q, 0, 12);
        small_q[0] = 0x12;
        small_q[1] = 0x34;
        small_q[2] = 0x01;
        small_q[5] = 1;
        slen = 12;
        small_q[slen++] = 7;
        memcpy(small_q + slen, "blocked", 7);
        slen += 7;
        small_q[slen++] = 4;
        memcpy(small_q + slen, "test", 4);
        slen += 4;
        small_q[slen++] = 0;
        small_q[slen++] = 0;
        small_q[slen++] = 1; /* A */
        small_q[slen++] = 0;
        small_q[slen++] = 1; /* IN */
        MW_CHECK(sendto(client, small_q, slen, 0,
                        (struct sockaddr *)&to, sizeof to) == (ssize_t)slen);
        MW_CHECK(mw_dns_handle(dns) == MW_OK);
        n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
        MW_CHECK(n == (ssize_t)slen);
        if (n >= 12) {
            MW_CHECK((reply[0] == 0x12 && reply[1] == 0x34));
            MW_CHECK((reply[2] & 0x80) != 0);        /* response */
            MW_CHECK((reply[3] & 0x0f) == 5);        /* REFUSED */
            MW_CHECK(reply[6] == 0 && reply[7] == 0); /* no answers */
        }
        {
            struct pollfd p;

            p.fd = up;
            p.events = POLLIN;
            p.revents = 0;
            MW_CHECK(poll(&p, 1, 100) == 0); /* upstream never saw it */
        }

        /* Uppercase also matches (names are lower-cased before the check). */
        small_q[0] = 0x56;
        small_q[1] = 0x78;
        small_q[13] = 'B'; /* BLOCKED */
        MW_CHECK(sendto(client, small_q, slen, 0,
                        (struct sockaddr *)&to, sizeof to) == (ssize_t)slen);
        MW_CHECK(mw_dns_handle(dns) == MW_OK);
        n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
        MW_CHECK(n == (ssize_t)slen && (reply[3] & 0x0f) == 5);

        /* An unmatched name still forwards normally. */
        small_q[0] = 0x9a;
        small_q[1] = 0xbc;
        qlen = make_query(q, 0x9abc);
        MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to,
                        sizeof to) == (ssize_t)qlen);
        pid = fake_upstream(up, 0);
        MW_CHECK(mw_dns_handle(dns) == MW_OK);
        MW_CHECK(wait_ok(pid));
        n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
        MW_CHECK(n == (ssize_t)qlen);

        /* Clearing policy restores plain forwarding. */
        MW_CHECK(mw_dns_set_rules(dns, NULL, NULL, NULL, NULL) == MW_OK);
        small_q[0] = 0x12;
        small_q[1] = 0x34;
        small_q[13] = 'b';
        MW_CHECK(sendto(client, small_q, slen, 0,
                        (struct sockaddr *)&to, sizeof to) == (ssize_t)slen);
        pid = fake_upstream(up, 0);
        MW_CHECK(mw_dns_handle(dns) == MW_OK);
        MW_CHECK(wait_ok(pid));
        n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
        MW_CHECK(n == (ssize_t)slen);
    }

    /* Site memory (M7.3): a site seen with another IP is refused before it
     * reaches the upstream, a new one is forwarded and then reported, and the
     * exempt list and a locked store both let queries through. */
    {
        mw_history history;
        site_log log;
        char path[256];
        const char *exempt[1];
        struct pollfd p;

        memset(&log, 0, sizeof log);
        (void)snprintf(path, sizeof path, "%s/test_dns_history-%ld.bin",
                       MW_TEST_TMP_DIR, (long)getpid());
        (void)unlink(path);
        MW_CHECK(mw_history_open(&history, path) == MW_OK);
        MW_CHECK(mw_history_create(&history, "test passphrase") == MW_OK);
        MW_CHECK(mw_history_put(&history, "seen.test", "198.51.100.7") ==
                 MW_OK);
        MW_CHECK(mw_dns_set_rules(dns, NULL, NULL, "203.0.113.9", "") ==
                 MW_OK);
        MW_CHECK(mw_dns_set_history(dns, &history, note_site, &log) ==
                 MW_OK);

        /* Remembered with another IP: REFUSED, no upstream traffic. */
        qlen = make_named_query(q, 0x2222, "seen.test");
        MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to,
                        sizeof to) == (ssize_t)qlen);
        MW_CHECK(mw_dns_handle(dns) == MW_OK);
        n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
        MW_CHECK(n == (ssize_t)qlen);
        if (n >= 12) {
            MW_CHECK((reply[0] == 0x22 && reply[1] == 0x22));
            MW_CHECK((reply[3] & 0x0f) == 5); /* REFUSED */
        }
        MW_CHECK(log.mismatches == 1 && log.visits == 0);
        MW_CHECK(strcmp(log.site, "seen.test") == 0);
        MW_CHECK(strcmp(log.seen_ip, "198.51.100.7") == 0);
        MW_CHECK(strcmp(log.now_ip, "203.0.113.9") == 0);
        p.fd = up;
        p.events = POLLIN;
        p.revents = 0;
        MW_CHECK(poll(&p, 1, 100) == 0);

        /* A subdomain keys on the same registrable domain. */
        qlen = make_named_query(q, 0x3333, "www.seen.test");
        MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to,
                        sizeof to) == (ssize_t)qlen);
        MW_CHECK(mw_dns_handle(dns) == MW_OK);
        n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
        MW_CHECK(n == (ssize_t)qlen && (reply[3] & 0x0f) == 5);
        MW_CHECK(log.mismatches == 2);

        /* A new site answers normally but is not recorded from the
         * unauthenticated resolver path (only the browser IPC records new
         * sites); existing mismatch memory remains intact. */
        qlen = make_named_query(q, 0x4444, "new.test");
        MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to,
                        sizeof to) == (ssize_t)qlen);
        pid = fake_upstream(up, 0);
        MW_CHECK(mw_dns_handle(dns) == MW_OK);
        MW_CHECK(wait_ok(pid));
        n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
        MW_CHECK(n == (ssize_t)qlen);
        MW_CHECK(log.visits == 0 && log.mismatches == 2);
        MW_CHECK(strcmp(log.site, "seen.test") == 0);

        /* A malformed upstream reply is not forwarded and does not record a
         * new site visit either. */
        qlen = make_named_query(q, 0x4a4a, "badreply.test");
        MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to,
                        sizeof to) == (ssize_t)qlen);
        pid = fake_upstream(up, 3);
        MW_CHECK(mw_dns_handle(dns) == MW_ERR_PARSE);
        MW_CHECK(wait_ok(pid));
        n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
        MW_CHECK(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
        MW_CHECK(log.visits == 0 && log.mismatches == 2);
        MW_CHECK(strcmp(log.site, "seen.test") == 0);

        /* The daemon's own hosts are exempt: forwarded despite the mismatch. */
        exempt[0] = "seen.test";
        MW_CHECK(mw_dns_set_exempt(dns, exempt, 1) == MW_OK);
        qlen = make_named_query(q, 0x5555, "seen.test");
        MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to,
                        sizeof to) == (ssize_t)qlen);
        pid = fake_upstream(up, 0);
        MW_CHECK(mw_dns_handle(dns) == MW_OK);
        MW_CHECK(wait_ok(pid));
        n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
        MW_CHECK(n == (ssize_t)qlen && (reply[3] & 0x0f) == 0);
        MW_CHECK(log.mismatches == 2 && log.visits == 0);
        MW_CHECK(mw_dns_set_exempt(dns, NULL, 0) == MW_OK);

        /* "Allow once" (M7.4) lets the same site through without touching the
         * store; clearing the list restores the halt. */
        {
            const char *allow[1];

            allow[0] = "seen.test";
            MW_CHECK(mw_dns_set_allow(dns, allow, 1) == MW_OK);
            qlen = make_named_query(q, 0x6666, "seen.test");
            MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to,
                            sizeof to) == (ssize_t)qlen);
            pid = fake_upstream(up, 0);
            MW_CHECK(mw_dns_handle(dns) == MW_OK);
            MW_CHECK(wait_ok(pid));
            n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
            MW_CHECK(n == (ssize_t)qlen && (reply[3] & 0x0f) == 0);
            MW_CHECK(log.mismatches == 2 && log.visits == 0);

            /* Allow-once covers the registrable site's subdomains too. */
            qlen = make_named_query(q, 0x6667, "www.seen.test");
            MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to,
                            sizeof to) == (ssize_t)qlen);
            pid = fake_upstream(up, 0);
            MW_CHECK(mw_dns_handle(dns) == MW_OK);
            MW_CHECK(wait_ok(pid));
            n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
            MW_CHECK(n == (ssize_t)qlen && (reply[3] & 0x0f) == 0);
            MW_CHECK(log.mismatches == 2 && log.visits == 0);

            MW_CHECK(mw_dns_set_allow(dns, NULL, 0) == MW_OK);
            qlen = make_named_query(q, 0x7777, "seen.test");
            MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to,
                            sizeof to) == (ssize_t)qlen);
            MW_CHECK(mw_dns_handle(dns) == MW_OK);
            n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
            MW_CHECK(n == (ssize_t)qlen && (reply[3] & 0x0f) == 5);
            MW_CHECK(log.mismatches == 3);
        }

        /* A locked store means no site checks at all. */
        MW_CHECK(mw_history_lock(&history) == MW_OK);
        qlen = make_named_query(q, 0x8888, "seen.test");
        MW_CHECK(sendto(client, q, qlen, 0, (struct sockaddr *)&to,
                        sizeof to) == (ssize_t)qlen);
        pid = fake_upstream(up, 0);
        MW_CHECK(mw_dns_handle(dns) == MW_OK);
        MW_CHECK(wait_ok(pid));
        n = recv(client, reply, sizeof reply, MSG_DONTWAIT);
        MW_CHECK(n == (ssize_t)qlen && (reply[3] & 0x0f) == 0);
        MW_CHECK(log.mismatches == 3 && log.visits == 0);

        /* Setting validation. */
        exempt[0] = "";
        MW_CHECK(mw_dns_set_exempt(dns, exempt, 1) == MW_ERR_INVALID);
        MW_CHECK(mw_dns_set_exempt(NULL, exempt, 1) == MW_ERR_INVALID);
        MW_CHECK(mw_dns_set_allow(dns, exempt, 1) == MW_ERR_INVALID);
        MW_CHECK(mw_dns_set_allow(NULL, exempt, 1) == MW_ERR_INVALID);
        MW_CHECK(mw_dns_set_history(dns, &history, NULL, NULL) == MW_OK);
        (void)unlink(path);
    }

    /* D5e-1: mw_dns_rules_truth() -- independent readback/compare for the
     * resolver policy mw_dns_set_rules() installs. */
    {
        mw_rule_set rules;
        mw_rule_set other_rules;
        mw_profile_set profiles;
        mw_profile_set other_profiles;

        memset(&rules, 0, sizeof rules);
        memset(&profiles, 0, sizeof profiles);

        /* An earlier block in this test installed an IP-only policy via
         * mw_dns_set_rules() on this same dns object (site-memory checks
         * above) and never cleared it, so explicitly reset to empty here
         * first: this section otherwise tests mw_dns_rules_truth() against
         * "nothing configured", and that has to actually be true rather
         * than assumed. */
        MW_CHECK(mw_dns_set_rules(dns, NULL, NULL, NULL, NULL) == MW_OK);
        MW_CHECK(strcmp(mw_dns_rules_truth(dns, NULL, NULL, NULL, NULL),
                        "match") == 0);

        /* Design decision: expected rules configured but dns is NULL (the
         * resolver is not running) is a real, surfaceable mismatch, not
         * "nothing to check". */
        rules.items[0].match = MW_RULE_DOMAIN;
        rules.items[0].action = MW_RULE_BLOCK;
        (void)snprintf(rules.items[0].pattern,
                       sizeof rules.items[0].pattern, "%s",
                       "*.example.test");
        rules.count = 1;
        MW_CHECK(strcmp(mw_dns_rules_truth(NULL, &rules, NULL, NULL, NULL),
                        "mismatch") == 0);
        /* But a NULL dns with no rules expected either is still "nothing
         * running, nothing expected": match. */
        MW_CHECK(strcmp(mw_dns_rules_truth(NULL, NULL, NULL, NULL, NULL),
                        "match") == 0);
        /* Cgroup-only rules are not DNS-enforceable, so a missing resolver
         * with no site/domain rules is still not a DNS-policy gap. */
        {
            mw_rule_set cg_only;

            memset(&cg_only, 0, sizeof cg_only);
            cg_only.items[0].match = MW_RULE_CGROUP;
            cg_only.items[0].action = MW_RULE_BLOCK;
            (void)snprintf(cg_only.items[0].pattern,
                           sizeof cg_only.items[0].pattern, "%s",
                           "user.slice/app.scope");
            cg_only.count = 1;
            MW_CHECK(strcmp(mw_dns_rules_truth(NULL, &cg_only, NULL, NULL,
                                               NULL),
                            "match") == 0);
        }

        /* Install the policy, then verify a readback with the same values
         * matches. */
        profiles.items[0].tz_mode = MW_TZ_FOLLOW_IP;
        (void)snprintf(profiles.items[0].name,
                       sizeof profiles.items[0].name, "%s", "home");
        profiles.count = 1;
        MW_CHECK(mw_dns_set_rules(dns, &rules, &profiles, "203.0.113.9",
                                  "US") == MW_OK);
        MW_CHECK(strcmp(mw_dns_rules_truth(dns, &rules, &profiles,
                                           "203.0.113.9", "US"),
                        "match") == 0);

        /* Mismatch after changing one field at a time: rules, profiles,
         * ip, country. */
        other_rules = rules;
        (void)snprintf(other_rules.items[0].pattern,
                       sizeof other_rules.items[0].pattern, "%s",
                       "*.other.test");
        MW_CHECK(strcmp(mw_dns_rules_truth(dns, &other_rules, &profiles,
                                           "203.0.113.9", "US"),
                        "mismatch") == 0);

        other_profiles = profiles;
        (void)snprintf(other_profiles.items[0].name,
                       sizeof other_profiles.items[0].name, "%s", "away");
        MW_CHECK(strcmp(mw_dns_rules_truth(dns, &rules, &other_profiles,
                                           "203.0.113.9", "US"),
                        "mismatch") == 0);

        MW_CHECK(strcmp(mw_dns_rules_truth(dns, &rules, &profiles,
                                           "198.51.100.5", "US"),
                        "mismatch") == 0);

        MW_CHECK(strcmp(mw_dns_rules_truth(dns, &rules, &profiles,
                                           "203.0.113.9", "DE"),
                        "mismatch") == 0);

        /* Clear policy back to empty: readback against the same empty
         * expectation matches again. */
        MW_CHECK(mw_dns_set_rules(dns, NULL, NULL, NULL, NULL) == MW_OK);
        MW_CHECK(strcmp(mw_dns_rules_truth(dns, NULL, NULL, NULL, NULL),
                        "match") == 0);
    }

    /* Async worker path: mw_dns_handle queues upstream work and returns
     * without blocking; completion wakes the event fd and mw_dns_async_poll
     * sends the reply from the caller thread. */
    {
        mw_dns *adns = NULL;
        int aclient;
        unsigned aport = 0;
        char aspec[64];
        unsigned char aq[512], areply[512];
        struct sockaddr_in ato;
        struct pollfd apfd;
        size_t aqlen;
        pid_t apid;
        ssize_t an;

        aclient = open_udp(&aport);
        MW_CHECK(aclient >= 0);
        (void)snprintf(aspec, sizeof aspec, "127.0.0.1:%u", up_port);
        MW_CHECK(mw_dns_open("127.0.0.1:0", aspec, &adns) == MW_OK);
        if (adns) {
            MW_CHECK(mw_dns_enable_async(adns) == MW_OK);
            MW_CHECK(mw_dns_event_fd(adns) >= 0);
            memset(&ato, 0, sizeof ato);
            ato.sin_family = AF_INET;
            ato.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            ato.sin_port = htons((uint16_t)mw_dns_port(adns));
            aqlen = make_query(aq, 0xbeef);
            MW_CHECK(sendto(aclient, aq, aqlen, 0,
                            (struct sockaddr *)&ato, sizeof ato) ==
                     (ssize_t)aqlen);
            apid = fake_upstream(up, 0);
            MW_CHECK(mw_dns_handle(adns) == MW_OK);
            apfd.fd = mw_dns_event_fd(adns);
            apfd.events = POLLIN;
            apfd.revents = 0;
            MW_CHECK(poll(&apfd, 1, 3000) == 1);
            MW_CHECK(mw_dns_async_poll(adns) == MW_OK);
            an = recv(aclient, areply, sizeof areply, MSG_DONTWAIT);
            MW_CHECK(an == (ssize_t)aqlen);
            if (an == (ssize_t)aqlen)
                MW_CHECK((areply[2] & 0x80) != 0);
            MW_CHECK(wait_ok(apid));
            mw_dns_close(adns);
        }
        close(aclient);
    }

    /* Async site callback: resolver lookups do not record new sites and
     * failed upstream replies never report visits. */
    {
        mw_dns *sdns = NULL;
        mw_history shist;
        site_log alog;
        char spath[256];
        int sclient;
        unsigned sport = 0;
        char sspec[64];
        unsigned char sq[512], sreply[512];
        struct sockaddr_in sto;
        struct pollfd spfd;
        size_t sqlen;
        pid_t spid;
        ssize_t sn;

        memset(&alog, 0, sizeof alog);
        (void)snprintf(spath, sizeof spath, "%s/test_dns_async_hist-%ld.bin",
                       MW_TEST_TMP_DIR, (long)getpid());
        (void)unlink(spath);
        MW_CHECK(mw_history_open(&shist, spath) == MW_OK);
        MW_CHECK(mw_history_create(&shist, "test passphrase") == MW_OK);
        sclient = open_udp(&sport);
        MW_CHECK(sclient >= 0);
        (void)snprintf(sspec, sizeof sspec, "127.0.0.1:%u", up_port);
        MW_CHECK(mw_dns_open("127.0.0.1:0", sspec, &sdns) == MW_OK);
        if (sdns) {
            MW_CHECK(mw_dns_enable_async(sdns) == MW_OK);
            MW_CHECK(mw_dns_set_history(sdns, &shist, note_site, &alog) ==
                     MW_OK);
            MW_CHECK(mw_dns_set_rules(sdns, NULL, NULL, "203.0.113.9", "") ==
                     MW_OK);
            memset(&sto, 0, sizeof sto);
            sto.sin_family = AF_INET;
            sto.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sto.sin_port = htons((uint16_t)mw_dns_port(sdns));
            spfd.fd = mw_dns_event_fd(sdns);
            spfd.events = POLLIN;
            spfd.revents = 0;

            sqlen = make_named_query(sq, 0x9001, "async-ok.test");
            MW_CHECK(sendto(sclient, sq, sqlen, 0,
                            (struct sockaddr *)&sto, sizeof sto) ==
                     (ssize_t)sqlen);
            spid = fake_upstream(up, 0);
            MW_CHECK(mw_dns_handle(sdns) == MW_OK);
            MW_CHECK(poll(&spfd, 1, 3000) == 1);
            /* Identity changes while the upstream reply is in flight: the
             * callback must still use the IP captured with the query. */
            MW_CHECK(mw_dns_set_rules(sdns, NULL, NULL, "198.51.100.2", "") ==
                     MW_OK);
            MW_CHECK(mw_dns_async_poll(sdns) == MW_OK);
            sn = recv(sclient, sreply, sizeof sreply, MSG_DONTWAIT);
            MW_CHECK(sn == (ssize_t)sqlen);
            MW_CHECK(alog.visits == 0 && alog.mismatches == 0);
            MW_CHECK(wait_ok(spid));

            /* Malformed upstream reply: no visit recorded for the failed
             * lookup even though the query named a new site. */
            memset(&alog, 0, sizeof alog);
            sqlen = make_named_query(sq, 0x9002, "async-fail.test");
            MW_CHECK(sendto(sclient, sq, sqlen, 0,
                            (struct sockaddr *)&sto, sizeof sto) ==
                     (ssize_t)sqlen);
            spid = fake_upstream(up, 3);
            MW_CHECK(mw_dns_handle(sdns) == MW_OK);
            MW_CHECK(poll(&spfd, 1, 3000) == 1);
            MW_CHECK(mw_dns_async_poll(sdns) == MW_ERR_PARSE);
            sn = recv(sclient, sreply, sizeof sreply, MSG_DONTWAIT);
            MW_CHECK(sn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
            MW_CHECK(alog.visits == 0 && alog.mismatches == 0);
            MW_CHECK(wait_ok(spid));
            mw_dns_close(sdns);
            sdns = NULL;
        }
        close(sclient);
        (void)unlink(spath);
    }

    /* Async queue bound and shutdown: a burst against a silent upstream must
     * not leave hundreds of abandoned jobs to drain on close. Loopback
     * aliases share one source bucket and over-limit requests get REFUSED. */
    {
        mw_dns *qdns = NULL;
        int qclient, qclient2;
        unsigned qport = 0, qport2 = 0;
        char qspec[64];
        unsigned char qq[512], qrep[512];
        struct sockaddr_in qto;
        struct pollfd qpfd;
        unsigned long long start, elapsed;
        size_t qlen;
        int qi, refused = 0;

        qclient = open_udp(&qport);
        qclient2 = open_udp_at("127.0.0.2", &qport2);
        MW_CHECK(qclient >= 0 && qclient2 >= 0);
        (void)snprintf(qspec, sizeof qspec, "127.0.0.1:%u", up_port);
        MW_CHECK(mw_dns_open("127.0.0.1:0", qspec, &qdns) == MW_OK);
        if (qdns) {
            MW_CHECK(mw_dns_enable_async(qdns) == MW_OK);
            memset(&qto, 0, sizeof qto);
            qto.sin_family = AF_INET;
            qto.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            qto.sin_port = htons((uint16_t)mw_dns_port(qdns));
            qlen = make_query(qq, 0x9100);
            for (qi = 0; qi < 400; qi++) {
                qq[0] = (unsigned char)(0x91 + (qi >> 8));
                qq[1] = (unsigned char)qi;
                MW_CHECK(sendto(qclient, qq, qlen, 0,
                                (struct sockaddr *)&qto, sizeof qto) ==
                         (ssize_t)qlen);
                MW_CHECK(mw_dns_handle(qdns) == MW_OK);
            }
            for (;;) {
                ssize_t rn;

                qpfd.fd = qclient;
                qpfd.events = POLLIN;
                qpfd.revents = 0;
                if (poll(&qpfd, 1, 20) <= 0)
                    break;
                rn = recv(qclient, qrep, sizeof qrep, MSG_DONTWAIT);
                if (rn < 4)
                    break;
                if ((qrep[3] & 0x0f) == 5)
                    refused++;
            }
            MW_CHECK(refused > 0);
            /* A different loopback source address must share the same
             * canonical bucket and also be refused immediately. */
            qpfd.fd = qclient2;
            qpfd.events = POLLIN;
            qpfd.revents = 0;
            qq[0] = 0x92;
            qq[1] = 0x34;
            MW_CHECK(sendto(qclient2, qq, qlen, 0,
                            (struct sockaddr *)&qto, sizeof qto) ==
                     (ssize_t)qlen);
            MW_CHECK(mw_dns_handle(qdns) == MW_OK);
            MW_CHECK(poll(&qpfd, 1, 1000) == 1);
            {
                ssize_t rn = recv(qclient2, qrep, sizeof qrep, MSG_DONTWAIT);

                MW_CHECK(rn >= 4 && (qrep[3] & 0x0f) == 5);
            }
            start = mono_ms();
            mw_dns_close(qdns);
            elapsed = mono_ms() - start;
            MW_CHECK(elapsed < 4000);
        }
        close(qclient);
        close(qclient2);
    }

    /* Slow/partial TCP client writes are retried until the deadline instead
     * of dropping the connection on EAGAIN. */
    {
        mw_dns *tdns = NULL;
        int tfd, sup;
        unsigned support = 0;
        char tspec[64];
        unsigned char tq[512], hdr[2], trep[1024];
        size_t tqlen;
        struct sockaddr_in tsa;
        struct pollfd tpfd;
        pid_t sender, tup;
        ssize_t tn;
        size_t got = 0;

        tqlen = make_query(tq, 0x9301);
        hdr[0] = (unsigned char)(tqlen >> 8);
        hdr[1] = (unsigned char)tqlen;
        sup = open_udp(&support);
        MW_CHECK(sup >= 0);
        (void)snprintf(tspec, sizeof tspec, "127.0.0.1:%u", support);
        MW_CHECK(mw_dns_open("127.0.0.1:0", tspec, &tdns) == MW_OK);
        if (tdns) {
            MW_CHECK(mw_dns_enable_async(tdns) == MW_OK);
            tfd = socket(AF_INET, SOCK_STREAM, 0);
            MW_CHECK(tfd >= 0);
            if (tfd >= 0) {
                struct timeval tv = { 5, 0 };

                MW_CHECK(setsockopt(tfd, SOL_SOCKET, SO_RCVTIMEO, &tv,
                                    sizeof tv) == 0);
                memset(&tsa, 0, sizeof tsa);
                tsa.sin_family = AF_INET;
                tsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                tsa.sin_port = htons((uint16_t)mw_dns_port(tdns));
                MW_CHECK(connect(tfd, (struct sockaddr *)&tsa,
                                 sizeof tsa) == 0);
                MW_CHECK(send(tfd, hdr, 1, 0) == 1);
                sender = fork();
                MW_CHECK(sender >= 0);
                if (sender == 0) {
                    struct timespec delay = { 0, 100 * 1000 * 1000 };
                    unsigned char frame[512];

                    (void)nanosleep(&delay, NULL);
                    frame[0] = hdr[1];
                    memcpy(frame + 1, tq, tqlen);
                    (void)send(tfd, frame, tqlen + 1, 0);
                    _exit(0);
                }
                tup = fake_upstream(sup, 0);
                MW_CHECK(mw_dns_handle_tcp(tdns) == MW_OK);
                MW_CHECK(wait_ok(sender));
                tpfd.fd = mw_dns_event_fd(tdns);
                tpfd.events = POLLIN;
                tpfd.revents = 0;
                MW_CHECK(poll(&tpfd, 1, 3000) == 1);
                MW_CHECK(mw_dns_async_poll(tdns) == MW_OK);
                MW_CHECK(wait_ok(tup));
                while (got < 2) {
                    tn = recv(tfd, hdr + got, 2 - got, 0);
                    if (tn <= 0)
                        break;
                    got += (size_t)tn;
                }
                MW_CHECK(got == 2 && (size_t)(hdr[0] << 8 | hdr[1]) == tqlen);
                got = 0;
                while (got < tqlen) {
                    tn = recv(tfd, trep + got, tqlen - got, 0);
                    if (tn <= 0)
                        break;
                    got += (size_t)tn;
                }
                MW_CHECK(got == tqlen && (trep[2] & 0x80) != 0);
                close(tfd);
            }
            mw_dns_close(tdns);
        }
        if (sup >= 0)
            close(sup);
    }

    /* One source's full pending quota drops its oldest queued job instead of
     * refusing a new local query. */
    {
        mw_dns *ddns = NULL;
        int dclient;
        unsigned dport = 0;
        char dspec[64];
        unsigned char dq[512];
        struct sockaddr_in dto;
        struct pollfd dpfd;
        size_t dqlen;
        int di;

        dclient = open_udp(&dport);
        MW_CHECK(dclient >= 0);
        (void)snprintf(dspec, sizeof dspec, "127.0.0.1:%u", up_port);
        MW_CHECK(mw_dns_open("127.0.0.1:0", dspec, &ddns) == MW_OK);
        if (ddns) {
            MW_CHECK(mw_dns_enable_async(ddns) == MW_OK);
            memset(&dto, 0, sizeof dto);
            dto.sin_family = AF_INET;
            dto.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            dto.sin_port = htons((uint16_t)mw_dns_port(ddns));
            dqlen = make_query(dq, 0x9500);
            for (di = 0; di < 33; di++) {
                dq[0] = (unsigned char)(0x95 + (di >> 8));
                dq[1] = (unsigned char)di;
                MW_CHECK(sendto(dclient, dq, dqlen, 0,
                                (struct sockaddr *)&dto, sizeof dto) ==
                         (ssize_t)dqlen);
                MW_CHECK(mw_dns_handle(ddns) == MW_OK);
            }
            dpfd.fd = dclient;
            dpfd.events = POLLIN;
            dpfd.revents = 0;
            MW_CHECK(poll(&dpfd, 1, 100) == 0);
            mw_dns_close(ddns);
        }
        close(dclient);
    }

    /* A failed async enable leaves no stale stop flag; retry succeeds. */
    {
        mw_dns *edns = NULL;
        char espec[64];
        struct rlimit rl, old_rl;

        (void)snprintf(espec, sizeof espec, "127.0.0.1:%u", up_port);
        MW_CHECK(mw_dns_open("127.0.0.1:0", espec, &edns) == MW_OK);
        if (edns) {
            MW_CHECK(getrlimit(RLIMIT_NOFILE, &old_rl) == 0);
            rl = old_rl;
            rl.rlim_cur = 0;
            if (setrlimit(RLIMIT_NOFILE, &rl) == 0) {
                MW_CHECK(mw_dns_enable_async(edns) == MW_ERR_IO);
                MW_CHECK(setrlimit(RLIMIT_NOFILE, &old_rl) == 0);
                MW_CHECK(mw_dns_enable_async(edns) == MW_OK);
                MW_CHECK(mw_dns_event_fd(edns) >= 0);
            } else {
                (void)setrlimit(RLIMIT_NOFILE, &old_rl);
            }
            mw_dns_close(edns);
        }
    }

    /* Rate admission happens before resolver policy and malformed-query
     * checks: a flood of policy-refused or malformed queries consumes the
     * source bucket and cannot bypass the limiter. */
    {
        mw_dns *rdns = NULL;
        mw_rule_set rules;
        mw_profile_set profiles;
        unsigned char rq[512], rrep[512];
        struct sockaddr_in rto;
        struct pollfd rpfd;
        int rclient, pass;
        unsigned rport = 0;
        char rspec[64];
        size_t rlen;

        memset(&rules, 0, sizeof rules);
        memset(&profiles, 0, sizeof profiles);
        MW_CHECK(mw_rules_parse(&rules, "site|blocked.test|block|\n",
                                sizeof("site|blocked.test|block|\n") - 1) ==
                 MW_OK);
        (void)snprintf(rspec, sizeof rspec, "127.0.0.1:%u", up_port);
        for (pass = 0; pass < 2; pass++) {
            int i;

            rclient = open_udp(&rport);
            MW_CHECK(rclient >= 0);
            MW_CHECK(mw_dns_open("127.0.0.1:0", rspec, &rdns) == MW_OK);
            if (!rdns || rclient < 0)
                break;
            MW_CHECK(mw_dns_enable_async(rdns) == MW_OK);
            MW_CHECK(mw_dns_set_rules(rdns, &rules, &profiles, "", "") ==
                     MW_OK);
            memset(&rto, 0, sizeof rto);
            rto.sin_family = AF_INET;
            rto.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            rto.sin_port = htons((uint16_t)mw_dns_port(rdns));
            rlen = make_named_query(rq, 0x8800, "blocked.test");
            for (i = 0; i < 400; i++) {
                rq[0] = (unsigned char)(0x88 + (i >> 8));
                rq[1] = (unsigned char)i;
                if (pass == 0) {
                    MW_CHECK(sendto(rclient, rq, rlen, 0,
                                    (struct sockaddr *)&rto,
                                    sizeof rto) == (ssize_t)rlen);
                } else {
                    unsigned char bad[12] = { 0x12, 0x34, 0x80, 0 };

                    MW_CHECK(sendto(rclient, bad, sizeof bad, 0,
                                    (struct sockaddr *)&rto,
                                    sizeof rto) == (ssize_t)sizeof bad);
                }
                MW_CHECK(mw_dns_handle(rdns) == MW_OK);
                (void)recv(rclient, rrep, sizeof rrep, MSG_DONTWAIT);
            }
            for (;;) {
                ssize_t rn = recv(rclient, rrep, sizeof rrep, MSG_DONTWAIT);

                if (rn <= 0)
                    break;
            }
            rlen = make_named_query(rq, 0x8999, "allowed.test");
            MW_CHECK(sendto(rclient, rq, rlen, 0,
                            (struct sockaddr *)&rto, sizeof rto) ==
                     (ssize_t)rlen);
            MW_CHECK(mw_dns_handle(rdns) == MW_OK);
            rpfd.fd = rclient;
            rpfd.events = POLLIN;
            rpfd.revents = 0;
            MW_CHECK(poll(&rpfd, 1, 200) == 1);
            {
                ssize_t rn = recv(rclient, rrep, sizeof rrep, 0);

                MW_CHECK(rn >= 4 && (rrep[3] & 0x0f) == 5);
            }
            mw_dns_close(rdns);
            rdns = NULL;
            close(rclient);
        }
    }

    mw_dns_close(dns);
    close(up);
    close(client);
    return mw_test_failures ? 1 : 0;
}
