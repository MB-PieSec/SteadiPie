/* Local UDP DNS listener with plain UDP, DoH, or DoT upstreams; no cache. */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE /* SO_MARK */

#include <mw/dns.h>
#include <mw/mem.h>
#include <mw/nft_rules.h>
#include <mw/http.h>
#include <mw/dnsquery.h>
#include <mw/geo.h>
#include <mw/psl.h>
#include <mw/tls.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Total readiness budget for one query across every upstream address and
 * connect/TLS/read/write stage (plain UDP and DoT). */
#define MW_DNS_UPSTREAM_WAIT_MS 2000

struct mw_dns {
    int fd;
    struct sockaddr_storage upstream;
    socklen_t upstream_len;
    struct sockaddr_storage bound; /* what the listener actually got */
    socklen_t bound_len;
    unsigned port;
    char *doh_url;
    char *dot_host;
    char dot_addrs[MW_DNS_MAX_ADDRS][MW_DNS_ADDR_MAX];
    size_t dot_addr_count;
    unsigned dot_port;
    SSL_CTX *dot_ctx;
    /* Resolver policy (M6.4): site/domain rules plus the identity they are
     * checked against. Copied in with mw_dns_set_rules; empty = allow all. */
    mw_rule_set rules;
    mw_profile_set profiles;
    char current_ip[MW_IP_TEXT_MAX];
    char country[MW_GEO_COUNTRY_MAX];
    /* Site memory (M7.3): the daemon's live store, read here, written by the
     * callback. NULL or locked = no site checks. */
    const mw_history *history;
    mw_dns_site_cb site_cb;
    void *site_user;
    char exempt[MW_DNS_EXEMPT_MAX][MW_DNS_HOST_MAX];
    size_t exempt_count;
    char allow[MW_DNS_ALLOW_MAX][MW_DNS_HOST_MAX];
    size_t allow_count;
};

/* "1.2.3.4:53" or "[2001:db8::1]:53". Port 0 is only valid for listening. */
static mw_err split_spec(const char *text, char *host, size_t cap,
                         unsigned *port, int allow_zero)
{
    const char *h = text;
    const char *colon;
    size_t hlen;
    unsigned long p;
    char *end;

    if (!text || !host || cap == 0 || !port)
        return MW_ERR_INVALID;
    if (text[0] == '[') {
        const char *close = strchr(text, ']');

        if (!close || close[1] != ':')
            return MW_ERR_INVALID;
        h = text + 1;
        hlen = (size_t)(close - h);
        colon = close + 1;
    } else {
        colon = strrchr(text, ':');
        if (!colon)
            return MW_ERR_INVALID;
        hlen = (size_t)(colon - text);
    }
    if (hlen == 0 || hlen >= cap)
        return MW_ERR_INVALID;
    memcpy(host, h, hlen);
    host[hlen] = '\0';

    errno = 0;
    p = strtoul(colon + 1, &end, 10);
    if (errno != 0 || *end != '\0' || p > 65535 || (p == 0 && !allow_zero))
        return MW_ERR_INVALID;
    *port = (unsigned)p;
    return MW_OK;
}

static mw_err to_sockaddr(const char *host, unsigned port,
                          struct sockaddr_storage *ss, socklen_t *len)
{
    struct sockaddr_in *v4 = (struct sockaddr_in *)ss;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)ss;

    memset(ss, 0, sizeof *ss);
    if (inet_pton(AF_INET, host, &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons((uint16_t)port);
        *len = sizeof *v4;
        return MW_OK;
    }
    if (inet_pton(AF_INET6, host, &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons((uint16_t)port);
        *len = sizeof *v6;
        return MW_OK;
    }
    return MW_ERR_INVALID;
}

static mw_err open_listener(const char *listen_spec, mw_dns **out)
{
    char host[MW_NFT_ADDR_MAX];
    struct sockaddr_storage listen, bound;
    socklen_t listen_len, bound_len = sizeof bound;
    mw_dns *dns;
    unsigned port;
    int fd;

    if (!listen_spec || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (split_spec(listen_spec, host, sizeof host, &port, 1) != MW_OK ||
        to_sockaddr(host, port, &listen, &listen_len) != MW_OK)
        return MW_ERR_INVALID;

    dns = mw_calloc(1, sizeof *dns);
    if (!dns)
        return MW_ERR_NOMEM;
    dns->fd = -1;
    fd = socket(listen.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        free(dns);
        return MW_ERR_IO;
    }
    if (bind(fd, (struct sockaddr *)&listen, listen_len) != 0 ||
        getsockname(fd, (struct sockaddr *)&bound, &bound_len) != 0) {
        close(fd);
        free(dns);
        return MW_ERR_IO;
    }

    dns->fd = fd;
    dns->bound = bound;
    dns->bound_len = bound_len;
    dns->port = bound.ss_family == AF_INET
                    ? ntohs(((struct sockaddr_in *)&bound)->sin_port)
                    : ntohs(((struct sockaddr_in6 *)&bound)->sin6_port);
    *out = dns;
    return MW_OK;
}

mw_err mw_dns_open(const char *listen_spec, const char *upstream_spec,
                   mw_dns **out)
{
    struct sockaddr_storage up;
    socklen_t up_len;
    mw_nft_pin pin;
    mw_dns *dns;
    mw_err rc;

    if (!listen_spec || !upstream_spec || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (mw_nft_pin_parse(upstream_spec, &pin) != MW_OK)
        return MW_ERR_INVALID;
    rc = to_sockaddr(pin.addr, pin.port, &up, &up_len);
    if (rc != MW_OK)
        return rc;
    rc = open_listener(listen_spec, &dns);
    if (rc != MW_OK)
        return rc;
    dns->upstream = up;
    dns->upstream_len = up_len;
    *out = dns;
    return MW_OK;
}

mw_err mw_dns_open_doh(const char *listen_spec, const char *doh_url,
                       mw_dns **out)
{
    mw_dns *dns;
    size_t url_len;
    mw_err rc;

    if (!listen_spec || !doh_url || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (strncmp(doh_url, "https://", 8) != 0)
        return MW_ERR_INVALID;
    url_len = strlen(doh_url);
    if (url_len > MW_DNS_MSG_MAX)
        return MW_ERR_RANGE;
    {
        /* Validate the CA override at startup just like DoT, so an invalid
         * environment cannot take over system DNS pointing at a dead
         * forwarder that only fails on the first query. */
        char ca_path[64];
        int ca_fd = -1;

        if (mw_tls_ca_override_open(&ca_fd, ca_path, sizeof ca_path) != MW_OK)
            return MW_ERR_IO;
        if (ca_fd >= 0)
            (void)close(ca_fd);
    }
    rc = open_listener(listen_spec, &dns);
    if (rc != MW_OK)
        return rc;
    dns->doh_url = mw_strdup(doh_url);
    if (!dns->doh_url) {
        mw_dns_close(dns);
        return MW_ERR_NOMEM;
    }
    *out = dns;
    return MW_OK;
}

mw_err mw_dns_open_dot(const char *listen_spec, const char *dot_spec,
                       mw_dns **out)
{
    char host[256];
    char ca_path[64];
    int ca_fd = -1;
    unsigned port;
    mw_dns *dns;
    mw_err rc;

    if (!listen_spec || !dot_spec || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (split_spec(dot_spec, host, sizeof host, &port, 0) != MW_OK)
        return MW_ERR_INVALID;
    if (mw_tls_ca_override_open(&ca_fd, ca_path, sizeof ca_path) != MW_OK)
        return MW_ERR_IO;
    rc = open_listener(listen_spec, &dns);
    if (rc != MW_OK) {
        if (ca_fd >= 0)
            (void)close(ca_fd);
        return rc;
    }

    dns->dot_host = mw_strdup(host);
    dns->dot_ctx = SSL_CTX_new(TLS_client_method());
    if (!dns->dot_host || !dns->dot_ctx ||
        (ca_fd >= 0
             ? SSL_CTX_load_verify_locations(dns->dot_ctx, ca_path, NULL) != 1
             : SSL_CTX_set_default_verify_paths(dns->dot_ctx) != 1) ||
        SSL_CTX_set_min_proto_version(dns->dot_ctx, TLS1_2_VERSION) != 1) {
        if (ca_fd >= 0)
            (void)close(ca_fd);
        mw_dns_close(dns);
        return MW_ERR_IO;
    }
    if (ca_fd >= 0)
        (void)close(ca_fd);
    SSL_CTX_set_verify(dns->dot_ctx, SSL_VERIFY_PEER, NULL);
    dns->dot_port = port;
    {
        struct in_addr v4;
        struct in6_addr v6;

        if (inet_pton(AF_INET, host, &v4) == 1 ||
            inet_pton(AF_INET6, host, &v6) == 1) {
            memcpy(dns->dot_addrs[0], host, strlen(host) + 1);
            dns->dot_addr_count = 1;
        } else {
            rc = mw_dns_query(host, dns->dot_addrs, MW_DNS_MAX_ADDRS,
                              &dns->dot_addr_count);
            if (rc != MW_OK || dns->dot_addr_count == 0) {
                mw_dns_close(dns);
                return rc == MW_OK ? MW_ERR_NOTFOUND : rc;
            }
        }
    }
    *out = dns;
    return MW_OK;
}

int mw_dns_fd(const mw_dns *dns)
{
    return dns ? dns->fd : -1;
}

unsigned mw_dns_port(const mw_dns *dns)
{
    return dns ? dns->port : 0;
}

mw_err mw_dns_nameserver(const mw_dns *dns, char *out, size_t cap)
{
    const struct sockaddr_in *v4;
    const struct sockaddr_in6 *v6;
    const void *addr;

    if (!dns || !out || cap < INET6_ADDRSTRLEN)
        return MW_ERR_INVALID;
    v4 = (const struct sockaddr_in *)&dns->bound;
    v6 = (const struct sockaddr_in6 *)&dns->bound;
    if (dns->port != 53)
        return MW_ERR_INVALID; /* resolv.conf has no port field */
    if (v4->sin_family == AF_INET) {
        if (v4->sin_addr.s_addr == htonl(INADDR_ANY))
            return MW_ERR_INVALID;
        addr = &v4->sin_addr;
    } else if (v6->sin6_family == AF_INET6) {
        if (IN6_IS_ADDR_UNSPECIFIED(&v6->sin6_addr))
            return MW_ERR_INVALID;
        addr = &v6->sin6_addr;
    } else {
        return MW_ERR_INVALID;
    }
    return inet_ntop(dns->bound.ss_family, addr, out, (socklen_t)cap) != NULL
               ? MW_OK
               : MW_ERR_IO;
}

/* A query we are willing to forward: a header, not a response, a standard
 * opcode, and at least one question. Anything else is dropped rather than
 * answered, so this listener cannot be turned into a reflector. */
static int is_query(const unsigned char *q, size_t len)
{
    if (!q || len < 12)
        return 0;
    if ((q[2] & 0x80) != 0) /* QR: responses are not accepted */
        return 0;
    if (((q[2] >> 3) & 0x0f) != 0) /* opcode: only standard QUERY */
        return 0;
    return (q[4] << 8 | q[5]) >= 1;
}

static void mark_socket(int fd)
{
    int mark = (int)MW_FW_MARK;

    (void)setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof mark);
}

static uint64_t mono_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000u +
           (uint64_t)ts.tv_nsec / 1000000u;
}

static uint64_t deadline_after_ms(unsigned ms)
{
    return mono_ms() + ms;
}

static int remaining_ms(uint64_t deadline, int *out)
{
    uint64_t now = mono_ms();
    uint64_t rem;

    if (now >= deadline)
        return 0;
    rem = deadline - now;
    if (rem > (uint64_t)INT_MAX)
        rem = (uint64_t)INT_MAX;
    *out = (int)rem;
    return 1;
}

static mw_err wait_socket(int fd, short events, uint64_t deadline)
{
    struct pollfd pfd;
    int rc, rem;

    pfd.fd = fd;
    pfd.events = events;
    for (;;) {
        if (!remaining_ms(deadline, &rem))
            return MW_ERR_TIMEOUT;
        pfd.revents = 0;
        rc = poll(&pfd, 1, rem);
        if (rc < 0 && errno == EINTR)
            continue;
        break;
    }
    if (rc == 0)
        return MW_ERR_TIMEOUT;
    if (rc < 0 || (pfd.revents & events) == 0)
        return MW_ERR_IO;
    return MW_OK;
}

static mw_err ssl_wait(SSL *ssl, int fd, int result, uint64_t deadline)
{
    int err = SSL_get_error(ssl, result);

    if (err == SSL_ERROR_WANT_READ)
        return wait_socket(fd, POLLIN, deadline);
    if (err == SSL_ERROR_WANT_WRITE)
        return wait_socket(fd, POLLOUT, deadline);
    return MW_ERR_IO;
}

static mw_err ssl_write_all(SSL *ssl, int fd, const unsigned char *buf,
                            size_t len, uint64_t deadline)
{
    size_t off = 0;

    while (off < len) {
        size_t written = 0;
        int rc = SSL_write_ex(ssl, buf + off, len - off, &written);

        if (rc == 1 && written > 0) {
            off += written;
        } else {
            mw_err err = ssl_wait(ssl, fd, rc, deadline);

            if (err != MW_OK)
                return err;
        }
    }
    return MW_OK;
}

static mw_err ssl_read_all(SSL *ssl, int fd, unsigned char *buf, size_t len,
                           uint64_t deadline)
{
    size_t off = 0;

    while (off < len) {
        size_t got = 0;
        int rc = SSL_read_ex(ssl, buf + off, len - off, &got);

        if (rc == 1 && got > 0) {
            off += got;
        } else {
            mw_err err = ssl_wait(ssl, fd, rc, deadline);

            if (err != MW_OK)
                return err;
        }
    }
    return MW_OK;
}

static mw_err dot_exchange(const mw_dns *dns, const char *address,
                           const unsigned char *q, size_t qlen,
                           unsigned char *reply, size_t cap, size_t *rlen,
                           uint64_t deadline)
{
    struct sockaddr_storage remote;
    socklen_t remote_len;
    unsigned char frame[2 + MW_DNS_MSG_MAX], header[2];
    struct in_addr ip4;
    struct in6_addr ip6;
    SSL *ssl = NULL;
    int fd = -1, rc, so_error = 0;
    socklen_t so_len = sizeof so_error;
    mw_err result;

    result = to_sockaddr(address, dns->dot_port, &remote, &remote_len);
    if (result != MW_OK)
        return result;
    fd = socket(remote.ss_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return MW_ERR_IO;
    mark_socket(fd);
    rc = connect(fd, (struct sockaddr *)&remote, remote_len);
    if (rc != 0 && errno != EINPROGRESS) {
        result = MW_ERR_IO;
        goto done;
    }
    if (rc != 0) {
        result = wait_socket(fd, POLLOUT, deadline);
        if (result != MW_OK ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &so_len) != 0 ||
            so_error != 0) {
            result = result == MW_OK ? MW_ERR_IO : result;
            goto done;
        }
    }

    ssl = SSL_new(dns->dot_ctx);
    if (!ssl || SSL_set_fd(ssl, fd) != 1) {
        result = MW_ERR_IO;
        goto done;
    }
    if (inet_pton(AF_INET, dns->dot_host, &ip4) == 1 ||
        inet_pton(AF_INET6, dns->dot_host, &ip6) == 1) {
        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl),
                                          dns->dot_host) != 1) {
            result = MW_ERR_IO;
            goto done;
        }
    } else if (SSL_set_tlsext_host_name(ssl, dns->dot_host) != 1 ||
               SSL_set1_host(ssl, dns->dot_host) != 1) {
        result = MW_ERR_IO;
        goto done;
    }

    for (;;) {
        rc = SSL_connect(ssl);
        if (rc == 1)
            break;
        result = ssl_wait(ssl, fd, rc, deadline);
        if (result != MW_OK)
            goto done;
    }
    if (SSL_get_verify_result(ssl) != X509_V_OK) {
        result = MW_ERR_IO;
        goto done;
    }

    frame[0] = (unsigned char)(qlen >> 8);
    frame[1] = (unsigned char)qlen;
    memcpy(frame + 2, q, qlen);
    result = ssl_write_all(ssl, fd, frame, qlen + 2, deadline);
    if (result != MW_OK)
        goto done;
    result = ssl_read_all(ssl, fd, header, sizeof header, deadline);
    if (result != MW_OK)
        goto done;
    *rlen = (size_t)(header[0] << 8 | header[1]);
    if (*rlen < 12 || *rlen > cap) {
        result = MW_ERR_RANGE;
        goto done;
    }
    result = ssl_read_all(ssl, fd, reply, *rlen, deadline);

done:
    SSL_free(ssl);
    if (fd >= 0)
        close(fd);
    return result;
}

static mw_err ask_dot(const mw_dns *dns, const unsigned char *q, size_t qlen,
                      unsigned char *reply, size_t cap, size_t *rlen,
                      uint64_t deadline)
{
    size_t i;
    mw_err rc = MW_ERR_NOTFOUND;

    for (i = 0; i < dns->dot_addr_count; i++) {
        if (mono_ms() >= deadline)
            return MW_ERR_TIMEOUT;
        rc = dot_exchange(dns, dns->dot_addrs[i], q, qlen, reply, cap, rlen,
                          deadline);
        if (rc == MW_OK || rc == MW_ERR_PARSE || rc == MW_ERR_RANGE)
            return rc;
    }
    return rc;
}

/* Shared reply validation for plain UDP, DoT and DoH: a bounded DNS message
 * with QR set, standard-query opcode and the client's transaction ID. */
static mw_err validate_reply(const unsigned char *q, const unsigned char *reply,
                             size_t len, size_t cap)
{
    if (len > cap)
        return MW_ERR_RANGE;
    if (len < 12)
        return MW_ERR_PARSE;
    if ((reply[2] & 0x80) == 0 || ((reply[2] >> 3) & 0x0f) != 0)
        return MW_ERR_PARSE;
    if (reply[0] != q[0] || reply[1] != q[1])
        return MW_ERR_PARSE;
    return MW_OK;
}

/* Sends q upstream and waits for the reply. A fresh connected socket per query
 * keeps this free of state: the kernel already filters replies by address, and
 * the transaction ID is checked below because the client chose it. */
static mw_err ask_upstream(const mw_dns *dns, const unsigned char *q,
                           size_t qlen, unsigned char *reply, size_t cap,
                           size_t *rlen)
{
    uint64_t deadline = deadline_after_ms(MW_DNS_UPSTREAM_WAIT_MS);
    struct pollfd pfd;
    ssize_t n;
    int fd, r, rem;
    mw_err rc;

    if (dns->doh_url) {
        rc = mw_http_post(dns->doh_url, "application/dns-message",
                          q, qlen, reply, cap, rlen);
        if (rc != MW_OK)
            return rc;
        return validate_reply(q, reply, *rlen, cap);
    }
    if (dns->dot_host) {
        rc = ask_dot(dns, q, qlen, reply, cap, rlen, deadline);
        if (rc != MW_OK)
            return rc;
        return validate_reply(q, reply, *rlen, cap);
    }

    fd = socket(dns->upstream.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return MW_ERR_IO;
    mark_socket(fd);
    if (connect(fd, (const struct sockaddr *)&dns->upstream,
                dns->upstream_len) != 0 ||
        send(fd, q, qlen, MSG_NOSIGNAL) != (ssize_t)qlen) {
        close(fd);
        return MW_ERR_IO;
    }

    pfd.fd = fd;
    pfd.events = POLLIN;
    for (;;) {
        if (!remaining_ms(deadline, &rem)) {
            close(fd);
            return MW_ERR_TIMEOUT;
        }
        pfd.revents = 0;
        r = poll(&pfd, 1, rem);
        if (r < 0 && errno == EINTR)
            continue;
        break;
    }
    if (r <= 0) {
        close(fd);
        return r == 0 ? MW_ERR_TIMEOUT : MW_ERR_IO;
    }
    n = recv(fd, reply, cap, MSG_TRUNC);
    close(fd);
    if (n < 0)
        return MW_ERR_IO;
    if ((size_t)n > cap)
        return MW_ERR_RANGE; /* bigger than UDP should be; never truncate one */
    rc = validate_reply(q, reply, (size_t)n, cap);
    if (rc != MW_OK)
        return rc;
    *rlen = (size_t)n;
    return MW_OK;
}

/* Reads the first question's name into out, lower-cased, dot-joined, no
 * trailing dot, and returns 1. Returns 0 (out empty) on any doubt: compression
 * pointers are rejected because following one would let a client point the
 * policy check at a different name than the one being answered, and a name
 * that does not fit is refused rather than truncated to something else. */
static int query_name(const unsigned char *q, size_t len, char *out,
                      size_t cap)
{
    size_t off = 12;
    size_t used = 0;

    if (cap < 2)
        return 0;
    out[0] = '\0';
    while (off < len) {
        unsigned lab = q[off++];

        if (lab == 0)
            return used > 0;
        if ((lab & 0xc0) != 0 || off + lab > len)
            return 0;
        if (used + lab + (used ? 1 : 0) >= cap)
            return 0;
        if (used)
            out[used++] = '.';
        while (lab--) {
            unsigned char c = q[off++];

            if (c >= 'A' && c <= 'Z')
                c = (unsigned char)(c - 'A' + 'a');
            out[used++] = (char)c;
        }
        out[used] = '\0';
    }
    out[0] = '\0';
    return 0;
}

/* Builds a REFUSED answer to q: same id and question, QR + RCODE 5, no
 * answer section. The question is echoed verbatim, so the client's parser
 * sees exactly what it asked. Returns the length, or 0 when q is too short
 * to echo safely. */
static size_t refused_reply(const unsigned char *q, size_t qlen,
                            unsigned char *reply, size_t cap)
{
    if (qlen < 12 || cap < qlen)
        return 0;
    memcpy(reply, q, qlen);
    reply[2] = (unsigned char)((q[2] & 0x01) | 0x80); /* QR set, RD echoed */
    reply[3] = 5;                                    /* REFUSED */
    reply[6] = reply[7] = 0; /* ANCOUNT */
    reply[8] = reply[9] = 0; /* NSCOUNT */
    reply[10] = reply[11] = 0; /* ARCOUNT */
    return qlen;
}

/* True when name is infrastructure a site check must leave alone: reverse and
 * DNS-SD lookups, the daemon's own endpoint hosts (see mw_dns_set_exempt), and
 * the sites the user allowed once (see mw_dns_set_allow). */
static int site_exempt(const mw_dns *dns, const char *name)
{
    size_t n = strlen(name);
    size_t i;

    if ((n > 5 && strcmp(name + n - 5, ".arpa") == 0) ||
        (n > 6 && strcmp(name + n - 6, ".local") == 0))
        return 1;
    for (i = 0; i < dns->exempt_count; i++)
        if (strcmp(name, dns->exempt[i]) == 0)
            return 1;
    for (i = 0; i < dns->allow_count; i++)
        if (strcmp(name, dns->allow[i]) == 0)
            return 1;
    return 0;
}

/* Answers q with REFUSED and no upstream traffic: the halt for a name policy
 * or the site check will not let out. */
static mw_err refuse_query(mw_dns *dns, const unsigned char *q, size_t qlen,
                           const struct sockaddr_storage *client,
                           socklen_t client_len, unsigned char *reply,
                           size_t cap)
{
    size_t rl = refused_reply(q, qlen, reply, cap);

    if (rl > 0)
        (void)sendto(dns->fd, reply, rl, MSG_NOSIGNAL,
                     (const struct sockaddr *)client, client_len);
    return MW_OK;
}

mw_err mw_dns_handle(mw_dns *dns)
{
    struct sockaddr_storage client;
    socklen_t client_len = sizeof client;
    unsigned char q[MW_DNS_MSG_MAX];
    unsigned char reply[MW_DNS_MSG_MAX];
    char site[MW_DNS_HOST_MAX]; /* new site to record after the answer */
    size_t rlen = 0;
    ssize_t n;
    int policy, check;
    mw_err rc;

    if (!dns)
        return MW_ERR_INVALID;
    n = recvfrom(dns->fd, q, sizeof q, MSG_TRUNC,
                 (struct sockaddr *)&client, &client_len);
    if (n < 0)
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? MW_OK : MW_ERR_IO;
    if ((size_t)n > sizeof q || !is_query(q, (size_t)n))
        return MW_OK; /* dropped: not something we forward */

    /* Resolver policy (M6.4) and site memory (M7.3) both need the name. With
     * either on, a name we cannot parse is refused: padding or compression
     * must not dodge the check. */
    site[0] = '\0';
    policy = dns->rules.count > 0 || dns->profiles.count > 0;
    check = dns->site_cb && dns->history && mw_history_unlocked(dns->history) &&
            dns->current_ip[0] != '\0';
    if (policy || check) {
        char name[MW_DNS_HOST_MAX];

        if (!query_name(q, (size_t)n, name, sizeof name))
            return refuse_query(dns, q, (size_t)n, &client, client_len, reply,
                                sizeof reply);
        if (policy && mw_rules_dns_decide(&dns->rules, &dns->profiles, name,
                                          dns->current_ip,
                                          dns->country) ==
                          MW_RULES_DNS_REFUSE)
            return refuse_query(dns, q, (size_t)n, &client, client_len, reply,
                                sizeof reply);
        if (check && !site_exempt(dns, name)) {
            const mw_history_site *seen;

            /* No usable site key (a public suffix, junk, or longer than a
             * history record): forward as if the check were off. */
            if (mw_psl_registrable(name, site, sizeof site) != MW_PSL_OK ||
                strlen(site) >= MW_HISTORY_HOST_MAX) {
                site[0] = '\0';
            } else if ((seen = mw_history_find(dns->history, site)) != NULL) {
                if (seen->ip[0] &&
                    strcmp(seen->ip, dns->current_ip) != 0) {
                    dns->site_cb(dns->site_user, site, seen->ip,
                                 dns->current_ip);
                    return refuse_query(dns, q, (size_t)n, &client,
                                        client_len, reply, sizeof reply);
                }
                site[0] = '\0'; /* known and matching: nothing to record */
            }
        }
    }

    rc = ask_upstream(dns, q, (size_t)n, reply, sizeof reply, &rlen);
    if (rc != MW_OK)
        return rc;
    /* Best effort: a client that vanished is not an error worth reporting. */
    (void)sendto(dns->fd, reply, rlen, MSG_NOSIGNAL,
                 (struct sockaddr *)&client, client_len);
    /* Remembered only once the query was answered: a failed lookup is not a
     * visit. */
    if (site[0])
        dns->site_cb(dns->site_user, site, NULL, dns->current_ip);
    return MW_OK;
}

mw_err mw_dns_set_rules(mw_dns *dns, const mw_rule_set *rules,
                        const mw_profile_set *profiles, const char *ip,
                        const char *country)
{
    if (!dns)
        return MW_ERR_INVALID;
    memset(&dns->rules, 0, sizeof dns->rules);
    memset(&dns->profiles, 0, sizeof dns->profiles);
    dns->current_ip[0] = '\0';
    dns->country[0] = '\0';
    if (rules)
        dns->rules = *rules;
    if (profiles)
        dns->profiles = *profiles;
    (void)snprintf(dns->current_ip, sizeof dns->current_ip, "%s",
                   ip ? ip : "");
    (void)snprintf(dns->country, sizeof dns->country, "%s",
                   country ? country : "");
    return MW_OK;
}

/* D5e-1: field-by-field equality for mw_rule_set -- struct padding makes a
 * raw memcmp unsafe, and order matters (rules are first-match, not a set). */
static int rule_set_equal(const mw_rule_set *a, const mw_rule_set *b)
{
    size_t i;

    if (a->count != b->count)
        return 0;
    for (i = 0; i < a->count; i++) {
        const mw_rule *x = &a->items[i];
        const mw_rule *y = &b->items[i];

        if (x->match != y->match || x->action != y->action)
            return 0;
        if (strcmp(x->pattern, y->pattern) != 0)
            return 0;
        if (strcmp(x->target, y->target) != 0)
            return 0;
    }
    return 1;
}

/* D5e-1: field-by-field equality for mw_profile_set, same padding/order
 * reasoning as rule_set_equal. */
static int profile_set_equal(const mw_profile_set *a, const mw_profile_set *b)
{
    size_t i;

    if (a->count != b->count)
        return 0;
    for (i = 0; i < a->count; i++) {
        const mw_profile *x = &a->items[i];
        const mw_profile *y = &b->items[i];

        if (strcmp(x->name, y->name) != 0)
            return 0;
        if (strcmp(x->expect_ip, y->expect_ip) != 0)
            return 0;
        if (strcmp(x->country, y->country) != 0)
            return 0;
        if (x->tz_mode != y->tz_mode)
            return 0;
        if (strcmp(x->tz, y->tz) != 0)
            return 0;
        if (strcmp(x->locale, y->locale) != 0)
            return 0;
    }
    return 1;
}

static int rule_set_has_dns_rules(const mw_rule_set *rules)
{
    size_t i;

    for (i = 0; i < rules->count; i++) {
        if (rules->items[i].match == MW_RULE_SITE ||
            rules->items[i].match == MW_RULE_DOMAIN)
            return 1;
    }
    return 0;
}

/* D5e-1: see the header doc comment for the full NULL-dns design rationale. */
const char *mw_dns_rules_truth(const mw_dns *dns,
                               const mw_rule_set *expected_rules,
                               const mw_profile_set *expected_profiles,
                               const char *expected_ip,
                               const char *expected_country)
{
    static const mw_rule_set empty_rules;
    static const mw_profile_set empty_profiles;
    const mw_rule_set *er = expected_rules ? expected_rules : &empty_rules;
    const mw_profile_set *ep = expected_profiles ? expected_profiles
                                                 : &empty_profiles;

    if (!dns)
        return rule_set_has_dns_rules(er) ? "mismatch" : "match";
    if (!rule_set_equal(&dns->rules, er))
        return "mismatch";
    if (!profile_set_equal(&dns->profiles, ep))
        return "mismatch";
    if (strcmp(dns->current_ip, expected_ip ? expected_ip : "") != 0)
        return "mismatch";
    if (strcmp(dns->country, expected_country ? expected_country : "") != 0)
        return "mismatch";
    return "match";
}

mw_err mw_dns_set_history(mw_dns *dns, const mw_history *history,
                          mw_dns_site_cb cb, void *user)
{
    if (!dns)
        return MW_ERR_INVALID;
    dns->history = history && cb ? history : NULL;
    dns->site_cb = history && cb ? cb : NULL;
    dns->site_user = history && cb ? user : NULL;
    return MW_OK;
}

/* Validates the whole list before copying it, so a rejected list leaves the
 * previous one in place. */
static mw_err set_hosts(char (*dst)[MW_DNS_HOST_MAX], size_t *stored,
                        size_t max, const char *const *hosts, size_t count)
{
    size_t i;

    if (count > max || (count && !hosts))
        return MW_ERR_INVALID;
    for (i = 0; i < count; i++) {
        if (!hosts[i] || hosts[i][0] == '\0' ||
            strlen(hosts[i]) >= MW_DNS_HOST_MAX)
            return MW_ERR_INVALID;
    }
    *stored = 0;
    for (i = 0; i < count; i++) {
        size_t len = strlen(hosts[i]);

        memcpy(dst[*stored], hosts[i], len + 1);
        (*stored)++;
    }
    return MW_OK;
}

mw_err mw_dns_set_exempt(mw_dns *dns, const char *const *hosts, size_t count)
{
    if (!dns)
        return MW_ERR_INVALID;
    return set_hosts(dns->exempt, &dns->exempt_count, MW_DNS_EXEMPT_MAX,
                     hosts, count);
}

mw_err mw_dns_set_allow(mw_dns *dns, const char *const *hosts, size_t count)
{
    if (!dns)
        return MW_ERR_INVALID;
    return set_hosts(dns->allow, &dns->allow_count, MW_DNS_ALLOW_MAX, hosts,
                     count);
}

void mw_dns_close(mw_dns *dns)
{
    if (!dns)
        return;
    if (dns->fd >= 0)
        close(dns->fd);
    free(dns->doh_url);
    free(dns->dot_host);
    SSL_CTX_free(dns->dot_ctx);
    mw_memzero(dns, sizeof *dns);
    free(dns);
}
