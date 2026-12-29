/* Local UDP/TCP DNS listener with plain UDP, DoH, or DoT upstreams; no cache. */

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#else
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE /* SO_MARK */
#endif

#include "net_sock.h"
#include <mw/dns.h>
#include <mw/fw_policy.h>
#include <mw/mem.h>
#include <mw/mono.h>
#include <mw/http.h>
#include <mw/dnsquery.h>
#include <mw/geo.h>
#include <mw/psl.h>
#include <mw/tls.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#include <io.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>
#include <mw/nft_rules.h>
#endif

/* Total readiness budget for one query across every upstream address and
 * connect/TLS/read/write stage (plain UDP and DoT). */
#define MW_DNS_UPSTREAM_WAIT_MS 2000
#define MW_DNS_TCP_CLIENT_WAIT_MS 250
#define MW_DNS_TCP_WRITE_WAIT_MS 500
#define MW_DNS_BIND_RETRIES 16
#define MW_DNS_UDP_MAX 4096u

#ifndef _WIN32
#define MW_DNS_ASYNC_MAX_JOBS 256u
#define MW_DNS_ASYNC_MAX_TCP 32u
#define MW_DNS_ASYNC_MAX_BYTES (8u * 1024u * 1024u)
#define MW_DNS_ASYNC_MAX_AGE_MS 3000u
#define MW_DNS_ASYNC_RATE_SLOTS 64u
#define MW_DNS_ASYNC_RATE_BURST 128u
#define MW_DNS_ASYNC_RATE_EVICT_BURST 16u
#define MW_DNS_ASYNC_RATE_PER_SEC 32u
#define MW_DNS_ASYNC_RATE_GLOBAL_BURST 256u
#define MW_DNS_ASYNC_RATE_GLOBAL_PER_SEC 64u
#define MW_DNS_ASYNC_MAX_PER_SOURCE 32u

static size_t refused_reply(const unsigned char *q, size_t qlen,
                            unsigned char *reply, size_t cap);

struct dns_async_job {
    struct dns_async_job *next;
    int client_tcp;
    int rate_bucket;
    mw_sock_t tcp_conn;
    uint64_t queued_ms;
    struct sockaddr_storage client;
    socklen_t client_len;
    unsigned char q[MW_DNS_MSG_MAX];
    size_t qlen;
    char site[MW_DNS_HOST_MAX];
    char ip[MW_IP_TEXT_MAX];
};

struct dns_async_done {
    struct dns_async_done *next;
    int client_tcp;
    int rate_bucket;
    mw_sock_t tcp_conn;
    struct sockaddr_storage client;
    socklen_t client_len;
    unsigned char reply[MW_DNS_BUF_MAX];
    size_t rlen;
    mw_err rc;
    char site[MW_DNS_HOST_MAX];
    char ip[MW_IP_TEXT_MAX];
};

struct dns_async_rate_bucket {
    int used;
    int family;
    unsigned char addr[16];
    uint64_t tokens;
    uint64_t last_ms;
    size_t pending;
};
#endif

struct mw_dns {
    mw_sock_t udp_fd;
    mw_sock_t tcp_fd;
    int wsa_started;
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
#ifndef _WIN32
    pthread_t async_thread;
    pthread_mutex_t async_lock;
    pthread_cond_t async_cond;
    int async_started;
    int async_stop;
    int async_pipe[2];
    struct dns_async_job *async_jobs_head;
    struct dns_async_job *async_jobs_tail;
    struct dns_async_done *async_done_head;
    struct dns_async_done *async_done_tail;
    size_t async_pending;
    size_t async_pending_bytes;
    size_t async_tcp_pending;
    uint64_t async_global_tokens;
    uint64_t async_global_last_ms;
    struct dns_async_rate_bucket async_rates[MW_DNS_ASYNC_RATE_SLOTS];
#endif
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

#ifdef _WIN32
static int load_ca_blob_win(SSL_CTX *ctx, int fd)
{
    long long size = _lseeki64(fd, 0, SEEK_END);
    unsigned char *buf;
    size_t got = 0;
    int added = 0;
    BIO *bio;
    STACK_OF(X509_INFO) *infos;

    if (size <= 0 || size > 4 * 1024 * 1024 ||
        _lseeki64(fd, 0, SEEK_SET) != 0)
        return 0;
    buf = malloc((size_t)size);
    if (!buf)
        return 0;
    while (got < (size_t)size) {
        int r = _read(fd, buf + got, (unsigned int)((size_t)size - got));

        if (r <= 0)
            break;
        got += (size_t)r;
    }
    if (got != (size_t)size) {
        free(buf);
        return 0;
    }
    bio = BIO_new_mem_buf(buf, (int)size);
    if (!bio) {
        free(buf);
        return 0;
    }
    infos = PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL);
    if (infos) {
        int i;

        for (i = 0; i < sk_X509_INFO_num(infos); i++) {
            X509_INFO *xi = sk_X509_INFO_value(infos, i);

            if (xi && xi->x509 &&
                X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), xi->x509) ==
                    1)
                added++;
            ERR_clear_error();
        }
        sk_X509_INFO_pop_free(infos, X509_INFO_free);
    }
    if (added == 0) {
        const unsigned char *p = buf;
        X509 *x = d2i_X509(NULL, &p, (long)size);

        if (x) {
            if (X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), x) == 1)
                added++;
            X509_free(x);
        }
        ERR_clear_error();
    }
    BIO_free(bio);
    free(buf);
    return added > 0;
}

static int load_system_store_win(SSL_CTX *ctx, LPCWSTR name)
{
    HCERTSTORE store = CertOpenSystemStoreW(0, name);
    PCCERT_CONTEXT cert = NULL;
    X509_STORE *xstore = SSL_CTX_get_cert_store(ctx);
    int added = 0;

    if (!store || !xstore)
        return 0;
    while ((cert = CertEnumCertificatesInStore(store, cert)) != NULL) {
        const unsigned char *p = cert->pbCertEncoded;
        X509 *x = d2i_X509(NULL, &p, (long)cert->cbCertEncoded);

        if (x) {
            if (X509_STORE_add_cert(xstore, x) == 1)
                added++;
            X509_free(x);
        }
        ERR_clear_error();
    }
    CertCloseStore(store, 0);
    return added;
}
#endif

static int configure_tls_ctx(SSL_CTX *ctx, int ca_fd, const char *ca_path)
{
#ifdef _WIN32
    (void)ca_path;
    if (ca_fd >= 0)
        return load_ca_blob_win(ctx, ca_fd);
    if (load_system_store_win(ctx, L"ROOT") > 0)
        return 1;
    return SSL_CTX_set_default_verify_paths(ctx) == 1;
#else
    if (ca_fd >= 0)
        return SSL_CTX_load_verify_locations(ctx, ca_path, NULL) == 1;
    return SSL_CTX_set_default_verify_paths(ctx) == 1;
#endif
}

static mw_err bind_error(int err)
{
    if (net_sock_in_use(err))
        return MW_ERR_INUSE;
    if (net_sock_denied(err))
        return MW_ERR_PERM;
    return MW_ERR_IO;
}

static mw_err open_listener(const char *listen_spec, mw_dns **out)
{
    char host[MW_FW_ADDR_MAX];
    struct sockaddr_storage listen_addr, bound;
    socklen_t listen_len;
    mw_dns *dns;
    unsigned port, actual_port, attempt, tries;
    mw_err rc;

    if (!listen_spec || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (split_spec(listen_spec, host, sizeof host, &port, 1) != MW_OK ||
        to_sockaddr(host, port, &listen_addr, &listen_len) != MW_OK)
        return MW_ERR_INVALID;
    rc = net_sock_start();
    if (rc != MW_OK)
        return rc;

    dns = mw_calloc(1, sizeof *dns);
    if (!dns) {
        net_sock_stop();
        return MW_ERR_NOMEM;
    }
    dns->udp_fd = MW_SOCK_INVALID;
    dns->tcp_fd = MW_SOCK_INVALID;
#ifdef _WIN32
    dns->wsa_started = 1;
#endif
    tries = port == 0 ? MW_DNS_BIND_RETRIES : 1;
    rc = MW_ERR_INUSE;
    for (attempt = 0; attempt < tries; attempt++) {
        socklen_t bound_len = sizeof bound;
        int err = 0;

        dns->udp_fd = net_sock_socket(listen_addr.ss_family, SOCK_DGRAM, 0);
        if (dns->udp_fd == MW_SOCK_INVALID) {
            rc = MW_ERR_IO;
            goto fail;
        }
        if (bind(dns->udp_fd, (struct sockaddr *)&listen_addr,
                 listen_len) != 0) {
            err = net_sock_error();
            net_sock_close(dns->udp_fd);
            dns->udp_fd = MW_SOCK_INVALID;
            if (port == 0 && net_sock_in_use(err) &&
                attempt + 1 < tries)
                continue;
            rc = bind_error(err);
            goto fail;
        }
        if (getsockname(dns->udp_fd, (struct sockaddr *)&bound,
                        &bound_len) != 0) {
            rc = MW_ERR_IO;
            goto fail;
        }
        actual_port = bound.ss_family == AF_INET
                          ? ntohs(((struct sockaddr_in *)&bound)->sin_port)
                          : ntohs(
                                ((struct sockaddr_in6 *)&bound)->sin6_port);
        dns->tcp_fd = net_sock_socket(listen_addr.ss_family, SOCK_STREAM, 0);
        if (dns->tcp_fd == MW_SOCK_INVALID) {
            rc = MW_ERR_IO;
            goto fail;
        }
#ifndef _WIN32
        {
            int one = 1;

            (void)setsockopt(dns->tcp_fd, SOL_SOCKET, SO_REUSEADDR, &one,
                             sizeof one);
        }
#endif
        if (bind(dns->tcp_fd, (struct sockaddr *)&bound, bound_len) != 0 ||
            listen(dns->tcp_fd, 8) != 0) {
            err = net_sock_error();
            net_sock_close(dns->tcp_fd);
            dns->tcp_fd = MW_SOCK_INVALID;
            net_sock_close(dns->udp_fd);
            dns->udp_fd = MW_SOCK_INVALID;
            if (port == 0 && net_sock_in_use(err) &&
                attempt + 1 < tries)
                continue;
            rc = bind_error(err);
            goto fail;
        }
        if (!net_sock_set_nonblock(dns->tcp_fd)) {
            rc = MW_ERR_IO;
            goto fail;
        }
        dns->bound = bound;
        dns->bound_len = bound_len;
        dns->port = actual_port;
        *out = dns;
        return MW_OK;
    }
    rc = MW_ERR_INUSE;

fail:
    if (dns->udp_fd != MW_SOCK_INVALID)
        net_sock_close(dns->udp_fd);
    if (dns->tcp_fd != MW_SOCK_INVALID)
        net_sock_close(dns->tcp_fd);
    mw_memzero(dns, sizeof *dns);
    free(dns);
    net_sock_stop();
    return rc;
}

mw_err mw_dns_open(const char *listen_spec, const char *upstream_spec,
                   mw_dns **out)
{
    struct sockaddr_storage up;
    socklen_t up_len;
    mw_fw_pin pin;
    mw_dns *dns;
    mw_err rc;

    if (!listen_spec || !upstream_spec || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (mw_fw_pin_parse(upstream_spec, &pin) != MW_OK)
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
        char ca_path[MW_TLS_PATH_MAX];
        int ca_fd = -1;

        if (mw_tls_ca_override_open(&ca_fd, ca_path, sizeof ca_path) != MW_OK)
            return MW_ERR_IO;
        mw_tls_ca_override_close(ca_fd);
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
    char ca_path[MW_TLS_PATH_MAX];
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
        mw_tls_ca_override_close(ca_fd);
        return rc;
    }

    dns->dot_host = mw_strdup(host);
    dns->dot_ctx = SSL_CTX_new(TLS_client_method());
    if (!dns->dot_host || !dns->dot_ctx ||
        !configure_tls_ctx(dns->dot_ctx, ca_fd, ca_path) ||
        SSL_CTX_set_min_proto_version(dns->dot_ctx, TLS1_2_VERSION) != 1) {
        mw_tls_ca_override_close(ca_fd);
        mw_dns_close(dns);
        return MW_ERR_IO;
    }
    mw_tls_ca_override_close(ca_fd);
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

#ifndef _WIN32
int mw_dns_fd(const mw_dns *dns)
{
    return dns && dns->udp_fd != MW_SOCK_INVALID ? (int)dns->udp_fd : -1;
}

int mw_dns_tcp_fd(const mw_dns *dns)
{
    return dns && dns->tcp_fd != MW_SOCK_INVALID ? (int)dns->tcp_fd : -1;
}
#endif

uintptr_t mw_dns_udp_handle(const mw_dns *dns)
{
    return dns && dns->udp_fd != MW_SOCK_INVALID ? (uintptr_t)dns->udp_fd
                                                : MW_DNS_HANDLE_INVALID;
}

uintptr_t mw_dns_tcp_handle(const mw_dns *dns)
{
    return dns && dns->tcp_fd != MW_SOCK_INVALID ? (uintptr_t)dns->tcp_fd
                                                : MW_DNS_HANDLE_INVALID;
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

static uint64_t deadline_after_ms(unsigned ms)
{
    return mw_mono_ms() + ms;
}

static mw_err tls_flush(SSL *ssl, mw_sock_t fd, uint64_t deadline)
{
    unsigned char buf[4096];

    for (;;) {
        int n = BIO_read(SSL_get_wbio(ssl), buf, (int)sizeof buf);

        if (n <= 0)
            return MW_OK;
        {
            mw_err rc = net_sock_send_all(fd, buf, (size_t)n, deadline);

            if (rc != MW_OK)
                return rc;
        }
    }
}

static mw_err tls_pump(SSL *ssl, mw_sock_t fd, uint64_t deadline)
{
    unsigned char buf[4096];
    size_t got = 0;
    mw_err rc = net_sock_wait(fd, 0, deadline);

    if (rc != MW_OK)
        return rc;
    rc = net_sock_recv_some(fd, buf, sizeof buf, &got, deadline);
    if (rc != MW_OK)
        return rc;
    if (BIO_write(SSL_get_rbio(ssl), buf, (int)got) != (int)got)
        return MW_ERR_IO;
    return MW_OK;
}

static mw_err tls_handshake(SSL *ssl, mw_sock_t fd, uint64_t deadline)
{
    for (;;) {
        int rc = SSL_connect(ssl);
        int err;
        mw_err frc;

        if (rc == 1)
            return tls_flush(ssl, fd, deadline);
        err = SSL_get_error(ssl, rc);
        frc = tls_flush(ssl, fd, deadline);
        if (frc != MW_OK)
            return frc;
        if (err == SSL_ERROR_WANT_READ) {
            frc = tls_pump(ssl, fd, deadline);
            if (frc != MW_OK)
                return frc;
        } else if (err == SSL_ERROR_WANT_WRITE) {
            frc = net_sock_wait(fd, 1, deadline);
            if (frc != MW_OK)
                return frc;
        } else {
            return MW_ERR_IO;
        }
    }
}

static mw_err tls_write_all(SSL *ssl, mw_sock_t fd, const unsigned char *buf,
                            size_t len, uint64_t deadline)
{
    size_t off = 0;

    while (off < len) {
        size_t written = 0;
        int rc = SSL_write_ex(ssl, buf + off, len - off, &written);
        mw_err frc = tls_flush(ssl, fd, deadline);

        if (frc != MW_OK)
            return frc;
        if (rc == 1 && written > 0) {
            off += written;
            continue;
        }
        {
            int err = SSL_get_error(ssl, rc);

            if (err == SSL_ERROR_WANT_READ) {
                frc = tls_pump(ssl, fd, deadline);
                if (frc != MW_OK)
                    return frc;
            } else if (err == SSL_ERROR_WANT_WRITE) {
                frc = net_sock_wait(fd, 1, deadline);
                if (frc != MW_OK)
                    return frc;
            } else {
                return MW_ERR_IO;
            }
        }
    }
    return tls_flush(ssl, fd, deadline);
}

static mw_err tls_read_exact(SSL *ssl, mw_sock_t fd, unsigned char *buf,
                             size_t len, uint64_t deadline)
{
    size_t off = 0;

    while (off < len) {
        size_t got = 0;
        int rc = SSL_read_ex(ssl, buf + off, len - off, &got);

        if (rc == 1 && got > 0) {
            off += got;
            continue;
        }
        {
            int err = SSL_get_error(ssl, rc);
            mw_err frc = tls_flush(ssl, fd, deadline);

            if (frc != MW_OK)
                return frc;
            if (err == SSL_ERROR_WANT_READ) {
                frc = tls_pump(ssl, fd, deadline);
                if (frc != MW_OK)
                    return frc;
            } else if (err == SSL_ERROR_WANT_WRITE) {
                frc = net_sock_wait(fd, 1, deadline);
                if (frc != MW_OK)
                    return frc;
            } else {
                return MW_ERR_IO;
            }
        }
    }
    return tls_flush(ssl, fd, deadline);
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
    mw_sock_t fd = MW_SOCK_INVALID;
    mw_err result;

    result = to_sockaddr(address, dns->dot_port, &remote, &remote_len);
    if (result != MW_OK)
        return result;
    fd = net_sock_socket(remote.ss_family, SOCK_STREAM, 0);
    if (fd == MW_SOCK_INVALID)
        return MW_ERR_IO;
#ifndef _WIN32
    mw_nft_mark_socket(fd);
#endif
    result = net_sock_connect(fd, (struct sockaddr *)&remote, remote_len,
                              deadline);
    if (result != MW_OK)
        goto done;

    ssl = SSL_new(dns->dot_ctx);
    if (!ssl) {
        result = MW_ERR_IO;
        goto done;
    }
    {
        BIO *rbio = BIO_new(BIO_s_mem());
        BIO *wbio = BIO_new(BIO_s_mem());

        if (!rbio || !wbio) {
            BIO_free(rbio);
            BIO_free(wbio);
            result = MW_ERR_IO;
            goto done;
        }
        SSL_set_bio(ssl, rbio, wbio);
    }
    if (inet_pton(AF_INET, dns->dot_host, &ip4) == 1 ||
        inet_pton(AF_INET6, dns->dot_host, &ip6) == 1) {
        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl),
                                          dns->dot_host) != 1) {
            result = MW_ERR_IO;
            goto done;
        }
#if OPENSSL_VERSION_NUMBER >= 0x40000000L
    } else if (SSL_set_tlsext_host_name(ssl, dns->dot_host) != 1 ||
               SSL_set1_dnsname(ssl, dns->dot_host) != 1) {
#else
    } else if (SSL_set_tlsext_host_name(ssl, dns->dot_host) != 1 ||
               SSL_set1_host(ssl, dns->dot_host) != 1) {
#endif
        result = MW_ERR_IO;
        goto done;
    }
    result = tls_handshake(ssl, fd, deadline);
    if (result != MW_OK)
        goto done;
    if (SSL_get_verify_result(ssl) != X509_V_OK) {
        result = MW_ERR_IO;
        goto done;
    }

    frame[0] = (unsigned char)(qlen >> 8);
    frame[1] = (unsigned char)qlen;
    memcpy(frame + 2, q, qlen);
    result = tls_write_all(ssl, fd, frame, qlen + 2, deadline);
    if (result != MW_OK)
        goto done;
    result = tls_read_exact(ssl, fd, header, sizeof header, deadline);
    if (result != MW_OK)
        goto done;
    *rlen = (size_t)(header[0] << 8 | header[1]);
    if (*rlen < 12 || *rlen > cap) {
        result = MW_ERR_RANGE;
        goto done;
    }
    result = tls_read_exact(ssl, fd, reply, *rlen, deadline);

done:
    SSL_free(ssl);
    if (fd != MW_SOCK_INVALID)
        net_sock_close(fd);
    return result;
}

static mw_err ask_dot(const mw_dns *dns, const unsigned char *q, size_t qlen,
                      unsigned char *reply, size_t cap, size_t *rlen,
                      uint64_t deadline)
{
    size_t i;
    mw_err rc = MW_ERR_NOTFOUND;

    for (i = 0; i < dns->dot_addr_count; i++) {
        if (mw_mono_ms() >= deadline)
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
    if (len > MW_DNS_MSG_MAX || len > cap)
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
static mw_err upstream_tcp_exchange(const mw_dns *dns,
                                    const unsigned char *q, size_t qlen,
                                    unsigned char *reply, size_t cap,
                                    size_t *rlen, uint64_t deadline)
{
    unsigned char frame[2 + MW_DNS_MSG_MAX];
    unsigned char header[2];
    mw_sock_t fd;
    mw_err rc;
    size_t len;

    if (qlen + 2 > sizeof frame)
        return MW_ERR_RANGE;
    fd = net_sock_socket(dns->upstream.ss_family, SOCK_STREAM, 0);
    if (fd == MW_SOCK_INVALID)
        return MW_ERR_IO;
#ifndef _WIN32
    mw_nft_mark_socket(fd);
#endif
    rc = net_sock_connect(fd, (const struct sockaddr *)&dns->upstream,
                          dns->upstream_len, deadline);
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
    rc = net_sock_recv_exact(fd, reply, len, deadline);
    if (rc == MW_OK)
        *rlen = len;

done:
    net_sock_close(fd);
    return rc;
}

static mw_err ask_upstream(const mw_dns *dns, const unsigned char *q,
                           size_t qlen, unsigned char *reply, size_t cap,
                           size_t *rlen, int client_tcp)
{
    uint64_t deadline = deadline_after_ms(MW_DNS_UPSTREAM_WAIT_MS);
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
    {
        mw_sock_t fd = net_sock_socket(dns->upstream.ss_family, SOCK_DGRAM, 0);
        size_t got = 0;

        if (fd == MW_SOCK_INVALID)
            return MW_ERR_IO;
#ifndef _WIN32
        mw_nft_mark_socket(fd);
#endif
        if (!net_sock_set_nonblock(fd)) {
            net_sock_close(fd);
            return MW_ERR_IO;
        }
        if (connect(fd, (const struct sockaddr *)&dns->upstream,
                    dns->upstream_len) != 0) {
            net_sock_close(fd);
            return MW_ERR_IO;
        }
        rc = net_sock_send_all(fd, q, qlen, deadline);
        if (rc == MW_OK)
            rc = net_sock_udp_recv(fd, reply, cap, &got, deadline);
        net_sock_close(fd);
        if (rc != MW_OK)
            return rc;
        rc = validate_reply(q, reply, got, cap);
        if (rc != MW_OK)
            return rc;
        if ((reply[2] & 0x02) == 0) {
            *rlen = got;
            return MW_OK;
        }
        /* Truncated UDP answer: retry the same upstream over TCP. */
        {
            unsigned char tcp_reply[MW_DNS_MSG_MAX];
            size_t trlen = 0;
            mw_err trc = upstream_tcp_exchange(dns, q, qlen, tcp_reply,
                                               sizeof tcp_reply, &trlen,
                                               deadline);

            if (trc == MW_OK)
                trc = validate_reply(q, tcp_reply, trlen,
                                     sizeof tcp_reply);
            if (trc == MW_OK) {
                if (trlen > cap)
                    return MW_ERR_RANGE;
                memcpy(reply, tcp_reply, trlen);
                *rlen = trlen;
                return MW_OK;
            }
            if (client_tcp)
                return trc;
            /* A UDP client may still receive the truncated reply and retry
             * TCP against this forwarder. */
            *rlen = got;
            return MW_OK;
        }
    }
}


#ifndef _WIN32
static void dns_async_signal(mw_dns *dns)
{
    char b = 'x';

    for (;;) {
        ssize_t written = write(dns->async_pipe[1], &b, 1);

        if (written == 1)
            return;
        if (written < 0 && errno == EINTR)
            continue;
        return;
    }
}

static size_t dns_async_cost(void)
{
    return sizeof(struct dns_async_job) + sizeof(struct dns_async_done);
}

/* Makes room for an admitted query when a source already has its pending
 * share queued: drop that source's oldest queued job rather than refusing the
 * new (possibly ordinary) local query. Only queued jobs are eligible; a job
 * being processed or waiting in the done list is never touched. */
static int dns_async_drop_oldest_locked(mw_dns *dns, int rate_bucket)
{
    struct dns_async_job *prev = NULL, *job = dns->async_jobs_head;
    size_t cost = dns_async_cost();

    while (job && job->rate_bucket != rate_bucket) {
        prev = job;
        job = job->next;
    }
    if (!job)
        return 0;
    if (prev)
        prev->next = job->next;
    else
        dns->async_jobs_head = job->next;
    if (dns->async_jobs_tail == job)
        dns->async_jobs_tail = prev;
    if (dns->async_pending > 0)
        dns->async_pending--;
    if (dns->async_pending_bytes >= cost)
        dns->async_pending_bytes -= cost;
    else
        dns->async_pending_bytes = 0;
    if (job->client_tcp) {
        net_sock_close(job->tcp_conn);
        if (dns->async_tcp_pending > 0)
            dns->async_tcp_pending--;
    }
    if (rate_bucket >= 0 &&
        (size_t)rate_bucket < MW_DNS_ASYNC_RATE_SLOTS &&
        dns->async_rates[rate_bucket].used &&
        dns->async_rates[rate_bucket].pending > 0)
        dns->async_rates[rate_bucket].pending--;
    free(job);
    return 1;
}

static void dns_async_release_locked(mw_dns *dns, size_t tcp_count,
                                     int rate_bucket)
{
    size_t bytes = dns_async_cost();

    if (dns->async_pending > 0)
        dns->async_pending--;
    if (dns->async_pending_bytes >= bytes)
        dns->async_pending_bytes -= bytes;
    else
        dns->async_pending_bytes = 0;
    if (dns->async_tcp_pending >= tcp_count)
        dns->async_tcp_pending -= tcp_count;
    else
        dns->async_tcp_pending = 0;
    if (rate_bucket >= 0 &&
        (size_t)rate_bucket < MW_DNS_ASYNC_RATE_SLOTS &&
        dns->async_rates[rate_bucket].used &&
        dns->async_rates[rate_bucket].pending > 0)
        dns->async_rates[rate_bucket].pending--;
}

static int dns_async_source_addr(const struct sockaddr_storage *sa,
                                 int *family, unsigned char addr[16])
{
    memset(addr, 0, 16);
    if (!sa)
        return 0;
    if (sa->ss_family == AF_INET) {
        const struct sockaddr_in *s = (const struct sockaddr_in *)sa;

        memcpy(addr, &s->sin_addr, 4);
        if (addr[0] == 127) {
            /* All of 127.0.0.0/8 is loopback and freely choosable by any
             * local process; share one bucket for the whole prefix. */
            memset(addr, 0, 16);
            addr[0] = 127;
            addr[3] = 1;
        }
        *family = AF_INET;
        return 1;
    }
    if (sa->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)sa;

        memcpy(addr, &s->sin6_addr, 16);
        if (IN6_IS_ADDR_V4MAPPED(&s->sin6_addr) && addr[12] == 127) {
            memset(addr, 0, 16);
            addr[0] = 127;
            addr[3] = 1;
            *family = AF_INET;
            return 1;
        }
        *family = AF_INET6;
        return 1;
    }
    return 0;
}

static void dns_async_rate_refill(uint64_t *tokens, uint64_t *last_ms,
                                  uint64_t now, uint64_t burst,
                                  uint64_t per_sec)
{
    uint64_t secs, add;

    if (*last_ms == 0 || now < *last_ms) {
        *last_ms = now;
        return;
    }
    if (now == *last_ms)
        return;
    secs = (now - *last_ms) / 1000;
    if (secs == 0)
        return;
    add = secs * per_sec;
    *last_ms += secs * 1000;
    if (add >= burst || *tokens >= burst - add)
        *tokens = burst;
    else
        *tokens += add;
}

static int dns_async_rate_allow_locked(mw_dns *dns,
                                       const struct sockaddr_storage *client,
                                       uint64_t now, int *bucket_out)
{
    int family = 0;
    unsigned char addr[16];
    struct dns_async_rate_bucket *bucket = NULL;
    size_t i, oldest = MW_DNS_ASYNC_RATE_SLOTS;

    *bucket_out = -1;
    if (dns->async_global_last_ms == 0) {
        dns->async_global_tokens = MW_DNS_ASYNC_RATE_GLOBAL_BURST;
        dns->async_global_last_ms = now;
    } else {
        dns_async_rate_refill(&dns->async_global_tokens,
                              &dns->async_global_last_ms, now,
                              MW_DNS_ASYNC_RATE_GLOBAL_BURST,
                              MW_DNS_ASYNC_RATE_GLOBAL_PER_SEC);
    }
    if (dns->async_global_tokens == 0)
        return 0;
    if (!dns_async_source_addr(client, &family, addr)) {
        dns->async_global_tokens--;
        return 1;
    }
    for (i = 0; i < MW_DNS_ASYNC_RATE_SLOTS; i++) {
        struct dns_async_rate_bucket *b = &dns->async_rates[i];

        if (b->used && b->family == family &&
            memcmp(b->addr, addr, sizeof addr) == 0) {
            bucket = b;
            break;
        }
    }
    if (!bucket) {
        int evicted = 0;

        for (i = 0; i < MW_DNS_ASYNC_RATE_SLOTS; i++) {
            if (!dns->async_rates[i].used) {
                bucket = &dns->async_rates[i];
                break;
            }
        }
        if (!bucket) {
            for (i = 0; i < MW_DNS_ASYNC_RATE_SLOTS; i++)
                if (dns->async_rates[i].pending == 0 &&
                    (oldest == MW_DNS_ASYNC_RATE_SLOTS ||
                     dns->async_rates[i].last_ms <
                         dns->async_rates[oldest].last_ms))
                    oldest = i;
            if (oldest == MW_DNS_ASYNC_RATE_SLOTS)
                return 0;
            bucket = &dns->async_rates[oldest];
            if (bucket->used)
                evicted = 1;
        }
        bucket->used = 1;
        bucket->family = family;
        memcpy(bucket->addr, addr, sizeof addr);
        bucket->tokens = evicted ? MW_DNS_ASYNC_RATE_EVICT_BURST
                                 : MW_DNS_ASYNC_RATE_BURST;
        bucket->last_ms = now;
        bucket->pending = 0;
    } else {
        dns_async_rate_refill(&bucket->tokens, &bucket->last_ms, now,
                              MW_DNS_ASYNC_RATE_BURST,
                              MW_DNS_ASYNC_RATE_PER_SEC);
    }
    if (bucket->tokens == 0)
        return 0;
    bucket->tokens--;
    dns->async_global_tokens--;
    *bucket_out = (int)(bucket - dns->async_rates);
    return 1;
}

static int dns_async_admit(mw_dns *dns, const struct sockaddr_storage *client,
                           uint64_t now, int *bucket_out)
{
    int ok;

    *bucket_out = -1;
    pthread_mutex_lock(&dns->async_lock);
    ok = !dns->async_stop &&
         dns_async_rate_allow_locked(dns, client, now, bucket_out);
    pthread_mutex_unlock(&dns->async_lock);
    return ok;
}

static void *dns_async_worker(void *arg)
{
    mw_dns *dns = arg;
    sigset_t stop_set;

    /* The daemon receives SIGINT/SIGTERM through a signalfd on its main
     * thread. This worker is created before that mask is installed during
     * startup, so block the stop signals here or a process-directed signal
     * could be delivered to this thread and terminate the daemon abruptly. */
    sigemptyset(&stop_set);
    sigaddset(&stop_set, SIGINT);
    sigaddset(&stop_set, SIGTERM);
    sigaddset(&stop_set, SIGHUP);
    (void)pthread_sigmask(SIG_BLOCK, &stop_set, NULL);

    for (;;) {
        struct dns_async_job *job;
        struct dns_async_done *done;

        pthread_mutex_lock(&dns->async_lock);
        while (!dns->async_stop && !dns->async_jobs_head)
            pthread_cond_wait(&dns->async_cond, &dns->async_lock);
        if (dns->async_stop) {
            pthread_mutex_unlock(&dns->async_lock);
            break;
        }
        job = dns->async_jobs_head;
        dns->async_jobs_head = job->next;
        if (!dns->async_jobs_head)
            dns->async_jobs_tail = NULL;
        pthread_mutex_unlock(&dns->async_lock);

        done = mw_calloc(1, sizeof *done);
        if (!done) {
            int tcp = job->client_tcp;
            int rate_bucket = job->rate_bucket;

            if (tcp)
                net_sock_close(job->tcp_conn);
            free(job);
            pthread_mutex_lock(&dns->async_lock);
            dns_async_release_locked(dns, tcp ? 1u : 0u, rate_bucket);
            pthread_mutex_unlock(&dns->async_lock);
            continue;
        }
        done->client_tcp = job->client_tcp;
        done->rate_bucket = job->rate_bucket;
        done->tcp_conn = job->tcp_conn;
        done->client = job->client;
        done->client_len = job->client_len;
        memcpy(done->site, job->site, sizeof done->site);
        memcpy(done->ip, job->ip, sizeof done->ip);
        {
            uint64_t now = mw_mono_ms();

            if (job->queued_ms && now >= job->queued_ms &&
                now - job->queued_ms > MW_DNS_ASYNC_MAX_AGE_MS) {
                /* The upstream would answer stale and the worker must not
                 * block fresh queries on it: refuse this expired job now. */
                done->rc = MW_OK;
                done->rlen = refused_reply(job->q, job->qlen, done->reply,
                                           sizeof done->reply);
                done->site[0] = '\0';
            } else {
                done->rc = ask_upstream(dns, job->q, job->qlen, done->reply,
                                        sizeof done->reply, &done->rlen,
                                        job->client_tcp);
            }
        }
        free(job);
        pthread_mutex_lock(&dns->async_lock);
        if (dns->async_done_tail)
            dns->async_done_tail->next = done;
        else
            dns->async_done_head = done;
        dns->async_done_tail = done;
        pthread_mutex_unlock(&dns->async_lock);
        dns_async_signal(dns);
    }
    return NULL;
}

static int dns_async_send(mw_dns *dns, struct dns_async_job *job,
                          int rate_bucket)
{
    size_t cost = dns_async_cost();
    uint64_t now = mw_mono_ms();

    pthread_mutex_lock(&dns->async_lock);
    if (dns->async_stop ||
        dns->async_pending >= MW_DNS_ASYNC_MAX_JOBS ||
        dns->async_pending_bytes > MW_DNS_ASYNC_MAX_BYTES - cost ||
        (job->client_tcp &&
         dns->async_tcp_pending >= MW_DNS_ASYNC_MAX_TCP)) {
        pthread_mutex_unlock(&dns->async_lock);
        return 0;
    }
    if (rate_bucket >= 0 &&
        (size_t)rate_bucket < MW_DNS_ASYNC_RATE_SLOTS &&
        dns->async_rates[rate_bucket].pending >=
            MW_DNS_ASYNC_MAX_PER_SOURCE &&
        !dns_async_drop_oldest_locked(dns, rate_bucket)) {
        pthread_mutex_unlock(&dns->async_lock);
        return 0;
    }
    job->rate_bucket = rate_bucket;
    job->queued_ms = now;
    dns->async_pending++;
    dns->async_pending_bytes += cost;
    if (job->client_tcp)
        dns->async_tcp_pending++;
    if (rate_bucket >= 0 &&
        (size_t)rate_bucket < MW_DNS_ASYNC_RATE_SLOTS)
        dns->async_rates[rate_bucket].pending++;
    if (dns->async_jobs_tail)
        dns->async_jobs_tail->next = job;
    else
        dns->async_jobs_head = job;
    dns->async_jobs_tail = job;
    pthread_cond_signal(&dns->async_cond);
    pthread_mutex_unlock(&dns->async_lock);
    return 1;
}
#endif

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
    if (dns->allow_count) {
        char reg[MW_DNS_HOST_MAX];

        if (mw_psl_registrable(name, reg, sizeof reg) == MW_PSL_OK) {
            for (i = 0; i < dns->allow_count; i++)
                if (strcmp(reg, dns->allow[i]) == 0)
                    return 1;
        }
    }
    return 0;
}

/* Applies resolver/site policy before any upstream I/O. Sets *needs_upstream
 * when the query must be forwarded and fills site_out for post-answer site
 * recording. Returns MW_OK with a refusal in reply/rlen when handled locally. */
static mw_err precheck_query(mw_dns *dns, const unsigned char *q, size_t qlen,
                             unsigned char *reply, size_t cap, size_t *rlen,
                             int *needs_upstream, char site_out[MW_DNS_HOST_MAX])
{
    int policy, check;

    site_out[0] = '\0';
    *rlen = 0;
    *needs_upstream = 0;
    policy = dns->rules.count > 0 || dns->profiles.count > 0;
    check = dns->site_cb && dns->history && mw_history_unlocked(dns->history) &&
            dns->current_ip[0] != '\0';
    if (policy || check) {
        char name[MW_DNS_HOST_MAX];

        if (!query_name(q, qlen, name, sizeof name)) {
            *rlen = refused_reply(q, qlen, reply, cap);
            return *rlen ? MW_OK : MW_ERR_IO;
        }
        if (policy && mw_rules_dns_decide(&dns->rules, &dns->profiles, name,
                                          dns->current_ip,
                                          dns->country) ==
                          MW_RULES_DNS_REFUSE) {
            *rlen = refused_reply(q, qlen, reply, cap);
            return *rlen ? MW_OK : MW_ERR_IO;
        }
        if (check && !site_exempt(dns, name)) {
            const mw_history_site *seen;

            if (mw_psl_registrable(name, site_out, MW_DNS_HOST_MAX) !=
                    MW_PSL_OK ||
                strlen(site_out) >= MW_HISTORY_HOST_MAX) {
                site_out[0] = '\0';
            } else if ((seen = mw_history_find(dns->history, site_out)) !=
                       NULL) {
                if (seen->ip[0] &&
                    strcmp(seen->ip, dns->current_ip) != 0) {
                    dns->site_cb(dns->site_user, site_out, seen->ip,
                                 dns->current_ip);
                    site_out[0] = '\0';
                    *rlen = refused_reply(q, qlen, reply, cap);
                    return *rlen ? MW_OK : MW_ERR_IO;
                }
                site_out[0] = '\0'; /* known and matching */
            }
        }
    }
    *needs_upstream = 1;
    return MW_OK;
}

/* Applies resolver/site policy, then forwards q upstream. Returns MW_OK with
 * refusal or upstream reply in reply/rlen; site_out carries a new site to
 * record after the answer is sent. */
static mw_err resolve_query(mw_dns *dns, const unsigned char *q, size_t qlen,
                            unsigned char *reply, size_t cap, size_t *rlen,
                            int client_tcp,
                            char site_out[MW_DNS_HOST_MAX])
{
    int needs = 0;
    mw_err rc;

    rc = precheck_query(dns, q, qlen, reply, cap, rlen, &needs, site_out);
    if (rc != MW_OK || !needs)
        return rc;
    return ask_upstream(dns, q, qlen, reply, cap, rlen, client_tcp);
}

static mw_err send_udp_reply(mw_dns *dns, const unsigned char *reply,
                             size_t len, const struct sockaddr_storage *client,
                             socklen_t client_len)
{
#ifdef _WIN32
    (void)sendto(dns->udp_fd, (const char *)reply, (int)len, 0,
                 (const struct sockaddr *)client, client_len);
#else
    (void)sendto(dns->udp_fd, reply, len, MSG_NOSIGNAL,
                 (const struct sockaddr *)client, client_len);
#endif
    return MW_OK;
}


#ifndef _WIN32
static int tcp_send_frame_deadline(mw_sock_t fd, const unsigned char *reply,
                                   size_t len, uint64_t deadline)
{
    unsigned char hdr[2];

    if (len > MW_DNS_MSG_MAX)
        return 0;
    hdr[0] = (unsigned char)(len >> 8);
    hdr[1] = (unsigned char)(len & 0xff);
    if (net_sock_send_all(fd, hdr, sizeof hdr, deadline) != MW_OK)
        return 0;
    return net_sock_send_all(fd, reply, len, deadline) == MW_OK;
}

static mw_err dns_handle_tcp_async(mw_dns *dns)
{
    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof peer;
    mw_sock_t conn;
    unsigned char hdr[2], q[MW_DNS_BUF_MAX], reply[MW_DNS_BUF_MAX];
    char site[MW_DNS_HOST_MAX];
    size_t qlen, rlen = 0;
    uint64_t deadline;
    int needs = 0;
    int rate_bucket = -1;
    mw_err rc;

    memset(&peer, 0, sizeof peer);
    conn = accept(dns->tcp_fd, (struct sockaddr *)&peer, &peer_len);
    if (conn == MW_SOCK_INVALID) {
        int e = net_sock_error();

        return net_sock_would_block(e) || net_sock_interrupted(e) ? MW_OK
                                                                 : MW_ERR_IO;
    }
    if (!net_sock_set_nonblock(conn)) {
        net_sock_close(conn);
        return MW_ERR_IO;
    }
    deadline = deadline_after_ms(MW_DNS_TCP_CLIENT_WAIT_MS);
    if (net_sock_recv_exact(conn, hdr, sizeof hdr, deadline) != MW_OK) {
        net_sock_close(conn);
        return MW_OK;
    }
    qlen = (size_t)(hdr[0] << 8 | hdr[1]);
    if (qlen < 12 || qlen > MW_DNS_MSG_MAX ||
        net_sock_recv_exact(conn, q, qlen, deadline) != MW_OK) {
        net_sock_close(conn);
        return MW_OK;
    }
    if (!dns_async_admit(dns, &peer, mw_mono_ms(), &rate_bucket)) {
        rlen = refused_reply(q, qlen, reply, sizeof reply);
        if (rlen > 0) {
            deadline = deadline_after_ms(MW_DNS_TCP_WRITE_WAIT_MS);
            (void)tcp_send_frame_deadline(conn, reply, rlen, deadline);
        }
        net_sock_close(conn);
        return MW_OK;
    }
    if (!is_query(q, qlen)) {
        net_sock_close(conn);
        return MW_OK;
    }
    rc = precheck_query(dns, q, qlen, reply, sizeof reply, &rlen, &needs,
                        site);
    if (rc != MW_OK) {
        net_sock_close(conn);
        return rc;
    }
    if (!needs) {
        if (rlen > 0) {
            deadline = deadline_after_ms(MW_DNS_TCP_WRITE_WAIT_MS);
            (void)tcp_send_frame_deadline(conn, reply, rlen, deadline);
        }
        net_sock_close(conn);
        return MW_OK;
    }
    {
        struct dns_async_job *job = mw_calloc(1, sizeof *job);

        if (!job) {
            rlen = refused_reply(q, qlen, reply, sizeof reply);
            if (rlen > 0) {
                deadline = deadline_after_ms(MW_DNS_TCP_WRITE_WAIT_MS);
                (void)tcp_send_frame_deadline(conn, reply, rlen, deadline);
            }
            net_sock_close(conn);
            return MW_ERR_NOMEM;
        }
        job->client_tcp = 1;
        job->tcp_conn = conn;
        job->client = peer;
        job->client_len = peer_len;
        job->qlen = qlen;
        memcpy(job->q, q, qlen);
        memcpy(job->site, site, sizeof job->site);
        (void)snprintf(job->ip, sizeof job->ip, "%s", dns->current_ip);
        if (!dns_async_send(dns, job, rate_bucket)) {
            free(job);
            rlen = refused_reply(q, qlen, reply, sizeof reply);
            if (rlen > 0) {
                deadline = deadline_after_ms(MW_DNS_TCP_WRITE_WAIT_MS);
                (void)tcp_send_frame_deadline(conn, reply, rlen, deadline);
            }
            net_sock_close(conn);
            return MW_OK;
        }
    }
    return MW_OK;
}
#endif

mw_err mw_dns_handle(mw_dns *dns)
{
    struct sockaddr_storage client;
    socklen_t client_len = sizeof client;
    unsigned char q[MW_DNS_BUF_MAX];
    unsigned char reply[MW_DNS_BUF_MAX];
    char site[MW_DNS_HOST_MAX];
    size_t rlen = 0;
    int n;
    mw_err rc;

    if (!dns)
        return MW_ERR_INVALID;
    for (;;) {
        client_len = sizeof client;
#ifdef _WIN32
        n = recvfrom(dns->udp_fd, (char *)q, (int)sizeof q, 0,
                     (struct sockaddr *)&client, &client_len);
        if (n == SOCKET_ERROR) {
            int e = net_sock_error();

            if (net_sock_interrupted(e))
                continue;
            if (net_sock_would_block(e) || e == WSAEMSGSIZE)
                return MW_OK;
            return MW_ERR_IO;
        }
#else
        n = (int)recvfrom(dns->udp_fd, q, sizeof q, MSG_TRUNC,
                          (struct sockaddr *)&client, &client_len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return MW_OK;
            return MW_ERR_IO;
        }
        if ((size_t)n > sizeof q)
            return MW_OK;
#endif
        break;
    }
    if ((size_t)n > sizeof q || (size_t)n > MW_DNS_UDP_MAX)
        return MW_OK; /* dropped: not something we forward */

#ifndef _WIN32
    if (dns->async_started) {
        int needs = 0;
        int rate_bucket = -1;
        struct dns_async_job *job;

        if (!dns_async_admit(dns, &client, mw_mono_ms(), &rate_bucket)) {
            if (is_query(q, (size_t)n)) {
                rlen = refused_reply(q, (size_t)n, reply, sizeof reply);
                if (rlen > 0)
                    (void)send_udp_reply(dns, reply, rlen, &client,
                                         client_len);
            }
            return MW_OK;
        }
        if (!is_query(q, (size_t)n))
            return MW_OK;
        rc = precheck_query(dns, q, (size_t)n, reply, sizeof reply, &rlen,
                            &needs, site);
        if (rc != MW_OK)
            return rc;
        if (!needs) {
            if (rlen > 0)
                (void)send_udp_reply(dns, reply, rlen, &client, client_len);
            return MW_OK;
        }
        job = mw_calloc(1, sizeof *job);
        if (!job) {
            rlen = refused_reply(q, (size_t)n, reply, sizeof reply);
            if (rlen > 0)
                (void)send_udp_reply(dns, reply, rlen, &client, client_len);
            return MW_ERR_NOMEM;
        }
        job->client_tcp = 0;
        job->client = client;
        job->client_len = client_len;
        job->qlen = (size_t)n;
        memcpy(job->q, q, (size_t)n);
        memcpy(job->site, site, sizeof job->site);
        (void)snprintf(job->ip, sizeof job->ip, "%s", dns->current_ip);
        if (!dns_async_send(dns, job, rate_bucket)) {
            free(job);
            rlen = refused_reply(q, (size_t)n, reply, sizeof reply);
            if (rlen > 0)
                (void)send_udp_reply(dns, reply, rlen, &client, client_len);
            return MW_OK;
        }
        return MW_OK;
    }
#endif
    if (!is_query(q, (size_t)n))
        return MW_OK;
    rc = resolve_query(dns, q, (size_t)n, reply, sizeof reply, &rlen, 0,
                       site);
    if (rc != MW_OK)
        return rc;
    if (rlen > 0)
        (void)send_udp_reply(dns, reply, rlen, &client, client_len);
    /* Resolver queries only check existing memory; new sites are recorded
     * only through the authenticated browser site-visit IPC. */
    return MW_OK;
}

mw_err mw_dns_handle_tcp(mw_dns *dns)
{
    mw_sock_t conn = MW_SOCK_INVALID;
    unsigned char q[MW_DNS_BUF_MAX];
    unsigned char reply[MW_DNS_BUF_MAX];
    unsigned char header[2];
    char site[MW_DNS_HOST_MAX];
    uint64_t deadline;
    size_t qlen = 0, rlen = 0;
    mw_err rc;

    if (!dns)
        return MW_ERR_INVALID;
#ifndef _WIN32
    if (dns->async_started)
        return dns_handle_tcp_async(dns);
#endif
    for (;;) {
#ifdef _WIN32
        conn = accept(dns->tcp_fd, NULL, NULL);
#else
        conn = accept(dns->tcp_fd, NULL, NULL);
#endif
        if (conn == MW_SOCK_INVALID) {
            int e = net_sock_error();

            if (net_sock_interrupted(e))
                continue;
            if (net_sock_would_block(e))
                return MW_OK;
            return MW_ERR_IO;
        }
        break;
    }
    if (!net_sock_set_nonblock(conn)) {
        net_sock_close(conn);
        return MW_ERR_IO;
    }
    deadline = deadline_after_ms(MW_DNS_TCP_CLIENT_WAIT_MS);
    rc = net_sock_recv_exact(conn, header, sizeof header, deadline);
    if (rc != MW_OK)
        goto drop;
    qlen = (size_t)(header[0] << 8 | header[1]);
    if (qlen < 12 || qlen > sizeof q)
        goto drop;
    rc = net_sock_recv_exact(conn, q, qlen, deadline);
    if (rc != MW_OK || !is_query(q, qlen))
        goto drop;

    rc = resolve_query(dns, q, qlen, reply, sizeof reply, &rlen, 1, site);
    if (rc != MW_OK) {
        net_sock_close(conn);
        return rc;
    }
    header[0] = (unsigned char)(rlen >> 8);
    header[1] = (unsigned char)(rlen & 0xff);
    deadline = deadline_after_ms(MW_DNS_TCP_WRITE_WAIT_MS);
    if (net_sock_send_all(conn, header, sizeof header, deadline) != MW_OK ||
        net_sock_send_all(conn, reply, rlen, deadline) != MW_OK) {
        net_sock_close(conn);
        return MW_OK; /* client vanished */
    }
    net_sock_close(conn);
    return MW_OK;

drop:
    net_sock_close(conn);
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

mw_err mw_dns_enable_async(mw_dns *dns)
{
#ifdef _WIN32
    (void)dns;
    return MW_ERR_UNSUPPORTED;
#else
    if (!dns)
        return MW_ERR_INVALID;
    if (dns->async_started)
        return MW_OK;
    dns->async_stop = 0;
    if (pipe(dns->async_pipe) != 0)
        return MW_ERR_IO;
    if (fcntl(dns->async_pipe[0], F_SETFL, O_NONBLOCK) != 0 ||
        fcntl(dns->async_pipe[1], F_SETFL, O_NONBLOCK) != 0 ||
        fcntl(dns->async_pipe[0], F_SETFD, FD_CLOEXEC) != 0 ||
        fcntl(dns->async_pipe[1], F_SETFD, FD_CLOEXEC) != 0 ||
        pthread_mutex_init(&dns->async_lock, NULL) != 0 ||
        pthread_cond_init(&dns->async_cond, NULL) != 0) {
        close(dns->async_pipe[0]);
        close(dns->async_pipe[1]);
        dns->async_pipe[0] = dns->async_pipe[1] = -1;
        return MW_ERR_IO;
    }
    {
        sigset_t block, old;
        int created;

        /* Block stop signals around pthread_create so the new worker
         * inherits the mask before startup even installs the signalfd mask;
         * otherwise a SIGTERM arriving in this window can kill the worker
         * (and the process) instead of waking the main thread. */
        sigemptyset(&block);
        sigaddset(&block, SIGINT);
        sigaddset(&block, SIGTERM);
        sigaddset(&block, SIGHUP);
        (void)pthread_sigmask(SIG_BLOCK, &block, &old);
        created = pthread_create(&dns->async_thread, NULL, dns_async_worker,
                                 dns);
        (void)pthread_sigmask(SIG_SETMASK, &old, NULL);
        if (created != 0) {
            close(dns->async_pipe[0]);
            close(dns->async_pipe[1]);
            dns->async_pipe[0] = dns->async_pipe[1] = -1;
            pthread_cond_destroy(&dns->async_cond);
            pthread_mutex_destroy(&dns->async_lock);
            return MW_ERR_IO;
        }
    }
    if (!net_sock_set_nonblock(dns->udp_fd)) {
        pthread_mutex_lock(&dns->async_lock);
        dns->async_stop = 1;
        pthread_cond_broadcast(&dns->async_cond);
        pthread_mutex_unlock(&dns->async_lock);
        pthread_join(dns->async_thread, NULL);
        close(dns->async_pipe[0]);
        close(dns->async_pipe[1]);
        pthread_cond_destroy(&dns->async_cond);
        pthread_mutex_destroy(&dns->async_lock);
        dns->async_pipe[0] = dns->async_pipe[1] = -1;
        return MW_ERR_IO;
    }
    dns->async_started = 1;
    return MW_OK;
#endif
}

int mw_dns_event_fd(const mw_dns *dns)
{
#ifdef _WIN32
    (void)dns;
    return -1;
#else
    return dns && dns->async_started ? dns->async_pipe[0] : -1;
#endif
}

mw_err mw_dns_async_poll(mw_dns *dns)
{
#ifdef _WIN32
    (void)dns;
    return MW_OK;
#else
    struct dns_async_done *list = NULL;
    mw_err result = MW_OK;
    char drain[64];

    if (!dns || !dns->async_started)
        return MW_OK;
    while (read(dns->async_pipe[0], drain, sizeof drain) > 0)
        ;
    pthread_mutex_lock(&dns->async_lock);
    list = dns->async_done_head;
    dns->async_done_head = dns->async_done_tail = NULL;
    pthread_mutex_unlock(&dns->async_lock);
    while (list) {
        struct dns_async_done *done = list;
        int tcp = done->client_tcp;
        int rate_bucket = done->rate_bucket;

        list = done->next;
        if (done->rlen > 0) {
            if (tcp) {
                uint64_t deadline =
                    deadline_after_ms(MW_DNS_TCP_WRITE_WAIT_MS);

                (void)tcp_send_frame_deadline(done->tcp_conn, done->reply,
                                              done->rlen, deadline);
            } else {
                (void)send_udp_reply(dns, done->reply, done->rlen,
                                     &done->client, done->client_len);
            }
        } else if (done->rc != MW_OK) {
            result = done->rc;
        }
        if (tcp)
            net_sock_close(done->tcp_conn);
        free(done);
        pthread_mutex_lock(&dns->async_lock);
        dns_async_release_locked(dns, tcp ? 1u : 0u, rate_bucket);
        pthread_mutex_unlock(&dns->async_lock);
    }
    return result;
#endif
}

void mw_dns_close(mw_dns *dns)
{
    if (!dns)
        return;
#ifndef _WIN32
    if (dns->async_started) {
        struct dns_async_job *job;
        struct dns_async_done *done;

        pthread_mutex_lock(&dns->async_lock);
        dns->async_stop = 1;
        pthread_cond_broadcast(&dns->async_cond);
        pthread_mutex_unlock(&dns->async_lock);
        pthread_join(dns->async_thread, NULL);
        job = dns->async_jobs_head;
        while (job) {
            struct dns_async_job *next = job->next;

            if (job->client_tcp)
                net_sock_close(job->tcp_conn);
            free(job);
            job = next;
        }
        done = dns->async_done_head;
        while (done) {
            struct dns_async_done *next = done->next;

            if (done->client_tcp)
                net_sock_close(done->tcp_conn);
            free(done);
            done = next;
        }
        close(dns->async_pipe[0]);
        close(dns->async_pipe[1]);
        pthread_cond_destroy(&dns->async_cond);
        pthread_mutex_destroy(&dns->async_lock);
    }
#endif
    net_sock_close(dns->udp_fd);
    net_sock_close(dns->tcp_fd);
#ifdef _WIN32
    if (dns->wsa_started)
        net_sock_stop();
#endif
    free(dns->doh_url);
    free(dns->dot_host);
    SSL_CTX_free(dns->dot_ctx);
    mw_memzero(dns, sizeof *dns);
    free(dns);
}
