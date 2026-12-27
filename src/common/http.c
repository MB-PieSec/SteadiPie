/* Minimal HTTPS GET for user-configured endpoints. libcurl handles TLS and
 * certificate verification; callers treat the body as hostile input. */

#ifdef _WIN32
#include <windows.h>
#include <mw/branding.h>
#include <mw/heartbeat.h>
#include <mw/http.h>
#include <mw/ipcheck.h>
#include <mw/tls.h>
#include <mw/version.h>
#include <curl/curl.h>
#include <fcntl.h>
#include <io.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#else
/* glibc hides SO_MARK under strict -std=c99 (it is behind __USE_MISC). We need
 * it to exempt the daemon's own check from its kill-switch ruleset. */
#define _DEFAULT_SOURCE

#include <mw/branding.h>
#include <mw/dnsquery.h>
#include <mw/heartbeat.h>
#include <mw/http.h>
#include <mw/nft_rules.h>
#include <mw/tls.h>
#include <mw/version.h>
#include <curl/curl.h>
#include <arpa/inet.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#define MW_HTTP_CONNECT_TIMEOUT 5L
#define MW_HTTP_TIMEOUT        10L
/* DoH POST is called synchronously from the daemon's DNS poll loop, so it
 * shares the forwarder's bounded per-query budget. */
#define MW_HTTP_POST_CONNECT_TIMEOUT 2L
#define MW_HTTP_POST_TIMEOUT         2L

/* Every setopt result is checked (BUG-013): a failed security-relevant
 * option (TLS verify, protocols, proxy, timeouts) must fail the request,
 * never silently proceed. */
#define MW_HTTP_SETOPT(...)                                                    \
    do {                                                                       \
        if (curl_easy_setopt(__VA_ARGS__) != CURLE_OK)                         \
            goto setopt_fail;                                                  \
    } while (0)

struct sink {
    char *data;
    size_t cap;
    size_t len;
    int overflow;
};

/* curl_global_init must run once per process, and is not thread-safe. The
 * Windows daemon's IP check worker and DoH path can initialize it
 * concurrently, so Windows serializes it with InitOnce; Linux workers are
 * separate exec processes. */
#ifdef _WIN32
static INIT_ONCE g_curl_once = INIT_ONCE_STATIC_INIT;
static int g_curl_init_rc = CURLE_FAILED_INIT;

static BOOL CALLBACK curl_init_once(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    (void)param;
    (void)ctx;
    g_curl_init_rc = curl_global_init(CURL_GLOBAL_DEFAULT);
    return TRUE;
}

static mw_err curl_ensure(void)
{
    if (!InitOnceExecuteOnce(&g_curl_once, curl_init_once, NULL, NULL))
        return MW_ERR_IO;
    return g_curl_init_rc == CURLE_OK ? MW_OK : MW_ERR_IO;
}
#else
static int g_curl_ready;

static mw_err curl_ensure(void)
{
    if (g_curl_ready)
        return MW_OK;
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
        return MW_ERR_IO;
    g_curl_ready = 1;
    return MW_OK;
}
#endif

#ifdef SO_MARK
/* Mark the daemon's own sockets so the blocked ruleset lets its IP check out.
 * Best effort: without CAP_NET_ADMIN the mark is not set, which only matters
 * while our ruleset is applied. */
static int on_sockopt(void *clientp, curl_socket_t fd, curlsocktype purpose)
{
    int mark = (int)(intptr_t)clientp;

    (void)purpose;
    (void)setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof mark);
    return CURL_SOCKOPT_OK;
}
#endif

#ifdef SO_MARK
/* CURLOPT_RESOLVE entry for the URL's host:port, resolved through the marked
 * DNS client. libcurl still uses the name for SNI and certificate checks, so
 * a wrong answer only makes the request fail. */
static mw_err pin_host(CURL *curl, const char *url, struct curl_slist **out)
{
    struct in_addr v4;
    struct in6_addr v6;
    char host[256], spec[256];
    char addrs[MW_DNS_MAX_ADDRS][MW_DNS_ADDR_MAX];
    const char *start = url + 8;
    const char *auth_end = start + strcspn(start, "/?#");
    const char *host_start = start;
    const char *portp = NULL;
    const char *p;
    size_t hlen, count = 0, i, pos;
    unsigned long port = 443;
    int w, numeric = 0;

    /* The authority may carry userinfo; the host begins after the last '@'
     * inside it (BUG-123). */
    for (p = start; p < auth_end; p++) {
        if (*p == '@')
            host_start = p + 1;
    }
    if (host_start == auth_end)
        return MW_ERR_INVALID;
    if (*host_start == '[') {
        const char *close = NULL;

        for (p = host_start; p < auth_end; p++) {
            if (*p == ']') {
                close = p;
                break;
            }
        }
        if (!close || close == host_start + 1)
            return MW_ERR_INVALID;
        hlen = (size_t)(close - (host_start + 1));
        if (hlen >= sizeof host)
            return MW_ERR_INVALID;
        memcpy(host, host_start + 1, hlen);
        host[hlen] = '\0';
        if (inet_pton(AF_INET6, host, &v6) != 1)
            return MW_ERR_INVALID;
        if (close + 1 < auth_end) {
            if (close[1] != ':')
                return MW_ERR_INVALID;
            portp = close + 2;
        }
        numeric = 1;
    } else {
        const char *host_end;

        p = host_start;
        while (p < auth_end && *p != ':')
            p++;
        host_end = p;
        if (host_end == host_start)
            return MW_ERR_INVALID;
        hlen = (size_t)(host_end - host_start);
        if (hlen >= sizeof host)
            return MW_ERR_INVALID;
        memcpy(host, host_start, hlen);
        host[hlen] = '\0';
        if (p < auth_end) {
            if (*p != ':')
                return MW_ERR_INVALID;
            portp = p + 1;
        }
        if (inet_pton(AF_INET, host, &v4) == 1 ||
            inet_pton(AF_INET6, host, &v6) == 1)
            numeric = 1;
    }
    /* Port (if present) must be pure ASCII digits, 1..65535, checked even for
     * numeric hosts so malformed URLs return INVALID instead of a later I/O
     * failure (BUG-123). */
    if (portp) {
        const char *q = portp;
        unsigned long val = 0;

        if (q >= auth_end)
            return MW_ERR_INVALID;
        while (q < auth_end) {
            if (*q < '0' || *q > '9')
                return MW_ERR_INVALID;
            val = val * 10 + (unsigned long)(*q - '0');
            if (val > 65535)
                return MW_ERR_INVALID;
            q++;
        }
        if (val < 1)
            return MW_ERR_INVALID;
        port = val;
    }
    if (numeric)
        return MW_OK; /* numeric host: no lookup */
    if (mw_dns_query(host, addrs, MW_DNS_MAX_ADDRS, &count) != MW_OK ||
        count == 0)
        return MW_ERR_IO;
    w = snprintf(spec, sizeof spec, "%s:%lu:", host, port);
    if (w < 0 || (size_t)w >= sizeof spec)
        return MW_ERR_RANGE;
    pos = (size_t)w;
    for (i = 0; i < count; i++) {
        int v6a = strchr(addrs[i], ':') != NULL;

        w = snprintf(spec + pos, sizeof spec - pos, "%s%s%s%s",
                     i ? "," : "", v6a ? "[" : "", addrs[i], v6a ? "]" : "");
        if (w < 0 || (size_t)w >= sizeof spec - pos)
            return MW_ERR_RANGE;
        pos += (size_t)w;
    }
    *out = curl_slist_append(NULL, spec);
    if (!*out)
        return MW_ERR_NOMEM;
    if (curl_easy_setopt(curl, CURLOPT_RESOLVE, *out) != CURLE_OK) {
        curl_slist_free_all(*out);
        *out = NULL;
        return MW_ERR_IO;
    }
    return MW_OK;
}
#endif

#ifdef _WIN32
/* Strict authority/port syntax validation before network I/O (the Linux
 * build performs the same checks while preparing SO_MARK pinning). */
static int win_url_authority_ok(const char *url)
{
    const char *start = url + 8;
    const char *auth_end = start + strcspn(start, "/?#");
    const char *host_start = start;
    const char *p;
    const char *portp = NULL;

    for (p = start; p < auth_end; p++) {
        unsigned char c = (unsigned char)*p;

        if (c <= 0x20 || c == 0x7f)
            return 0;
        if (*p == '@')
            host_start = p + 1;
    }
    if (host_start >= auth_end)
        return 0;
    if (*host_start == '[') {
        const char *close = NULL;
        char host[256];
        size_t hlen;
        mw_public_ip parsed;

        for (p = host_start; p < auth_end; p++) {
            if (*p == ']') {
                close = p;
                break;
            }
        }
        if (!close || close == host_start + 1)
            return 0;
        hlen = (size_t)(close - (host_start + 1));
        if (hlen >= sizeof host)
            return 0;
        memcpy(host, host_start + 1, hlen);
        host[hlen] = '\0';
        if (mw_ip_parse(host, hlen, &parsed) != MW_OK ||
            parsed.family != MW_IP_V6)
            return 0;
        if (close + 1 < auth_end) {
            if (close[1] != ':')
                return 0;
            portp = close + 2;
        }
    } else {
        const char *host_end;

        for (p = host_start; p < auth_end; p++) {
            if (*p == '[' || *p == ']' || *p == '\\')
                return 0;
            if (*p == ':') {
                if (portp)
                    return 0;
                portp = p + 1;
            }
        }
        host_end = portp ? portp - 1 : auth_end;
        if (host_end == host_start || (size_t)(host_end - host_start) >= 256)
            return 0;
    }
    if (portp) {
        const char *q = portp;
        unsigned long val = 0;

        if (q >= auth_end)
            return 0;
        while (q < auth_end) {
            if (*q < '0' || *q > '9')
                return 0;
            val = val * 10 + (unsigned long)(*q - '0');
            if (val > 65535)
                return 0;
            q++;
        }
        if (val < 1)
            return 0;
    }
    return 1;
}

/* Read the validated CA handle into memory so libcurl never re-resolves the
 * path after the handle checks (CURLOPT_CAINFO_BLOB). */
struct win_ca_blob {
    char *data;
#if LIBCURL_VERSION_NUM >= 0x074D00
    struct curl_blob blob;
#endif
};

static mw_err win_read_ca_blob(int fd, struct win_ca_blob *out)
{
    memset(out, 0, sizeof *out);
    if (fd < 0)
        return MW_OK;
#if LIBCURL_VERSION_NUM < 0x074D00
    /* CURLOPT_CAINFO_BLOB is required so libcurl never re-resolves the path. */
    return MW_ERR_IO;
#else
    long long size;
    size_t done = 0;
    unsigned char *p;

    if (_lseeki64(fd, 0, SEEK_SET) != 0)
        return MW_ERR_IO;
    size = _filelengthi64(fd);
    if (size <= 0 || size > 4 * 1024 * 1024)
        return MW_ERR_IO;
    p = (unsigned char *)malloc((size_t)size);
    if (!p)
        return MW_ERR_NOMEM;
    while (done < (size_t)size) {
        int got = _read(fd, p + done,
                        (unsigned int)((size_t)size - done));

        if (got < 0) {
            free(p);
            return MW_ERR_IO;
        }
        if (got == 0)
            break;
        done += (size_t)got;
    }
    if (done != (size_t)size) {
        free(p);
        return MW_ERR_IO;
    }
    out->data = (char *)p;
    out->blob.data = p;
    out->blob.len = done;
    out->blob.flags = 0;
    return MW_OK;
#endif
}

static void win_free_ca_blob(struct win_ca_blob *b)
{
    free(b->data);
    b->data = NULL;
#if LIBCURL_VERSION_NUM >= 0x074D00
    b->blob.data = NULL;
    b->blob.len = 0;
#endif
}

static mw_err win_set_tls_options(CURL *curl, const struct win_ca_blob *ca)
{
    (void)curl;
    if (ca->data) {
#if LIBCURL_VERSION_NUM >= 0x074D00
        if (curl_easy_setopt(curl, CURLOPT_CAINFO_BLOB, &ca->blob) != CURLE_OK ||
            curl_easy_setopt(curl, CURLOPT_CAPATH, NULL) != CURLE_OK)
            return MW_ERR_IO;
#ifdef CURLSSLOPT_NATIVE_CA
        /* Explicit override replaces the system store, never augments it. */
        if (curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, 0L) != CURLE_OK)
            return MW_ERR_IO;
#endif
#else
        return MW_ERR_IO;
#endif
    } else {
#ifdef CURLSSLOPT_NATIVE_CA
        /* libcurl built with OpenSSL does not load the Windows store by
         * default; use the system trust store unless SSL_CERT_FILE overrides. */
        if (curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS,
                             (long)CURLSSLOPT_NATIVE_CA) != CURLE_OK)
            return MW_ERR_IO;
#endif
    }
    return MW_OK;
}
#endif

static size_t on_body(char *ptr, size_t size, size_t nmemb, void *userdata)
{
    struct sink *sink = userdata;
    size_t n;

    mw_hb_tick();
    if (nmemb != 0 && size > (size_t)-1 / nmemb)
        return 0;
    n = size * nmemb;
    if (n > sink->cap - 1 - sink->len) {
        sink->overflow = 1;
        return 0; /* aborts the transfer */
    }
    memcpy(sink->data + sink->len, ptr, n);
    sink->len += n;
    sink->data[sink->len] = '\0';
    return n;
}

struct progress_ctx {
    mw_cancel_fn cancelled;
    void *cancel_ctx;
};

/* libcurl calls this periodically (about once a second) during a transfer,
 * including connect/TLS stalls, so the watchdog heartbeat stays fresh while
 * a slow but bounded endpoint is being checked. A cancel callback that
 * returns nonzero aborts the transfer. */
static int on_progress(void *clientp, curl_off_t dltotal, curl_off_t dlnow,
                       curl_off_t ultotal, curl_off_t ulnow)
{
    const struct progress_ctx *pc = clientp;

    (void)dltotal;
    (void)dlnow;
    (void)ultotal;
    (void)ulnow;
    mw_hb_tick();
    if (pc && pc->cancelled && pc->cancelled(pc->cancel_ctx))
        return 1;
    return 0;
}

static mw_err http_get_impl(const char *url, char *buf, size_t cap,
                            size_t *len, mw_cancel_fn cancelled,
                            void *cancel_ctx)
{
    struct sink sink;
    struct curl_slist *resolve = NULL;
    char user_agent[64];
    char ca_path[MW_TLS_PATH_MAX];
    int ca_fd = -1;
#ifdef _WIN32
    struct win_ca_blob ca_blob = { 0 };
#endif
    CURL *curl;
    CURLcode cres;
    long status = 0;
    mw_err rc;
    struct progress_ctx progress;

    if (!url || !buf || cap == 0 || !len)
        return MW_ERR_INVALID;
    mw_hb_tick();
    *len = 0;
    buf[0] = '\0';
    if (cancelled && cancelled(cancel_ctx))
        return MW_ERR_IO;
    progress.cancelled = cancelled;
    progress.cancel_ctx = cancel_ctx;
    if (strncmp(url, "https://", 8) != 0)
        return MW_ERR_INVALID;
#ifdef _WIN32
    if (!win_url_authority_ok(url))
        return MW_ERR_INVALID;
#endif
    if (mw_tls_ca_override_open(&ca_fd, ca_path, sizeof ca_path) != MW_OK)
        return MW_ERR_IO;
#ifdef _WIN32
    rc = win_read_ca_blob(ca_fd, &ca_blob);
    if (ca_fd >= 0)
        (void)mw_tls_ca_override_close(ca_fd);
    ca_fd = -1;
    if (rc != MW_OK)
        return rc;
#endif
    if (curl_ensure() != MW_OK) {
        if (ca_fd >= 0)
            (void)mw_tls_ca_override_close(ca_fd);
#ifdef _WIN32
        win_free_ca_blob(&ca_blob);
#endif
        return MW_ERR_IO;
    }

    curl = curl_easy_init();
    if (!curl) {
        if (ca_fd >= 0)
            (void)mw_tls_ca_override_close(ca_fd);
#ifdef _WIN32
        win_free_ca_blob(&ca_blob);
#endif
        return MW_ERR_IO;
    }
#ifdef SO_MARK
    rc = pin_host(curl, url, &resolve);
    if (rc != MW_OK) {
        curl_easy_cleanup(curl);
        if (ca_fd >= 0)
            (void)mw_tls_ca_override_close(ca_fd);
        return rc;
    }
#endif
    if (snprintf(user_agent, sizeof user_agent, "%s/%s", MW_PRODUCT_SLUG,
                 mw_version()) < 0)
        user_agent[0] = '\0';

    sink.data = buf;
    sink.cap = cap;
    sink.len = 0;
    sink.overflow = 0;

    MW_HTTP_SETOPT(curl, CURLOPT_URL, url);
#if LIBCURL_VERSION_NUM >= 0x075500
    MW_HTTP_SETOPT(curl, CURLOPT_PROTOCOLS_STR, "https");
#else
    MW_HTTP_SETOPT(curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
#endif
    MW_HTTP_SETOPT(curl, CURLOPT_FOLLOWLOCATION, 0L);
    MW_HTTP_SETOPT(curl, CURLOPT_NOSIGNAL, 1L);
    MW_HTTP_SETOPT(curl, CURLOPT_NOPROGRESS, 0L);
    MW_HTTP_SETOPT(curl, CURLOPT_XFERINFOFUNCTION, on_progress);
    MW_HTTP_SETOPT(curl, CURLOPT_XFERINFODATA, &progress);
    /* Ignore http_proxy/https_proxy: a proxy would add a party the user did
     * not choose and could rewrite the answer. */
    MW_HTTP_SETOPT(curl, CURLOPT_PROXY, "");
#ifdef SO_MARK
    MW_HTTP_SETOPT(curl, CURLOPT_SOCKOPTFUNCTION, on_sockopt);
    MW_HTTP_SETOPT(curl, CURLOPT_SOCKOPTDATA,
                     (void *)(intptr_t)MW_FW_MARK);
#endif
    MW_HTTP_SETOPT(curl, CURLOPT_CONNECTTIMEOUT, MW_HTTP_CONNECT_TIMEOUT);
    MW_HTTP_SETOPT(curl, CURLOPT_TIMEOUT, MW_HTTP_TIMEOUT);
    MW_HTTP_SETOPT(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    MW_HTTP_SETOPT(curl, CURLOPT_SSL_VERIFYHOST, 2L);
#ifdef _WIN32
    if (win_set_tls_options(curl, &ca_blob) != MW_OK)
        goto setopt_fail;
#else
    if (ca_fd >= 0) {
        MW_HTTP_SETOPT(curl, CURLOPT_CAINFO, ca_path);
        /* libcurl's build-time CApath is otherwise ORed with CAINFO; clear it
         * so the override truly replaces the system trust anchors. */
        MW_HTTP_SETOPT(curl, CURLOPT_CAPATH, NULL);
    }
#endif
    MW_HTTP_SETOPT(curl, CURLOPT_USERAGENT, user_agent);
    MW_HTTP_SETOPT(curl, CURLOPT_WRITEFUNCTION, on_body);
    MW_HTTP_SETOPT(curl, CURLOPT_WRITEDATA, &sink);
    goto perform;

setopt_fail:
    curl_slist_free_all(resolve);
    curl_easy_cleanup(curl);
#ifdef _WIN32
    win_free_ca_blob(&ca_blob);
#endif
    if (ca_fd >= 0)
        (void)mw_tls_ca_override_close(ca_fd);
    return MW_ERR_IO;

perform:
    cres = curl_easy_perform(curl);
    mw_hb_tick();
    if (ca_fd >= 0)
        (void)mw_tls_ca_override_close(ca_fd);
    if (cres == CURLE_WRITE_ERROR || sink.overflow)
        rc = MW_ERR_RANGE;
    else if (cres == CURLE_OPERATION_TIMEDOUT)
        rc = MW_ERR_TIMEOUT;
    else if (cres != CURLE_OK)
        rc = MW_ERR_IO;
    else if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) !=
                 CURLE_OK)
        rc = MW_ERR_IO;
    else if (status != 200L)
        /* The transport worked; the server answered something else. Distinct
         * from MW_ERR_IO so callers can say "refused", not "network down". */
        rc = MW_ERR_HTTP;
    else {
        *len = sink.len;
        rc = MW_OK;
    }

    curl_easy_cleanup(curl);
    curl_slist_free_all(resolve);
#ifdef _WIN32
    win_free_ca_blob(&ca_blob);
#endif
    return rc;
}

mw_err mw_http_get(const char *url, char *buf, size_t cap, size_t *len)
{
    return http_get_impl(url, buf, cap, len, NULL, NULL);
}

mw_err mw_http_get_cancel(const char *url, char *buf, size_t cap, size_t *len,
                          mw_cancel_fn cancelled, void *cancel_ctx)
{
    return http_get_impl(url, buf, cap, len, cancelled, cancel_ctx);
}

mw_err mw_http_post(const char *url, const char *content_type,
                    const void *body, size_t body_len,
                    unsigned char *buf, size_t cap, size_t *len)
{
    struct sink sink;
    struct curl_slist *resolve = NULL;
    struct curl_slist *headers = NULL;
    char user_agent[64];
    char content_header[128];
    char ca_path[MW_TLS_PATH_MAX];
    int ca_fd = -1;
#ifdef _WIN32
    struct win_ca_blob ca_blob = { 0 };
#endif
    CURL *curl;
    CURLcode cres;
    long status = 0;
    mw_err rc;

    if (!url || !content_type || !body || body_len == 0 || !buf || cap == 0 ||
        !len)
        return MW_ERR_INVALID;
    mw_hb_tick();
    *len = 0;
    if (strncmp(url, "https://", 8) != 0)
        return MW_ERR_INVALID;
    if (body_len > (size_t)LONG_MAX)
        return MW_ERR_RANGE;
#ifdef _WIN32
    if (!win_url_authority_ok(url))
        return MW_ERR_INVALID;
#endif
    if (mw_tls_ca_override_open(&ca_fd, ca_path, sizeof ca_path) != MW_OK)
        return MW_ERR_IO;
#ifdef _WIN32
    rc = win_read_ca_blob(ca_fd, &ca_blob);
    if (ca_fd >= 0)
        (void)mw_tls_ca_override_close(ca_fd);
    ca_fd = -1;
    if (rc != MW_OK)
        return rc;
#endif
    if (curl_ensure() != MW_OK) {
        if (ca_fd >= 0)
            (void)mw_tls_ca_override_close(ca_fd);
#ifdef _WIN32
        win_free_ca_blob(&ca_blob);
#endif
        return MW_ERR_IO;
    }

    curl = curl_easy_init();
    if (!curl) {
        if (ca_fd >= 0)
            (void)mw_tls_ca_override_close(ca_fd);
#ifdef _WIN32
        win_free_ca_blob(&ca_blob);
#endif
        return MW_ERR_IO;
    }
#ifdef SO_MARK
    rc = pin_host(curl, url, &resolve);
    if (rc != MW_OK) {
        curl_easy_cleanup(curl);
        if (ca_fd >= 0)
            (void)mw_tls_ca_override_close(ca_fd);
        return rc;
    }
#endif
    if (snprintf(user_agent, sizeof user_agent, "%s/%s", MW_PRODUCT_SLUG,
                 mw_version()) < 0)
        user_agent[0] = '\0';

    sink.data = (char *)buf;
    sink.cap = cap;
    sink.len = 0;
    sink.overflow = 0;

    if (snprintf(content_header, sizeof content_header, "Content-Type: %s",
                 content_type) >= (int)sizeof content_header) {
        curl_slist_free_all(resolve);
        curl_easy_cleanup(curl);
#ifdef _WIN32
        win_free_ca_blob(&ca_blob);
#endif
        if (ca_fd >= 0)
            (void)mw_tls_ca_override_close(ca_fd);
        return MW_ERR_RANGE;
    }
    headers = curl_slist_append(NULL, content_header);
    if (!headers) {
        curl_slist_free_all(resolve);
        curl_easy_cleanup(curl);
#ifdef _WIN32
        win_free_ca_blob(&ca_blob);
#endif
        if (ca_fd >= 0)
            (void)mw_tls_ca_override_close(ca_fd);
        return MW_ERR_NOMEM;
    }

    MW_HTTP_SETOPT(curl, CURLOPT_URL, url);
#if LIBCURL_VERSION_NUM >= 0x075500
    MW_HTTP_SETOPT(curl, CURLOPT_PROTOCOLS_STR, "https");
#else
    MW_HTTP_SETOPT(curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
#endif
    MW_HTTP_SETOPT(curl, CURLOPT_HTTPHEADER, headers);
    MW_HTTP_SETOPT(curl, CURLOPT_POST, 1L);
    MW_HTTP_SETOPT(curl, CURLOPT_POSTFIELDS, body);
    MW_HTTP_SETOPT(curl, CURLOPT_POSTFIELDSIZE, (long)body_len);
    MW_HTTP_SETOPT(curl, CURLOPT_FOLLOWLOCATION, 0L);
    MW_HTTP_SETOPT(curl, CURLOPT_NOSIGNAL, 1L);
    MW_HTTP_SETOPT(curl, CURLOPT_NOPROGRESS, 0L);
    MW_HTTP_SETOPT(curl, CURLOPT_XFERINFOFUNCTION, on_progress);
    MW_HTTP_SETOPT(curl, CURLOPT_XFERINFODATA, NULL);
    MW_HTTP_SETOPT(curl, CURLOPT_PROXY, "");
#ifdef SO_MARK
    MW_HTTP_SETOPT(curl, CURLOPT_SOCKOPTFUNCTION, on_sockopt);
    MW_HTTP_SETOPT(curl, CURLOPT_SOCKOPTDATA,
                     (void *)(intptr_t)MW_FW_MARK);
#endif
    MW_HTTP_SETOPT(curl, CURLOPT_CONNECTTIMEOUT,
                   MW_HTTP_POST_CONNECT_TIMEOUT);
    MW_HTTP_SETOPT(curl, CURLOPT_TIMEOUT, MW_HTTP_POST_TIMEOUT);
    MW_HTTP_SETOPT(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    MW_HTTP_SETOPT(curl, CURLOPT_SSL_VERIFYHOST, 2L);
#ifdef _WIN32
    if (win_set_tls_options(curl, &ca_blob) != MW_OK)
        goto setopt_fail;
#else
    if (ca_fd >= 0) {
        MW_HTTP_SETOPT(curl, CURLOPT_CAINFO, ca_path);
        /* libcurl's build-time CApath is otherwise ORed with CAINFO; clear it
         * so the override truly replaces the system trust anchors. */
        MW_HTTP_SETOPT(curl, CURLOPT_CAPATH, NULL);
    }
#endif
    MW_HTTP_SETOPT(curl, CURLOPT_USERAGENT, user_agent);
    MW_HTTP_SETOPT(curl, CURLOPT_WRITEFUNCTION, on_body);
    MW_HTTP_SETOPT(curl, CURLOPT_WRITEDATA, &sink);
    goto perform;

setopt_fail:
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    curl_slist_free_all(resolve);
#ifdef _WIN32
    win_free_ca_blob(&ca_blob);
#endif
    if (ca_fd >= 0)
        (void)mw_tls_ca_override_close(ca_fd);
    return MW_ERR_IO;

perform:
    cres = curl_easy_perform(curl);
    mw_hb_tick();
    if (ca_fd >= 0)
        (void)mw_tls_ca_override_close(ca_fd);
    if (cres == CURLE_WRITE_ERROR || sink.overflow)
        rc = MW_ERR_RANGE;
    else if (cres == CURLE_OPERATION_TIMEDOUT)
        rc = MW_ERR_TIMEOUT;
    else if (cres != CURLE_OK)
        rc = MW_ERR_IO;
    else if (curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) !=
             CURLE_OK)
        rc = MW_ERR_IO;
    else if (status != 200L)
        /* The transport worked; the server answered something else. Distinct
         * from MW_ERR_IO so callers can say "refused", not "network down". */
        rc = MW_ERR_HTTP;
    else {
        *len = sink.len;
        rc = MW_OK;
    }

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    curl_slist_free_all(resolve);
#ifdef _WIN32
    win_free_ca_blob(&ca_blob);
#endif
    return rc;
}
