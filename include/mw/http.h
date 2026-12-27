#ifndef MW_HTTP_H
#define MW_HTTP_H

#include <mw/err.h>
#include <stddef.h>

/* Fetches an https:// URL and stores the body in buf, NUL-terminated.
 * Malformed URL authority/port syntax returns MW_ERR_INVALID before network
 * I/O (numeric and bracketed hosts included; userinfo before '@' is skipped).
 * Only HTTP 200 is accepted. TLS peer and hostname verification stay enabled;
 * redirects are not followed, proxy environment variables are ignored, and
 * libcurl signals are off. Fixed limits: 5s connect, 10s total, no body larger
 * than cap-1 bytes. On success *len is the body length (excluding the NUL).
 *
 * CA trust: the system trust store is used normally. If SSL_CERT_FILE is set
 * in the daemon environment, it replaces the trust anchors only when it is an
 * absolute, regular, non-symlink file owned by root or the effective uid and
 * not group/world writable; it is opened and passed by stable descriptor path.
 * An invalid override fails the request with MW_ERR_IO instead of falling back
 * to the system store. */
typedef int (*mw_cancel_fn)(void *ctx);

mw_err mw_http_get(const char *url, char *buf, size_t cap, size_t *len);
/* Same as mw_http_get, but polls cancelled(ctx) from libcurl's progress
 * callback and aborts with MW_ERR_IO as soon as it returns nonzero. */
mw_err mw_http_get_cancel(const char *url, char *buf, size_t cap, size_t *len,
                          mw_cancel_fn cancelled, void *cancel_ctx);

/* POST binary data to an HTTPS URL and return a bounded binary body. Used by
 * DNS-over-HTTPS (M4.5a); TLS, CA override, proxy isolation and mark match
 * GET, while connect and total timeouts are 2s each so the synchronous DNS
 * forwarder stays within its bounded per-query deadline. body_len must be
 * <= LONG_MAX; larger values return MW_ERR_RANGE. A TLS/transport failure
 * returns MW_ERR_IO; a non-200 response returns MW_ERR_HTTP. */
mw_err mw_http_post(const char *url, const char *content_type,
                    const void *body, size_t body_len,
                    unsigned char *buf, size_t cap, size_t *len);

#endif /* MW_HTTP_H */
