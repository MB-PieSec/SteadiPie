#ifndef MW_TLS_H
#define MW_TLS_H

#include <mw/err.h>
#include <stddef.h>

/* Outbound TLS CA trust policy for HTTPS GET/POST and DNS-over-TLS. Normal
 * operation uses the system trust store. An operator or packaged test may
 * override it with SSL_CERT_FILE; it replaces (not augments) the trust store,
 * and the file must be an absolute, regular, non-symlink readable file owned
 * by root or the current effective uid and not group/world writable. If the
 * variable is set but invalid, calls fail closed instead of falling back to
 * the system store.
 *
 * On MW_OK: *fd is -1 when no override is active, or an open read-only handle
 * for the bundle. Linux returns "/proc/self/fd/<fd>" in proc_path as a stable
 * path while the descriptor stays open. Windows callers must read the bundle
 * bytes from *fd (libcurl's CURLOPT_CAINFO_BLOB) instead of re-resolving a
 * path; proc_path is diagnostic only. The caller closes *fd with
 * mw_tls_ca_override_close(). */
#define MW_TLS_PATH_MAX 1024
mw_err mw_tls_ca_override_open(int *fd, char *proc_path, size_t cap);
void mw_tls_ca_override_close(int fd);

#endif /* MW_TLS_H */
