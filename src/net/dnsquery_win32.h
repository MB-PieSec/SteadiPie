#ifndef MW_DNSQUERY_WIN32_H
#define MW_DNSQUERY_WIN32_H

#include <mw/dnsquery.h>

/* Windows bootstrap helper: resolves host against one explicit DNS server
 * ("ADDR:PORT" or "[ADDR]:PORT") over TCP, using the same A/AAAA and pure
 * wire-parser path as mw_dns_query(). Exposed for local tests and explicit
 * upstream bootstrap callers. */
mw_err mw_dns_query_server(const char *host, const char *server_spec,
                           char addrs[][MW_DNS_ADDR_MAX], size_t max,
                           size_t *count);

#endif /* MW_DNSQUERY_WIN32_H */
