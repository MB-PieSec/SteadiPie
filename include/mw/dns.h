#ifndef MW_DNS_H
#define MW_DNS_H

#include <mw/err.h>
#include <mw/ipc_proto.h>
#include <mw/history.h>
#include <mw/profile.h>
#include <mw/rules.h>
#include <stddef.h>
#include <stdint.h>

/* The daemon's local DNS forwarder (M4.1): DNS over UDP to one configured
 * upstream using plain UDP, HTTPS POST, or TLS. It is how user traffic reaches
 * a resolver when the daemon points the system at this listener (M4.2) and how
 * DNS policy is enforced (M4.3/M6.4) and site visits are remembered (M7.3).
 * Queries are forwarded byte for byte. Nothing is logged per query: browsing
 * hostnames never reach the log. */

#define MW_DNS_MSG_MAX MW_IPC_DNS_MSG_MAX
#define MW_DNS_BUF_MAX (MW_DNS_MSG_MAX + 1)
#define MW_DNS_EXEMPT_MAX MW_IPC_DNS_EXEMPT_MAX
#define MW_DNS_ALLOW_MAX MW_IPC_DNS_ALLOW_MAX
#define MW_DNS_HOST_MAX MW_IPC_DNS_HOST_MAX

typedef struct mw_dns mw_dns;

/* Both specs are "ADDR:PORT" or "[ADDR]:PORT" literals; port 0 in the listen
 * spec asks the kernel for a free port. Hostnames are rejected: a forwarder
 * must not need DNS to find its upstream, or a kill switch block could never
 * be resolved. The listener binds both UDP and TCP on the same address/port;
 * a bind conflict returns MW_ERR_INUSE (permission denied returns
 * MW_ERR_PERM), and a partial UDP/TCP bind is rolled back before returning. */
mw_err mw_dns_open(const char *listen_spec, const char *upstream_spec,
                   mw_dns **out);

/* Opens the same local UDP listener with HTTPS DNS POST (M4.5a) instead of a
 * plain UDP upstream. doh_url must be https:// and is used verbatim for POST;
 * the application/dns-message body and response must be bounded DNS wire. */
mw_err mw_dns_open_doh(const char *listen_spec, const char *doh_url,
                       mw_dns **out);

/* Opens the listener with DNS-over-TLS (M4.5b). dot_spec is HOST:PORT or
 * [IPv6]:PORT; port 0 is rejected and the TLS peer name/IP is verified. */
mw_err mw_dns_open_dot(const char *listen_spec, const char *dot_spec,
                       mw_dns **out);

#ifndef _WIN32
/* The listening sockets, for the daemon's poll loop (UDP and TCP). */
int mw_dns_fd(const mw_dns *dns);
int mw_dns_tcp_fd(const mw_dns *dns);
#endif

/* Native socket handles for event loops (SOCKET cast to uintptr_t on Windows,
 * fd cast on POSIX). MW_DNS_HANDLE_INVALID when absent. */
#define MW_DNS_HANDLE_INVALID ((uintptr_t)-1)
uintptr_t mw_dns_udp_handle(const mw_dns *dns);
uintptr_t mw_dns_tcp_handle(const mw_dns *dns);

/* The port actually bound (useful when the spec asked for 0). */
unsigned mw_dns_port(const mw_dns *dns);

/* The nameserver line resolv.conf would need to reach this listener: its bound
 * address, canonical, written to out. MW_ERR_INVALID when the listener is on a
 * wildcard address or on any port but 53, because resolv.conf carries neither
 * a port field nor a sensible meaning for "every address". */
mw_err mw_dns_nameserver(const mw_dns *dns, char *out, size_t cap);

/* Reads one pending UDP datagram, forwards it, and sends the reply back to
 * the sender. Blocks for a bounded time per query (~2s per upstream stage;
 * DoH uses the shared 2s HTTP cap and Windows bootstrap uses the system DNS
 * client), so it is safe to call from the poll loop. Invalid or oversized
 * queries are dropped and count as success; MW_ERR_TIMEOUT/IO means the
 * upstream did not answer, and malformed/short upstream replies return
 * MW_ERR_PARSE without sending anything back. A truncated plain-UDP reply
 * (TC bit) is retried over TCP to the same upstream; if that fallback fails a
 * UDP client gets the original truncated reply and a TCP client gets the
 * error. */
mw_err mw_dns_handle(mw_dns *dns);

/* Position-independent asynchronous dispatch for daemons (POSIX): enable a
 * worker thread for upstream forwarding so a slow upstream never blocks the
 * caller's event loop. mw_dns_handle()/mw_dns_handle_tcp() then only receive,
 * validate, apply policy/site checks and queue work; completions are written
 * to the wake fd and drained by mw_dns_async_poll(). Synchronous callers that
 * never call this retain the original blocking behaviour. */
mw_err mw_dns_enable_async(mw_dns *dns);
int mw_dns_event_fd(const mw_dns *dns);
mw_err mw_dns_async_poll(mw_dns *dns);

/* Accepts and serves one pending TCP connection: 2-byte length-prefixed DNS
 * query in, same framing out, one query per connection. Returns MW_OK when no
 * connection was pending or an invalid client frame was dropped, upstream
 * errors map like mw_dns_handle. */
mw_err mw_dns_handle_tcp(mw_dns *dns);

/* Installs the resolver identity used to enforce site/domain rules
 * (mw_rules_dns_decide) on every query. The set and profiles are copied, so
 * the caller keeps ownership. ip/country may be "" when unknown; a pinned
 * expectation is then refused (fail closed). Passing NULL clears policy. */
mw_err mw_dns_set_rules(mw_dns *dns, const mw_rule_set *rules,
                        const mw_profile_set *profiles, const char *ip,
                        const char *country);

/* D5e-1: independent readback/compare for the resolver policy
 * mw_dns_set_rules() installs (M6.4), mirroring the fw_truth/dns_truth/
 * tz_truth "truth" precedent (BUG-133) for this plane.
 *
 * Design decision (deliberately not NULL-if-dns-is-NULL): when
 * expected_rules carries no site/domain rule (NULL or an empty set), there
 * is nothing for a resolver to enforce either way, so a NULL dns (resolver
 * not running) is consistent and this returns "match". But when
 * expected_rules has at least one rule while dns is NULL, that is a real,
 * surfaceable gap -- site/domain rules are configured but there is no
 * resolver instance to enforce them -- so this returns "mismatch" rather
 * than NULL. NULL is reserved for "truly nothing to check" (no rules
 * expected at all), matching dns_truth/tz_truth's "only when relevant"
 * convention; unlike those, a missing dns is never treated as inapplicable
 * by itself here, because policy with no resolver behind it is exactly the
 * silent enforcement gap this check exists to catch.
 *
 * When dns is non-NULL: compares dns->rules against *expected_rules field
 * by field (mw_rule_set has no padding-safe memcmp contract), dns->profiles
 * against *expected_profiles the same way, and dns->current_ip/dns->country
 * against expected_ip/expected_country (NULL treated as ""). "match" only
 * if all agree; "mismatch" otherwise. There is no real "unknown" case here
 * -- a pure in-memory comparison cannot fail to read -- so it is never
 * returned. NULL expected_rules/expected_profiles are treated as an empty
 * set, matching mw_dns_set_rules()'s own NULL handling. */
const char *mw_dns_rules_truth(const mw_dns *dns,
                               const mw_rule_set *expected_rules,
                               const mw_profile_set *expected_profiles,
                               const char *expected_ip,
                               const char *expected_country);

/* Site memory hook (F6, M7.3). Called with the registrable domain of a query
 * once the store is unlocked and the current IP is known. seen_ip is NULL for
 * a site the store does not know yet (the daemon records now_ip); otherwise
 * the query was already refused because the site was last used with seen_ip.
 * history is read only here and must outlive dns; the callback runs on the
 * calling thread and may write to the store. Passing NULL clears the hook,
 * which is also what a locked store amounts to. */
typedef void (*mw_dns_site_cb)(void *user, const char *site,
                               const char *seen_ip, const char *now_ip);

mw_err mw_dns_set_history(mw_dns *dns, const mw_history *history,
                          mw_dns_site_cb cb, void *user);

/* Names the site check never stores nor blocks: the daemon's own endpoints
 * (IP check, geo, DoH/DoT host), whose lookups must keep working after an IP
 * change or the daemon could never notice it. Hostnames only, lower case.
 * Replaces the whole list; count 0 clears it. */
mw_err mw_dns_set_exempt(mw_dns *dns, const char *const *hosts, size_t count);

/* Names the site check lets through without touching the store: the "allow
 * once" action in the mismatch dialog (M7.4). A known site stays remembered
 * with its old IP; each entry matches its registrable site and subdomains.
 * The extension's first top-level site visit is allowed; the following visit
 * consumes the entry and is checked again, so a reload faces the check. The
 * daemon clears the list on an IP change, history lock/unlock and wipe. */
mw_err mw_dns_set_allow(mw_dns *dns, const char *const *hosts, size_t count);

void mw_dns_close(mw_dns *dns);

#endif /* MW_DNS_H */
