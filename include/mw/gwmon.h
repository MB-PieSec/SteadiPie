#ifndef MW_GWMON_H
#define MW_GWMON_H

#include <mw/err.h>
#include <mw/ipcheck.h>
#include <stddef.h>

/* Resolves the kernel's current default-route gateway (BUG-139, Fix-X
 * Option 1, AGENTS.md F18/F8 pin-matching gap). Pins are IP:PORT, but a
 * route table has no port concept, so a pin is matched against this
 * gateway on IP only; the pin's port stays a firewall-only concept used to
 * build the nft allow-exception, exactly as before this fix. Nothing in
 * mw_ip_state (ipmon.h) or mw_reconnect (reconnect.h) carries a remote or
 * gateway address, so this is a new, narrow, Linux-only lookup -- it never
 * touches the firewall itself. */

typedef struct mw_gw_state {
    int known; /* 1 only when a tunnel-interface default-route gateway was
                * resolved; 0 (never treated as a match) otherwise -- no
                * default route, a lookup error, or the owning interface is
                * not a recognized tunnel (mw_iface_classify()). When known
                * == 1, gw.address may be an empty string for a
                * gateway-less, point-to-point tunnel default route
                * (BUG-145, Fix-Y) -- see mw_gwmon_lookup() below. */
    mw_public_ip gw;
} mw_gw_state;

/* One-shot query: opens a temporary netlink socket, asks the kernel for the
 * current routes of the given family (RTM_GETROUTE + NLM_F_DUMP), and keeps
 * the default route (rtm_dst_len == 0) in the main table whose RTA_OIF names
 * a tunnel interface (mw_iface_classify() == MW_IFACE_TUNNEL). out->known is
 * left 0 (not an error) when there is no such route, or the owning interface
 * is not a tunnel; MW_OK is still returned in that case. When the matched
 * route has no RTA_GATEWAY (a gateway-less, point-to-point tunnel default
 * route, e.g. WireGuard -- BUG-145, Fix-Y), out->gw.address is set to an
 * empty string and known is still 1. Only a real I/O failure
 * (socket/bind/send/recv) returns an error, and out->known is left 0 then
 * too -- a failed lookup must never look like a stale match. Resets *out
 * fully on every call, including on error. Linux-only. */
mw_err mw_gwmon_lookup(mw_ip_family family, mw_gw_state *out);

/* Pure parser for one RTM_GETROUTE dump reply buffer (a sequence of
 * nlmsghdr), for tests: no socket, no real routes or root needed. Scans for
 * the first RTM_NEWROUTE in the main table with rtm_dst_len == 0 that
 * carries RTA_OIF, and fills *ifindex_out. When RTA_GATEWAY is also
 * present, addr receives its canonical text; when it is absent (a
 * gateway-less, point-to-point tunnel default route, e.g. WireGuard's
 * `dev wg0` -- BUG-145, Fix-Y), addr is set to an empty string instead of
 * failing the match. Returns 1 when found, 0 otherwise (including a
 * malformed buffer or short/truncated attributes). family selects whether
 * RTA_GATEWAY, when present, is read as 4 or 16 raw bytes. Never resolves
 * an interface name or classifies it -- that is mw_gwmon_lookup()'s job,
 * since it needs a live system. */
int mw_gwmon_parse(const void *buf, size_t len, mw_ip_family family,
                   unsigned *ifindex_out, char *addr, size_t addr_cap);

#endif /* MW_GWMON_H */
