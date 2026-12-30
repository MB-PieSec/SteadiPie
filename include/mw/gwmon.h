#ifndef MW_GWMON_H
#define MW_GWMON_H

#include <mw/err.h>
#include <mw/ipcheck.h>
#include <stddef.h>

/* Resolves the kernel's current default-route gateway (BUG-139, Fix-X
 * Option 1, AGENTS.md F18/F8 pin-matching gap). Pins are IP:PORT, but a
 * route table has no port concept, so a gateway pin is matched on IP only;
 * a gateway-less tunnel route has no gateway, so its WireGuard peer
 * endpoint(s) are read from the kernel and matched on IP and port (BUG-147).
 * Nothing in mw_ip_state (ipmon.h) or mw_reconnect (reconnect.h) carries a
 * remote or gateway address, so this is a new, narrow platform lookup -- it
 * never touches the firewall itself. Linux uses rtnetlink generic netlink for
 * WireGuard peers; Windows uses GetBestRoute2/GetIpForwardTable2 and leaves
 * peers empty (gateway-less tunnel pins fail closed there). */

#define MW_GW_MAX_PEERS 4
#define MW_GW_MAX_POLICY_OIFS 16

typedef struct mw_gw_endpoint {
    mw_public_ip ip;
    unsigned port; /* 1..65535 as reported by the kernel */
} mw_gw_endpoint;

typedef struct mw_gw_peer_list {
    size_t count;
    mw_gw_endpoint peers[MW_GW_MAX_PEERS];
} mw_gw_peer_list;

typedef struct mw_gw_state {
    int known; /* 1 only when a tunnel-interface default-route gateway was
                * resolved; 0 (never treated as a match) otherwise -- no
                * default route, a lookup error, or the owning interface is
                * not a recognized tunnel (mw_iface_classify()). When known
                * == 1, gw.address may be an empty string for a
                * gateway-less, point-to-point tunnel default route
                * (BUG-145, Fix-Y) -- see mw_gwmon_lookup() below. */
    mw_public_ip gw;
    /* BUG-158: a policy-routed VPN can keep the main default route on a
     * physical interface while routing selected prefixes (often /2 splits)
     * through a tunnel in a non-main table. gwmon reports that a recognized
     * tunnel interface owns at least one non-main route. No main-table
     * gateway or WireGuard peer list exists for those pins, so ksctl accepts
     * the user-configured pins as the explicit endpoint allowlist; expected
     * IP observation still gates ARMED_OK, and a wrong pin cuts the VPN's
     * transport so fail-closed blocking still follows. */
    int policy_routed;
    /* BUG-147: for a gateway-less tunnel default route, the owning
     * interface's WireGuard peer endpoint(s) queried directly from the
     * kernel via generic netlink (WG_CMD_GET_DEVICE). count == 0 means the
     * tunnel is not WireGuard or its peer endpoints could not be read; ksctl
     * then fails closed rather than trusting any configured pin. Unused for
     * gateway-based routes. */
    mw_gw_peer_list peers;
} mw_gw_state;

/* One-shot query: opens a temporary netlink socket, asks the kernel for the
 * current routes of the given family (RTM_GETROUTE + NLM_F_DUMP), and keeps
 * the default route (rtm_dst_len == 0) in the main table whose RTA_OIF names
 * a tunnel interface (mw_iface_classify() == MW_IFACE_TUNNEL). out->known is
 * left 0 (not an error) when there is no such route, or the owning interface
 * is not a tunnel; MW_OK is still returned in that case. When the matched
 * route has no RTA_GATEWAY (a gateway-less, point-to-point tunnel default
 * route, e.g. WireGuard -- BUG-145, Fix-Y), out->gw.address is set to an
 * empty string and known is still 1; the lookup then reads that interface's
 * WireGuard peer endpoints from the kernel into out->peers (BUG-147). If the
 * interface is not WireGuard or the query fails, out->peers.count stays 0
 * (ksctl fails closed). Only a real I/O failure (socket/bind/send/recv)
 * returns an error, and out->known is left 0 then too -- a failed lookup must
 * never look like a stale match. Resets *out fully on every call, including
 * on error. For BUG-158, if no main-table tunnel default route exists, the
 * lookup also scans non-main, non-local tables for a route through a
 * recognized tunnel interface and sets out->policy_routed=1; otherwise it
 * stays 0. On Windows the equivalent route scan uses GetBestRoute2 and
 * GetIpForwardTable2; WireGuard peer endpoints are not available there, so a
 * gateway-less tunnel reports peers.count==0 and ksctl fails closed. */
mw_err mw_gwmon_lookup(mw_ip_family family, mw_gw_state *out);
/* Returns the current IPv4 default-route gateway on any interface (the
 * local/LAN resolver VPN clients can use for bootstrap DNS while blocked).
 * MW_ERR_NOTFOUND when there is no default route or no gateway; the output
 * string is empty on error. */
mw_err mw_gwmon_default_gateway_v4(char *out, size_t cap);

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

/* Pure parser for policy-routed tunnel routes (BUG-158): scans RTM_NEWROUTE
 * messages for this family in tables other than main/local (including
 * 32-bit RTA_TABLE table ids), collects unique RTA_OIF ifindices into out
 * up to cap, and returns the number of newly appended ifindices (0 for
 * malformed/empty or no candidate). Callers classify each ifindex as a
 * tunnel before trusting pins. */
int mw_gwmon_parse_policy(const void *buf, size_t len, mw_ip_family family,
                          unsigned *out, size_t cap, size_t *count);

/* Pure parser for WireGuard generic-netlink WG_CMD_GET_DEVICE dump reply
 * messages, for tests: no socket, no root, no real interface needed.
 * Validates every nlmsghdr/nlattr length before reading and appends each
 * valid WGPEER_A_ENDPOINT found (IPv4 or IPv6 sockaddr) to out, skipping
 * duplicates and stopping at MW_GW_MAX_PEERS. Returns 1 when at least one
 * endpoint was appended during this call, 0 otherwise (malformed/truncated
 * input is ignored, never read past). out->count must be initialized by the
 * caller and may span multiple calls (a dump can split peers across
 * messages). */
int mw_gwmon_parse_wg_peers(const void *buf, size_t len,
                            mw_gw_peer_list *out);

/* Pure parser for one generic-netlink CTRL_CMD_GETFAMILY reply buffer, for
 * tests: no socket or root needed. Returns 1 and sets *family_id when the
 * kernel's CTRL_ATTR_FAMILY_ID is found, -1 when the kernel reports a
 * nonzero NLMSG_ERROR/NLMSG_DONE error (or a truncated error message), and 0
 * when the buffer contains no usable reply. Never blocks. */
int mw_gwmon_parse_genl_family(const void *buf, size_t len,
                               unsigned *family_id);

#endif /* MW_GWMON_H */
