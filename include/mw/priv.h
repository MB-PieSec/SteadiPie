#ifndef MW_PRIV_H
#define MW_PRIV_H

#include <mw/err.h>

/* Linux capability reduction for the privileged daemon (E4).
 *
 * The daemon keeps UID 0 for root-owned state/config files, /etc resolv.conf
 * and NetworkManager drop-in writes, and root/polkit system helpers
 * (timedatectl/resolvectl/nmcli). Capabilities are reduced to:
 *   - CAP_NET_ADMIN always (nft children, SO_MARK sockets, WireGuard peer query)
 *   - CAP_NET_BIND_SERVICE permitted, effective only while binding a low port
 *     (enabled by mw_priv_set_bind_service around the DNS listener bind)
 *   - CAP_CHOWN for resolv.conf restore when the original file owner/group
 *     differs from root, and to reclaim legacy caller-owned profile cgroup
 *     leaves to root:root 0755 before opening them
 * All other capabilities are removed from permitted/effective/inheritable and
 * (when possible) the bounding set; PR_SET_NO_NEW_PRIVS is set. The daemon's
 * NET_ADMIN is also added to the ambient set so non-root/test exec children
 * (for example nft) keep it; UID 0 children inherit at most the reduced
 * bounding set. */

#define MW_PRIV_KEEP_NET_ADMIN       (1u << 0)
#define MW_PRIV_KEEP_NET_BIND_SERVICE (1u << 1)
#define MW_PRIV_KEEP_CHOWN           (1u << 2)

/* Applies the reduction. keep_mask must be a subset of the three KEEP bits.
 * Under systemd, the unit's CapabilityBoundingSet should already match; a
 * manual root launch drops the remaining bounding capabilities here. A
 * non-root process (tests in a user namespace) only intersects its existing
 * permitted/inheritable/ambient sets and skips bounding drop when it lacks
 * CAP_SETPCAP. Idempotent after a successful call. */
mw_err mw_priv_drop(unsigned keep_mask);

/* Temporarily enable/disable CAP_NET_BIND_SERVICE in the effective set from
 * the permitted set (the bind syscall only checks effective capabilities).
 * Returns MW_ERR_PERM if asked to enable a capability that was not kept. */
mw_err mw_priv_set_bind_service(int enable);

/* Drops the short-lived network worker to an unprivileged UID/GID (nobody
 * when running as root) with no capabilities. A tiny privileged helper child
 * (nobody + CAP_NET_ADMIN only, fixed SO_MARK operation) marks the worker's
 * sockets on request so the parser never holds privileged capabilities.
 * Non-root test workers simply drop any remaining capabilities. */
mw_err mw_priv_net_worker(void);

/* Marks fd with SO_MARK, delegating to the network-worker marker helper when
 * one is active; otherwise performs the raw setsockopt (daemon process). */
int mw_priv_net_mark_socket(int fd, int mark);

#endif /* MW_PRIV_H */
