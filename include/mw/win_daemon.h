#ifndef MW_WIN_DAEMON_H
#define MW_WIN_DAEMON_H

#include <mw/err.h>
#include <mw/eventlog.h>
#include <stddef.h>
#include <stdint.h>

/* Protection/state daemon for the Windows service (WP11a): IP monitoring,
 * kill-switch state machine through the backend-neutral policy layer, DNS
 * forwarder/takeover control, timezone state with IANA mapping, reconnect,
 * pause/resume/panic, clean-stop hooks and the matching IPC handlers. */

typedef struct mw_win_daemon mw_win_daemon;

/* Request flags returned by mw_win_daemon_request. */
#define MW_WIN_DAEMON_FLAG_SUBSCRIBED  1u
#define MW_WIN_DAEMON_FLAG_SERVICE_STOP 2u
#define MW_WIN_DAEMON_EVENT_MAX 512

/* Bounded subscriber pool: long-lived subscribe connections cannot exhaust
 * normal IPC slots or one user's share. */
#define MW_WIN_DAEMON_MAX_SUBSCRIBERS 8
#define MW_WIN_DAEMON_MAX_SUBSCRIBERS_PER_SID 4

/* Opens the daemon state for data_dir (the private product ProgramData
 * directory) and log (not owned, may be NULL for tests). Initializes the
 * firewall backend, restores any crash-left DNS journal, opens the configured
 * DNS forwarder, captures/recovers timezone state, loads settings.conf and
 * users.conf, and applies startup takeover/arming policy. Fatal setup errors
 * return an error so the service does not run partially configured. */
mw_err mw_win_daemon_open(const char *data_dir, mw_eventlog *log,
                          mw_win_daemon **out);
void mw_win_daemon_close(mw_win_daemon *d);

/* Handles one framed IPC JSON body from an authenticated peer (post-read
 * trusted/SID values from mw_ipc_conn; peer_admin is the Administrator-group
 * verdict used only as the no-users.conf compatibility fallback). On success
 * writes a complete JSON reply into reply/reply_len and ORs request flags.
 * Malformed JSON, unknown commands and authorization denials still get a
 * JSON error reply. MW_ERR_PERM means the peer must be disconnected without a
 * reply. Returns MW_ERR_RANGE if the reply buffer is too small. */
mw_err mw_win_daemon_request(mw_win_daemon *d, const char *peer_sid,
                             int peer_trusted, int peer_admin,
                             const void *body, size_t len, char *reply,
                             size_t cap, size_t *reply_len, unsigned *flags);

/* Per-SID connection rate limit (WP7 token bucket) for accept handling. */
int mw_win_daemon_rate_allow(mw_win_daemon *d, const char *sid, int64_t now_ms);

/* Drives periodic work: IP-check worker completion/start, pause expiry, DNS
 * query pumping and residual firewall resync retries. Call often (<=100 ms). */
void mw_win_daemon_tick(mw_win_daemon *d, int64_t now_ms);
/* Called by the service loop on network monitor events: schedules a fresh IP
 * check and reapplies the active DNS takeover. */
void mw_win_daemon_network_event(mw_win_daemon *d, unsigned events);

/* Pops the oldest queued unsolicited event body (for subscribers). Returns
 * MW_ERR_NOTFOUND when the queue is empty. */
mw_err mw_win_daemon_next_event(mw_win_daemon *d, char *buf, size_t cap,
                                size_t *len);

/* Subscriber slot accounting for the IPC layer. reserve() returns 1 and
 * records a slot for sid; release() releases one; closing a subscriber must
 * call release once. */
int mw_win_daemon_subscribers_reserve(mw_win_daemon *d, const char *sid);
void mw_win_daemon_subscribers_release(mw_win_daemon *d, const char *sid);

/* Service-stop lifecycle. service-stop queues a requested stop; the service
 * loop flushes the reply (or waits through the 500 ms grace period), then
 * asks the daemon to stop and exits cleanly. */
int mw_win_daemon_stop_requested(const mw_win_daemon *d);
void mw_win_daemon_request_stop(mw_win_daemon *d);
int mw_win_daemon_service_stop_due(const mw_win_daemon *d, int64_t now_ms,
                                   int reply_pending);

/* Clean-stop hooks used by mw_win_service_clean_stop (DNS restore, timezone
 * restore, firewall disarm unless block_on_stop is enabled). */
mw_err mw_win_daemon_stop_restore_dns(mw_win_daemon *d);
mw_err mw_win_daemon_stop_restore_tz(mw_win_daemon *d);
mw_err mw_win_daemon_stop_disarm_fw(mw_win_daemon *d);
int mw_win_daemon_block_on_stop(const mw_win_daemon *d);

#endif /* MW_WIN_DAEMON_H */
