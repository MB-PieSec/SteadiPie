#ifndef MW_IPC_H
#define MW_IPC_H

#include <mw/err.h>
#include <mw/ipc_proto.h>
#include <stddef.h>
#include <sys/types.h>

/* Wire format per frame: version (2 bytes, big-endian) +
 * body length (4 bytes, big-endian) + body bytes. The body is opaque at this
 * layer; JSON parsing and validation live above it. The version, body limit,
 * command/field names and error codes live in mw/ipc_proto.h. */

typedef struct mw_ipc_server mw_ipc_server;
typedef struct mw_ipc_conn mw_ipc_conn;

#define MW_IPC_SID_MAX 256

/* Credentials of the process at the other end: SO_PEERCRED on Linux, the
 * client process id and token SID on Windows (uid/gid -1 there). Before the
 * first completed recv on a server connection, sid/pid come from the client
 * PID's process token for the reject-before-read gate; after that first
 * recv/recv_nonblocking the server impersonates the pipe client and refreshes
 * the authoritative SID/trust verdict (empty/false on failure). Authorize
 * commands with the post-read SID. */
typedef struct mw_ipc_peer {
    pid_t pid;
#ifdef _WIN32
    long uid;
    long gid;
    char sid[MW_IPC_SID_MAX];
#else
    uid_t uid;
    gid_t gid;
#endif
} mw_ipc_peer;

/* Writes the default endpoint into buf: /run/<product>/daemon.sock on Linux,
 * or the active per-run Windows named-pipe path. On Windows the server
 * generates an unguessable suffix (published after the first instance exists)
 * and removes the squattable fixed-name race; see mw_ipc_server_open_default. */
mw_err mw_ipc_default_path(char *buf, size_t len);
#ifdef _WIN32
/* Server-side Windows default endpoint: creates a fresh random-suffix pipe
 * with a restricted DACL first, then publishes its path to clients. */
mw_err mw_ipc_server_open_default(mw_ipc_server **out);
#endif

/* Server: binds a Unix stream socket at path (removing a stale one first),
 * mode 0666 (runtime dir 0755; the daemon's SO_PEERCRED uid allow-list is the
 * authorization gate), and listens, or creates a named pipe with an explicit
 * ACL on Windows. The caller owns the containing directory. */
mw_err mw_ipc_server_open(const char *path, mw_ipc_server **out);
#ifndef _WIN32
/* Linux descriptor-relative variant for the default runtime-directory
 * socket: lstat/unlink/bind and close cleanup are anchored to dir_fd (bind
 * uses /proc/self/fd/N/name), so a path swap cannot redirect them. name must
 * be a single component; display_path is used only in diagnostics. */
mw_err mw_ipc_server_open_at(int dir_fd, const char *name,
                             const char *display_path, mw_ipc_server **out);
#endif
/* Pollable descriptor on Linux; -1 on Windows (use event handle there). */
int mw_ipc_server_fd(const mw_ipc_server *server);
#ifdef _WIN32
/* Manual-reset event set when a pending connection arrives (or immediately
 * when the listening instance already has one). Call accept_timeout(0) or
 * accept_timeout(remaining) after it is signaled. */
void *mw_ipc_server_event(const mw_ipc_server *server);
/* 1 when the server-side peer token is LocalSystem or carries an enabled
 * Administrators group. Like peer_trusted, pre-read is preliminary and the
 * post-read impersonation refresh is authoritative. */
int mw_ipc_conn_peer_admin(const mw_ipc_conn *conn);
#endif
mw_err mw_ipc_server_accept(mw_ipc_server *server, mw_ipc_conn **out);
/* Waits at most timeout_ms (negative = forever) for a connection. Returns
 * MW_ERR_TIMEOUT when none arrived in time. */
mw_err mw_ipc_server_accept_timeout(mw_ipc_server *server, int timeout_ms,
                                    mw_ipc_conn **out);
void mw_ipc_server_close(mw_ipc_server *server);

/* Client: connects to an existing server. The timeout variant bounds the
 * connect and arms every send/recv on the connection with the same timeout
 * (milliseconds), so the UI can keep its frame loop responsive (D2). */
mw_err mw_ipc_client_connect(const char *path, mw_ipc_conn **out);
mw_err mw_ipc_client_connect_timeout(const char *path, int timeout_ms,
                                     mw_ipc_conn **out);

/* Changes the per-direction timeout for this connection (milliseconds).
 * Existing connections default to 2000 ms. */
mw_err mw_ipc_conn_set_timeout_ms(mw_ipc_conn *conn, int timeout_ms);

/* Connections (either side). recv returns a pointer into the connection that
 * stays valid until the next recv or close on that connection. Both directions
 * time out (MW_ERR_TIMEOUT), so a silent peer cannot stall the daemon. fd is
 * -1 on Windows. */
int mw_ipc_conn_fd(const mw_ipc_conn *conn);
const mw_ipc_peer *mw_ipc_conn_peer(const mw_ipc_conn *conn);
/* Platform peer-identity check. Windows: 1 when the server-side client
 * process token is SYSTEM, in Administrators, or carries the INTERACTIVE
 * group SID (S-1-5-4), 0 otherwise or when the token could not be queried.
 * Before the first recv this is a preliminary process-token check; after the
 * first completed recv the server refreshes it from the impersonated pipe
 * token and callers must recheck/authorize with the post-read value. Linux:
 * always 1, because authorization is the daemon's SO_PEERCRED uid allow-list. */
int mw_ipc_conn_peer_trusted(const mw_ipc_conn *conn);
/* On a nonblocking connection: MW_OK = the whole frame was written;
 * MW_ERR_TIMEOUT = the frame was queued but the flush is still pending (call
 * mw_ipc_conn_flush when the fd is writable); MW_ERR_BUSY = a frame was
 * already queued, so this one was NOT queued and the caller must drop or log
 * it. Blocking connections only return MW_OK or a real error. */
mw_err mw_ipc_conn_send(mw_ipc_conn *conn, const void *body, size_t len);
mw_err mw_ipc_conn_recv(mw_ipc_conn *conn, const void **body, size_t *len);
/* Incrementally receive one frame from a nonblocking connection. Returns
 * MW_ERR_TIMEOUT while more bytes are needed. After MW_OK the frame state is
 * reset so the next call reads the next frame; the returned body pointer is
 * valid until the next receive call or close. */
mw_err mw_ipc_conn_recv_nonblocking(mw_ipc_conn *conn, const void **body,
                                    size_t *len);
mw_err mw_ipc_conn_set_nonblocking(mw_ipc_conn *conn);
int mw_ipc_conn_has_pending_output(const mw_ipc_conn *conn);
mw_err mw_ipc_conn_flush(mw_ipc_conn *conn);
#ifdef _WIN32
/* Manual-reset events for event-loop integration. The read event signals when
 * recv_nonblocking can make progress (or hit an error); the write event
 * signals when flush can make progress. Call the matching function after a
 * wakeup; it re-arms/resets the event for the next operation. */
void *mw_ipc_conn_read_event(const mw_ipc_conn *conn);
void *mw_ipc_conn_write_event(const mw_ipc_conn *conn);
#endif
void mw_ipc_conn_close(mw_ipc_conn *conn);

#endif /* MW_IPC_H */
