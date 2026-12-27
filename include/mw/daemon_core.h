#ifndef MW_DAEMON_CORE_H
#define MW_DAEMON_CORE_H

#include <mw/err.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <stddef.h>
#include <stdint.h>

/* Platform-neutral daemon control state and IPC command dispatch. The Linux
 * adapter and the future Windows service both use this skeleton; platform
 * I/O (signals, sockets, pipes, firewall) stays in their adapters. */
typedef struct mw_daemon_core {
    int stop_requested;
    int service_stop_requested;
    int64_t service_stop_deadline;
} mw_daemon_core;

void mw_daemon_core_init(mw_daemon_core *core);
void mw_daemon_core_request_stop(mw_daemon_core *core);
int mw_daemon_core_stop_requested(const mw_daemon_core *core);
int mw_daemon_core_service_stop_requested(const mw_daemon_core *core);
void mw_daemon_core_request_service_stop(mw_daemon_core *core, int64_t now_ms);
/* True once the queued service-stop reply has flushed or the 500 ms reply
 * grace deadline passed. */
int mw_daemon_core_service_stop_due(const mw_daemon_core *core,
                                    int64_t now_ms, int reply_pending);

/* IPC command dispatch: a handler returns 1 when it handled the request.
 * mw_daemon_dispatch returns 1 when a matching command ran, 0 when unknown. */
typedef int (*mw_daemon_cmd_fn)(void *ctx, const char *cmd, mw_ipc_conn *conn,
                                const mw_json_obj *req, uint64_t id);
typedef struct mw_daemon_cmd {
    const char *name;
    mw_daemon_cmd_fn run;
} mw_daemon_cmd;

int mw_daemon_dispatch(const mw_daemon_cmd *cmds, size_t count,
                       const char *cmd, void *ctx, mw_ipc_conn *conn,
                       const mw_json_obj *req, uint64_t id);

#endif /* MW_DAEMON_CORE_H */
