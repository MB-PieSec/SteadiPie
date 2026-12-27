#ifndef MW_WIN_SERVICE_LOOP_H
#define MW_WIN_SERVICE_LOOP_H

#include <mw/err.h>
#include <mw/eventlog.h>
#include <mw/ipc.h>
#include <mw/netmon.h>
#include <mw/win_daemon.h>
#include <stddef.h>
#include <windows.h>

/* Runs the multiplexed Windows IPC/protection loop until stop_event is
 * signaled, a service-stop request is flushed/past its 500 ms grace period,
 * or a fatal loop/IPC error occurs. Closes all accepted connections before
 * returning; the caller still owns ipc, mon, daemon and log. client_deadline_ms
 * bounds a silent or unread pending request; clients_reaped (optional) counts
 * expired connections closed for tests. */
mw_err mw_win_service_loop_run(mw_win_daemon *daemon, mw_ipc_server *ipc,
                               mw_netmon *mon, mw_eventlog *log,
                               HANDLE stop_event, int client_deadline_ms,
                               unsigned *clients_reaped, int *clean_stop);

#endif /* MW_WIN_SERVICE_LOOP_H */
