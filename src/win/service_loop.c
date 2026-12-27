#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "win_service_loop.h"
#include <mw/event_loop.h>
#include <mw/mono.h>
#include <stdio.h>
#include <string.h>

#define MW_SVC_MAX_CLIENTS 32
#define MW_SVC_OUTPUT_DEADLINE_MS 3000
#define MW_SVC_CLOSE_GRACE_MS 1000

struct svc_client {
    mw_ipc_conn *conn;
    int subscribed;
    int awaiting_close;
    int stop_reply;
    int64_t deadline;
    char sid[MW_IPC_SID_MAX];
};

static void close_client(mw_win_daemon *d, struct svc_client *c)
{
    if (!c)
        return;
    if (c->subscribed && c->sid[0])
        mw_win_daemon_subscribers_release(d, c->sid);
    if (c->conn)
        mw_ipc_conn_close(c->conn);
    c->conn = NULL;
    c->subscribed = 0;
    c->awaiting_close = 0;
    c->stop_reply = 0;
    c->deadline = 0;
    c->sid[0] = '\0';
}

static void reap_clients(mw_win_daemon *d, struct svc_client *clients,
                         int64_t now_ms, unsigned *reaped)
{
    size_t i;

    for (i = 0; i < MW_SVC_MAX_CLIENTS; i++) {
        if (clients[i].conn && clients[i].deadline != 0 &&
            now_ms > clients[i].deadline) {
            close_client(d, &clients[i]);
            if (reaped)
                InterlockedIncrement((volatile LONG *)reaped);
        }
    }
}

static void broadcast_events(mw_win_daemon *d, struct svc_client *clients,
                             mw_eventlog *log)
{
    char body[MW_WIN_DAEMON_EVENT_MAX];
    size_t len = 0;
    mw_err rc;
    size_t i;

    while ((rc = mw_win_daemon_next_event(d, body, sizeof body, &len)) ==
           MW_OK) {
        for (i = 0; i < MW_SVC_MAX_CLIENTS; i++) {
            struct svc_client *c = &clients[i];

            if (!c->conn || !c->subscribed)
                continue;
            rc = mw_ipc_conn_send(c->conn, body, len);
            if (rc == MW_ERR_BUSY || rc == MW_ERR_NOMEM) {
                if (log)
                    (void)mw_eventlog_write(
                        log, MW_LOG_WARN,
                        "ipc: subscriber event dropped: %s", mw_strerror(rc));
                continue;
            }
            if (rc != MW_OK && rc != MW_ERR_TIMEOUT) {
                close_client(d, c);
                continue;
            }
            if (mw_ipc_conn_has_pending_output(c->conn) && c->deadline == 0)
                c->deadline = (int64_t)mw_mono_ms() +
                              MW_SVC_OUTPUT_DEADLINE_MS;
        }
    }
}

static void tick_and_stop(mw_win_daemon *d, struct svc_client *clients,
                          mw_eventlog *log, int *clean_stop, int *running)
{
    int64_t now_ms = (int64_t)mw_mono_ms();
    int reply_pending = 0;
    size_t i;

    mw_win_daemon_tick(d, now_ms);
    broadcast_events(d, clients, log);
    for (i = 0; i < MW_SVC_MAX_CLIENTS; i++) {
        if (clients[i].conn &&
            (mw_ipc_conn_has_pending_output(clients[i].conn) ||
             (clients[i].stop_reply && clients[i].awaiting_close)))
            reply_pending = 1;
    }
    if (mw_win_daemon_service_stop_due(d, now_ms, reply_pending)) {
        mw_win_daemon_request_stop(d);
        *clean_stop = 1;
        *running = 0;
    }
}

mw_err mw_win_service_loop_run(mw_win_daemon *daemon, mw_ipc_server *ipc,
                               mw_netmon *mon, mw_eventlog *log,
                               HANDLE stop_event, int client_deadline_ms,
                               unsigned *clients_reaped, int *clean_stop)
{
    struct svc_client clients[MW_SVC_MAX_CLIENTS];
    mw_err result = MW_OK;
    int running = 1;
    int clean = 0;
    size_t i;

    if (!daemon || !ipc || !stop_event || !clean_stop || client_deadline_ms <= 0)
        return MW_ERR_INVALID;
    memset(clients, 0, sizeof clients);
    *clean_stop = 0;

    while (running) {
        mw_event_loop loop;
        int stop_idx = -1, srv_idx = -1, mon_idx = -1;
        int client_idx[MW_SVC_MAX_CLIENTS];
        size_t client_slot[MW_SVC_MAX_CLIENTS];
        size_t nclients = 0;
        unsigned ready = 0;
        mw_err wrc;
        int64_t now_ms;

        if (WaitForSingleObject(stop_event, 0) == WAIT_OBJECT_0) {
            clean = 1;
            break;
        }
        mw_event_loop_init(&loop);
        if (mw_event_loop_add_handle(&loop, stop_event, MW_LOOP_READ,
                                     &stop_idx) != MW_OK ||
            mw_event_loop_add_handle(&loop, mw_ipc_server_event(ipc),
                                     MW_LOOP_READ, &srv_idx) != MW_OK) {
            result = MW_ERR_IO;
            break;
        }
        if (mon &&
            mw_event_loop_add_handle(&loop, mw_netmon_event(mon),
                                     MW_LOOP_READ, &mon_idx) != MW_OK) {
            result = MW_ERR_IO;
            break;
        }
        for (i = 0; i < MW_SVC_MAX_CLIENTS; i++) {
            int ev;
            int idx = -1;

            if (!clients[i].conn)
                continue;
            ev = mw_ipc_conn_has_pending_output(clients[i].conn)
                     ? MW_LOOP_WRITE
                     : MW_LOOP_READ;
            if (mw_event_loop_add_handle(
                    &loop,
                    mw_ipc_conn_has_pending_output(clients[i].conn)
                        ? mw_ipc_conn_write_event(clients[i].conn)
                        : mw_ipc_conn_read_event(clients[i].conn),
                    (unsigned)ev, &idx) != MW_OK) {
                result = MW_ERR_IO;
                running = 0;
                break;
            }
            client_idx[nclients] = idx;
            client_slot[nclients] = i;
            nclients++;
        }
        if (!running)
            break;
        wrc = mw_event_loop_wait(&loop, 100, &ready);
        if (wrc != MW_OK) {
            result = MW_ERR_IO;
            break;
        }
        now_ms = (int64_t)mw_mono_ms();
        if (ready == 0) {
            reap_clients(daemon, clients, now_ms, clients_reaped);
            tick_and_stop(daemon, clients, log, &clean, &running);
            continue;
        }
        if (stop_idx >= 0 &&
            (mw_event_loop_revents(&loop, stop_idx) & MW_LOOP_READ)) {
            clean = 1;
            break;
        }
        if (srv_idx >= 0 &&
            (mw_event_loop_revents(&loop, srv_idx) & MW_LOOP_READ)) {
            for (;;) {
                mw_ipc_conn *conn = NULL;
                mw_err arc = mw_ipc_server_accept_timeout(ipc, 0, &conn);
                int slot = -1;

                if (arc == MW_ERR_TIMEOUT)
                    break;
                if (arc != MW_OK) {
                    if (log)
                        (void)mw_eventlog_write(
                            log, MW_LOG_ERROR,
                            "service IPC accept failed: %s",
                            mw_strerror(arc));
                    result = MW_ERR_IO;
                    running = 0;
                    break;
                }
                if (!mw_ipc_conn_peer_trusted(conn) ||
                    mw_ipc_conn_peer(conn)->sid[0] == '\0' ||
                    !mw_win_daemon_rate_allow(
                        daemon, mw_ipc_conn_peer(conn)->sid, now_ms) ||
                    mw_ipc_conn_set_nonblocking(conn) != MW_OK) {
                    mw_ipc_conn_close(conn);
                    continue;
                }
                for (i = 0; i < MW_SVC_MAX_CLIENTS; i++) {
                    if (!clients[i].conn) {
                        slot = (int)i;
                        break;
                    }
                }
                if (slot < 0) {
                    mw_ipc_conn_close(conn);
                    continue;
                }
                clients[slot].conn = conn;
                clients[slot].subscribed = 0;
                clients[slot].awaiting_close = 0;
                clients[slot].stop_reply = 0;
                clients[slot].deadline =
                    (int64_t)mw_mono_ms() + client_deadline_ms;
                (void)snprintf(clients[slot].sid,
                               sizeof clients[slot].sid, "%s",
                               mw_ipc_conn_peer(conn)->sid);
            }
            if (!running)
                break;
        }
        if (mon_idx >= 0 &&
            (mw_event_loop_revents(&loop, mon_idx) & MW_LOOP_READ)) {
            unsigned events = 0;

            if (mw_netmon_poll(mon, &events) != MW_OK) {
                if (log)
                    (void)mw_eventlog_write(log, MW_LOG_WARN,
                                            "network monitor poll failed");
            } else if (events != 0) {
                mw_win_daemon_network_event(daemon, events);
            }
        }
        for (i = 0; i < nclients && running; i++) {
            int idx = client_idx[i];
            unsigned rev = mw_event_loop_revents(&loop, idx);
            struct svc_client *c = &clients[client_slot[i]];

            if (!c->conn || rev == 0)
                continue;
            if (mw_ipc_conn_has_pending_output(c->conn)) {
                if (rev & MW_LOOP_WRITE) {
                    mw_err frc = mw_ipc_conn_flush(c->conn);

                    if (frc != MW_OK && frc != MW_ERR_TIMEOUT) {
                        close_client(daemon, c);
                    } else if (!mw_ipc_conn_has_pending_output(c->conn)) {
                        if (c->subscribed) {
                            c->deadline = 0;
                        } else {
                            c->awaiting_close = 1;
                            c->deadline = now_ms + MW_SVC_CLOSE_GRACE_MS;
                        }
                    }
                }
                continue;
            }
            if (c->awaiting_close) {
                if (rev & (MW_LOOP_READ | MW_LOOP_ERROR))
                    close_client(daemon, c);
                continue;
            }
            if (c->subscribed) {
                if (rev & (MW_LOOP_READ | MW_LOOP_ERROR))
                    close_client(daemon, c);
                continue;
            }
            if (rev & (MW_LOOP_READ | MW_LOOP_ERROR)) {
                const void *body = NULL;
                size_t len = 0;
                mw_err er = mw_ipc_conn_recv_nonblocking(c->conn, &body,
                                                         &len);

                if (er == MW_ERR_TIMEOUT) {
                    if (now_ms > c->deadline)
                        close_client(daemon, c);
                } else if (er != MW_OK) {
                    close_client(daemon, c);
                } else if (!mw_ipc_conn_peer_trusted(c->conn) ||
                           mw_ipc_conn_peer(c->conn)->sid[0] == '\0') {
                    close_client(daemon, c);
                } else {
                    char reply[MW_IPC_MAX_BODY];
                    size_t reply_len = 0;
                    unsigned flags = 0;
                    mw_err rrc = mw_win_daemon_request(
                        daemon, mw_ipc_conn_peer(c->conn)->sid,
                        mw_ipc_conn_peer_trusted(c->conn),
                        mw_ipc_conn_peer_admin(c->conn), body, len, reply,
                        sizeof reply, &reply_len, &flags);

                    if (rrc != MW_OK || reply_len == 0) {
                        close_client(daemon, c);
                    } else {
                        mw_err src;

                        if (flags & MW_WIN_DAEMON_FLAG_SUBSCRIBED) {
                            c->subscribed = 1;
                            (void)snprintf(c->sid, sizeof c->sid, "%s",
                                           mw_ipc_conn_peer(c->conn)->sid);
                        }
                        if (flags & MW_WIN_DAEMON_FLAG_SERVICE_STOP)
                            c->stop_reply = 1;
                        src = mw_ipc_conn_send(c->conn, reply, reply_len);
                        if (src == MW_ERR_TIMEOUT) {
                            c->deadline =
                                now_ms + MW_SVC_OUTPUT_DEADLINE_MS;
                        } else if (src == MW_OK) {
                            if (c->subscribed) {
                                c->deadline = 0;
                            } else {
                                c->awaiting_close = 1;
                                c->deadline =
                                    now_ms + MW_SVC_CLOSE_GRACE_MS;
                            }
                        } else {
                            close_client(daemon, c);
                        }
                    }
                }
            }
        }
        reap_clients(daemon, clients, now_ms, clients_reaped);
        tick_and_stop(daemon, clients, log, &clean, &running);
    }
    for (i = 0; i < MW_SVC_MAX_CLIENTS; i++)
        close_client(daemon, &clients[i]);
    *clean_stop = clean;
    return result;
}
