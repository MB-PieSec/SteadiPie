#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mw_test.h"
#include <mw/event_loop.h>
#include <mw/ipc.h>
#include <mw/ipc_auth.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#define TEST_PIPE_PREFIX "\\\\.\\pipe\\steadipie-test-ipc-"
#define TEST_CLIENT_ACCESS \
    (FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | \
     FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE)

static void put_u16(unsigned char *p, unsigned int v)
{
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)v;
}

static void put_u32(unsigned char *p, unsigned long v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

static int raw_write(HANDLE h, const void *buf, size_t len)
{
    const unsigned char *p = buf;
    size_t off = 0;

    while (off < len) {
        DWORD wrote = 0;

        if (!WriteFile(h, p + off, (DWORD)(len - off), &wrote, NULL) ||
            wrote == 0)
            return 0;
        off += wrote;
    }
    return 1;
}

static int raw_read(HANDLE h, void *buf, size_t len)
{
    unsigned char *p = buf;
    size_t off = 0;

    while (off < len) {
        DWORD got = 0;

        if (!ReadFile(h, p + off, (DWORD)(len - off), &got, NULL) ||
            got == 0)
            return 0;
        off += got;
    }
    return 1;
}

static HANDLE raw_connect(const char *path)
{
    return CreateFileA(path, (DWORD)TEST_CLIENT_ACCESS, 0, NULL,
                       OPEN_EXISTING, 0, NULL);
}

static int raw_read_frame(HANDLE h, unsigned char *body, size_t cap,
                          size_t *len)
{
    unsigned char hdr[6];
    unsigned long n;

    if (!raw_read(h, hdr, sizeof hdr))
        return 0;
    if (hdr[0] != 0 || hdr[1] != MW_IPC_FRAME_VERSION)
        return 0;
    n = ((unsigned long)hdr[2] << 24) | ((unsigned long)hdr[3] << 16) |
        ((unsigned long)hdr[4] << 8) | hdr[5];
    if (n > cap)
        return 0;
    if (n > 0 && !raw_read(h, body, n))
        return 0;
    *len = n;
    return 1;
}

static void test_auth(void)
{
    mw_ipc_auth auth;
    const char *sid1 = "S-1-5-21-1-2-3-1000";
    const char *sid2 = "S-1-5-21-1-2-3-1001";
    int i;

    mw_ipc_auth_init(&auth);
    MW_CHECK(mw_ipc_auth_add_sid(&auth, NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_ipc_auth_add_sid(&auth, "") == MW_ERR_INVALID);
    MW_CHECK(mw_ipc_auth_add_sid(&auth, "S-") == MW_ERR_INVALID);
    MW_CHECK(mw_ipc_auth_add_sid(&auth, "S-1") == MW_ERR_INVALID);
    MW_CHECK(mw_ipc_auth_add_sid(&auth, "S-1-") == MW_ERR_INVALID);
    MW_CHECK(mw_ipc_auth_add_sid(&auth, "S-1--5") == MW_ERR_INVALID);
    MW_CHECK(mw_ipc_auth_add_sid(&auth, "S-1-5-") == MW_ERR_INVALID);
    MW_CHECK(mw_ipc_auth_add_sid(&auth, "S-1-5-x") == MW_ERR_INVALID);
    MW_CHECK(mw_ipc_auth_add_sid(&auth, "X-1-5-18") == MW_ERR_INVALID);
    MW_CHECK(mw_ipc_auth_add_sid(&auth, sid1) == MW_OK);
    MW_CHECK(mw_ipc_auth_add_sid(&auth, sid1) == MW_OK);
    MW_CHECK(mw_ipc_auth_sid_allowed(&auth, sid1) == 1);
    MW_CHECK(mw_ipc_auth_sid_allowed(&auth, sid2) == 0);
    MW_CHECK(mw_ipc_auth_sid_allowed(&auth, NULL) == 0);
    MW_CHECK(mw_ipc_auth_command_allowed(&auth, sid2,
                                         MW_IPC_CMD_STATUS) == 1);
    MW_CHECK(mw_ipc_auth_command_allowed(&auth, sid2,
                                         MW_IPC_CMD_PANIC) == 1);
    MW_CHECK(mw_ipc_auth_command_allowed(&auth, sid2,
                                         MW_IPC_CMD_SET_SETTINGS) == 0);
    MW_CHECK(mw_ipc_auth_command_allowed(&auth, sid1,
                                         MW_IPC_CMD_SET_SETTINGS) == 1);
    MW_CHECK(mw_ipc_auth_command_allowed(&auth, sid1,
                                         MW_IPC_CMD_WIPE_HISTORY) == 1);
    MW_CHECK(mw_ipc_auth_command_allowed(&auth, "",
                                         MW_IPC_CMD_STATUS) == 0);
    MW_CHECK(mw_ipc_auth_command_allowed(&auth, sid1, "unknown") == 0);
    MW_CHECK(mw_ipc_auth_rate_allow(&auth, "", 0) == 0);
    for (i = 0; i < MW_IPC_AUTH_RATE_BURST; i++)
        MW_CHECK(mw_ipc_auth_rate_allow(&auth, sid1, 0) == 1);
    MW_CHECK(mw_ipc_auth_rate_allow(&auth, sid1, 0) == 0);
    MW_CHECK(mw_ipc_auth_rate_allow(&auth, sid1, 500) == 0);
    MW_CHECK(mw_ipc_auth_rate_allow(&auth, sid1, 1000) == 1);
    for (i = 0; i < MW_IPC_AUTH_RATE_REFILL_PER_SEC - 1; i++)
        MW_CHECK(mw_ipc_auth_rate_allow(&auth, sid1, 1000) == 1);
    MW_CHECK(mw_ipc_auth_rate_allow(&auth, sid1, 1000) == 0);
    MW_CHECK(mw_ipc_auth_rate_allow(&auth, sid1, 1500) == 0);
    MW_CHECK(mw_ipc_auth_rate_allow(&auth, sid1, 2000) == 1);
    MW_CHECK(mw_ipc_auth_rate_allow(&auth, sid2, 1000) == 1);
    MW_CHECK(mw_ipc_auth_rate_allow(&auth, sid2, 1000) == 1);
}

static void test_event_loop(void)
{
    mw_event_loop loop;
    HANDLE e1;
    HANDLE e2;
    int i1 = -1;
    int i2 = -1;
    unsigned ready = 99;

    e1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    e2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    MW_CHECK(e1 != NULL && e2 != NULL);
    if (!e1 || !e2) {
        if (e1)
            CloseHandle(e1);
        if (e2)
            CloseHandle(e2);
        return;
    }
    mw_event_loop_init(&loop);
    MW_CHECK(mw_event_loop_add_fd(&loop, 0, MW_LOOP_READ, &i1) ==
             MW_ERR_UNSUPPORTED);
    MW_CHECK(mw_event_loop_add_handle(&loop, e1, MW_LOOP_READ, &i1) ==
             MW_OK);
    MW_CHECK(mw_event_loop_add_handle(&loop, e2, MW_LOOP_WRITE, &i2) ==
             MW_OK);
    MW_CHECK(i1 == 0 && i2 == 1);
    MW_CHECK(mw_event_loop_wait(&loop, 20, &ready) == MW_OK);
    MW_CHECK(ready == 0);
    MW_CHECK(SetEvent(e2));
    MW_CHECK(mw_event_loop_wait(&loop, 100, &ready) == MW_OK);
    MW_CHECK(ready == 1);
    MW_CHECK((mw_event_loop_revents(&loop, i2) & MW_LOOP_WRITE) != 0);
    MW_CHECK(mw_event_loop_revents(&loop, i1) == 0);
    ResetEvent(e2);
    MW_CHECK(mw_event_loop_wait(&loop, 20, &ready) == MW_OK);
    MW_CHECK(ready == 0);
    CloseHandle(e1);
    CloseHandle(e2);
}

static void test_pipe_multiplexing(void)
{
    char path[256];
    char path2[256];
    mw_ipc_server *server = NULL;
    mw_ipc_conn *c1 = NULL;
    mw_ipc_conn *c2 = NULL;
    HANDLE raw1 = INVALID_HANDLE_VALUE;
    HANDLE raw2 = INVALID_HANDLE_VALUE;
    const void *body = NULL;
    size_t len = 0;
    unsigned char frame[6 + 16];
    unsigned char big[MW_IPC_MAX_BODY];
    mw_ipc_auth auth;
    char peer_sid[MW_IPC_SID_MAX];

    (void)snprintf(path, sizeof path, TEST_PIPE_PREFIX "%lu-a",
                   (unsigned long)GetCurrentProcessId());
    (void)snprintf(path2, sizeof path2, TEST_PIPE_PREFIX "%lu-b",
                   (unsigned long)GetCurrentProcessId());
    MW_CHECK(mw_ipc_server_open(path, &server) == MW_OK);
    if (!server)
        return;
    MW_CHECK(mw_ipc_server_event(server) != NULL);

    /* Two connections accepted through the same server; the pipe pool
     * replaces the listener on each accept. */
    raw1 = raw_connect(path);
    MW_CHECK(raw1 != INVALID_HANDLE_VALUE);
    MW_CHECK(WaitForSingleObject((HANDLE)mw_ipc_server_event(server), 2000) ==
             WAIT_OBJECT_0);
    MW_CHECK(mw_ipc_server_accept_timeout(server, 2000, &c1) == MW_OK);
    MW_CHECK(c1 != NULL);
    if (c1) {
        MW_CHECK(mw_ipc_conn_peer(c1)->sid[0] != '\0');
        MW_CHECK(strncmp(mw_ipc_conn_peer(c1)->sid, "S-1-", 4) == 0);
        (void)snprintf(peer_sid, sizeof peer_sid, "%s",
                       mw_ipc_conn_peer(c1)->sid);
        MW_CHECK(mw_ipc_conn_peer(c1)->pid ==
                 (pid_t)GetCurrentProcessId());
    }

    raw2 = raw_connect(path);
    MW_CHECK(raw2 != INVALID_HANDLE_VALUE);
    MW_CHECK(WaitForSingleObject((HANDLE)mw_ipc_server_event(server), 2000) ==
             WAIT_OBJECT_0);
    MW_CHECK(mw_ipc_server_accept_timeout(server, 2000, &c2) == MW_OK);
    MW_CHECK(c2 != NULL);

    if (c1 && raw1 != INVALID_HANDLE_VALUE) {
        HANDLE rev;
        HANDLE wev;

        MW_CHECK(mw_ipc_conn_set_nonblocking(c1) == MW_OK);
        rev = (HANDLE)mw_ipc_conn_read_event(c1);
        wev = (HANDLE)mw_ipc_conn_write_event(c1);
        MW_CHECK(rev != NULL && wev != NULL);
        MW_CHECK(mw_ipc_conn_recv_nonblocking(c1, &body, &len) ==
                 MW_ERR_TIMEOUT);

        /* Incremental header/body delivery wakes the read event each time. */
        put_u16(frame, MW_IPC_FRAME_VERSION);
        put_u32(frame + 2, 5);
        memcpy(frame + 6, "hello", 5);
        MW_CHECK(raw_write(raw1, frame, 3));
        MW_CHECK(WaitForSingleObject(rev, 2000) == WAIT_OBJECT_0);
        MW_CHECK(mw_ipc_conn_recv_nonblocking(c1, &body, &len) ==
                 MW_ERR_TIMEOUT);
        MW_CHECK(raw_write(raw1, frame + 3, 6));
        MW_CHECK(WaitForSingleObject(rev, 2000) == WAIT_OBJECT_0);
        MW_CHECK(mw_ipc_conn_recv_nonblocking(c1, &body, &len) ==
                 MW_ERR_TIMEOUT);
        MW_CHECK(raw_write(raw1, frame + 9, 2));
        MW_CHECK(WaitForSingleObject(rev, 2000) == WAIT_OBJECT_0);
        MW_CHECK(mw_ipc_conn_recv_nonblocking(c1, &body, &len) == MW_OK);
        MW_CHECK(len == 5 && body != NULL && memcmp(body, "hello", 5) == 0);
        /* The post-read impersonation refresh leaves the same valid SID;
         * authorization uses this authoritative value. */
        MW_CHECK(mw_ipc_conn_peer(c1)->sid[0] != '\0');
        MW_CHECK(strncmp(mw_ipc_conn_peer(c1)->sid, "S-1-", 4) == 0);
        MW_CHECK(mw_ipc_conn_peer_admin(c1) == 0 ||
                 mw_ipc_conn_peer_admin(c1) == 1);
        (void)snprintf(peer_sid, sizeof peer_sid, "%s",
                       mw_ipc_conn_peer(c1)->sid);
        mw_ipc_auth_init(&auth);
        MW_CHECK(mw_ipc_auth_add_sid(&auth, peer_sid) == MW_OK);
        MW_CHECK(mw_ipc_auth_command_allowed(
                     &auth, peer_sid, MW_IPC_CMD_SET_SETTINGS) == 1);
        MW_CHECK(mw_ipc_auth_command_allowed(
                     &auth, "S-1-5-21-99-1-2-3",
                     MW_IPC_CMD_SET_SETTINGS) == 0);

        /* Nonblocking queued send + flush reaches the peer unchanged; a
         * max-size frame fills the pipe so the second frame exercises the
         * queued/busy/flush path when the transport buffers partial output. */
        memset(big, 'B', sizeof big);
        {
            unsigned char *got = malloc(MW_IPC_MAX_BODY);
            size_t got_len = 0;
            mw_err r1;
            mw_err r2 = MW_OK;

            MW_CHECK(got != NULL);
            if (got) {
                r1 = mw_ipc_conn_send(c1, big, MW_IPC_MAX_BODY);
                MW_CHECK(r1 == MW_OK || r1 == MW_ERR_TIMEOUT);
                if (r1 == MW_ERR_TIMEOUT) {
                    MW_CHECK(mw_ipc_conn_has_pending_output(c1) == 1);
                    MW_CHECK(mw_ipc_conn_send(c1, "x", 1) == MW_ERR_BUSY);
                    MW_CHECK(raw_read_frame(raw1, got, MW_IPC_MAX_BODY,
                                            &got_len));
                    MW_CHECK(got_len == MW_IPC_MAX_BODY &&
                             memcmp(got, big, got_len) == 0);
                    for (int i = 0; i < 50 && r1 == MW_ERR_TIMEOUT; i++) {
                        DWORD wr = WaitForSingleObject(wev, 100);

                        if (wr == WAIT_OBJECT_0 || wr == WAIT_TIMEOUT)
                            r1 = mw_ipc_conn_flush(c1);
                    }
                    MW_CHECK(r1 == MW_OK);
                    r2 = mw_ipc_conn_send(c1, "x", 1);
                    MW_CHECK(r2 == MW_OK || r2 == MW_ERR_TIMEOUT);
                    if (r2 == MW_ERR_TIMEOUT) {
                        for (int i = 0; i < 50 && r2 == MW_ERR_TIMEOUT;
                             i++) {
                            DWORD wr = WaitForSingleObject(wev, 100);

                            if (wr == WAIT_OBJECT_0 || wr == WAIT_TIMEOUT)
                                r2 = mw_ipc_conn_flush(c1);
                        }
                    }
                    MW_CHECK(r2 == MW_OK);
                    MW_CHECK(raw_read_frame(raw1, got, MW_IPC_MAX_BODY,
                                            &got_len));
                    MW_CHECK(got_len == 1 && got[0] == 'x');
                } else {
                    r2 = mw_ipc_conn_send(c1, "x", 1);
                    MW_CHECK(r2 == MW_OK || r2 == MW_ERR_TIMEOUT);
                    if (r2 == MW_ERR_TIMEOUT) {
                        MW_CHECK(mw_ipc_conn_has_pending_output(c1) == 1);
                        MW_CHECK(mw_ipc_conn_send(c1, "y", 1) ==
                                 MW_ERR_BUSY);
                    }
                    MW_CHECK(raw_read_frame(raw1, got, MW_IPC_MAX_BODY,
                                            &got_len));
                    MW_CHECK(got_len == MW_IPC_MAX_BODY &&
                             memcmp(got, big, got_len) == 0);
                    for (int i = 0; i < 50 && r2 == MW_ERR_TIMEOUT; i++) {
                        DWORD wr = WaitForSingleObject(wev, 100);

                        if (wr == WAIT_OBJECT_0 || wr == WAIT_TIMEOUT)
                            r2 = mw_ipc_conn_flush(c1);
                    }
                    MW_CHECK(r2 == MW_OK);
                    if (r2 == MW_OK) {
                        MW_CHECK(raw_read_frame(raw1, got, MW_IPC_MAX_BODY,
                                                &got_len));
                        MW_CHECK(got_len == 1 && got[0] == 'x');
                    }
                }
                MW_CHECK(mw_ipc_conn_has_pending_output(c1) == 0);
                free(got);
            }
        }
        /* A second frame on the same connection is delivered in order. */
        MW_CHECK(raw_write(raw1, frame, sizeof frame));
        MW_CHECK(WaitForSingleObject(rev, 2000) == WAIT_OBJECT_0);
        MW_CHECK(mw_ipc_conn_recv_nonblocking(c1, &body, &len) == MW_OK);
        MW_CHECK(len == 5 && body != NULL && memcmp(body, "hello", 5) == 0);

        mw_ipc_conn_close(c1);
        CloseHandle(raw1);
        c1 = NULL;
        raw1 = INVALID_HANDLE_VALUE;
    }

    /* The remaining connection is still usable after the first closes. */
    if (c2 && raw2 != INVALID_HANDLE_VALUE) {
        put_u16(frame, MW_IPC_FRAME_VERSION);
        put_u32(frame + 2, 5);
        memcpy(frame + 6, "again", 5);
        MW_CHECK(raw_write(raw2, frame, 11));
        MW_CHECK(mw_ipc_conn_recv(c2, &body, &len) == MW_OK);
        MW_CHECK(len == 5 && body != NULL && memcmp(body, "again", 5) == 0);
        MW_CHECK(mw_ipc_conn_send(c2, "ok", 2) == MW_OK);
        {
            unsigned char got[16];
            size_t got_len = 0;

            MW_CHECK(raw_read_frame(raw2, got, sizeof got, &got_len));
            MW_CHECK(got_len == 2 && memcmp(got, "ok", 2) == 0);
        }
    }
    if (c1)
        mw_ipc_conn_close(c1);
    if (c2)
        mw_ipc_conn_close(c2);
    if (raw1 != INVALID_HANDLE_VALUE)
        CloseHandle(raw1);
    if (raw2 != INVALID_HANDLE_VALUE)
        CloseHandle(raw2);
    mw_ipc_server_close(server);

    /* Event-loop integration: server event wakes on connect; connection read
     * event wakes when a frame arrives. */
    {
        mw_event_loop loop;
        int sidx = -1;
        int cidx = -1;
        unsigned ready = 0;
        mw_ipc_server *s2 = NULL;
        mw_ipc_conn *conn = NULL;
        HANDLE raw;

        MW_CHECK(mw_ipc_server_open(path2, &s2) == MW_OK);
        if (s2) {
            mw_event_loop_init(&loop);
            MW_CHECK(mw_event_loop_add_handle(
                         &loop, mw_ipc_server_event(s2), MW_LOOP_READ,
                         &sidx) == MW_OK);
            raw = raw_connect(path2);
            MW_CHECK(raw != INVALID_HANDLE_VALUE);
            MW_CHECK(mw_event_loop_wait(&loop, 2000, &ready) == MW_OK);
            MW_CHECK(ready >= 1);
            MW_CHECK((mw_event_loop_revents(&loop, sidx) & MW_LOOP_READ) != 0);
            MW_CHECK(mw_ipc_server_accept_timeout(s2, 2000, &conn) == MW_OK);
            if (conn && raw != INVALID_HANDLE_VALUE) {
                MW_CHECK(mw_ipc_conn_set_nonblocking(conn) == MW_OK);
                mw_event_loop_init(&loop);
                MW_CHECK(mw_event_loop_add_handle(
                             &loop, mw_ipc_conn_read_event(conn),
                             MW_LOOP_READ, &cidx) == MW_OK);
                put_u16(frame, MW_IPC_FRAME_VERSION);
                put_u32(frame + 2, 5);
                memcpy(frame + 6, "event", 5);
                MW_CHECK(raw_write(raw, frame, 11));
                MW_CHECK(mw_event_loop_wait(&loop, 2000, &ready) == MW_OK);
                MW_CHECK(ready >= 1);
                MW_CHECK((mw_event_loop_revents(&loop, cidx) &
                          MW_LOOP_READ) != 0);
                MW_CHECK(mw_ipc_conn_recv_nonblocking(conn, &body, &len) ==
                         MW_OK);
                MW_CHECK(len == 5 && body != NULL &&
                         memcmp(body, "event", 5) == 0);
            }
            if (conn)
                mw_ipc_conn_close(conn);
            if (raw != INVALID_HANDLE_VALUE)
                CloseHandle(raw);
            mw_ipc_server_close(s2);
        }
    }
}

int main(void)
{
    test_auth();
    test_event_loop();
    test_pipe_multiplexing();
    return mw_test_failures ? 1 : 0;
}
