/* Windows named-pipe IPC (M12.3). Same 6-byte framing and body cap as the
 * Unix-socket implementation, with a protected DACL that only admits System,
 * Administrators and interactive users, remote clients rejected, and the
 * client process id read on the server side. The server also verifies the
 * client token identity (BUG-108): SYSTEM, Administrators, or a token bearing
 * the INTERACTIVE group SID (S-1-5-4); the service rejects other tokens before
 * reading any request bytes.
 *
 * A single pipe instance is kept for the server lifetime so another process
 * cannot create a competing instance of the same pipe name. Overlapped I/O
 * gives accept and per-direction read/write timeouts without threads. */
#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/mem.h>
#include <windows.h>
#include <sddl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MW_IPC_HEADER 6u
#define MW_IPC_TIMEOUT_MS 2000u
#define MW_IPC_PIPE_BUF (MW_IPC_MAX_BODY + MW_IPC_HEADER)
#define MW_IPC_PATH_MAX 256
#define MW_IPC_PREFIX "\\\\.\\pipe\\"

struct mw_ipc_server {
    char path[MW_IPC_PATH_MAX];
    HANDLE pipe;
    HANDLE event;
    OVERLAPPED ov;
    int connect_pending;
    int connected;
};

struct mw_ipc_conn {
    HANDLE handle;
    HANDLE event;
    int timeout_ms;
    int from_server;
    mw_ipc_server *server;
    mw_ipc_peer peer;
    int peer_trusted;
    uint8_t *buf;
    size_t cap;
};

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int local_path_ok(const char *path, size_t *len)
{
    size_t n;

    if (!path)
        return 0;
    n = strlen(path);
    if (n <= strlen(MW_IPC_PREFIX) || n >= MW_IPC_PATH_MAX)
        return 0;
    if (strncmp(path, MW_IPC_PREFIX, strlen(MW_IPC_PREFIX)) != 0)
        return 0;
    if (len)
        *len = n;
    return 1;
}

static DWORD remaining_ms(ULONGLONG deadline)
{
    ULONGLONG now = GetTickCount64();

    if (now >= deadline)
        return 0;
    if (deadline - now > 0xffffffffULL)
        return 0xffffffffu;
    return (DWORD)(deadline - now);
}

static mw_err io_read(HANDLE h, HANDLE event, void *buf, size_t len,
                      ULONGLONG deadline)
{
    uint8_t *p = (uint8_t *)buf;

    while (len > 0) {
        OVERLAPPED ov;
        DWORD got = 0;
        DWORD wait;
        BOOL ok;

        memset(&ov, 0, sizeof ov);
        ov.hEvent = event;
        ResetEvent(event);
        ok = ReadFile(h, p, (DWORD)len, &got, &ov);
        if (!ok) {
            DWORD err = GetLastError();

            if (err != ERROR_IO_PENDING)
                return MW_ERR_IO;
            wait = WaitForSingleObject(event, remaining_ms(deadline));
            if (wait == WAIT_TIMEOUT) {
                (void)CancelIoEx(h, &ov);
                (void)GetOverlappedResult(h, &ov, &got, TRUE);
                return MW_ERR_TIMEOUT;
            }
            if (wait != WAIT_OBJECT_0)
                return MW_ERR_IO;
            if (!GetOverlappedResult(h, &ov, &got, FALSE))
                return MW_ERR_IO;
        }
        if (got == 0)
            return MW_ERR_IO;
        p += got;
        len -= got;
    }
    return MW_OK;
}

static mw_err io_write(HANDLE h, HANDLE event, const void *buf, size_t len,
                        ULONGLONG deadline)
{
    const uint8_t *p = (const uint8_t *)buf;

    while (len > 0) {
        OVERLAPPED ov;
        DWORD sent = 0;
        DWORD wait;
        BOOL ok;

        memset(&ov, 0, sizeof ov);
        ov.hEvent = event;
        ResetEvent(event);
        ok = WriteFile(h, p, (DWORD)len, &sent, &ov);
        if (!ok) {
            DWORD err = GetLastError();

            if (err != ERROR_IO_PENDING)
                return MW_ERR_IO;
            wait = WaitForSingleObject(event, remaining_ms(deadline));
            if (wait == WAIT_TIMEOUT) {
                (void)CancelIoEx(h, &ov);
                (void)GetOverlappedResult(h, &ov, &sent, TRUE);
                return MW_ERR_TIMEOUT;
            }
            if (wait != WAIT_OBJECT_0)
                return MW_ERR_IO;
            if (!GetOverlappedResult(h, &ov, &sent, FALSE))
                return MW_ERR_IO;
        }
        if (sent == 0)
            return MW_ERR_IO;
        p += sent;
        len -= sent;
    }
    return MW_OK;
}

/* Interactive-user parity model (BUG-108): a client token is trusted when its
 * user is SYSTEM, it carries an enabled Administrators group, or it carries
 * an enabled INTERACTIVE well-known group S-1-5-4. Disabled or deny-only
 * group entries do not count; token-query failures fail closed. */
/* Group-list half of the interactive-user parity model (BUG-108): only
 * enabled, non-deny-only Administrators or INTERACTIVE group entries count.
 * Exported for the Windows test harness so disabled-but-present entries can
 * be exercised directly (Wine lacks AdjustTokenGroups). */
int mw_ipc_win_groups_trusted(const TOKEN_GROUPS *groups)
{
    DWORD i;

    if (!groups)
        return 0;
    for (i = 0; i < groups->GroupCount; i++) {
        const SID_AND_ATTRIBUTES *g = &groups->Groups[i];

        if ((g->Attributes & SE_GROUP_USE_FOR_DENY_ONLY) != 0 ||
            (g->Attributes & SE_GROUP_ENABLED) == 0)
            continue;
        if (IsWellKnownSid(g->Sid, WinBuiltinAdministratorsSid) ||
            IsWellKnownSid(g->Sid, WinInteractiveSid))
            return 1;
    }
    return 0;
}

int mw_ipc_win_token_trusted(HANDLE token)
{
    DWORD len = 0;
    int trusted;
    TOKEN_USER *user = NULL;
    TOKEN_GROUPS *groups = NULL;

    if (!GetTokenInformation(token, TokenUser, NULL, 0, &len) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return 0;
    if (len == 0 || (user = malloc(len)) == NULL)
        return 0;
    if (!GetTokenInformation(token, TokenUser, user, len, &len)) {
        free(user);
        return 0;
    }
    if (IsWellKnownSid(user->User.Sid, WinLocalSystemSid)) {
        free(user);
        return 1;
    }
    free(user);

    len = 0;
    if (!GetTokenInformation(token, TokenGroups, NULL, 0, &len) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return 0;
    if (len == 0 || (groups = malloc(len)) == NULL)
        return 0;
    if (!GetTokenInformation(token, TokenGroups, groups, len, &len)) {
        free(groups);
        return 0;
    }
    trusted = mw_ipc_win_groups_trusted(groups);
    free(groups);
    return trusted;
}

static int conn_alloc(HANDLE handle, int from_server, mw_ipc_server *server,
                      mw_ipc_conn **out)
{
    mw_ipc_conn *conn = mw_calloc(1, sizeof *conn);

    if (!conn)
        return 0;
    conn->event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!conn->event) {
        free(conn);
        return 0;
    }
    conn->handle = handle;
    conn->timeout_ms = (int)MW_IPC_TIMEOUT_MS;
    conn->from_server = from_server;
    conn->server = server;
    conn->peer.pid = (pid_t)-1;
    conn->peer.uid = -1;
    conn->peer.gid = -1;
    conn->peer_trusted = 0;
    if (from_server) {
        ULONG pid = 0;

        if (GetNamedPipeClientProcessId(handle, &pid)) {
            HANDLE proc;

            conn->peer.pid = (pid_t)pid;
            proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (proc) {
                HANDLE token = NULL;

                if (OpenProcessToken(proc, TOKEN_QUERY, &token)) {
                    conn->peer_trusted = mw_ipc_win_token_trusted(token);
                    CloseHandle(token);
                }
                CloseHandle(proc);
            }
        }
    }
    *out = conn;
    return 1;
}

mw_err mw_ipc_default_path(char *buf, size_t len)
{
    int n;

    if (!buf)
        return MW_ERR_INVALID;
    n = snprintf(buf, len, "%s%s-daemon", MW_IPC_PREFIX, MW_PRODUCT_SLUG);
    if (n < 0 || (size_t)n >= len)
        return MW_ERR_RANGE;
    return MW_OK;
}

mw_err mw_ipc_server_open(const char *path, mw_ipc_server **out)
{
    /* System and Administrators get full control; interactive local users get
     * read/write. Remote clients are rejected by the pipe mode too. */
    static const char sddl[] =
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR sd = NULL;
    mw_ipc_server *server;
    HANDLE pipe;
    HANDLE event;

    if (!out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (!local_path_ok(path, NULL))
        return MW_ERR_INVALID;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(
            sddl, SDDL_REVISION_1, &sd, NULL))
        return MW_ERR_IO;
    sa.nLength = (DWORD)sizeof sa;
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    pipe = CreateNamedPipeA(
        path,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
            FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1, MW_IPC_PIPE_BUF, MW_IPC_PIPE_BUF, 0, &sa);
    LocalFree(sd);
    if (pipe == INVALID_HANDLE_VALUE)
        return MW_ERR_IO;
    event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!event) {
        CloseHandle(pipe);
        return MW_ERR_NOMEM;
    }
    server = mw_calloc(1, sizeof *server);
    if (!server) {
        CloseHandle(event);
        CloseHandle(pipe);
        return MW_ERR_NOMEM;
    }
    (void)snprintf(server->path, sizeof server->path, "%s", path);
    server->pipe = pipe;
    server->event = event;
    *out = server;
    return MW_OK;
}

int mw_ipc_server_fd(const mw_ipc_server *server)
{
    (void)server;
    return -1;
}

static mw_err connect_arm(mw_ipc_server *server, int *ready)
{
    BOOL ok;
    DWORD err;

    *ready = 0;
    memset(&server->ov, 0, sizeof server->ov);
    server->ov.hEvent = server->event;
    ResetEvent(server->event);
    ok = ConnectNamedPipe(server->pipe, &server->ov);
    if (ok) {
        *ready = 1;
        return MW_OK;
    }
    err = GetLastError();
    if (err == ERROR_IO_PENDING) {
        server->connect_pending = 1;
        return MW_OK;
    }
    if (err == ERROR_PIPE_CONNECTED) {
        *ready = 1;
        return MW_OK;
    }
    return MW_ERR_IO;
}

mw_err mw_ipc_server_accept_timeout(mw_ipc_server *server, int timeout_ms,
                                    mw_ipc_conn **out)
{
    mw_ipc_conn *conn = NULL;
    DWORD wait;

    if (!server || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (server->connected)
        return MW_ERR_INVALID;

    if (!server->connect_pending) {
        int ready = 0;
        mw_err rc = connect_arm(server, &ready);

        if (rc != MW_OK)
            return rc;
        if (ready)
            goto connected;
    }
    wait = WaitForSingleObject(server->event,
                               timeout_ms < 0 ? INFINITE
                                              : (DWORD)timeout_ms);
    if (wait == WAIT_TIMEOUT)
        return MW_ERR_TIMEOUT;
    if (wait != WAIT_OBJECT_0)
        return MW_ERR_IO;
    {
        DWORD got = 0;
        DWORD err;

        server->connect_pending = 0;
        if (!GetOverlappedResult(server->pipe, &server->ov, &got, FALSE)) {
            err = GetLastError();
            if (err != ERROR_PIPE_CONNECTED)
                return MW_ERR_IO;
        }
    }

connected:
    if (!conn_alloc(server->pipe, 1, server, &conn)) {
        (void)DisconnectNamedPipe(server->pipe);
        return MW_ERR_NOMEM;
    }
    server->connected = 1;
    *out = conn;
    return MW_OK;
}

mw_err mw_ipc_server_accept(mw_ipc_server *server, mw_ipc_conn **out)
{
    return mw_ipc_server_accept_timeout(server, -1, out);
}

void mw_ipc_server_close(mw_ipc_server *server)
{
    if (!server)
        return;
    if (server->connect_pending && server->pipe != INVALID_HANDLE_VALUE) {
        DWORD got = 0;

        (void)CancelIoEx(server->pipe, &server->ov);
        (void)GetOverlappedResult(server->pipe, &server->ov, &got, TRUE);
        server->connect_pending = 0;
    }
    if (server->pipe != INVALID_HANDLE_VALUE)
        CloseHandle(server->pipe);
    if (server->event)
        CloseHandle(server->event);
    free(server);
}

mw_err mw_ipc_client_connect_timeout(const char *path, int timeout_ms,
                                     mw_ipc_conn **out)
{
    HANDLE pipe;
    mw_ipc_conn *conn = NULL;
    DWORD err;

    if (!out || timeout_ms <= 0)
        return MW_ERR_INVALID;
    *out = NULL;
    if (!local_path_ok(path, NULL))
        return MW_ERR_INVALID;

    if (!WaitNamedPipeA(path, (DWORD)timeout_ms)) {
        err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
            return MW_ERR_NOTFOUND;
        if (err == ERROR_SEM_TIMEOUT)
            return MW_ERR_TIMEOUT;
        if (err == ERROR_ACCESS_DENIED)
            return MW_ERR_PERM;
        return MW_ERR_IO;
    }
    pipe = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                       OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (pipe == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
            return MW_ERR_NOTFOUND;
        if (err == ERROR_ACCESS_DENIED)
            return MW_ERR_PERM;
        return MW_ERR_IO;
    }
    if (!conn_alloc(pipe, 0, NULL, &conn)) {
        CloseHandle(pipe);
        return MW_ERR_NOMEM;
    }
    conn->timeout_ms = timeout_ms;
    *out = conn;
    return MW_OK;
}

mw_err mw_ipc_client_connect(const char *path, mw_ipc_conn **out)
{
    return mw_ipc_client_connect_timeout(path, (int)MW_IPC_TIMEOUT_MS, out);
}

mw_err mw_ipc_conn_set_timeout_ms(mw_ipc_conn *conn, int timeout_ms)
{
    if (!conn || timeout_ms <= 0)
        return MW_ERR_INVALID;
    conn->timeout_ms = timeout_ms;
    return MW_OK;
}
int mw_ipc_conn_fd(const mw_ipc_conn *conn)
{
    (void)conn;
    return -1;
}

mw_err mw_ipc_conn_set_nonblocking(mw_ipc_conn *conn)
{
    (void)conn;
    return MW_ERR_IO;
}

mw_err mw_ipc_conn_recv_nonblocking(mw_ipc_conn *conn, const void **body,
                                    size_t *len)
{
    (void)conn;
    (void)body;
    (void)len;
    return MW_ERR_IO;
}

int mw_ipc_conn_has_pending_output(const mw_ipc_conn *conn)
{
    (void)conn;
    return 0;
}

mw_err mw_ipc_conn_flush(mw_ipc_conn *conn)
{
    (void)conn;
    return MW_ERR_IO;
}

const mw_ipc_peer *mw_ipc_conn_peer(const mw_ipc_conn *conn)
{
    return conn ? &conn->peer : NULL;
}

int mw_ipc_conn_peer_trusted(const mw_ipc_conn *conn)
{
    return conn ? conn->peer_trusted : 0;
}

mw_err mw_ipc_conn_send(mw_ipc_conn *conn, const void *body, size_t len)
{
    uint8_t header[MW_IPC_HEADER];
    ULONGLONG deadline;
    mw_err rc;

    if (!conn)
        return MW_ERR_INVALID;
    if (len > MW_IPC_MAX_BODY)
        return MW_ERR_RANGE;
    if (len > 0 && !body)
        return MW_ERR_INVALID;
    deadline = GetTickCount64() + (ULONGLONG)conn->timeout_ms;
    put_u16(header, MW_IPC_FRAME_VERSION);
    put_u32(header + 2, (uint32_t)len);
    rc = io_write(conn->handle, conn->event, header, sizeof header, deadline);
    if (rc != MW_OK || len == 0)
        return rc;
    return io_write(conn->handle, conn->event, body, len, deadline);
}

mw_err mw_ipc_conn_recv(mw_ipc_conn *conn, const void **body, size_t *len)
{
    uint8_t header[MW_IPC_HEADER];
    uint32_t size;
    ULONGLONG deadline;
    mw_err rc;

    if (!conn || !body || !len)
        return MW_ERR_INVALID;
    *body = NULL;
    *len = 0;

    deadline = GetTickCount64() + (ULONGLONG)conn->timeout_ms;
    rc = io_read(conn->handle, conn->event, header, sizeof header, deadline);
    if (rc != MW_OK)
        return rc;
    if (get_u16(header) != MW_IPC_FRAME_VERSION)
        return MW_ERR_PARSE;
    size = get_u32(header + 2);
    if (size > MW_IPC_MAX_BODY)
        return MW_ERR_RANGE;

    if ((size_t)size > conn->cap) {
        size_t want = size ? (size_t)size : 1;
        uint8_t *grown = mw_realloc_array(conn->buf, want, 1);

        if (!grown)
            return MW_ERR_NOMEM;
        conn->buf = grown;
        conn->cap = want;
    }
    if (size > 0) {
        rc = io_read(conn->handle, conn->event, conn->buf, size, deadline);
        if (rc != MW_OK)
            return rc;
    }
    *body = conn->buf;
    *len = (size_t)size;
    return MW_OK;
}

void mw_ipc_conn_close(mw_ipc_conn *conn)
{
    if (!conn)
        return;
    if (conn->from_server) {
        if (conn->server) {
            (void)DisconnectNamedPipe(conn->handle);
            conn->server->connected = 0;
            conn->server->connect_pending = 0;
        }
    } else if (conn->handle != INVALID_HANDLE_VALUE) {
        CloseHandle(conn->handle);
    }
    if (conn->event)
        CloseHandle(conn->event);
    free(conn->buf);
    mw_memzero(conn, sizeof *conn);
    free(conn);
}
