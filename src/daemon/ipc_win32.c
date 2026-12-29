/* Windows named-pipe IPC (M12.3/WP7). Same 6-byte framing and body cap as the
 * Unix-socket implementation, with a protected DACL that admits System,
 * Administrators, the daemon's own user for instance creation, and limited
 * read/write/sync rights for interactive users (never instance creation).
 * Remote clients are rejected. The server reads the client PID/token before
 * reading bytes for the legacy reject-before-read gate, then refreshes the
 * authoritative SID by impersonating the pipe client after the first completed
 * read. Overlapped I/O gives accept and per-direction read/write timeouts
 * without threads; one listener is kept and replaced after each accept so
 * multiple connections stay active concurrently. */
#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/mem.h>
#include <mw/random.h>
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
#define MW_IPC_RANDOM_HEX 16u
#define MW_IPC_PREFIX "\\\\.\\pipe\\"
/* Exact client access; excludes FILE_CREATE_PIPE_INSTANCE (0x4) so an
 * interactive user cannot create a competing pipe instance. */
#define MW_IPC_CLIENT_ACCESS (FILE_READ_DATA | FILE_WRITE_DATA | \
                              FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | \
                              READ_CONTROL | SYNCHRONIZE)

struct mw_ipc_server {
    char path[MW_IPC_PATH_MAX];
    HANDLE pipe;          /* current listening instance */
    HANDLE event;         /* signals pending/immediate connect */
    OVERLAPPED ov;
    PSECURITY_DESCRIPTOR sd;
    int connect_pending;
    int connect_ready;
    unsigned active_conns;
    int closing;
};

struct mw_ipc_conn {
    HANDLE handle;
    HANDLE event;         /* blocking io_read/io_write */
    HANDLE read_event;    /* nonblocking read progress */
    HANDLE write_event;   /* nonblocking queued write progress */
    int timeout_ms;
    int from_server;
    mw_ipc_server *server;
    mw_ipc_peer peer;
    int peer_trusted;
    int peer_admin;
    int peer_refreshed;
    uint8_t *buf;
    size_t cap;
    int nonblocking;
    OVERLAPPED read_ov;
    OVERLAPPED write_ov;
    int read_pending;
    int write_pending;
    uint8_t header[MW_IPC_HEADER];
    size_t header_used;
    int header_valid;
    uint32_t body_len;
    size_t body_used;
    int frame_ready;
    mw_err read_err;
    uint8_t *out;
    size_t out_len;
    size_t out_off;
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

int mw_ipc_win_token_admin(HANDLE token)
{
    DWORD len = 0;
    int admin = 0;
    TOKEN_USER *user = NULL;
    TOKEN_GROUPS *groups = NULL;

    if (!token)
        return 0;
    if (!GetTokenInformation(token, TokenUser, NULL, 0, &len) &&
        GetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 0) {
        user = malloc(len);
        if (user && GetTokenInformation(token, TokenUser, user, len, &len) &&
            IsWellKnownSid(user->User.Sid, WinLocalSystemSid))
            admin = 1;
        free(user);
    }
    if (admin)
        return 1;
    len = 0;
    if (!GetTokenInformation(token, TokenGroups, NULL, 0, &len) &&
        GetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 0) {
        groups = malloc(len);
        if (groups && GetTokenInformation(token, TokenGroups, groups, len,
                                          &len)) {
            DWORD i;

            for (i = 0; i < groups->GroupCount; i++) {
                const SID_AND_ATTRIBUTES *g = &groups->Groups[i];

                if ((g->Attributes & SE_GROUP_USE_FOR_DENY_ONLY) != 0 ||
                    (g->Attributes & SE_GROUP_ENABLED) == 0)
                    continue;
                if (IsWellKnownSid(g->Sid, WinBuiltinAdministratorsSid)) {
                    admin = 1;
                    break;
                }
            }
        }
        free(groups);
    }
    return admin;
}

static void token_identity(HANDLE token, mw_ipc_peer *peer, int *trusted,
                           int *admin)
{
    DWORD len = 0;

    *trusted = 0;
    *admin = 0;
    peer->sid[0] = '\0';
    if (!token)
        return;
    if (!GetTokenInformation(token, TokenUser, NULL, 0, &len) &&
        GetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 0) {
        TOKEN_USER *user = malloc(len);

        if (user && GetTokenInformation(token, TokenUser, user, len, &len)) {
            char *sid = NULL;

            if (ConvertSidToStringSidA(user->User.Sid, &sid)) {
                if (sid && strlen(sid) < sizeof peer->sid)
                    (void)snprintf(peer->sid, sizeof peer->sid, "%s", sid);
                LocalFree(sid);
            }
        }
        free(user);
    }
    *trusted = mw_ipc_win_token_trusted(token);
    *admin = mw_ipc_win_token_admin(token);
}

static void clear_peer_auth(mw_ipc_peer *peer, int *trusted, int *admin)
{
    peer->sid[0] = '\0';
    *trusted = 0;
    *admin = 0;
}

static void preliminary_client_identity(HANDLE handle, mw_ipc_peer *peer,
                                        int *trusted, int *admin)
{
    ULONG pid = 0;
    HANDLE proc;
    HANDLE token = NULL;

    *trusted = 0;
    *admin = 0;
    peer->sid[0] = '\0';
    if (!GetNamedPipeClientProcessId(handle, &pid))
        return;
    peer->pid = (pid_t)pid;
    proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc)
        return;
    if (OpenProcessToken(proc, TOKEN_QUERY, &token))
        token_identity(token, peer, trusted, admin);
    if (token)
        CloseHandle(token);
    CloseHandle(proc);
}

/* ImpersonateNamedPipeClient requires the server to have read client bytes
 * on real Windows. Until then the process-token path supports the legacy
 * reject-before-read gate; after the first completed read, re-query the
 * authoritative pipe-client token and fail closed on any mismatch. */
static void refresh_client_identity(mw_ipc_conn *conn)
{
    ULONG pid = 0;
    HANDLE token = NULL;
    int imp = 0;
    int trusted = 0;
    int admin = 0;
    mw_ipc_peer tmp;

    if (!conn || !conn->from_server || conn->peer_refreshed)
        return;
    conn->peer_refreshed = 1;
    if (!GetNamedPipeClientProcessId(conn->handle, &pid) ||
        conn->peer.pid < 0 || (ULONG)conn->peer.pid != pid) {
        clear_peer_auth(&conn->peer, &conn->peer_trusted, &conn->peer_admin);
        return;
    }
    memset(&tmp, 0, sizeof tmp);
    tmp.pid = conn->peer.pid;
    tmp.uid = -1;
    tmp.gid = -1;
    if (ImpersonateNamedPipeClient(conn->handle)) {
        imp = 1;
        if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token))
            token = NULL;
    }
    if (imp)
        (void)RevertToSelf();
    if (!token) {
        clear_peer_auth(&conn->peer, &conn->peer_trusted, &conn->peer_admin);
        return;
    }
    token_identity(token, &tmp, &trusted, &admin);
    CloseHandle(token);
    if (tmp.sid[0] == '\0') {
        clear_peer_auth(&conn->peer, &conn->peer_trusted, &conn->peer_admin);
        return;
    }
    (void)snprintf(conn->peer.sid, sizeof conn->peer.sid, "%s", tmp.sid);
    conn->peer_trusted = trusted;
    conn->peer_admin = admin;
}

static int conn_alloc(HANDLE handle, int from_server, mw_ipc_server *server,
                      mw_ipc_conn **out)
{
    mw_ipc_conn *conn = mw_calloc(1, sizeof *conn);

    if (!conn)
        return 0;
    conn->event = CreateEventA(NULL, TRUE, FALSE, NULL);
    conn->read_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    conn->write_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!conn->event || !conn->read_event || !conn->write_event) {
        if (conn->event)
            CloseHandle(conn->event);
        if (conn->read_event)
            CloseHandle(conn->read_event);
        if (conn->write_event)
            CloseHandle(conn->write_event);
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
    conn->peer.sid[0] = '\0';
    conn->peer_trusted = 0;
    conn->peer_admin = 0;
    conn->peer_refreshed = 0;
    conn->read_err = MW_OK;
    if (from_server)
        preliminary_client_identity(handle, &conn->peer, &conn->peer_trusted,
                                    &conn->peer_admin);
    *out = conn;
    return 1;
}

#define MW_IPC_REG_SUBKEY "SOFTWARE\\" MW_PRODUCT_SLUG
#define MW_IPC_REG_VALUE  "IpcPipe"

static int default_pipe_base(char *buf, size_t len)
{
    int n = snprintf(buf, len, "%s%s-daemon", MW_IPC_PREFIX, MW_PRODUCT_SLUG);

    return n >= 0 && (size_t)n < len;
}

static int default_pipe_shape(const char *path, size_t len)
{
    char base[MW_IPC_PATH_MAX];
    size_t blen;

    if (!default_pipe_base(base, sizeof base))
        return 0;
    blen = strlen(base);
    if (len < blen || strncmp(path, base, blen) != 0)
        return 0;
    if (len == blen)
        return 1;
    if (len != blen + 1 + MW_IPC_RANDOM_HEX || path[blen] != '.')
        return 0;
    for (size_t i = 0; i < MW_IPC_RANDOM_HEX; i++) {
        char c = path[blen + 1 + i];

        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return 0;
    }
    return 1;
}

static int read_registry_pipe(char *out, size_t cap)
{
    HKEY k = NULL;
    DWORD type = 0, size;
    char tmp[MW_IPC_PATH_MAX];
    LONG rc;
    size_t len;

    if (!out || cap == 0)
        return 0;
    rc = RegOpenKeyExA(HKEY_LOCAL_MACHINE, MW_IPC_REG_SUBKEY, 0,
                       KEY_QUERY_VALUE, &k);
    if (rc != ERROR_SUCCESS)
        return 0;
    size = (DWORD)sizeof tmp;
    rc = RegQueryValueExA(k, MW_IPC_REG_VALUE, NULL, &type, (BYTE *)tmp,
                          &size);
    RegCloseKey(k);
    if (rc != ERROR_SUCCESS || type != REG_SZ || size == 0 ||
        size > sizeof tmp)
        return 0;
    tmp[sizeof tmp - 1] = '\0';
    len = strlen(tmp);
    if (len == 0 || len >= cap || len >= sizeof tmp ||
        !default_pipe_shape(tmp, len))
        return 0;
    memcpy(out, tmp, len + 1);
    return 1;
}

static int write_registry_pipe(const char *path)
{
    HKEY k = NULL;
    LONG rc;
    size_t len;

    if (!path)
        return 0;
    len = strlen(path);
    if (len == 0 || len >= MW_IPC_PATH_MAX)
        return 0;
    rc = RegCreateKeyExA(HKEY_LOCAL_MACHINE, MW_IPC_REG_SUBKEY, 0, NULL, 0,
                         KEY_SET_VALUE, NULL, &k, NULL);
    if (rc != ERROR_SUCCESS)
        return 0;
    rc = RegSetValueExA(k, MW_IPC_REG_VALUE, 0, REG_SZ, (const BYTE *)path,
                        (DWORD)(len + 1));
    RegCloseKey(k);
    return rc == ERROR_SUCCESS;
}

mw_err mw_ipc_default_path(char *buf, size_t len)
{
    int n;

    if (!buf)
        return MW_ERR_INVALID;
    if (read_registry_pipe(buf, len))
        return MW_OK;
    n = snprintf(buf, len, "%s%s-daemon", MW_IPC_PREFIX, MW_PRODUCT_SLUG);
    if (n < 0 || (size_t)n >= len)
        return MW_ERR_RANGE;
    return MW_OK;
}

static HANDLE create_pipe_instance(const char *path, PSECURITY_DESCRIPTOR sd,
                                   int first)
{
    SECURITY_ATTRIBUTES sa;

    sa.nLength = (DWORD)sizeof sa;
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    return CreateNamedPipeA(
        path,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
            (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_UNLIMITED_INSTANCES, MW_IPC_PIPE_BUF, MW_IPC_PIPE_BUF, 0, &sa);
}

static mw_err arm_listen(mw_ipc_server *server)
{
    BOOL ok;
    DWORD err;

    server->connect_pending = 0;
    server->connect_ready = 0;
    memset(&server->ov, 0, sizeof server->ov);
    server->ov.hEvent = server->event;
    ResetEvent(server->event);
    ok = ConnectNamedPipe(server->pipe, &server->ov);
    if (ok) {
        server->connect_ready = 1;
        SetEvent(server->event);
        return MW_OK;
    }
    err = GetLastError();
    if (err == ERROR_IO_PENDING) {
        server->connect_pending = 1;
        return MW_OK;
    }
    if (err == ERROR_PIPE_CONNECTED) {
        server->connect_ready = 1;
        SetEvent(server->event);
        return MW_OK;
    }
    return MW_ERR_IO;
}

static void drop_listener(mw_ipc_server *server)
{
    if (server->pipe != INVALID_HANDLE_VALUE) {
        if (server->connect_pending) {
            DWORD got = 0;

            (void)CancelIoEx(server->pipe, &server->ov);
            (void)GetOverlappedResult(server->pipe, &server->ov, &got, TRUE);
        }
        CloseHandle(server->pipe);
        server->pipe = INVALID_HANDLE_VALUE;
    }
    server->connect_pending = 0;
    server->connect_ready = 0;
    if (server->event)
        ResetEvent(server->event);
}

static mw_err ensure_listener(mw_ipc_server *server)
{
    if (server->pipe == INVALID_HANDLE_VALUE) {
        /* If no server-owned pipe instance exists (no listener and no active
         * accepted connection), create the next one as FIRST so a rogue pipe
         * object created by another process cannot be joined. If a connection
         * is still active its instance anchors the name safely. */
        int first = server->active_conns == 0;

        server->pipe = create_pipe_instance(server->path, server->sd, first);
        if (server->pipe == INVALID_HANDLE_VALUE)
            return MW_ERR_IO;
        server->connect_pending = 0;
        server->connect_ready = 0;
    }
    if (!server->connect_ready && !server->connect_pending) {
        if (arm_listen(server) != MW_OK) {
            drop_listener(server);
            return MW_ERR_IO;
        }
    }
    return MW_OK;
}

static void prepare_next_listener(mw_ipc_server *server)
{
    server->connect_pending = 0;
    server->connect_ready = 0;
    if (ensure_listener(server) != MW_OK)
        SetEvent(server->event);
}

static int current_user_sid_string(char *out, size_t cap)
{
    HANDLE token = NULL;
    DWORD len = 0;
    int ok = 0;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return 0;
    if (!GetTokenInformation(token, TokenUser, NULL, 0, &len) &&
        GetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 0) {
        TOKEN_USER *user = malloc(len);

        if (user &&
            GetTokenInformation(token, TokenUser, user, len, &len)) {
            char *sid = NULL;

            if (ConvertSidToStringSidA(user->User.Sid, &sid)) {
                if (sid && strlen(sid) < cap) {
                    (void)snprintf(out, cap, "%s", sid);
                    ok = 1;
                }
                LocalFree(sid);
            }
        }
        free(user);
    }
    CloseHandle(token);
    return ok;
}

mw_err mw_ipc_server_open(const char *path, mw_ipc_server **out)
{
    /* System, Administrators and the daemon's own user may create instances.
     * Interactive users only get exact pipe read/write/sync rights, excluding
     * FILE_CREATE_PIPE_INSTANCE so they cannot race a rogue pipe instance. */
    char user_sid[MW_IPC_SID_MAX];
    char sddl[512];
    PSECURITY_DESCRIPTOR sd = NULL;
    mw_ipc_server *server;
    HANDLE pipe;
    HANDLE event;
    int n;

    if (!out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (!local_path_ok(path, NULL))
        return MW_ERR_INVALID;
    if (!current_user_sid_string(user_sid, sizeof user_sid))
        return MW_ERR_IO;
    if (strcmp(user_sid, "S-1-5-18") == 0)
        n = snprintf(sddl, sizeof sddl,
                     "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x%08lx;;;IU)",
                     (unsigned long)MW_IPC_CLIENT_ACCESS);
    else
        n = snprintf(sddl, sizeof sddl,
                     "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%s)"
                     "(A;;0x%08lx;;;IU)",
                     user_sid, (unsigned long)MW_IPC_CLIENT_ACCESS);
    if (n < 0 || (size_t)n >= sizeof sddl)
        return MW_ERR_RANGE;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(
            sddl, SDDL_REVISION_1, &sd, NULL))
        return MW_ERR_IO;
    pipe = create_pipe_instance(path, sd, 1);
    if (pipe == INVALID_HANDLE_VALUE) {
        LocalFree(sd);
        return MW_ERR_IO;
    }
    event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!event) {
        CloseHandle(pipe);
        LocalFree(sd);
        return MW_ERR_NOMEM;
    }
    server = mw_calloc(1, sizeof *server);
    if (!server) {
        CloseHandle(event);
        CloseHandle(pipe);
        LocalFree(sd);
        return MW_ERR_NOMEM;
    }
    (void)snprintf(server->path, sizeof server->path, "%s", path);
    server->pipe = pipe;
    server->event = event;
    server->sd = sd;
    if (arm_listen(server) != MW_OK) {
        CloseHandle(server->event);
        CloseHandle(server->pipe);
        LocalFree(server->sd);
        free(server);
        return MW_ERR_IO;
    }
    *out = server;
    return MW_OK;
}

mw_err mw_ipc_server_open_default(mw_ipc_server **out)
{
    char base[MW_IPC_PATH_MAX];
    unsigned char raw[MW_IPC_RANDOM_HEX / 2];
    int attempt;

    if (!out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (!default_pipe_base(base, sizeof base))
        return MW_ERR_RANGE;
    for (attempt = 0; attempt < 8; attempt++) {
        char path[MW_IPC_PATH_MAX];
        mw_ipc_server *server = NULL;
        mw_err rc;
        int n;
        size_t i;

        if (mw_random_bytes(raw, sizeof raw) != MW_OK)
            return MW_ERR_IO;
        n = snprintf(path, sizeof path, "%s.", base);
        if (n < 0 || (size_t)n >= sizeof path)
            return MW_ERR_RANGE;
        for (i = 0; i < sizeof raw; i++) {
            int w = snprintf(path + n, sizeof path - (size_t)n, "%02x",
                             raw[i]);

            if (w != 2)
                return MW_ERR_RANGE;
            n += w;
        }
        rc = mw_ipc_server_open(path, &server);
        if (rc != MW_OK)
            continue;
        if (!write_registry_pipe(path)) {
            mw_ipc_server_close(server);
            return MW_ERR_IO;
        }
        *out = server;
        return MW_OK;
    }
    return MW_ERR_IO;
}

int mw_ipc_server_fd(const mw_ipc_server *server)
{
    (void)server;
    return -1;
}

void *mw_ipc_server_event(const mw_ipc_server *server)
{
    return server ? (void *)server->event : NULL;
}

mw_err mw_ipc_server_accept_timeout(mw_ipc_server *server, int timeout_ms,
                                    mw_ipc_conn **out)
{
    mw_ipc_conn *conn = NULL;
    ULONGLONG deadline = 0;
    DWORD wait;

    if (!server || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (ensure_listener(server) != MW_OK) {
        SetEvent(server->event);
        return MW_ERR_IO;
    }
    if (timeout_ms >= 0)
        deadline = GetTickCount64() + (ULONGLONG)timeout_ms;
    if (!server->connect_ready) {
        wait = WaitForSingleObject(server->event,
                                   timeout_ms < 0 ? INFINITE
                                                  : remaining_ms(deadline));
        if (wait == WAIT_TIMEOUT)
            return MW_ERR_TIMEOUT;
        if (wait != WAIT_OBJECT_0) {
            drop_listener(server);
            SetEvent(server->event);
            return MW_ERR_IO;
        }
        {
            DWORD got = 0;
            DWORD err;

            server->connect_pending = 0;
            if (!GetOverlappedResult(server->pipe, &server->ov, &got,
                                     FALSE)) {
                err = GetLastError();
                if (err != ERROR_PIPE_CONNECTED) {
                    drop_listener(server);
                    SetEvent(server->event);
                    return MW_ERR_IO;
                }
            }
        }
        server->connect_ready = 1;
    }
    {
        HANDLE accepted = server->pipe;

        server->pipe = INVALID_HANDLE_VALUE;
        server->connect_pending = 0;
        server->connect_ready = 0;
        ResetEvent(server->event);
        if (!conn_alloc(accepted, 1, server, &conn)) {
            (void)DisconnectNamedPipe(accepted);
            CloseHandle(accepted);
            prepare_next_listener(server);
            return MW_ERR_NOMEM;
        }
        server->active_conns++;
        prepare_next_listener(server);
    }
    *out = conn;
    return MW_OK;
}

mw_err mw_ipc_server_accept(mw_ipc_server *server, mw_ipc_conn **out)
{
    return mw_ipc_server_accept_timeout(server, -1, out);
}

void mw_ipc_server_close(mw_ipc_server *server)
{
    if (!server || server->closing)
        return;
    server->closing = 1;
    drop_listener(server);
    if (server->event) {
        CloseHandle(server->event);
        server->event = NULL;
    }
    if (server->sd) {
        LocalFree(server->sd);
        server->sd = NULL;
    }
    if (server->active_conns == 0)
        free(server);
}

/* A medium-integrity same-user process can create a competing pipe while the
 * real service is stopped. Authenticate the server after connecting: the
 * production daemon runs as LocalSystem, while same-process test servers are
 * allowed for unit tests. Only the product's default endpoint shape (the
 * base name and its registry-published random suffix) carries that
 * impersonation boundary; explicit custom --socket test endpoints do not. */
static int pipe_server_is_trusted(HANDLE pipe, const char *path)
{
    ULONG pid = 0;
    HANDLE proc, token = NULL;
    TOKEN_USER *user = NULL;
    DWORD len = 0;
    int trusted = 0;

    if (!default_pipe_shape(path, strlen(path)))
        return 1;
    if (!GetNamedPipeServerProcessId(pipe, &pid) || pid == 0)
        return 0;
    if (pid == GetCurrentProcessId())
        return 1;
    proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    if (!proc)
        return 0;
    if (OpenProcessToken(proc, TOKEN_QUERY, &token)) {
        if (!GetTokenInformation(token, TokenUser, NULL, 0, &len) &&
            GetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 0)
            user = malloc(len);
        if (user && GetTokenInformation(token, TokenUser, user, len, &len) &&
            IsWellKnownSid(user->User.Sid, WinLocalSystemSid))
            trusted = 1;
        free(user);
        CloseHandle(token);
    }
    CloseHandle(proc);
    return trusted;
}

static mw_err client_connect_once(const char *path, int timeout_ms,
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
    pipe = CreateFileA(path, (DWORD)MW_IPC_CLIENT_ACCESS, 0, NULL,
                       OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (pipe == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
            return MW_ERR_NOTFOUND;
        if (err == ERROR_ACCESS_DENIED)
            return MW_ERR_PERM;
        return MW_ERR_IO;
    }
    if (!pipe_server_is_trusted(pipe, path)) {
        CloseHandle(pipe);
        return MW_ERR_PERM;
    }
    if (!conn_alloc(pipe, 0, NULL, &conn)) {
        CloseHandle(pipe);
        return MW_ERR_NOMEM;
    }
    conn->timeout_ms = timeout_ms;
    *out = conn;
    return MW_OK;
}

mw_err mw_ipc_client_connect_timeout(const char *path, int timeout_ms,
                                     mw_ipc_conn **out)
{
    char current[MW_IPC_PATH_MAX];
    mw_err rc;
    size_t plen;

    if (!out || timeout_ms <= 0)
        return MW_ERR_INVALID;
    *out = NULL;
    if (!path)
        return MW_ERR_INVALID;
    rc = client_connect_once(path, timeout_ms, out);
    if (rc == MW_OK)
        return MW_OK;
    plen = strlen(path);
    if (!default_pipe_shape(path, plen))
        return rc;
    if (!read_registry_pipe(current, sizeof current))
        return rc;
    if (strcmp(current, path) == 0)
        return rc;
    return client_connect_once(current, timeout_ms, out);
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

static int ensure_recv_buf(mw_ipc_conn *conn, size_t size)
{
    size_t want;
    uint8_t *grown;

    if (size <= conn->cap)
        return 1;
    want = size ? size : 1;
    grown = mw_realloc_array(conn->buf, want, 1);
    if (!grown)
        return 0;
    conn->buf = grown;
    conn->cap = want;
    return 1;
}

/* Returns 1 when the read completed synchronously, 0 when pending, -1 on
 * error (read_err set and read_event signaled so a waiter wakes). */
static int start_read_op(mw_ipc_conn *conn)
{
    uint8_t *dst;
    DWORD want;
    DWORD got = 0;
    BOOL ok;

    if (conn->frame_ready)
        return 1;
    if (conn->header_used < sizeof conn->header) {
        dst = conn->header + conn->header_used;
        want = (DWORD)(sizeof conn->header - conn->header_used);
    } else if (conn->body_used < conn->body_len) {
        dst = conn->buf + conn->body_used;
        want = (DWORD)(conn->body_len - conn->body_used);
    } else {
        conn->frame_ready = 1;
        SetEvent(conn->read_event);
        return 1;
    }
    memset(&conn->read_ov, 0, sizeof conn->read_ov);
    conn->read_ov.hEvent = conn->read_event;
    ResetEvent(conn->read_event);
    ok = ReadFile(conn->handle, dst, want, &got, &conn->read_ov);
    if (ok) {
        if (got == 0) {
            conn->read_err = MW_ERR_IO;
            SetEvent(conn->read_event);
            return -1;
        }
        if (conn->header_used < sizeof conn->header)
            conn->header_used += got;
        else
            conn->body_used += got;
        return 1;
    }
    if (GetLastError() == ERROR_IO_PENDING) {
        conn->read_pending = 1;
        return 0;
    }
    conn->read_err = MW_ERR_IO;
    SetEvent(conn->read_event);
    return -1;
}

static void arm_next_header_read(mw_ipc_conn *conn)
{
    for (;;) {
        int r;

        if (conn->read_pending || conn->read_err != MW_OK)
            break;
        if (conn->header_used >= sizeof conn->header) {
            SetEvent(conn->read_event);
            break;
        }
        r = start_read_op(conn);
        if (r <= 0)
            break;
    }
}

static mw_err process_nonblocking_read(mw_ipc_conn *conn)
{
    for (;;) {
        if (conn->read_err != MW_OK)
            return conn->read_err;
        if (conn->frame_ready)
            return MW_OK;
        if (conn->read_pending) {
            DWORD got = 0;

            if (!GetOverlappedResult(conn->handle, &conn->read_ov, &got,
                                     FALSE)) {
                if (GetLastError() == ERROR_IO_INCOMPLETE)
                    return MW_ERR_TIMEOUT;
                conn->read_pending = 0;
                conn->read_err = MW_ERR_IO;
                return MW_ERR_IO;
            }
            conn->read_pending = 0;
            ResetEvent(conn->read_event);
            if (got == 0) {
                conn->read_err = MW_ERR_IO;
                return MW_ERR_IO;
            }
            if (conn->header_used < sizeof conn->header)
                conn->header_used += got;
            else
                conn->body_used += got;
            continue;
        }
        if (conn->header_used < sizeof conn->header) {
            int r = start_read_op(conn);

            if (r < 0)
                return conn->read_err;
            if (r == 0)
                return MW_ERR_TIMEOUT;
            continue;
        }
        if (!conn->header_valid) {
            uint32_t size;

            if (get_u16(conn->header) != MW_IPC_FRAME_VERSION) {
                conn->read_err = MW_ERR_PARSE;
                return MW_ERR_PARSE;
            }
            size = get_u32(conn->header + 2);
            if (size > MW_IPC_MAX_BODY) {
                conn->read_err = MW_ERR_RANGE;
                return MW_ERR_RANGE;
            }
            if (!ensure_recv_buf(conn, size))
                return MW_ERR_NOMEM;
            conn->body_len = size;
            conn->body_used = 0;
            conn->header_valid = 1;
            if (size == 0) {
                conn->frame_ready = 1;
                return MW_OK;
            }
        }
        if (conn->body_used < conn->body_len) {
            int r = start_read_op(conn);

            if (r < 0)
                return conn->read_err;
            if (r == 0)
                return MW_ERR_TIMEOUT;
            continue;
        }
        conn->frame_ready = 1;
        return MW_OK;
    }
}

mw_err mw_ipc_conn_set_nonblocking(mw_ipc_conn *conn)
{
    if (!conn)
        return MW_ERR_INVALID;
    if (conn->nonblocking)
        return MW_OK;
    conn->nonblocking = 1;
    conn->read_pending = 0;
    conn->write_pending = 0;
    conn->header_used = 0;
    conn->header_valid = 0;
    conn->body_len = 0;
    conn->body_used = 0;
    conn->frame_ready = 0;
    conn->read_err = MW_OK;
    ResetEvent(conn->read_event);
    ResetEvent(conn->write_event);
    arm_next_header_read(conn);
    return MW_OK;
}

void *mw_ipc_conn_read_event(const mw_ipc_conn *conn)
{
    return conn ? (void *)conn->read_event : NULL;
}

void *mw_ipc_conn_write_event(const mw_ipc_conn *conn)
{
    return conn ? (void *)conn->write_event : NULL;
}

mw_err mw_ipc_conn_recv_nonblocking(mw_ipc_conn *conn, const void **body,
                                    size_t *len)
{
    mw_err rc;

    if (!conn || !body || !len)
        return MW_ERR_INVALID;
    *body = NULL;
    *len = 0;
    if (!conn->nonblocking)
        return MW_ERR_INVALID;
    rc = process_nonblocking_read(conn);
    if (rc != MW_OK)
        return rc;
    refresh_client_identity(conn);
    *body = conn->buf;
    *len = conn->body_len;
    conn->header_used = 0;
    conn->header_valid = 0;
    conn->body_len = 0;
    conn->body_used = 0;
    conn->frame_ready = 0;
    arm_next_header_read(conn);
    return MW_OK;
}

int mw_ipc_conn_has_pending_output(const mw_ipc_conn *conn)
{
    return conn && conn->out && conn->out_off < conn->out_len;
}

mw_err mw_ipc_conn_flush(mw_ipc_conn *conn)
{
    if (!conn)
        return MW_ERR_INVALID;
    if (!conn->nonblocking)
        return MW_OK;
    for (;;) {
        if (!conn->out || conn->out_off >= conn->out_len) {
            free(conn->out);
            conn->out = NULL;
            conn->out_len = 0;
            conn->out_off = 0;
            conn->write_pending = 0;
            ResetEvent(conn->write_event);
            return MW_OK;
        }
        if (conn->write_pending) {
            DWORD sent = 0;

            if (!GetOverlappedResult(conn->handle, &conn->write_ov, &sent,
                                     FALSE)) {
                if (GetLastError() == ERROR_IO_INCOMPLETE)
                    return MW_ERR_TIMEOUT;
                conn->write_pending = 0;
                return MW_ERR_IO;
            }
            conn->write_pending = 0;
            ResetEvent(conn->write_event);
            if (sent == 0)
                return MW_ERR_IO;
            conn->out_off += sent;
            if (conn->out_off >= conn->out_len)
                continue;
        } else {
            DWORD sent = 0;
            DWORD remaining = (DWORD)(conn->out_len - conn->out_off);
            BOOL ok;

            memset(&conn->write_ov, 0, sizeof conn->write_ov);
            conn->write_ov.hEvent = conn->write_event;
            ResetEvent(conn->write_event);
            ok = WriteFile(conn->handle, conn->out + conn->out_off,
                           remaining, &sent, &conn->write_ov);
            if (ok) {
                if (sent == 0)
                    return MW_ERR_IO;
                conn->out_off += sent;
                if (conn->out_off >= conn->out_len)
                    continue;
            } else {
                if (GetLastError() == ERROR_IO_PENDING) {
                    conn->write_pending = 1;
                    return MW_ERR_TIMEOUT;
                }
                return MW_ERR_IO;
            }
        }
    }
}

const mw_ipc_peer *mw_ipc_conn_peer(const mw_ipc_conn *conn)
{
    return conn ? &conn->peer : NULL;
}

int mw_ipc_conn_peer_trusted(const mw_ipc_conn *conn)
{
    return conn ? conn->peer_trusted : 0;
}

int mw_ipc_conn_peer_admin(const mw_ipc_conn *conn)
{
    return conn ? conn->peer_admin : 0;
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
    put_u16(header, MW_IPC_FRAME_VERSION);
    put_u32(header + 2, (uint32_t)len);
    if (conn->nonblocking) {
        uint8_t *queued;

        if (mw_ipc_conn_has_pending_output(conn))
            return MW_ERR_BUSY;
        if (len > SIZE_MAX - sizeof header)
            return MW_ERR_RANGE;
        queued = mw_calloc(sizeof header + len, 1);
        if (!queued)
            return MW_ERR_NOMEM;
        memcpy(queued, header, sizeof header);
        if (len > 0)
            memcpy(queued + sizeof header, body, len);
        conn->out = queued;
        conn->out_len = sizeof header + len;
        conn->out_off = 0;
        return mw_ipc_conn_flush(conn);
    }
    deadline = GetTickCount64() + (ULONGLONG)conn->timeout_ms;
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

    if (!conn || !body || !len || conn->nonblocking)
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
    refresh_client_identity(conn);
    *body = conn->buf;
    *len = (size_t)size;
    return MW_OK;
}

void mw_ipc_conn_close(mw_ipc_conn *conn)
{
    mw_ipc_server *server;

    if (!conn)
        return;
    server = conn->server;
    if (conn->handle && conn->handle != INVALID_HANDLE_VALUE) {
        if (conn->read_pending) {
            DWORD got = 0;

            (void)CancelIoEx(conn->handle, &conn->read_ov);
            (void)GetOverlappedResult(conn->handle, &conn->read_ov, &got,
                                      TRUE);
            conn->read_pending = 0;
        }
        if (conn->write_pending) {
            DWORD sent = 0;

            (void)CancelIoEx(conn->handle, &conn->write_ov);
            (void)GetOverlappedResult(conn->handle, &conn->write_ov, &sent,
                                      TRUE);
            conn->write_pending = 0;
        }
        (void)CancelIoEx(conn->handle, NULL);
        if (conn->from_server)
            (void)DisconnectNamedPipe(conn->handle);
        CloseHandle(conn->handle);
    }
    if (conn->event)
        CloseHandle(conn->event);
    if (conn->read_event)
        CloseHandle(conn->read_event);
    if (conn->write_event)
        CloseHandle(conn->write_event);
    free(conn->buf);
    free(conn->out);
    mw_memzero(conn, sizeof *conn);
    free(conn);
    if (server) {
        if (server->active_conns > 0)
            server->active_conns--;
        if (server->closing && server->active_conns == 0)
            free(server);
    }
}
