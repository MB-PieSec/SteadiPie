/* Windows service host and manager (M12.3). The service owns the named-pipe
 * IPC endpoint and keeps the timezone state in memory, restoring the original
 * zone on stop/shutdown. The manager commands register, start, stop, query
 * and remove the service; all require an elevated prompt. */
#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <mw/tz.h>
#include <mw/version.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <winsvc.h>

#define MW_SVC_WAIT_MS 10000u
#define MW_SVC_POLL_MS 100

static HANDLE g_stop_event;
static SERVICE_STATUS_HANDLE g_status_handle;
static SERVICE_STATUS g_status;

static void set_status(DWORD state, DWORD exit_code, DWORD wait_hint)
{
    static DWORD checkpoint;

    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = exit_code;
    g_status.dwServiceSpecificExitCode = 0;
    g_status.dwWaitHint = wait_hint;
    g_status.dwControlsAccepted =
        state == SERVICE_RUNNING ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
                                 : 0;
    checkpoint = state == SERVICE_RUNNING || state == SERVICE_STOPPED
                     ? 0
                     : checkpoint + 1;
    g_status.dwCheckPoint = checkpoint;
    if (g_status_handle)
        (void)SetServiceStatus(g_status_handle, &g_status);
}

static void WINAPI service_ctrl(DWORD control)
{
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        set_status(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        if (g_stop_event)
            SetEvent(g_stop_event);
    } else if (control == SERVICE_CONTROL_INTERROGATE) {
        if (g_status_handle)
            (void)SetServiceStatus(g_status_handle, &g_status);
    }
}

static void reply_error_code(mw_ipc_conn *conn, uint64_t id,
                             const char *code, const char *message)
{
    char buf[MW_IPC_MAX_ERROR + MW_IPC_MAX_CODE + 96];
    int n = snprintf(buf, sizeof buf,
                     "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":0,"
                     "\"" MW_IPC_F_CODE "\":\"%s\",\"" MW_IPC_F_ERROR
                     "\":\"%s\"}",
                     (unsigned long long)id, code, message);

    if (n > 0 && (size_t)n < sizeof buf)
        (void)mw_ipc_conn_send(conn, buf, (size_t)n);
}

static void reply_error(mw_ipc_conn *conn, uint64_t id, const char *message)
{
    reply_error_code(conn, id, MW_IPC_CODE_FAILED, message);
}

/* Version handshake (D1), same contract as the Linux daemon. */
static void reply_hello(mw_ipc_conn *conn, const mw_json_obj *req, uint64_t id)
{
    uint64_t protocol = 0;
    char buf[MW_IPC_MAX_VERSION + MW_IPC_MAX_ERROR + 128];
    int n;

    if (!mw_json_uint(req, MW_IPC_F_PROTOCOL, &protocol) ||
        protocol != MW_IPC_PROTO_VERSION) {
        n = snprintf(buf, sizeof buf,
                     "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":0,"
                     "\"" MW_IPC_F_CODE "\":\"" MW_IPC_CODE_VERSION_MISMATCH
                     "\",\"" MW_IPC_F_ERROR "\":\""
                     MW_IPC_ERR_VERSION_MISMATCH "\",\""
                     MW_IPC_F_PROTOCOL "\":%d,\"" MW_IPC_F_VERSION
                     "\":\"%s\"}",
                     (unsigned long long)id, (int)MW_IPC_PROTO_VERSION,
                     mw_version());
    } else {
        n = snprintf(buf, sizeof buf,
                     "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,"
                     "\"" MW_IPC_F_PROTOCOL "\":%d,\"" MW_IPC_F_VERSION
                     "\":\"%s\"}",
                     (unsigned long long)id, (int)MW_IPC_PROTO_VERSION,
                     mw_version());
    }
    if (n > 0 && (size_t)n < sizeof buf)
        (void)mw_ipc_conn_send(conn, buf, (size_t)n);
}

static void reply_ok(mw_ipc_conn *conn, uint64_t id)
{
    char buf[64];
    int n = snprintf(buf, sizeof buf, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1}",
                     (unsigned long long)id);

    if (n > 0 && (size_t)n < sizeof buf)
        (void)mw_ipc_conn_send(conn, buf, (size_t)n);
}

static void reply_status(mw_ipc_conn *conn, uint64_t id)
{
    char buf[256];
    int n = snprintf(buf, sizeof buf,
                     "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_PID "\":%lu,\"" MW_IPC_F_VERSION "\":\"%s\","
                     "\"" MW_IPC_F_STATUS "\":\"running\",\"" MW_IPC_F_IP "\":\"\",\"" MW_IPC_F_FAMILY "\":0,"
                     "\"" MW_IPC_F_TUNNEL "\":0,\"" MW_IPC_F_SINCE "\":0}",
                     (unsigned long long)id,
                     (unsigned long)GetCurrentProcessId(), mw_version());

    if (n > 0 && (size_t)n < sizeof buf)
        (void)mw_ipc_conn_send(conn, buf, (size_t)n);
}

static void reply_tz_status(mw_ipc_conn *conn, const mw_tz_state *tz,
                            uint64_t id)
{
    char current[MW_TZ_ID_MAX] = "";
    char buf[640];
    int n;

    if (tz->backend && tz->backend->get)
        (void)tz->backend->get(current, sizeof current);
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_READABLE "\":%d,\"" MW_IPC_F_CHANGED "\":%d,"
                 "\"" MW_IPC_F_REVERT_ON_EXIT "\":1,\"" MW_IPC_F_FOLLOW_PROFILE "\":0,"
                 "\"" MW_IPC_F_ORIGINAL "\":\"%s\",\"" MW_IPC_F_APPLIED "\":\"%s\",\"" MW_IPC_F_CURRENT "\":\"%s\"}",
                 (unsigned long long)id, tz->original[0] != '\0',
                 mw_tz_changed(tz), tz->original, tz->applied, current);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(conn, id, "timezone reply too large");
        return;
    }
    (void)mw_ipc_conn_send(conn, buf, (size_t)n);
}

static void handle_conn(mw_tz_state *tz, mw_ipc_conn *conn)
{
    const void *body = NULL;
    size_t len = 0;
    mw_json_obj req;
    const char *cmd;
    uint64_t id = 0;

    /* Reject tokens outside the interactive-user parity model (SYSTEM,
     * Administrators, interactive logon) before reading any request bytes
     * (BUG-108). The pipe DACL already restricts local interactive users and
     * rejects remote clients; this is the explicit peer-identity check. */
    if (!mw_ipc_conn_peer_trusted(conn))
        return;
    if (mw_ipc_conn_recv(conn, &body, &len) != MW_OK)
        return;
    /* The post-read impersonation refresh is authoritative; fail closed
     * before parsing or acting on any request if it changed the verdict. */
    if (!mw_ipc_conn_peer_trusted(conn))
        return;
    if (mw_json_parse(body, len, &req) != MW_OK) {
        reply_error_code(conn, 0, MW_IPC_CODE_BAD_REQUEST,
                         MW_IPC_ERR_BAD_REQUEST);
        return;
    }
    (void)mw_json_uint(&req, MW_IPC_F_ID, &id);
    cmd = mw_json_str(&req, MW_IPC_F_CMD);
    if (!cmd) {
        reply_error_code(conn, id, MW_IPC_CODE_MISSING_CMD,
                             MW_IPC_ERR_MISSING_CMD);
        return;
    }
    if (strcmp(cmd, MW_IPC_CMD_HELLO) == 0) {
        reply_hello(conn, &req, id);
    } else if (strcmp(cmd, MW_IPC_CMD_STATUS) == 0) {
        reply_status(conn, id);
    } else if (strcmp(cmd, MW_IPC_CMD_TZ_STATUS) == 0) {
        reply_tz_status(conn, tz, id);
    } else if (strcmp(cmd, MW_IPC_CMD_TZ_SET) == 0) {
        const char *zone = mw_json_str(&req, MW_IPC_F_ZONE);

        if (!zone) {
            reply_error(conn, id, "missing zone");
        } else if (mw_tz_apply(tz, zone) != MW_OK) {
            reply_error(conn, id, "cannot set timezone");
        } else {
            reply_ok(conn, id);
        }
    } else if (strcmp(cmd, MW_IPC_CMD_TZ_RESTORE) == 0) {
        if (mw_tz_restore(tz) != MW_OK)
            reply_error(conn, id, "cannot restore timezone");
        else
            reply_ok(conn, id);
    } else {
        reply_error_code(conn, id, MW_IPC_CODE_UNKNOWN_COMMAND,
                             MW_IPC_ERR_UNKNOWN_COMMAND);
    }
}

static DWORD WINAPI service_runtime(void)
{
    mw_ipc_server *ipc = NULL;
    mw_tz_state tz;
    char path[128];
    DWORD exit_code = NO_ERROR;

    mw_tz_state_init(&tz, &mw_tz_backend_win32);
    (void)mw_tz_capture(&tz);
    if (mw_ipc_default_path(path, sizeof path) != MW_OK ||
        mw_ipc_server_open(path, &ipc) != MW_OK) {
        exit_code = ERROR_SERVICE_SPECIFIC_ERROR;
    } else {
        set_status(SERVICE_RUNNING, NO_ERROR, 0);
        while (WaitForSingleObject(g_stop_event, 0) != WAIT_OBJECT_0) {
            mw_ipc_conn *conn = NULL;
            mw_err rc = mw_ipc_server_accept_timeout(ipc, 250, &conn);

            if (rc == MW_OK) {
                handle_conn(&tz, conn);
                mw_ipc_conn_close(conn);
            } else if (rc != MW_ERR_TIMEOUT) {
                exit_code = ERROR_SERVICE_SPECIFIC_ERROR;
                break;
            }
        }
        if (mw_tz_changed(&tz))
            (void)mw_tz_restore(&tz);
        mw_ipc_server_close(ipc);
    }
    if (exit_code != NO_ERROR)
        set_status(SERVICE_STOPPED, exit_code, 0);
    return exit_code;
}

static void WINAPI service_main(DWORD argc, LPSTR *argv)
{
    (void)argc;
    (void)argv;
    memset(&g_status, 0, sizeof g_status);
    g_status_handle = RegisterServiceCtrlHandlerA(MW_PRODUCT_SLUG,
                                                  service_ctrl);
    if (!g_status_handle)
        return;
    set_status(SERVICE_START_PENDING, NO_ERROR, 3000);
    g_stop_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!g_stop_event) {
        set_status(SERVICE_STOPPED, GetLastError(), 0);
        return;
    }
    (void)service_runtime();
    CloseHandle(g_stop_event);
    g_stop_event = NULL;
    set_status(SERVICE_STOPPED, NO_ERROR, 0);
}

static const char *state_name(DWORD state)
{
    switch (state) {
    case SERVICE_STOPPED: return "stopped";
    case SERVICE_START_PENDING: return "start pending";
    case SERVICE_STOP_PENDING: return "stop pending";
    case SERVICE_RUNNING: return "running";
    case SERVICE_CONTINUE_PENDING: return "continue pending";
    case SERVICE_PAUSE_PENDING: return "pause pending";
    case SERVICE_PAUSED: return "paused";
    }
    return "unknown";
}

static int wait_state(SC_HANDLE svc, DWORD want, DWORD *last)
{
    ULONGLONG start = GetTickCount64();
    SERVICE_STATUS_PROCESS ssp;

    for (;;) {
        DWORD needed = 0;

        memset(&ssp, 0, sizeof ssp);
        if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp,
                                  sizeof ssp, &needed)) {
            fprintf(stderr, "%s-win-svc: cannot query service: %lu\n",
                    MW_PRODUCT_SLUG, (unsigned long)GetLastError());
            return 0;
        }
        *last = ssp.dwCurrentState;
        if (ssp.dwCurrentState == want)
            return 1;
        if (ssp.dwCurrentState == SERVICE_STOPPED && want != SERVICE_STOPPED)
            return 0;
        if (GetTickCount64() - start >= MW_SVC_WAIT_MS)
            return 0;
        Sleep(MW_SVC_POLL_MS);
    }
}

static int cmd_install(void)
{
    SERVICE_DESCRIPTIONA desc;
    SC_HANDLE scm;
    SC_HANDLE svc;
    char exe[MAX_PATH];
    char bin[MAX_PATH + 3];
    DWORD n;

    scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        fprintf(stderr, "%s-win-svc: cannot open service manager (run"
                " elevated): %lu\n", MW_PRODUCT_SLUG,
                (unsigned long)GetLastError());
        return 1;
    }
    n = GetModuleFileNameA(NULL, exe, (DWORD)sizeof exe);
    if (n == 0 || n >= sizeof exe) {
        fprintf(stderr, "%s-win-svc: cannot locate executable\n",
                MW_PRODUCT_SLUG);
        CloseServiceHandle(scm);
        return 1;
    }
    (void)snprintf(bin, sizeof bin, "\"%s\"", exe);
    svc = CreateServiceA(scm, MW_PRODUCT_SLUG, MW_PRODUCT_NAME,
                         SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                         SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, bin, NULL,
                         NULL, NULL, NULL, NULL);
    if (!svc) {
        DWORD err = GetLastError();

        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_EXISTS) {
            fprintf(stderr, "%s-win-svc: service already installed\n",
                    MW_PRODUCT_SLUG);
            return 1;
        }
        fprintf(stderr, "%s-win-svc: cannot create service: %lu\n",
                MW_PRODUCT_SLUG, (unsigned long)err);
        return 1;
    }
    desc.lpDescription = "Keeps the network identity consistent and leak-free.";
    (void)ChangeServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    printf("installed %s\n", MW_PRODUCT_SLUG);
    return 0;
}

static int cmd_uninstall(void)
{
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE svc;
    SERVICE_STATUS_PROCESS st;
    DWORD last = 0;

    if (!scm) {
        fprintf(stderr, "%s-win-svc: cannot open service manager (run"
                " elevated): %lu\n", MW_PRODUCT_SLUG,
                (unsigned long)GetLastError());
        return 1;
    }
    svc = OpenServiceA(scm, MW_PRODUCT_SLUG,
                       SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!svc) {
        fprintf(stderr, "%s-win-svc: cannot open service: %lu\n",
                MW_PRODUCT_SLUG, (unsigned long)GetLastError());
        CloseServiceHandle(scm);
        return 1;
    }
    memset(&st, 0, sizeof st);
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&st,
                             sizeof st, NULL) &&
        st.dwCurrentState != SERVICE_STOPPED) {
        SERVICE_STATUS out;

        memset(&out, 0, sizeof out);
        (void)ControlService(svc, SERVICE_CONTROL_STOP, &out);
        (void)wait_state(svc, SERVICE_STOPPED, &last);
    }
    if (!DeleteService(svc)) {
        fprintf(stderr, "%s-win-svc: cannot delete service: %lu\n",
                MW_PRODUCT_SLUG, (unsigned long)GetLastError());
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return 1;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    printf("uninstalled %s\n", MW_PRODUCT_SLUG);
    return 0;
}

static int cmd_start(void)
{
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE svc;
    DWORD err;
    DWORD last = 0;

    if (!scm)
        goto scm_fail;
    svc = OpenServiceA(scm, MW_PRODUCT_SLUG, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) {
        fprintf(stderr, "%s-win-svc: cannot open service: %lu\n",
                MW_PRODUCT_SLUG, (unsigned long)GetLastError());
        CloseServiceHandle(scm);
        return 1;
    }
    if (!StartServiceA(svc, 0, NULL)) {
        err = GetLastError();
        if (err != ERROR_SERVICE_ALREADY_RUNNING) {
            fprintf(stderr, "%s-win-svc: cannot start service: %lu\n",
                    MW_PRODUCT_SLUG, (unsigned long)err);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return 1;
        }
    }
    if (!wait_state(svc, SERVICE_RUNNING, &last)) {
        fprintf(stderr, "%s-win-svc: service did not reach running (%s)\n",
                MW_PRODUCT_SLUG, state_name(last));
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return 1;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    printf("running %s\n", MW_PRODUCT_SLUG);
    return 0;

scm_fail:
    fprintf(stderr, "%s-win-svc: cannot open service manager (run elevated):"
            " %lu\n", MW_PRODUCT_SLUG, (unsigned long)GetLastError());
    return 1;
}

static int cmd_stop(void)
{
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE svc;
    SERVICE_STATUS st;
    DWORD err;
    DWORD last = 0;

    if (!scm)
        goto scm_fail;
    svc = OpenServiceA(scm, MW_PRODUCT_SLUG, SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!svc) {
        fprintf(stderr, "%s-win-svc: cannot open service: %lu\n",
                MW_PRODUCT_SLUG, (unsigned long)GetLastError());
        CloseServiceHandle(scm);
        return 1;
    }
    memset(&st, 0, sizeof st);
    if (!ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
        err = GetLastError();
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_NOT_ACTIVE) {
            printf("stopped %s\n", MW_PRODUCT_SLUG);
            return 0;
        }
        fprintf(stderr, "%s-win-svc: cannot stop service: %lu\n",
                MW_PRODUCT_SLUG, (unsigned long)err);
        return 1;
    }
    if (!wait_state(svc, SERVICE_STOPPED, &last)) {
        fprintf(stderr, "%s-win-svc: service did not stop (%s)\n",
                MW_PRODUCT_SLUG, state_name(last));
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return 1;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    printf("stopped %s\n", MW_PRODUCT_SLUG);
    return 0;

scm_fail:
    fprintf(stderr, "%s-win-svc: cannot open service manager (run elevated):"
            " %lu\n", MW_PRODUCT_SLUG, (unsigned long)GetLastError());
    return 1;
}

static int cmd_status(void)
{
    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE svc;
    SERVICE_STATUS_PROCESS ssp;
    DWORD needed = 0;

    if (!scm)
        goto scm_fail;
    svc = OpenServiceA(scm, MW_PRODUCT_SLUG, SERVICE_QUERY_STATUS);
    if (!svc) {
        fprintf(stderr, "%s-win-svc: cannot open service: %lu\n",
                MW_PRODUCT_SLUG, (unsigned long)GetLastError());
        CloseServiceHandle(scm);
        return 1;
    }
    memset(&ssp, 0, sizeof ssp);
    if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp,
                              sizeof ssp, &needed)) {
        fprintf(stderr, "%s-win-svc: cannot query service: %lu\n",
                MW_PRODUCT_SLUG, (unsigned long)GetLastError());
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return 1;
    }
    printf("state: %s (pid %lu)\n", state_name(ssp.dwCurrentState),
           (unsigned long)ssp.dwProcessId);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 0;

scm_fail:
    fprintf(stderr, "%s-win-svc: cannot open service manager (run elevated):"
            " %lu\n", MW_PRODUCT_SLUG, (unsigned long)GetLastError());
    return 1;
}

static void usage(void)
{
    fprintf(stderr,
            "%s-win-svc install | uninstall | start | stop | status\n"
            "  -h, --help  show this usage and exit.\n",
            MW_PRODUCT_SLUG);
}

int main(int argc, char **argv)
{
    SERVICE_TABLE_ENTRYA table[] = {
        { (LPSTR)MW_PRODUCT_SLUG, service_main },
        { NULL, NULL },
    };
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage();
            return 0;
        }
    }
    if (argc < 2) {
        if (!StartServiceCtrlDispatcherA(table)) {
            fprintf(stderr, "%s-win-svc: this executable is started by the"
                    " Windows service manager; use install/start/stop/status"
                    " from an elevated prompt\n", MW_PRODUCT_SLUG);
            return 1;
        }
        return 0;
    }
    if (strcmp(argv[1], "install") == 0 && argc == 2)
        return cmd_install();
    if (strcmp(argv[1], "uninstall") == 0 && argc == 2)
        return cmd_uninstall();
    if (strcmp(argv[1], "start") == 0 && argc == 2)
        return cmd_start();
    if (strcmp(argv[1], "stop") == 0 && argc == 2)
        return cmd_stop();
    if (strcmp(argv[1], "status") == 0 && argc == 2)
        return cmd_status();
    usage();
    return 2;
}
