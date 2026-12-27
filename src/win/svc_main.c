/* Windows service host and manager (M12.3). The service owns the named-pipe
 * IPC endpoint and keeps the timezone state in memory, restoring the original
 * zone on stop/shutdown. The manager commands register, start, stop, query
 * and remove the service; all require an elevated prompt. */
#include <mw/branding.h>
#include <mw/eventlog.h>
#include <mw/fw.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <mw/netmon.h>
#include <mw/tz.h>
#include <mw/version.h>
#include <mw/win_dns.h>
#include <mw/win_path.h>
#include <mw/win_service.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <winsvc.h>

#define MW_SVC_WAIT_MS 10000u
#define MW_SVC_POLL_MS 100
#define MW_SVC_EXIT_STARTUP 1u
#define MW_SVC_EXIT_IPC     2u
#define MW_SVC_EXIT_STOP    3u

static HANDLE g_stop_event;
static SERVICE_STATUS_HANDLE g_status_handle;
static SERVICE_STATUS g_status;

static void set_status(DWORD state, DWORD exit_code, DWORD wait_hint)
{
    static DWORD checkpoint;

    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    if (exit_code == NO_ERROR) {
        g_status.dwWin32ExitCode = NO_ERROR;
        g_status.dwServiceSpecificExitCode = 0;
    } else {
        g_status.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        g_status.dwServiceSpecificExitCode = exit_code;
    }
    g_status.dwWaitHint = wait_hint;
    g_status.dwControlsAccepted =
        state == SERVICE_RUNNING
            ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN |
               SERVICE_ACCEPT_POWEREVENT)
            : 0;
    checkpoint = state == SERVICE_RUNNING || state == SERVICE_STOPPED
                     ? 0
                     : checkpoint + 1;
    g_status.dwCheckPoint = checkpoint;
    if (g_status_handle)
        (void)SetServiceStatus(g_status_handle, &g_status);
}

static DWORD WINAPI service_ctrl_ex(DWORD control, DWORD event_type,
                                    LPVOID event_data, LPVOID context)
{
    (void)event_data;
    (void)context;
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        set_status(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        if (g_stop_event)
            SetEvent(g_stop_event);
    } else if (control == SERVICE_CONTROL_INTERROGATE) {
        if (g_status_handle)
            (void)SetServiceStatus(g_status_handle, &g_status);
    } else if (control == SERVICE_CONTROL_POWEREVENT) {
        /* Keep running across suspend/resume; shutdown still arrives as a
         * separate SERVICE_CONTROL_SHUTDOWN and takes the clean-stop path. */
        (void)event_type;
        if (g_status_handle)
            (void)SetServiceStatus(g_status_handle, &g_status);
    }
    return NO_ERROR;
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
    if (mw_win_service_cmd_requires_admin(cmd) &&
        !mw_ipc_conn_peer_admin(conn)) {
        reply_error_code(conn, id, MW_IPC_CODE_COMMAND_NOT_ALLOWED,
                         MW_IPC_ERR_COMMAND_NOT_ALLOWED);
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
    } else if (strcmp(cmd, MW_IPC_CMD_SERVICE_STOP) == 0) {
        const void *ignored = NULL;
        size_t ignored_len = 0;

        reply_ok(conn, id);
        set_status(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        /* Let the client read the reply/close (or bound the wait) before the
         * runtime disconnects the pipe and exits. */
        (void)mw_ipc_conn_set_timeout_ms(conn, 500);
        (void)mw_ipc_conn_recv(conn, &ignored, &ignored_len);
        if (g_stop_event)
            SetEvent(g_stop_event);
        return;
    } else {
        reply_error_code(conn, id, MW_IPC_CODE_UNKNOWN_COMMAND,
                             MW_IPC_ERR_UNKNOWN_COMMAND);
    }
}

struct svc_stop_ctx {
    mw_tz_state *tz;
    const char *data;
};

static mw_err stop_restore_dns(void *ctx)
{
    struct svc_stop_ctx *s = ctx;

    if (!s || !s->data)
        return MW_ERR_INVALID;
    return mw_win_dns_takeover_restore(s->data);
}

static mw_err stop_restore_tz(void *ctx)
{
    struct svc_stop_ctx *s = ctx;
    mw_tz_state *tz = s ? s->tz : NULL;

    if (!tz || !mw_tz_changed(tz))
        return MW_OK;
    return mw_tz_restore(tz);
}

static mw_err stop_disarm_wfp(void *ctx)
{
    mw_fw_backend *fw = NULL;
    mw_err rc;
    int armed = 0;

    (void)ctx;
    rc = mw_fw_open("wfp", &fw);
    if (rc != MW_OK)
        return rc;
    rc = mw_fw_is_armed(fw, &armed);
    if (rc == MW_OK && armed)
        rc = mw_fw_clear(fw);
    mw_fw_close(fw);
    return rc;
}

static DWORD WINAPI service_runtime(void)
{
    mw_ipc_server *ipc = NULL;
    mw_eventlog *log = NULL;
    mw_netmon *mon = NULL;
    mw_tz_state tz;
    struct svc_stop_ctx stop_ctx;
    mw_svc_stop_ops stop_ops = { stop_restore_dns, stop_restore_tz,
                                 stop_disarm_wfp };
    unsigned failed_mask = 0;
    int clean_stop = 0;
    char data[1024];
    char logs[1024];
    char log_path[1200];
    char path[128];
    DWORD exit_code = NO_ERROR;
    mw_err rc;

    mw_tz_state_init(&tz, &mw_tz_backend_win32);
    (void)mw_tz_capture(&tz);
    if (mw_win_service_prepare_paths(data, sizeof data, logs, sizeof logs) !=
            MW_OK ||
        mw_win_path_join(logs, "events.log", log_path,
                         sizeof log_path) != MW_OK ||
        mw_eventlog_open(log_path, &log) != MW_OK)
        return MW_SVC_EXIT_STARTUP;
    (void)mw_eventlog_write(log, MW_LOG_INFO,
                            "service started (pid %lu)",
                            (unsigned long)GetCurrentProcessId());
    /* A crash-left per-interface DNS takeover journal must be restored before
     * the service starts accepting work; restart on failure lets SCM retry. */
    rc = mw_win_dns_takeover_recover(data);
    if (rc != MW_OK) {
        (void)mw_eventlog_write(log, MW_LOG_ERROR,
                                "cannot recover DNS takeover journal: %s",
                                mw_strerror(rc));
        mw_eventlog_close(log);
        return MW_SVC_EXIT_STARTUP;
    }
    if (mw_netmon_open(&mon) != MW_OK) {
        mon = NULL;
        (void)mw_eventlog_write(log, MW_LOG_WARN,
                                "network monitor unavailable; DNS reapply on"
                                " network changes disabled");
    }
    stop_ctx.tz = &tz;
    stop_ctx.data = data;

    if (mw_ipc_default_path(path, sizeof path) != MW_OK ||
        mw_ipc_server_open(path, &ipc) != MW_OK) {
        exit_code = MW_SVC_EXIT_IPC;
        (void)mw_eventlog_write(log, MW_LOG_ERROR,
                                "service cannot open IPC endpoint");
    } else {
        set_status(SERVICE_RUNNING, NO_ERROR, 0);
        while (WaitForSingleObject(g_stop_event, 0) != WAIT_OBJECT_0) {
            mw_ipc_conn *conn = NULL;
            mw_err arc = mw_ipc_server_accept_timeout(ipc, 250, &conn);

            if (arc == MW_OK) {
                handle_conn(&tz, conn);
                mw_ipc_conn_close(conn);
            } else if (arc != MW_ERR_TIMEOUT) {
                exit_code = MW_SVC_EXIT_IPC;
                (void)mw_eventlog_write(log, MW_LOG_ERROR,
                                        "service IPC accept failed");
                break;
            }
            if (mon) {
                unsigned events = 0;

                if (mw_netmon_poll(mon, &events) == MW_OK && events != 0) {
                    mw_err drc = mw_win_dns_takeover_reapply(data);

                    if (drc != MW_OK)
                        (void)mw_eventlog_write(
                            log, MW_LOG_ERROR,
                            "DNS takeover reapply failed: %s",
                            mw_strerror(drc));
                }
            }
        }
        mw_ipc_server_close(ipc);
        clean_stop = WaitForSingleObject(g_stop_event, 0) == WAIT_OBJECT_0;
    }
    if (mon)
        mw_netmon_close(mon);

    /* Fatal startup/IPC failure is not a clean stop: restore timezone/DNS but
     * leave firewall rules fail-closed (do not disarm WFP). */
    if (!clean_stop)
        stop_ops.disarm_firewall = NULL;
    rc = mw_win_service_clean_stop(&stop_ops, &stop_ctx, &failed_mask);
    if (clean_stop && rc == MW_OK) {
        (void)mw_eventlog_write(log, MW_LOG_INFO,
                                "service stopped cleanly");
    } else {
        if (clean_stop)
            exit_code = MW_SVC_EXIT_STOP;
        (void)mw_eventlog_write(
            log, MW_LOG_ERROR,
            "service stopped without a clean stop (failed mask %u, exit %lu)",
            failed_mask, (unsigned long)exit_code);
    }
    mw_eventlog_close(log);
    return exit_code;
}

static void WINAPI service_main(DWORD argc, LPSTR *argv)
{
    DWORD exit_code;

    (void)argc;
    (void)argv;
    memset(&g_status, 0, sizeof g_status);
    g_stop_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!g_stop_event)
        return;
    g_status_handle = RegisterServiceCtrlHandlerExA(MW_PRODUCT_SLUG,
                                                    service_ctrl_ex, NULL);
    if (!g_status_handle) {
        CloseHandle(g_stop_event);
        g_stop_event = NULL;
        return;
    }
    set_status(SERVICE_START_PENDING, NO_ERROR, 3000);
    exit_code = service_runtime();
    CloseHandle(g_stop_event);
    g_stop_event = NULL;
    set_status(SERVICE_STOPPED, exit_code, 0);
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

static int configure_service(SC_HANDLE svc)
{
    SERVICE_DESCRIPTIONA desc;
    SC_ACTION actions[3];
    SERVICE_FAILURE_ACTIONSA failure;
    SERVICE_FAILURE_ACTIONS_FLAG failure_flag;
    SERVICE_DELAYED_AUTO_START_INFO delayed;

    memset(&desc, 0, sizeof desc);
    desc.lpDescription = "Keeps the network identity consistent and leak-free.";
    if (!ChangeServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, &desc))
        goto fail;
    memset(actions, 0, sizeof actions);
    actions[0].Type = SC_ACTION_RESTART;
    actions[0].Delay = 5000;
    actions[1].Type = SC_ACTION_RESTART;
    actions[1].Delay = 15000;
    actions[2].Type = SC_ACTION_RESTART;
    actions[2].Delay = 60000;
    memset(&failure, 0, sizeof failure);
    failure.dwResetPeriod = 86400;
    failure.cActions = 3;
    failure.lpsaActions = actions;
    if (!ChangeServiceConfig2A(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &failure))
        goto fail;
    memset(&failure_flag, 0, sizeof failure_flag);
    failure_flag.fFailureActionsOnNonCrashFailures = TRUE;
    if (!ChangeServiceConfig2A(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                               &failure_flag))
        goto fail;
    memset(&delayed, 0, sizeof delayed);
    delayed.fDelayedAutostart = TRUE;
    if (!ChangeServiceConfig2A(svc, SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                               &delayed))
        goto fail;
    return 0;

fail:
    fprintf(stderr, "%s-win-svc: cannot configure service recovery: %lu\n",
            MW_PRODUCT_SLUG, (unsigned long)GetLastError());
    return 1;
}

static int cmd_install(void)
{
    SC_HANDLE scm;
    SC_HANDLE svc;
    char exe[MAX_PATH];
    char bin[MAX_PATH + 3];
    char data[1024];
    char logs[1024];
    DWORD n;
    DWORD err;
    int created = 0;

    if (mw_win_service_prepare_paths(data, sizeof data, logs, sizeof logs) !=
        MW_OK) {
        fprintf(stderr, "%s-win-svc: cannot prepare service data/log paths\n",
                MW_PRODUCT_SLUG);
        return 1;
    }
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
        err = GetLastError();
        if (err != ERROR_SERVICE_EXISTS) {
            fprintf(stderr, "%s-win-svc: cannot create service: %lu\n",
                    MW_PRODUCT_SLUG, (unsigned long)err);
            CloseServiceHandle(scm);
            return 1;
        }
        svc = OpenServiceA(scm, MW_PRODUCT_SLUG,
                           SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS |
                               SERVICE_START | SERVICE_STOP | DELETE);
        if (!svc) {
            fprintf(stderr, "%s-win-svc: cannot open existing service: %lu\n",
                    MW_PRODUCT_SLUG, (unsigned long)GetLastError());
            CloseServiceHandle(scm);
            return 1;
        }
        if (!ChangeServiceConfigA(svc, SERVICE_WIN32_OWN_PROCESS,
                                  SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                  bin, NULL, NULL, NULL, NULL, NULL,
                                  MW_PRODUCT_NAME)) {
            fprintf(stderr,
                    "%s-win-svc: cannot update service configuration: %lu\n",
                    MW_PRODUCT_SLUG, (unsigned long)GetLastError());
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return 1;
        }
    } else {
        created = 1;
    }
    if (configure_service(svc) != 0) {
        if (created)
            (void)DeleteService(svc);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return 1;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    printf("%s %s\n", created ? "installed" : "updated", MW_PRODUCT_SLUG);
    return 0;
}

static int restore_dns_at_or_report(const char *data_dir)
{
    char data[1024];
    const char *path = data_dir;
    mw_err rc;

    if (!path) {
        rc = mw_win_paths_machine_data(data, sizeof data);
        if (rc != MW_OK) {
            fprintf(stderr, "%s-win-svc: cannot locate service data: %s\n",
                    MW_PRODUCT_SLUG, mw_strerror(rc));
            return 1;
        }
        path = data;
    }
    rc = mw_win_dns_takeover_restore(path);
    if (rc != MW_OK) {
        fprintf(stderr, "%s-win-svc: cannot restore system DNS: %s\n",
                MW_PRODUCT_SLUG, mw_strerror(rc));
        return 1;
    }
    return 0;
}

static int restore_dns_or_report(void)
{
    return restore_dns_at_or_report(NULL);
}

static int cmd_dns_restore(const char *data_dir)
{
    int running = 0;
    mw_err rc;

    if (!data_dir) {
        rc = mw_win_service_query_running(&running);
        if (rc != MW_OK) {
            fprintf(stderr, "%s-win-svc: cannot query service state: %s\n",
                    MW_PRODUCT_SLUG, mw_strerror(rc));
            return 1;
        }
        if (running) {
            fprintf(stderr, "%s-win-svc: service is running; stop it before"
                    " restoring DNS\n", MW_PRODUCT_SLUG);
            return 1;
        }
    }
    if (restore_dns_at_or_report(data_dir) != 0)
        return 1;
    printf("%s DNS restored (no journal or originals restored)\n",
           MW_PRODUCT_SLUG);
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
        DWORD err = GetLastError();

        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) {
            if (restore_dns_or_report() != 0)
                return 1;
            if (mw_win_service_cleanup_paths() != MW_OK) {
                fprintf(stderr, "%s-win-svc: cannot clean service data\n",
                        MW_PRODUCT_SLUG);
                return 1;
            }
            printf("uninstalled %s\n", MW_PRODUCT_SLUG);
            return 0;
        }
        fprintf(stderr, "%s-win-svc: cannot open service: %lu\n",
                MW_PRODUCT_SLUG, (unsigned long)err);
        return 1;
    }
    memset(&st, 0, sizeof st);
    if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&st,
                              sizeof st, NULL)) {
        fprintf(stderr, "%s-win-svc: cannot query service status: %lu\n",
                MW_PRODUCT_SLUG, (unsigned long)GetLastError());
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return 1;
    }
    if (st.dwCurrentState != SERVICE_STOPPED) {
        SERVICE_STATUS out;

        memset(&out, 0, sizeof out);
        (void)ControlService(svc, SERVICE_CONTROL_STOP, &out);
        if (!wait_state(svc, SERVICE_STOPPED, &last)) {
            fprintf(stderr, "%s-win-svc: service did not stop for uninstall\n",
                    MW_PRODUCT_SLUG);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return 1;
        }
    }
    if (!DeleteService(svc)) {
        DWORD err = GetLastError();

        if (err != ERROR_SERVICE_MARKED_FOR_DELETE) {
            fprintf(stderr, "%s-win-svc: cannot delete service: %lu\n",
                    MW_PRODUCT_SLUG, (unsigned long)err);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return 1;
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (restore_dns_or_report() != 0)
        return 1;
    if (mw_win_service_cleanup_paths() != MW_OK) {
        fprintf(stderr, "%s-win-svc: cannot clean service data\n",
                MW_PRODUCT_SLUG);
        return 1;
    }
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
            "%s-win-svc install | uninstall | start | stop | status |"
            " dns-restore [DATA_DIR]\n"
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
    if (strcmp(argv[1], "dns-restore") == 0 && argc == 2)
        return cmd_dns_restore(NULL);
    if (strcmp(argv[1], "dns-restore") == 0 && argc == 3 &&
        argv[2][0] != '\0')
        return cmd_dns_restore(argv[2]);
    usage();
    return 2;
}
