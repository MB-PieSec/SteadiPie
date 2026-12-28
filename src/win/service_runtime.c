#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "../common/win32_internal.h"
#include <mw/branding.h>
#include <mw/ipc_proto.h>
#include <mw/atomic_file.h>
#include <mw/fw.h>
#include <mw/win_service.h>
#include <mw/win_path.h>
#include <windows.h>
#include <winsvc.h>
#include <stdio.h>
#include <string.h>

mw_err mw_win_service_clean_stop(const mw_svc_stop_ops *ops, void *ctx,
                                 unsigned *failed_mask)
{
    unsigned mask = 0;
    mw_err result = MW_OK;

    if (failed_mask)
        *failed_mask = 0;
    if (!ops)
        return MW_ERR_INVALID;
    if (ops->restore_dns && ops->restore_dns(ctx) != MW_OK) {
        mask |= MW_SVC_STOP_DNS_FAILED;
        result = MW_ERR_IO;
    }
    if (ops->restore_timezone && ops->restore_timezone(ctx) != MW_OK) {
        mask |= MW_SVC_STOP_TZ_FAILED;
        result = MW_ERR_IO;
    }
    if (ops->disarm_firewall && ops->disarm_firewall(ctx) != MW_OK) {
        mask |= MW_SVC_STOP_WFP_FAILED;
        result = MW_ERR_IO;
    }
    if (failed_mask)
        *failed_mask = mask;
    return result;
}

int mw_win_service_cmd_requires_admin(const char *cmd)
{
    if (!cmd)
        return 0;
    return strcmp(cmd, MW_IPC_CMD_SERVICE_STOP) == 0 ||
           strcmp(cmd, MW_IPC_CMD_TZ_SET) == 0 ||
           strcmp(cmd, MW_IPC_CMD_TZ_RESTORE) == 0 ||
           strcmp(cmd, MW_IPC_CMD_TZ_SETTINGS) == 0;
}

mw_err mw_win_service_prepare_paths_at(const char *data, const char *logs)
{
    mw_err rc;

    if (!data || !logs || data[0] == '\0' || logs[0] == '\0')
        return MW_ERR_INVALID;
    rc = mw_win_path_mkdir_private(data);
    if (rc != MW_OK)
        return rc;
    return mw_win_path_mkdir_private(logs);
}

mw_err mw_win_service_prepare_paths(char *data, size_t data_cap,
                                    char *logs, size_t logs_cap)
{
    char data_path[1024];
    char logs_path[1024];
    mw_err rc;

    if (!data || data_cap == 0 || !logs || logs_cap == 0)
        return MW_ERR_INVALID;
    data[0] = '\0';
    logs[0] = '\0';
    rc = mw_win_paths_machine_data(data_path, sizeof data_path);
    if (rc != MW_OK)
        return rc;
    rc = mw_win_paths_logs(logs_path, sizeof logs_path);
    if (rc != MW_OK)
        return rc;
    if (strlen(data_path) >= data_cap || strlen(logs_path) >= logs_cap)
        return MW_ERR_RANGE;
    rc = mw_win_service_prepare_paths_at(data_path, logs_path);
    if (rc != MW_OK)
        return rc;
    (void)snprintf(data, data_cap, "%s", data_path);
    (void)snprintf(logs, logs_cap, "%s", logs_path);
    return MW_OK;
}

static mw_err open_verified_dir_if_present(const char *path, HANDLE *out)
{
    wchar_t *wide = NULL;
    BY_HANDLE_FILE_INFORMATION info;
    DWORD err;
    mw_err rc;
    HANDLE h;

    *out = INVALID_HANDLE_VALUE;
    if (!path || path[0] == '\0')
        return MW_ERR_INVALID;
    rc = mw_win_wide_alloc(path, &wide);
    if (rc != MW_OK)
        return rc;
    h = CreateFileW(wide, FILE_LIST_DIRECTORY | DELETE |
                              FILE_READ_ATTRIBUTES | FILE_TRAVERSE |
                              READ_CONTROL | SYNCHRONIZE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    NULL);
    err = GetLastError();
    free(wide);
    if (h == INVALID_HANDLE_VALUE) {
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
            return MW_ERR_NOTFOUND;
        return MW_ERR_IO;
    }
    rc = mw_win_handle_not_reparse(h);
    if (rc == MW_OK)
        rc = mw_win_handle_owner_trusted(h);
    if (rc == MW_OK)
        rc = mw_win_handle_dacl_safe(h);
    if (rc == MW_OK &&
        (!GetFileInformationByHandle(h, &info) ||
         (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0))
        rc = MW_ERR_IO;
    if (rc != MW_OK) {
        CloseHandle(h);
        return MW_ERR_IO;
    }
    *out = h;
    return MW_OK;
}

static mw_err delete_log_in_verified_dir(HANDLE dir)
{
    wchar_t *dir_path = NULL;
    wchar_t *full = NULL;
    HANDLE h;
    DWORD err;
    BY_HANDLE_FILE_INFORMATION info;
    mw_err rc;

    rc = mw_win_final_path(dir, &dir_path);
    if (rc != MW_OK)
        return rc;
    rc = mw_win_join_wide_leaf(dir_path, "events.log", &full);
    free(dir_path);
    if (rc != MW_OK)
        return rc;
    h = CreateFileW(full, DELETE | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        free(full);
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
            return MW_OK;
        return MW_ERR_IO;
    }
    rc = mw_win_handle_not_reparse(h);
    if (rc == MW_OK &&
        (!GetFileInformationByHandle(h, &info) ||
         (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0))
        rc = MW_ERR_IO;
    CloseHandle(h);
    if (rc == MW_OK && !DeleteFileW(full)) {
        err = GetLastError();
        if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND)
            rc = MW_ERR_IO;
    }
    free(full);
    return rc;
}

static mw_err remove_verified_dir(HANDLE *dir)
{
    wchar_t *final_path = NULL;
    mw_err rc = mw_win_final_path(*dir, &final_path);

    CloseHandle(*dir);
    *dir = INVALID_HANDLE_VALUE;
    if (rc != MW_OK)
        return rc;
    if (!RemoveDirectoryW(final_path)) {
        DWORD err = GetLastError();

        if (err != ERROR_DIR_NOT_EMPTY && err != ERROR_FILE_NOT_FOUND &&
            err != ERROR_PATH_NOT_FOUND) {
            free(final_path);
            return MW_ERR_IO;
        }
    }
    free(final_path);
    return MW_OK;
}

mw_err mw_win_service_cleanup_paths_at(const char *data, const char *logs)
{
    HANDLE h_data = INVALID_HANDLE_VALUE;
    HANDLE h_logs = INVALID_HANDLE_VALUE;
    mw_err rc;

    rc = open_verified_dir_if_present(data, &h_data);
    if (rc != MW_OK && rc != MW_ERR_NOTFOUND)
        return MW_ERR_IO;
    rc = open_verified_dir_if_present(logs, &h_logs);
    if (rc != MW_OK && rc != MW_ERR_NOTFOUND) {
        if (h_data != INVALID_HANDLE_VALUE)
            CloseHandle(h_data);
        return MW_ERR_IO;
    }
    if (h_logs != INVALID_HANDLE_VALUE) {
        rc = delete_log_in_verified_dir(h_logs);
        if (rc != MW_OK) {
            CloseHandle(h_logs);
            if (h_data != INVALID_HANDLE_VALUE)
                CloseHandle(h_data);
            return MW_ERR_IO;
        }
        rc = remove_verified_dir(&h_logs);
        if (rc != MW_OK) {
            if (h_data != INVALID_HANDLE_VALUE)
                CloseHandle(h_data);
            return MW_ERR_IO;
        }
    }
    if (h_data != INVALID_HANDLE_VALUE)
        rc = remove_verified_dir(&h_data);
    else
        rc = MW_OK;
    return rc;
}

mw_err mw_win_service_query_running(int *running)
{
    SC_HANDLE scm = NULL, svc = NULL;
    SERVICE_STATUS status;
    DWORD err;
    mw_err rc = MW_OK;

    if (!running)
        return MW_ERR_INVALID;
    *running = 0;
    scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm)
        return MW_ERR_IO;
    svc = OpenServiceA(scm, MW_PRODUCT_SLUG, SERVICE_QUERY_STATUS);
    if (!svc) {
        err = GetLastError();
        CloseServiceHandle(scm);
        return err == ERROR_SERVICE_DOES_NOT_EXIST ? MW_OK : MW_ERR_IO;
    }
    memset(&status, 0, sizeof status);
    if (!QueryServiceStatus(svc, &status))
        rc = MW_ERR_IO;
    else if (status.dwCurrentState != SERVICE_STOPPED)
        *running = 1;
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return rc;
}

mw_err mw_win_service_cleanup_paths(void)
{
    char data[1024];
    char logs[1024];
    mw_err rc = mw_win_paths_machine_data(data, sizeof data);

    if (rc != MW_OK)
        return rc;
    rc = mw_win_paths_logs(logs, sizeof logs);
    if (rc != MW_OK)
        return rc;
    return mw_win_service_cleanup_paths_at(data, logs);
}

static mw_err set_marker_admin_acl(const char *path)
{
    wchar_t *wide = NULL;
    HANDLE h;
    mw_err rc = mw_win_wide_alloc(path, &wide);

    if (rc != MW_OK)
        return rc;
    h = CreateFileW(wide, READ_CONTROL | WRITE_DAC | WRITE_OWNER,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    free(wide);
    if (h == INVALID_HANDLE_VALUE)
        return MW_ERR_IO;
    rc = mw_win_handle_not_reparse(h);
    if (rc == MW_OK)
        rc = mw_win_set_admin_dacl(h, 0);
    CloseHandle(h);
    return rc;
}

mw_err mw_win_local_disarm_mark_at(const char *data_dir)
{
    char marker[1200];
    mw_err rc;

    if (!data_dir || !data_dir[0])
        return MW_ERR_INVALID;
    rc = mw_win_path_mkdir_private(data_dir);
    if (rc != MW_OK)
        return rc;
    rc = mw_win_path_join(data_dir, MW_LOCAL_DISARM_MARKER, marker,
                          sizeof marker);
    if (rc != MW_OK)
        return rc;
    rc = mw_atomic_write(marker, "", 0);
    if (rc != MW_OK)
        return rc;
    /* The file was created by an elevated admin user, but the LocalSystem
     * service's verified-open check rejects a caller-user SID ACE and
     * non-SYSTEM/Administrators owner. Give the marker the fixed service ACL. */
    return set_marker_admin_acl(marker);
}

mw_err mw_win_local_disarm_mark(void)
{
    char data[1024];
    mw_err rc = mw_win_paths_machine_data(data, sizeof data);

    if (rc != MW_OK)
        return rc;
    return mw_win_local_disarm_mark_at(data);
}
