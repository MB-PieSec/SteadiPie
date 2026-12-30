/* Windows installation diagnostics (D9): service pipe, SCM, SID allow-list,
 * WFP backend reachability, timezone backend, native-host registration and
 * private config visibility. Mirrors the Linux check/report contract. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <mw/branding.h>
#include <mw/diagnostics.h>
#include <mw/fw.h>
#include <mw/ipc.h>
#include <mw/ipc_auth.h>
#include <mw/tz.h>
#include <mw/win_path.h>
#include <mw/win_service.h>
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "win32_internal.h"

static const char *env_or(const char *name, const char *fallback)
{
    const char *v = getenv(name);

    return v && v[0] ? v : fallback;
}

static void set_check(mw_diag_report *r, const char *name,
                      mw_diag_status status, const char *detail,
                      const char *fix)
{
    mw_diag_check *c;

    if (!r || r->count >= MW_DIAG_MAX_CHECKS)
        return;
    c = &r->checks[r->count++];
    (void)snprintf(c->name, sizeof c->name, "%.63s", name ? name : "");
    c->status = status;
    (void)snprintf(c->detail, sizeof c->detail, "%.191s",
                   detail ? detail : "");
    (void)snprintf(c->fix, sizeof c->fix, "%.191s", fix ? fix : "");
    if (status == MW_DIAG_PASS)
        r->passed++;
    else if (status == MW_DIAG_WARN)
        r->warned++;
    else
        r->failed++;
}

static int current_user_sid(char *out, size_t cap)
{
    HANDLE tok = NULL;
    BYTE buf[TOKEN_USER_MAX_SIZE];
    DWORD len = (DWORD)sizeof buf;
    TOKEN_USER *user = (TOKEN_USER *)buf;
    char *sid = NULL;
    int ok = 0;

    if (!out || cap == 0)
        return 0;
    out[0] = '\0';
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        return 0;
    if (GetTokenInformation(tok, TokenUser, buf, len, &len) &&
        ConvertSidToStringSidA(user->User.Sid, &sid) && sid) {
        if (strlen(sid) < cap) {
            (void)snprintf(out, cap, "%s", sid);
            ok = 1;
        }
        LocalFree(sid);
    }
    CloseHandle(tok);
    return ok;
}

/* 1 readable safe file, 0 missing, -1 invalid/unsafe/oversized, -2 OS access
 * denied (the expected case for private ProgramData config as a normal user). */
static int read_file_text(const char *path, char *out, size_t cap,
                          int *restricted)
{
    wchar_t wide[1400];
    HANDLE h;
    DWORD err;
    size_t used = 0;
    char chunk[4096];
    mw_err rc;

    if (restricted)
        *restricted = 0;
    if (!out || cap == 0)
        return 0;
    out[0] = '\0';
    if (mw_win_utf8_to_wide(path, wide,
                            sizeof wide / sizeof wide[0]) != MW_OK)
        return -1;
    h = CreateFileW(wide, GENERIC_READ | READ_CONTROL,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
            return 0;
        if (err == ERROR_ACCESS_DENIED) {
            if (restricted)
                *restricted = 1;
            return -2;
        }
        return -1;
    }
    rc = mw_win_handle_not_reparse(h);
    if (rc == MW_OK)
        rc = mw_win_handle_owner_trusted(h);
    if (rc == MW_OK)
        rc = mw_win_handle_dacl_safe(h);
    if (rc != MW_OK) {
        CloseHandle(h);
        return -1;
    }
    for (;;) {
        DWORD got = 0;

        if (!ReadFile(h, chunk, sizeof chunk, &got, NULL)) {
            CloseHandle(h);
            return -1;
        }
        if (got == 0)
            break;
        if (used + got + 1 > cap || used + got > 64u * 1024u) {
            CloseHandle(h);
            return -1;
        }
        memcpy(out + used, chunk, got);
        used += got;
    }
    CloseHandle(h);
    out[used] = '\0';
    return 1;
}

static int sid_line_valid(const char *line, size_t len,
                          mw_ipc_auth *auth)
{
    size_t i = 0, start, end;
    char sid[MW_IPC_SID_MAX];
    size_t slen;

    while (i < len && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r'))
        i++;
    if (i >= len || line[i] == '#')
        return 1;
    start = i;
    while (i < len && line[i] != ' ' && line[i] != '\t' &&
           line[i] != '\r' && line[i] != '#')
        i++;
    end = i;
    slen = end - start;
    if (slen == 0 || slen >= sizeof sid)
        return 0;
    memcpy(sid, line + start, slen);
    sid[slen] = '\0';
    while (i < len && (line[i] == ' ' || line[i] == '\t' ||
                       line[i] == '\r'))
        i++;
    if (i < len && line[i] != '#')
        return 0;
    return mw_ipc_auth_add_sid(auth, sid) == MW_OK;
}

static void allow_list_check(mw_diag_report *r)
{
    char default_path[1024];
    char path[1024];
    char sid[MW_IPC_SID_MAX];
    char buf[65536];
    const char *env = getenv("MW_DIAG_USERS");
    mw_err path_rc;
    int restricted = 0;
    int rc;

    if (env && env[0]) {
        (void)snprintf(path, sizeof path, "%s", env);
    } else {
        path_rc = mw_win_paths_machine_data(default_path,
                                            sizeof default_path);
        if (path_rc != MW_OK ||
            mw_win_path_join(default_path, "users.conf", path,
                             sizeof path) != MW_OK) {
            set_check(r, "Allow-list", MW_DIAG_FAIL,
                      "cannot resolve the private users.conf path",
                      "Check the ProgramData environment and reinstall");
            return;
        }
    }
    rc = read_file_text(path, buf, sizeof buf, &restricted);
    if (rc == 0) {
        set_check(r, "Allow-list", MW_DIAG_WARN,
                  "no users.conf; only Administrators can change settings",
                  "Add your account SID (installer does this) to "
                  "%ProgramData%\\" MW_PRODUCT_SLUG "\\users.conf and restart"
                  " the service");
        return;
    }
    if (rc == -2) {
        set_check(r, "Allow-list", MW_DIAG_WARN,
                  "users.conf is in the private service directory; cannot "
                  "inspect it as this user",
                  "Run diagnostics from an elevated prompt or check that the"
                  " service is configured");
        return;
    }
    if (rc < 0) {
        set_check(r, "Allow-list", MW_DIAG_FAIL,
                  "users.conf is unreadable",
                  "Check permissions on %ProgramData%\\" MW_PRODUCT_SLUG
                  "\\users.conf");
        return;
    }
    {
        mw_ipc_auth auth;
        size_t i = 0, len = strlen(buf);

        mw_ipc_auth_init(&auth);
        while (i < len) {
            size_t start = i, end;

            while (i < len && buf[i] != '\n')
                i++;
            end = i;
            if (i < len)
                i++;
            if (!sid_line_valid(buf + start, end - start, &auth)) {
                set_check(r, "Allow-list", MW_DIAG_FAIL,
                          "users.conf contains an invalid SID line",
                          "Fix malformed lines in %ProgramData%\\"
                          MW_PRODUCT_SLUG "\\users.conf");
                return;
            }
        }
        if (!current_user_sid(sid, sizeof sid)) {
            set_check(r, "Allow-list", MW_DIAG_WARN,
                      "cannot read the current user SID",
                      "Run from an interactive logon session and retry");
            return;
        }
        if (mw_ipc_auth_sid_allowed(&auth, sid)) {
            char detail[384];

            (void)snprintf(detail, sizeof detail,
                           "current SID %s is listed", sid);
            set_check(r, "Allow-list", MW_DIAG_PASS, detail, "");
        } else {
            char detail[384];

            (void)snprintf(detail, sizeof detail,
                           "current SID %s is not listed", sid);
            set_check(r, "Allow-list", MW_DIAG_FAIL, detail,
                      "Add your SID to %ProgramData%\\" MW_PRODUCT_SLUG
                      "\\users.conf and restart the service");
        }
    }
}

static int reg_read_default(HKEY root, const char *subkey, char *out,
                            size_t cap)
{
    wchar_t wkey[768];
    HKEY k = NULL;
    DWORD type = 0, size = 0;
    wchar_t *wval = NULL;
    LONG rc;

    if (!subkey || !out || cap == 0)
        return 0;
    out[0] = '\0';
    if (mw_win_utf8_to_wide(subkey, wkey, sizeof wkey / sizeof wkey[0]) !=
        MW_OK)
        return 0;
    if (RegOpenKeyExW(root, wkey, 0, KEY_READ, &k) != ERROR_SUCCESS)
        return 0;
    rc = RegQueryValueExW(k, NULL, NULL, &type, NULL, &size);
    if (rc != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || size < 2 ||
        size > 32768) {
        RegCloseKey(k);
        return 0;
    }
    wval = calloc((size_t)size / sizeof(wchar_t) + 1, sizeof(wchar_t));
    if (!wval) {
        RegCloseKey(k);
        return 0;
    }
    rc = RegQueryValueExW(k, NULL, NULL, &type, (BYTE *)wval, &size);
    RegCloseKey(k);
    if (rc == ERROR_SUCCESS && type == REG_EXPAND_SZ) {
        DWORD need = ExpandEnvironmentStringsW(wval, NULL, 0);
        wchar_t *expanded;

        if (need == 0 || need > 32768) {
            free(wval);
            return 0;
        }
        expanded = calloc(need + 1, sizeof(wchar_t));
        if (!expanded) {
            free(wval);
            return 0;
        }
        if (!ExpandEnvironmentStringsW(wval, expanded, need + 1)) {
            free(expanded);
            free(wval);
            return 0;
        }
        free(wval);
        wval = expanded;
    }
    if (rc == ERROR_SUCCESS &&
        mw_win_wide_to_utf8(wval, out, cap) == MW_OK) {
        free(wval);
        return 1;
    }
    free(wval);
    return 0;
}

static int file_exists_regular(const char *path)
{
    wchar_t wide[1024];
    DWORD attrs;

    if (mw_win_utf8_to_wide(path, wide,
                            sizeof wide / sizeof wide[0]) != MW_OK)
        return 0;
    attrs = GetFileAttributesW(wide);
    if (attrs == INVALID_FILE_ATTRIBUTES ||
        (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        return 0;
    return 1;
}

static int manifest_extension_id(const char *buf)
{
    const char *p;

    if (strstr(buf, "@MW_") != NULL)
        return 0;
    p = strstr(buf, "\"allowed_origins\"");
    if (p) {
        const char *open = strchr(p, '[');
        const char *close = open ? strchr(open, ']') : NULL;
        const char *q = open ? strchr(open, '"') : NULL;
        const char *e = q ? strchr(q + 1, '"') : NULL;

        if (open && close && q && e && q < close && e < close &&
            strncmp(q + 1, "chrome-extension://", 19) == 0 &&
            (size_t)(e - (q + 1)) >= 19 + 16)
            return 1;
    }
    p = strstr(buf, "\"allowed_extensions\"");
    if (p) {
        const char *open = strchr(p, '[');
        const char *close = open ? strchr(open, ']') : NULL;
        const char *q = open ? strchr(open, '"') : NULL;
        const char *e = q ? strchr(q + 1, '"') : NULL;

        if (open && close && q && e && q < close && e < close &&
            e - (q + 1) >= 8 && q[1] != '@')
            return 1;
    }
    return 0;
}

/* Returns 1 valid manifest (helper exists), 0 unreadable, -1 points at a
 * missing/non-regular helper or has no path field. Sets *id_ok. */
static int manifest_info(const char *manifest_path, int *id_ok)
{
    char buf[8192];
    int restricted = 0;
    const char *p;
    char helper[1024];
    size_t n = 0;

    if (id_ok)
        *id_ok = 0;
    if (read_file_text(manifest_path, buf, sizeof buf, &restricted) != 1)
        return 0;
    p = strstr(buf, "\"path\"");
    if (!p)
        return -1;
    p = strchr(p + 6, ':');
    if (!p)
        return -1;
    p = strchr(p + 1, '"');
    if (!p)
        return -1;
    p++;
    while (*p && *p != '"' && n + 1 < sizeof helper) {
        if (*p == '\\' && p[1] != '\0') {
            p++;
            if (*p == 'n' || *p == 't' || *p == 'r')
                return -1;
        }
        helper[n++] = *p++;
    }
    if (*p != '"' || n == 0)
        return -1;
    helper[n] = '\0';
    if (!file_exists_regular(helper))
        return -1;
    if (id_ok)
        *id_ok = manifest_extension_id(buf);
    return 1;
}

static void native_manifest_check(mw_diag_report *r)
{
    static const struct {
        const char *browser;
        const char *key;
    } locations[] = {
        { "Chrome", "Software\\Google\\Chrome\\NativeMessagingHosts\\"
          MW_PRODUCT_SLUG "_native_host" },
        { "Chromium", "Software\\Chromium\\NativeMessagingHosts\\"
          MW_PRODUCT_SLUG "_native_host" },
        { "Edge", "Software\\Microsoft\\Edge\\NativeMessagingHosts\\"
          MW_PRODUCT_SLUG "_native_host" },
        { "Brave", "Software\\BraveSoftware\\Brave-Browser\\"
          "NativeMessagingHosts\\" MW_PRODUCT_SLUG "_native_host" },
        { "Firefox", "Software\\Mozilla\\NativeMessagingHosts\\"
          MW_PRODUCT_SLUG "_native_host" },
    };
    char names[256] = "";
    size_t i;
    int registered = 0, valid = 0, broken = 0, id_ok = 0;
    char detail[320];

    for (i = 0; i < sizeof locations / sizeof locations[0]; i++) {
        char path[1024];
        int found = 0;

        found = reg_read_default(HKEY_CURRENT_USER, locations[i].key, path,
                                 sizeof path) ||
                reg_read_default(HKEY_LOCAL_MACHINE, locations[i].key, path,
                                 sizeof path);
        if (!found)
            continue;
        registered++;
        {
            int this_id = 0;
            int mrc = manifest_info(path, &this_id);

            if (mrc <= 0) {
                broken++;
                continue;
            }
            valid++;
            if (this_id)
                id_ok = 1;
        }
        if (strlen(names) + strlen(locations[i].browser) + 3 <
            sizeof names) {
            if (names[0])
                (void)snprintf(names + strlen(names),
                               sizeof names - strlen(names), ", ");
            (void)snprintf(names + strlen(names),
                           sizeof names - strlen(names), "%s",
                           locations[i].browser);
        }
    }
    if (!registered) {
        set_check(r, "Native messaging manifests", MW_DIAG_WARN,
                  "not registered (source build or not installed)",
                  "Install the package or run the native-host registration "
                  "step; browser extension needs the host path");
    } else if (broken) {
        (void)snprintf(detail, sizeof detail,
                       "%d registered manifest path(s) are missing, "
                       "unreadable or unsafe", broken);
        set_check(r, "Native messaging manifests", MW_DIAG_FAIL, detail,
                  "Reinstall or re-register the native host so the manifest "
                  "is safe and points at an existing helper");
    } else if (valid) {
        (void)snprintf(detail, sizeof detail,
                       "registered for %s and points at an existing helper",
                       names);
        set_check(r, "Native messaging manifests", MW_DIAG_PASS, detail,
                  "");
    } else {
        set_check(r, "Native messaging manifests", MW_DIAG_FAIL,
                  "native-host registration is unreadable",
                  "Re-register the native host");
    }
    if (id_ok)
        set_check(r, "Extension id set", MW_DIAG_PASS,
                  "browser extension id is configured in a manifest", "");
    else
        set_check(r, "Extension id set", MW_DIAG_WARN,
                  "no registered manifest with an extension id found",
                  "Install the browser extension and manifest so the host "
                  "allow-list names the extension id");
}

static void config_readable_check(mw_diag_report *r)
{
    char base_path[1024], dir[1024], paths[4][1024];
    static const char *names[4] = { "settings.conf", "profiles.conf",
                                    "rules.conf", "apps.conf" };
    const char *env = getenv("MW_DIAG_CONFIG");
    const char *slash;
    char detail[256];
    size_t i;
    int n = 0, restricted = 0, invalid = 0;

    if (env && env[0]) {
        (void)snprintf(base_path, sizeof base_path, "%s", env);
    } else if (mw_win_paths_machine_data(dir, sizeof dir) != MW_OK ||
               mw_win_path_join(dir, "settings.conf", base_path,
                                sizeof base_path) != MW_OK) {
        set_check(r, "Config files readable", MW_DIAG_FAIL,
                  "cannot resolve the private config path",
                  "Check the ProgramData environment and reinstall");
        return;
    }
    (void)snprintf(dir, sizeof dir, "%s", base_path);
    slash = strrchr(dir, '\\');
    if (!slash)
        slash = strrchr(dir, '/');
    if (slash)
        dir[(size_t)(slash - dir)] = '\0';
    else {
        dir[0] = '.';
        dir[1] = '\0';
    }
    (void)snprintf(paths[0], sizeof paths[0], "%s", base_path);
    for (i = 1; i < 4; i++) {
        size_t dlen = strlen(dir), nlen = strlen(names[i]);

        if (dlen + 1 + nlen < sizeof paths[i]) {
            memcpy(paths[i], dir, dlen);
            paths[i][dlen] = '\\';
            memcpy(paths[i] + dlen + 1, names[i], nlen + 1);
        } else {
            paths[i][0] = '\0';
        }
    }
    for (i = 0; i < 4; i++) {
        char buf[4096];
        int denied = 0;
        int rc = read_file_text(paths[i], buf, sizeof buf, &denied);

        if (rc == 1)
            n++;
        else if (rc == -2)
            restricted = 1;
        else if (rc == -1)
            invalid = 1;
    }
    if (invalid) {
        set_check(r, "Config files readable", MW_DIAG_FAIL,
                  "a config/data path exists but is not a safe regular file",
                  "Check ownership, DACL and reparse status under "
                  "%ProgramData%\\" MW_PRODUCT_SLUG);
    } else if (n > 0) {
        (void)snprintf(detail, sizeof detail,
                       "%d config/data file(s) readable", n);
        set_check(r, "Config files readable", MW_DIAG_PASS, detail, "");
    } else if (restricted) {
        set_check(r, "Config files readable", MW_DIAG_WARN,
                  "private ProgramData state is restricted; cannot inspect "
                  "config files as this user",
                  "Run an elevated prompt to inspect %ProgramData%\\"
                  MW_PRODUCT_SLUG ", or use the service log");
    } else {
        set_check(r, "Config files readable", MW_DIAG_WARN,
                  "no config files yet",
                  "Start the daemon and save settings to create them");
    }
}

void mw_diag_run(mw_diag_report *r)
{
    mw_diag_run_for(r, NULL);
}

void mw_diag_run_for(mw_diag_report *r, const char *socket_path)
{
    mw_diag_run_for_state(r, socket_path, -1);
}

void mw_diag_run_for_state(mw_diag_report *r, const char *socket_path,
                           int kill_switch_enabled)
{
    char sock[512];
    char detail[512];
    const char *env;
    mw_ipc_conn *conn = NULL;
    mw_err rc;

    (void)kill_switch_enabled;
    if (!r)
        return;
    memset(r, 0, sizeof *r);
    env = getenv("MW_DIAG_SOCKET");
    if (socket_path && socket_path[0])
        (void)snprintf(sock, sizeof sock, "%s", socket_path);
    else if (env && env[0])
        (void)snprintf(sock, sizeof sock, "%s", env);
    else if (mw_ipc_default_path(sock, sizeof sock) != MW_OK)
        sock[0] = '\0';

    rc = sock[0] ? mw_ipc_client_connect_timeout(sock, 150, &conn)
                 : MW_ERR_INVALID;
    if (rc == MW_OK) {
        mw_ipc_conn_close(conn);
        set_check(r, "Service active", MW_DIAG_PASS,
                  "named pipe accepts this user", "");
    } else {
        (void)snprintf(detail, sizeof detail, "daemon pipe %.180s: %.180s",
                       sock[0] ? sock : "(unresolved)", mw_strerror(rc));
        set_check(r, "Service active", MW_DIAG_FAIL, detail,
                  "Start the service from an elevated prompt: "
                  MW_PRODUCT_SLUG "-win-svc.exe start, or install it first");
    }

    {
        int running = 0;
        mw_err src = mw_win_service_query_running(&running);

        if (src == MW_OK && running)
            set_check(r, "Windows service", MW_DIAG_PASS,
                      "service is installed and running", "");
        else if (src == MW_OK)
            set_check(r, "Windows service", MW_DIAG_WARN,
                      "service is stopped or not installed",
                      "Install with " MW_PRODUCT_SLUG "-win-svc.exe install"
                      " (elevated), then start the service");
        else
            set_check(r, "Windows service", MW_DIAG_WARN,
                      "cannot query the Service Control Manager",
                      "Run from an interactive Windows session and retry");
    }

    allow_list_check(r);
    {
        const char *backend = env_or("MW_DIAG_FW_BACKEND", "wfp");
        mw_fw_backend *fw = NULL;
        mw_err frc = mw_fw_open(backend, &fw);

        if (frc != MW_OK) {
            set_check(r, "Windows firewall (WFP)", MW_DIAG_WARN,
                      "cannot open the WFP backend from this context",
                      "Run Health from an elevated prompt to query WFP, or "
                      "check the service log for firewall errors");
        } else {
            int armed = 0;
            mw_err arc = mw_fw_is_armed(fw, &armed);

            if (arc != MW_OK)
                set_check(r, "Windows firewall (WFP)", MW_DIAG_WARN,
                          "WFP backend opened but armed-state query failed",
                          "Check the service log and retry");
            else {
                (void)snprintf(detail, sizeof detail,
                               "WFP backend reachable; rules %s",
                               armed ? "installed (armed/blocking)"
                                     : "not installed");
                set_check(r, "Windows firewall (WFP)", MW_DIAG_PASS,
                          detail, "");
            }
            mw_fw_close(fw);
        }
    }
    if (mw_tz_validate("UTC") == MW_OK)
        set_check(r, "Timezone backend", MW_DIAG_PASS,
                  "Windows time zone registry is available", "");
    else
        set_check(r, "Timezone backend", MW_DIAG_FAIL,
                  "Windows time zone registry entry is missing",
                  "Repair the Windows time zone registry and retry");
    native_manifest_check(r);
    config_readable_check(r);
}
