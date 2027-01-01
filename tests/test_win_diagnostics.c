/* Windows diagnostics (D9, WP11b-6): service-pipe, SID allow-list, WFP,
 * timezone, native-host registry/manifests and private config checks. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mw_test.h"
#include <mw/atomic_file.h>
#include <mw/branding.h>
#include <mw/diagnostics.h>
#include <mw/ipc.h>
#include <mw/random.h>
#include <mw/win_path.h>
#include <windows.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static void set_env(const char *key, const char *value)
{
    char buf[1600];

    (void)snprintf(buf, sizeof buf, "%s=%s", key, value ? value : "");
    MW_CHECK(_putenv(buf) == 0);
}

static const mw_diag_check *find_check(const mw_diag_report *r,
                                       const char *name)
{
    size_t i;

    for (i = 0; i < r->count; i++)
        if (strcmp(r->checks[i].name, name) == 0)
            return &r->checks[i];
    return NULL;
}

static int current_sid(char *out, size_t cap)
{
    HANDLE tok = NULL;
    BYTE buf[TOKEN_USER_MAX_SIZE];
    DWORD len = (DWORD)sizeof buf;
    TOKEN_USER *user = (TOKEN_USER *)buf;
    char *sid = NULL;
    int ok = 0;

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

static void reg_set_default_type(const char *subkey, const char *value,
                                 DWORD type)
{
    wchar_t wkey[768], wval[1024];

    MW_CHECK(mw_win_utf8_to_wide(subkey, wkey,
                                 sizeof wkey / sizeof wkey[0]) == MW_OK);
    MW_CHECK(mw_win_utf8_to_wide(value, wval,
                                 sizeof wval / sizeof wval[0]) == MW_OK);
    {
        HKEY k = NULL;
        LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, wkey, 0, NULL, 0,
                                  KEY_SET_VALUE, NULL, &k, NULL);

        MW_CHECK(rc == ERROR_SUCCESS);
        if (rc == ERROR_SUCCESS) {
            MW_CHECK(RegSetValueExW(k, NULL, 0, type, (const BYTE *)wval,
                                    (DWORD)((wcslen(wval) + 1) *
                                            sizeof(wchar_t))) ==
                     ERROR_SUCCESS);
            RegCloseKey(k);
        }
    }
}

static void reg_set_default(const char *subkey, const char *value)
{
    reg_set_default_type(subkey, value, REG_SZ);
}

static void reg_delete_tree(const char *subkey)
{
    wchar_t wkey[768];

    if (mw_win_utf8_to_wide(subkey, wkey,
                            sizeof wkey / sizeof wkey[0]) == MW_OK)
        (void)RegDeleteTreeW(HKEY_CURRENT_USER, wkey);
}

static void delete_file(const char *path)
{
    wchar_t wide[1400];

    if (mw_win_utf8_to_wide(path, wide, 1400) == MW_OK)
        (void)DeleteFileW(wide);
}

static void remove_dir(const char *path)
{
    wchar_t wide[1400];

    if (mw_win_utf8_to_wide(path, wide, 1400) == MW_OK)
        (void)RemoveDirectoryW(wide);
}

int main(void)
{
    char temp[900], leaf[128], root[1200];
    char users_path[1400], config_path[1400], helper_path[1400];
    char manifest_path[1400], pipe_path[256];
    char manifest[1800], escaped_helper[1400];
    char sid[MW_IPC_SID_MAX], users_text[320];
    uint64_t nonce = 0;
    mw_ipc_server *server = NULL;
    mw_diag_report r;
    const mw_diag_check *c;
    const char *key_chrome =
        "Software\\Google\\Chrome\\NativeMessagingHosts\\" MW_PRODUCT_SLUG
        "_native_host";
    const char *key_firefox =
        "Software\\Mozilla\\NativeMessagingHosts\\" MW_PRODUCT_SLUG
        "_native_host";
    size_t i;
    char *q;

    MW_CHECK(mw_win_paths_temp(temp, sizeof temp) == MW_OK);
    MW_CHECK(mw_random_bytes(&nonce, sizeof nonce) == MW_OK);
    (void)snprintf(leaf, sizeof leaf, "steadipie-wp11b6-%lu-%016llx",
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)nonce);
    MW_CHECK(mw_win_path_join(temp, leaf, root, sizeof root) == MW_OK);
    MW_CHECK(mw_win_path_mkdir_private(root) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "users.conf", users_path,
                              sizeof users_path) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "settings.conf", config_path,
                              sizeof config_path) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "helper.exe", helper_path,
                              sizeof helper_path) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "manifest.json", manifest_path,
                              sizeof manifest_path) == MW_OK);
    MW_CHECK(current_sid(sid, sizeof sid));
    (void)snprintf(users_text, sizeof users_text,
                   "# allowed users\n  %s   # current user\n", sid);
    MW_CHECK(mw_atomic_write(users_path, users_text,
                             strlen(users_text)) == MW_OK);
    MW_CHECK(mw_atomic_write(config_path, "interval = 30\n", 14) == MW_OK);
    MW_CHECK(mw_atomic_write(helper_path, "helper", 6) == MW_OK);

    for (i = 0, q = escaped_helper; helper_path[i]; i++) {
        if (helper_path[i] == '\\')
            *q++ = '\\';
        *q++ = helper_path[i];
    }
    *q = '\0';
    (void)snprintf(manifest, sizeof manifest,
                   "{\"name\":\"%s_native_host\",\"path\":\"%s\","
                   "\"allowed_origins\":[\"chrome-extension://abcdefghijklmnop"
                   "abcdefghijklmnop/\"]}",
                   MW_PRODUCT_SLUG, escaped_helper);
    MW_CHECK(mw_atomic_write(manifest_path, manifest,
                             strlen(manifest)) == MW_OK);

    (void)snprintf(pipe_path, sizeof pipe_path,
                   "\\\\.\\pipe\\steadipie-diag-test-%lu",
                   (unsigned long)GetCurrentProcessId());
    MW_CHECK(mw_ipc_server_open(pipe_path, &server) == MW_OK);

    set_env("MW_DIAG_USERS", users_path);
    set_env("MW_DIAG_CONFIG", config_path);
    set_env("MW_DIAG_FW_BACKEND", "mock");
    reg_delete_tree(key_chrome);
    reg_delete_tree(key_firefox);
    reg_set_default(key_chrome, manifest_path);

    mw_diag_run_for(&r, pipe_path);
    c = find_check(&r, "Service active");
    MW_CHECK(c && c->status == MW_DIAG_PASS);
    c = find_check(&r, "Allow-list");
    MW_CHECK(c && c->status == MW_DIAG_PASS);
    c = find_check(&r, "Windows firewall (WFP)");
    MW_CHECK(c && c->status == MW_DIAG_PASS);
    c = find_check(&r, "Timezone backend");
    MW_CHECK(c && c->status == MW_DIAG_PASS);
    c = find_check(&r, "Native messaging manifests");
    MW_CHECK(c && c->status == MW_DIAG_PASS &&
             strstr(c->detail, "Chrome") != NULL);
    c = find_check(&r, "Extension id set");
    MW_CHECK(c && c->status == MW_DIAG_PASS);
    c = find_check(&r, "Config files readable");
    MW_CHECK(c && c->status == MW_DIAG_PASS);

    /* REG_EXPAND_SZ registry paths are expanded before use. */
    {
        char expkey[400];

        (void)snprintf(expkey, sizeof expkey, "%%TEMP%%\\%s\\manifest.json",
                       leaf);
        reg_set_default_type(key_chrome, expkey, REG_EXPAND_SZ);
        mw_diag_run_for(&r, pipe_path);
        c = find_check(&r, "Native messaging manifests");
        MW_CHECK(c && c->status == MW_DIAG_PASS);
        reg_set_default(key_chrome, manifest_path);
    }

    /* An empty/short chrome extension id must not pass as configured. */
    {
        char noid[1800];

        (void)snprintf(noid, sizeof noid,
                       "{\"name\":\"%s_native_host\",\"path\":\"%s\","
                       "\"allowed_origins\":[\"chrome-extension://\"]}",
                       MW_PRODUCT_SLUG, escaped_helper);
        MW_CHECK(mw_atomic_write(manifest_path, noid, strlen(noid)) ==
                 MW_OK);
        mw_diag_run_for(&r, pipe_path);
        c = find_check(&r, "Native messaging manifests");
        MW_CHECK(c && c->status == MW_DIAG_PASS);
        c = find_check(&r, "Extension id set");
        MW_CHECK(c && c->status == MW_DIAG_WARN);
        MW_CHECK(mw_atomic_write(manifest_path, manifest,
                                 strlen(manifest)) == MW_OK);
    }

    /* Missing users.conf / fresh config warn; malformed and wrong SID fail. */
    delete_file(users_path);
    delete_file(config_path);
    mw_diag_run_for(&r, pipe_path);
    c = find_check(&r, "Allow-list");
    MW_CHECK(c && c->status == MW_DIAG_WARN);
    c = find_check(&r, "Config files readable");
    MW_CHECK(c && c->status == MW_DIAG_WARN);
    MW_CHECK(mw_atomic_write(config_path, "interval = 30\n", 14) == MW_OK);

    MW_CHECK(mw_atomic_write(users_path, "not-a-sid\n", 10) == MW_OK);
    mw_diag_run_for(&r, pipe_path);
    c = find_check(&r, "Allow-list");
    MW_CHECK(c && c->status == MW_DIAG_FAIL);

    MW_CHECK(mw_atomic_write(users_path,
                             "S-1-5-21-1-2-3-9999\n", 20) == MW_OK);
    mw_diag_run_for(&r, pipe_path);
    c = find_check(&r, "Allow-list");
    MW_CHECK(c && c->status == MW_DIAG_FAIL &&
             strstr(c->detail, "not listed") != NULL);
    MW_CHECK(mw_atomic_write(users_path, users_text,
                             strlen(users_text)) == MW_OK);

    /* Manifest pointing at a missing helper fails and clears the id check. */
    {
        char bad[1800];
        char missing[1400];
        char esc_missing[1400];
        size_t j;
        char *qq;

        MW_CHECK(mw_win_path_join(root, "missing-helper.exe", missing,
                                  sizeof missing) == MW_OK);
        for (j = 0, qq = esc_missing; missing[j]; j++) {
            if (missing[j] == '\\')
                *qq++ = '\\';
            *qq++ = missing[j];
        }
        *qq = '\0';
        (void)snprintf(bad, sizeof bad,
                       "{\"name\":\"%s_native_host\",\"path\":\"%s\","
                       "\"allowed_origins\":[\"chrome-extension://abcdefghij"
                       "klmnopabcdefghijklmnop/\"]}",
                       MW_PRODUCT_SLUG, esc_missing);
        MW_CHECK(mw_atomic_write(manifest_path, bad, strlen(bad)) == MW_OK);
        mw_diag_run_for(&r, pipe_path);
        c = find_check(&r, "Native messaging manifests");
        MW_CHECK(c && c->status == MW_DIAG_FAIL);
        c = find_check(&r, "Extension id set");
        MW_CHECK(c && c->status == MW_DIAG_WARN);
    }
    MW_CHECK(mw_atomic_write(manifest_path, manifest,
                             strlen(manifest)) == MW_OK);
    reg_delete_tree(key_chrome);
    mw_diag_run_for(&r, pipe_path);
    c = find_check(&r, "Native messaging manifests");
    MW_CHECK(c && c->status == MW_DIAG_WARN);

    set_env("MW_DIAG_FW_BACKEND", "none");
    mw_diag_run_for(&r, pipe_path);
    c = find_check(&r, "Windows firewall (WFP)");
    MW_CHECK(c && c->status == MW_DIAG_WARN);
    set_env("MW_DIAG_FW_BACKEND", "mock");

    /* Service pipe gone -> FAIL Service active. */
    mw_ipc_server_close(server);
    server = NULL;
    mw_diag_run_for(&r, pipe_path);
    c = find_check(&r, "Service active");
    MW_CHECK(c && c->status == MW_DIAG_FAIL);

    /* Portable formatting/redaction shared with Linux. */
    {
        mw_diag_bundle_input in;
        char bundle[2048];
        char redacted[256];

        memset(&in, 0, sizeof in);
        in.ui_version = "0.4.8";
        in.daemon_version = "0.4.8";
        in.state_summary = "ip=198.51.100.7 v6=2001:db8::1";
        in.interfaces = "Ethernet 203.0.113.5";
        in.ruleset_summary = "armed";
        in.log_tail = "log 198.51.100.7\nsite check: secret.example\n";
        in.include_ips = 0;
        MW_CHECK(mw_diag_bundle_format(&in, bundle, sizeof bundle) == 1);
        MW_CHECK(strstr(bundle, "198.51.100.7") == NULL);
        MW_CHECK(strstr(bundle, "<redacted-ip>") != NULL);
        MW_CHECK(strstr(bundle, "secret.example") == NULL);
        in.include_ips = 1;
        MW_CHECK(mw_diag_bundle_format(&in, bundle, sizeof bundle) == 1);
        MW_CHECK(strstr(bundle, "198.51.100.7") != NULL);
        MW_CHECK(strstr(bundle, "site check:") == NULL);
        mw_diag_redact_ips("v4 198.51.100.7 v6 2001:db8::1", redacted,
                           sizeof redacted);
        MW_CHECK(strstr(redacted, "198.51.100.7") == NULL);
        MW_CHECK(strstr(redacted, "2001:db8::1") == NULL);
        MW_CHECK(strstr(redacted, "<redacted-ip>") != NULL);
        MW_CHECK(strcmp(mw_diag_status_name(MW_DIAG_PASS), "PASS") == 0);
        MW_CHECK(strcmp(mw_diag_status_name(MW_DIAG_WARN), "WARN") == 0);
        MW_CHECK(strcmp(mw_diag_status_name(MW_DIAG_FAIL), "FAIL") == 0);
    }

    reg_delete_tree(key_chrome);
    reg_delete_tree(key_firefox);
    set_env("MW_DIAG_USERS", "");
    set_env("MW_DIAG_CONFIG", "");
    set_env("MW_DIAG_FW_BACKEND", "");
    delete_file(users_path);
    delete_file(config_path);
    delete_file(helper_path);
    delete_file(manifest_path);
    remove_dir(root);
    return mw_test_failures ? 1 : 0;
}
