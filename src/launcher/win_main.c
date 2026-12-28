/* Windows per-app/hardened-browser launcher (Tier 2, WP15).
 * Fetches the profile from the Windows daemon over its named pipe, builds a
 * Unicode environment block (TZ/LANG/LC_ALL), creates per-profile browser
 * directories under %LOCALAPPDATA%\SteadiPie-equivalent user data with
 * private Win32 ACLs, discovers installed browsers, and starts the child with
 * CreateProcessW in a kill-on-close Job Object (no shell, no cgroups). */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <mw/branding.h>
#include <mw/atomic_file.h>
#include <mw/file_io.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <mw/profile.h>
#include <mw/tz.h>
#include <mw/tz_map.h>
#include <mw/win_path.h>
#include <windows.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define MW_BROWSER_NONE 0
#define MW_BROWSER_FIREFOX 1
#define MW_BROWSER_CHROMIUM 2

static void trace(const char *fmt, ...)
{
    const char *p = getenv("MW_TEST_LAUNCHER_TRACE");
    FILE *f;
    va_list ap;

    if (!p || !p[0])
        return;
    f = fopen(p, "a");
    if (!f)
        return;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fclose(f);
}

static int call_daemon(const char *socket_path, const char *request,
                       uint64_t expected_id, mw_json_obj *reply)
{
    const void *body = NULL;
    size_t len = 0;
    mw_ipc_conn *conn = NULL;
    uint64_t id, ok;
    mw_err rc;

    rc = mw_ipc_client_connect(socket_path, &conn);
    if (rc != MW_OK)
        return 0;
    rc = mw_ipc_conn_send(conn, request, strlen(request));
    if (rc == MW_OK)
        rc = mw_ipc_conn_recv(conn, &body, &len);
    if (rc == MW_OK)
        rc = mw_json_parse(body, len, reply);
    mw_ipc_conn_close(conn);
    if (rc != MW_OK || !mw_json_uint(reply, MW_IPC_F_ID, &id) ||
        id != expected_id || !mw_json_uint(reply, MW_IPC_F_OK, &ok))
        return 0;
    return ok == 1 ? 1 : -1;
}

static int parse_run_args(int argc, char **argv, const char **socket_path,
                          const char **cgroup_root, int *netns_out,
                          int *browser_kind_out,
                          const char **browser_root_out,
                          const char **profile, int *cmd_at)
{
    int i = 1;

    *socket_path = NULL;
    *cgroup_root = NULL;
    *netns_out = 0;
    *browser_kind_out = MW_BROWSER_NONE;
    *browser_root_out = NULL;
    *profile = NULL;
    *cmd_at = -1;
    while (i < argc) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0)
            return -1;
        if (strcmp(argv[i], "--socket") == 0 ||
            strcmp(argv[i], "--cgroup-root") == 0 ||
            strcmp(argv[i], "--browser-root") == 0) {
            if (i + 1 >= argc)
                return 0;
            if (strcmp(argv[i], "--socket") == 0)
                *socket_path = argv[i + 1];
            else if (strcmp(argv[i], "--cgroup-root") == 0)
                *cgroup_root = argv[i + 1];
            else
                *browser_root_out = argv[i + 1];
            i += 2;
        } else if (strcmp(argv[i], "--netns") == 0) {
            *netns_out = 1;
            i++;
        } else if (strcmp(argv[i], "--browser") == 0) {
            if (i + 1 >= argc)
                return 0;
            if (strcmp(argv[i + 1], "firefox") == 0)
                *browser_kind_out = MW_BROWSER_FIREFOX;
            else if (strcmp(argv[i + 1], "chromium") == 0)
                *browser_kind_out = MW_BROWSER_CHROMIUM;
            else
                return 0;
            i += 2;
        } else {
            break;
        }
    }
    if (i >= argc)
        return 0;
    if (*browser_root_out && *browser_kind_out == MW_BROWSER_NONE)
        return 0;
    *profile = argv[i++];
    if (*browser_kind_out != MW_BROWSER_NONE) {
        if (i < argc && strcmp(argv[i], "--") == 0)
            i++;
        *cmd_at = i;
        return 1;
    }
    if (i >= argc || strcmp(argv[i], "--") != 0)
        return 0;
    i++;
    if (i >= argc || !argv[i][0])
        return 0;
    *cmd_at = i;
    return 1;
}

static void usage(void)
{
    fprintf(stderr,
            "usage: %s-win-run [--socket PATH] [--browser-root PATH]\n"
            "            [--browser firefox|chromium] <profile> -- <command>"
            " [args...]\n"
            "  Runs the command with the Windows profile timezone/locale"
            " environment.\n"
            "  --browser launches Firefox or Chromium/Chrome/Edge/Brave with"
            " a dedicated\n  private per-profile directory and preset"
            " prefs/flags (extra args after -- go to it).\n"
            "  --netns is Linux-only and exits 125 on Windows; cgroups are"
            " not used.\n"
            "  -h, --help  show this usage and exit.\n",
            MW_PRODUCT_SLUG);
}

static int locale_bcp47(const char *locale, char *out, size_t cap)
{
    size_t i, o = 0;

    if (!locale || !locale[0])
        return 0;
    for (i = 0; locale[i] && locale[i] != '.' && locale[i] != '@'; i++) {
        char ch = locale[i];

        if (ch == '_')
            ch = '-';
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '-'))
            return 0;
        if (o + 1 >= cap)
            return 0;
        out[o++] = ch;
    }
    out[o] = '\0';
    return o > 0;
}

static int profile_tz(const mw_profile *profile, const char *geo_tz,
                      char *out, size_t cap)
{
    const char *id = NULL;
    char mapped[MW_TZ_ID_MAX], win[MW_TZ_ID_MAX];
    size_t i;

    if (!profile || !out || cap == 0)
        return 0;
    out[0] = '\0';
    if (profile->tz_mode == MW_TZ_CUSTOM)
        id = profile->tz;
    else if (profile->tz_mode == MW_TZ_FOLLOW_IP)
        id = geo_tz;
    if (!id || !id[0] || strlen(id) >= cap)
        return 0;
    /* Windows zone keys in profiles map to IANA ids for the child TZ
     * environment; an IANA id is accepted only if it maps back. */
    if (mw_tz_windows_to_iana(id, mapped, sizeof mapped) == MW_OK) {
        if (strlen(mapped) >= cap)
            return 0;
        (void)snprintf(out, cap, "%s", mapped);
        return 1;
    }
    if (mw_tz_iana_to_windows(id, win, sizeof win) != MW_OK)
        return 0;
    for (i = 0; id[i]; i++) {
        unsigned char c = (unsigned char)id[i];

        if (c < 0x20 || c >= 0x7f || c == '=' || c == '\0')
            return 0;
    }
    (void)snprintf(out, cap, "%s", id);
    return 1;
}

/* Creates the browser root (and missing intermediate directories) without
 * tightening ancestors such as %LOCALAPPDATA%; only the final root gets the
 * private product DACL. Every existing component must be a real directory. */
static int ensure_private_tree(const char *path)
{
    wchar_t wide[1400], prefix[1400];
    size_t len, i;

    if (!path || strlen(path) < 4 || strlen(path) >= 1300)
        return 0;
    if (!(((path[0] >= 'A' && path[0] <= 'Z') ||
           (path[0] >= 'a' && path[0] <= 'z')) &&
          path[1] == ':' && (path[2] == '\\' || path[2] == '/')))
        return 0;
    if (mw_win_utf8_to_wide(path, wide,
                            sizeof wide / sizeof wide[0]) != MW_OK)
        return 0;
    len = wcslen(wide);
    for (i = 3; i <= len; i++) {
        int final = i == len;

        if (!final && wide[i] != L'\\' && wide[i] != L'/')
            continue;
        if (i == 3 || (i == len && (wide[len - 1] == L'\\' ||
                                    wide[len - 1] == L'/')) ||
            (i > 3 && (wide[i - 1] == L'\\' ||
                       wide[i - 1] == L'/')))
            return 0;
        memcpy(prefix, wide, i * sizeof *wide);
        prefix[i] = L'\0';
        if (final)
            return mw_win_path_mkdir_private(path) == MW_OK;
        {
            DWORD attrs = GetFileAttributesW(prefix);

            if (attrs == INVALID_FILE_ATTRIBUTES) {
                if (!CreateDirectoryW(prefix, NULL) &&
                    GetLastError() != ERROR_ALREADY_EXISTS)
                    return 0;
                attrs = GetFileAttributesW(prefix);
            }
            if (attrs == INVALID_FILE_ATTRIBUTES ||
                (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
                (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                return 0;
        }
    }
    return 0;
}

static int write_firefox_prefs(const char *browser_dir, const char *lang)
{
    char path[1400], text[2048], base[16];
    size_t used = 0;
    int n;
    const char *dash;
    size_t blen;

    if (mw_win_path_join(browser_dir, "user.js", path, sizeof path) != MW_OK)
        return 0;
    n = snprintf(text, sizeof text,
                 "/* Generated by " MW_PRODUCT_SLUG "-win-run (hardened"
                 " browser launch); rewritten on every launch. */\n");
    if (n < 0 || (size_t)n >= sizeof text)
        return 0;
    used = (size_t)n;
    if (lang && lang[0]) {
        dash = strchr(lang, '-');
        blen = dash ? (size_t)(dash - lang) : strlen(lang);
        if (blen >= sizeof base)
            blen = sizeof base - 1;
        memcpy(base, lang, blen);
        base[blen] = '\0';
        if (strcmp(base, lang) == 0)
            n = snprintf(text + used, sizeof text - used,
                         "user_pref(\"intl.accept_languages\", \"%s\");\n",
                         lang);
        else
            n = snprintf(text + used, sizeof text - used,
                         "user_pref(\"intl.accept_languages\", \"%s,%s\");\n",
                         lang, base);
        if (n < 0 || (size_t)n >= sizeof text - used)
            return 0;
        used += (size_t)n;
    }
    n = snprintf(text + used, sizeof text - used,
                 "user_pref(\"privacy.trackingprotection.enabled\", true);\n"
                 "user_pref(\"media.peerconnection.ice.no_host\", true);\n"
                 "user_pref(\"media.peerconnection.ice.default_address_only\""
                 ", true);\n");
    if (n < 0 || (size_t)n >= sizeof text - used)
        return 0;
    used += (size_t)n;
    return mw_atomic_write(path, text, used) == MW_OK;
}

static int env_get_wide(const wchar_t *name, wchar_t *out, size_t cap)
{
    DWORD n = GetEnvironmentVariableW(name, out, (DWORD)cap);

    return n > 0 && n < cap;
}

static int find_in_env_dir(const wchar_t *env_name, const wchar_t *rel,
                           char *out, size_t cap)
{
    wchar_t base[2048], full[4096];
    char dbg[1400];
    DWORD attr;

    if (!env_get_wide(env_name, base, sizeof base / sizeof base[0]))
        return 0;
    if (swprintf(full, sizeof full / sizeof full[0], L"%ls\\%ls", base,
                 rel) < 0)
        return 0;
    attr = GetFileAttributesW(full);
    if (mw_win_wide_to_utf8(full, dbg, sizeof dbg) != MW_OK)
        dbg[0] = '\0';
    trace("envtry %s attr=%lu\n", dbg, (unsigned long)attr);
    if (attr == INVALID_FILE_ATTRIBUTES ||
        (attr & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        return 0;
    return mw_win_wide_to_utf8(full, out, cap) == MW_OK;
}

static int search_path_exe(const wchar_t *exe, char *out, size_t cap)
{
    wchar_t found[4096];
    char dbg[1400] = "";
    DWORD n = SearchPathW(NULL, exe, NULL, (DWORD)(sizeof found / sizeof found[0]),
                          found, NULL);

    if (n > 0 && n < sizeof found / sizeof found[0])
        (void)mw_win_wide_to_utf8(found, dbg, sizeof dbg);
    trace("pathtry n=%lu err=%lu found=%s\n", (unsigned long)n,
          (unsigned long)GetLastError(), dbg);
    if (n == 0 || n >= sizeof found / sizeof found[0])
        return 0;
    return mw_win_wide_to_utf8(found, out, cap) == MW_OK;
}

static const char *find_browser(int kind, char *out, size_t cap)
{
    char pf[256] = "", pfx[256] = "", lad[256] = "", pth[512] = "";

    (void)GetEnvironmentVariableA("ProgramFiles", pf, sizeof pf);
    (void)GetEnvironmentVariableA("ProgramFiles(x86)", pfx, sizeof pfx);
    (void)GetEnvironmentVariableA("LOCALAPPDATA", lad, sizeof lad);
    if (GetEnvironmentVariableA("PATH", pth, sizeof pth) >= sizeof pth)
        pth[sizeof pth - 1] = '\0';
    trace("env PF=%s PF86=%s LAD=%s PATH=%.240s\n", pf, pfx, lad, pth);
    out[0] = '\0';
    if (kind == MW_BROWSER_FIREFOX) {
        if (find_in_env_dir(L"ProgramFiles",
                            L"Mozilla Firefox\\firefox.exe", out, cap) ||
            find_in_env_dir(L"ProgramFiles(x86)",
                            L"Mozilla Firefox\\firefox.exe", out, cap) ||
            find_in_env_dir(L"LOCALAPPDATA",
                            L"Mozilla Firefox\\firefox.exe", out, cap) ||
            search_path_exe(L"firefox.exe", out, cap))
            return out;
        return NULL;
    }
    if (find_in_env_dir(L"ProgramFiles",
                        L"Google\\Chrome\\Application\\chrome.exe", out, cap) ||
        find_in_env_dir(L"ProgramFiles(x86)",
                        L"Google\\Chrome\\Application\\chrome.exe", out, cap) ||
        find_in_env_dir(L"LOCALAPPDATA",
                        L"Google\\Chrome\\Application\\chrome.exe", out, cap) ||
        find_in_env_dir(L"ProgramFiles(x86)",
                        L"Microsoft\\Edge\\Application\\msedge.exe", out, cap) ||
        find_in_env_dir(L"ProgramFiles",
                        L"Microsoft\\Edge\\Application\\msedge.exe", out, cap) ||
        find_in_env_dir(L"ProgramFiles",
                        L"BraveSoftware\\Brave-Browser\\Application\\brave.exe",
                        out, cap) ||
        find_in_env_dir(L"ProgramFiles(x86)",
                        L"BraveSoftware\\Brave-Browser\\Application\\brave.exe",
                        out, cap) ||
        find_in_env_dir(L"LOCALAPPDATA",
                        L"BraveSoftware\\Brave-Browser\\Application\\brave.exe",
                        out, cap) ||
        find_in_env_dir(L"LOCALAPPDATA",
                        L"Chromium\\Application\\chrome.exe", out, cap) ||
        search_path_exe(L"chrome.exe", out, cap) ||
        search_path_exe(L"msedge.exe", out, cap) ||
        search_path_exe(L"brave.exe", out, cap))
        return out;
    return NULL;
}

/* --- Windows command line quoting / environment block / child spawn --- */

static int wide_from_utf8(const char *s, wchar_t **out, size_t *len)
{
    int n;
    wchar_t *w;

    *out = NULL;
    *len = 0;
    if (!s)
        return 0;
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (n <= 0)
        return 0;
    w = malloc((size_t)n * sizeof *w);
    if (!w)
        return 0;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n) != n) {
        free(w);
        return 0;
    }
    *out = w;
    *len = (size_t)(n - 1);
    return 1;
}

static int arg_needs_quote(const wchar_t *s, size_t len)
{
    size_t i;

    if (len == 0)
        return 1;
    for (i = 0; i < len; i++)
        if (s[i] == L' ' || s[i] == L'\t' || s[i] == L'"')
            return 1;
    return 0;
}

static size_t append_quoted_arg(wchar_t *dst, const wchar_t *s, size_t len)
{
    size_t i = 0, pos = 0;

    if (!arg_needs_quote(s, len)) {
        memcpy(dst, s, len * sizeof *dst);
        return len;
    }
    dst[pos++] = L'"';
    while (i < len) {
        size_t slashes = 0, j;

        while (i < len && s[i] == L'\\') {
            slashes++;
            i++;
        }
        if (i == len) {
            for (j = 0; j < slashes * 2; j++)
                dst[pos++] = L'\\';
            break;
        }
        if (s[i] == L'"') {
            for (j = 0; j < slashes * 2 + 1; j++)
                dst[pos++] = L'\\';
            dst[pos++] = L'"';
            i++;
        } else {
            for (j = 0; j < slashes; j++)
                dst[pos++] = L'\\';
            dst[pos++] = s[i++];
        }
    }
    dst[pos++] = L'"';
    return pos;
}

static wchar_t *build_command_line(char **argv, int argc)
{
    wchar_t **wargs;
    size_t *wlens;
    wchar_t *cmd;
    size_t total = 0, pos = 0;
    int i;

    wargs = calloc((size_t)argc, sizeof *wargs);
    wlens = calloc((size_t)argc, sizeof *wlens);
    if (!wargs || !wlens) {
        free(wargs);
        free(wlens);
        return NULL;
    }
    for (i = 0; i < argc; i++) {
        if (!wide_from_utf8(argv[i], &wargs[i], &wlens[i])) {
            int j;

            for (j = 0; j < i; j++)
                free(wargs[j]);
            free(wargs);
            free(wlens);
            return NULL;
        }
        if (wlens[i] > (SIZE_MAX - total - 5) / 2) {
            int j;

            for (j = 0; j <= i; j++)
                free(wargs[j]);
            free(wargs);
            free(wlens);
            return NULL;
        }
        total += wlens[i] * 2 + 4 + (i > 0 ? 1 : 0);
    }
    if (total >= 32767) {
        int j;

        for (j = 0; j < argc; j++)
            free(wargs[j]);
        free(wargs);
        free(wlens);
        return NULL;
    }
    cmd = calloc(total + 2, sizeof *cmd);
    if (!cmd) {
        for (i = 0; i < argc; i++)
            free(wargs[i]);
        free(wargs);
        free(wlens);
        return NULL;
    }
    for (i = 0; i < argc; i++) {
        if (i > 0)
            cmd[pos++] = L' ';
        pos += append_quoted_arg(cmd + pos, wargs[i], wlens[i]);
        free(wargs[i]);
    }
    cmd[pos] = L'\0';
    free(wargs);
    free(wlens);
    return cmd;
}

static int env_entry_is(const wchar_t *entry, const wchar_t *key)
{
    size_t n = wcslen(key);
    size_t i;

    for (i = 0; i < n; i++) {
        wchar_t a = entry[i];
        wchar_t b = key[i];

        if (a == L'\0' || a == L'=')
            return 0;
        if (a >= L'A' && a <= L'Z')
            a = (wchar_t)(a - L'A' + L'a');
        if (b >= L'A' && b <= L'Z')
            b = (wchar_t)(b - L'A' + L'a');
        if (a != b)
            return 0;
    }
    return entry[n] == L'=';
}

static int wcmp_ci(const void *a, const void *b)
{
    const wchar_t *const *sa = a;
    const wchar_t *const *sb = b;

    return _wcsicmp(*sa, *sb);
}

static wchar_t *build_env_block(int have_tz, const char *tz,
                                const char *locale)
{
    wchar_t *env = GetEnvironmentStringsW();
    wchar_t **list = NULL;
    size_t count = 0, cap = 0;
    const wchar_t *p;
    wchar_t *block = NULL;
    size_t total = 0, pos = 0, i;

    if (!env)
        return NULL;
    p = env;
    while (*p) {
        size_t len = wcslen(p);
        int drop = env_entry_is(p, L"TZ") ||
                   ((locale && locale[0]) &&
                    (env_entry_is(p, L"LANG") || env_entry_is(p, L"LC_ALL")));

        if (!drop) {
            if (count == cap) {
                size_t ncap = cap ? cap * 2 : 32;
                wchar_t **nlist = realloc(list, ncap * sizeof *list);

                if (!nlist)
                    goto fail;
                list = nlist;
                cap = ncap;
            }
            list[count] = malloc((len + 1) * sizeof(wchar_t));
            if (!list[count])
                goto fail;
            memcpy(list[count], p, (len + 1) * sizeof(wchar_t));
            count++;
        }
        p += len + 1;
    }
    FreeEnvironmentStringsW(env);
    env = NULL;
    if (have_tz) {
        char entry[256];
        wchar_t *w;

        if (snprintf(entry, sizeof entry, "TZ=%s", tz) >=
            (int)sizeof entry)
            goto fail;
        if (!wide_from_utf8(entry, &w, &i))
            goto fail;
        if (count == cap) {
            wchar_t **nlist = realloc(list, (cap + 4) * sizeof *list);

            if (!nlist) {
                free(w);
                goto fail;
            }
            list = nlist;
            cap += 4;
        }
        list[count++] = w;
    }
    if (locale && locale[0]) {
        static const char *const names[2] = { "LANG", "LC_ALL" };
        size_t k;

        for (k = 0; k < 2; k++) {
            char entry[128];
            wchar_t *w;

            if (snprintf(entry, sizeof entry, "%s=%s", names[k], locale) >=
                (int)sizeof entry)
                goto fail;
            if (!wide_from_utf8(entry, &w, &i))
                goto fail;
            if (count == cap) {
                wchar_t **nlist = realloc(list, (cap + 2) * sizeof *list);

                if (!nlist) {
                    free(w);
                    goto fail;
                }
                list = nlist;
                cap += 2;
            }
            list[count++] = w;
        }
    }
    if (count > 1)
        qsort(list, count, sizeof *list, wcmp_ci);
    for (i = 0; i < count; i++) {
        size_t len = wcslen(list[i]) + 1;

        if (len > SIZE_MAX - total - 1)
            goto fail;
        total += len;
    }
    total += 1;
    block = calloc(total, sizeof *block);
    if (!block)
        goto fail;
    for (i = 0; i < count; i++) {
        size_t len = wcslen(list[i]);

        memcpy(block + pos, list[i], (len + 1) * sizeof *block);
        pos += len + 1;
    }
    block[pos] = L'\0';
    for (i = 0; i < count; i++)
        free(list[i]);
    free(list);
    return block;
fail:
    if (env)
        FreeEnvironmentStringsW(env);
    if (list) {
        for (i = 0; i < count; i++)
            free(list[i]);
        free(list);
    }
    return NULL;
}

static int spawn_and_wait(char **argv, int argc, wchar_t *env, int *code_out)
{
    wchar_t *cmd = build_command_line(argv, argc);
    wchar_t *wapp = NULL;
    size_t wlen = 0;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE job = NULL;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    DWORD wait_rc;
    int ok = 0;

    if (!cmd)
        return 0;
    if (strchr(argv[0], '\\') || strchr(argv[0], '/') ||
        (strlen(argv[0]) > 1 && argv[0][1] == ':')) {
        size_t k;

        if (!wide_from_utf8(argv[0], &wapp, &wlen))
            goto done;
        for (k = 0; k < wlen; k++)
            if (wapp[k] == L'/')
                wapp[k] = L'\\';
    }
    job = CreateJobObjectW(NULL, NULL);
    if (!job)
        goto done;
    memset(&limits, 0, sizeof limits);
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                 &limits, (DWORD)sizeof limits))
        goto done;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = (DWORD)sizeof si;
    if (!CreateProcessW(wapp, cmd, NULL, NULL, FALSE,
                        CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED, env,
                        NULL, &si, &pi)) {
        DWORD e = GetLastError();

        trace("CreateProcess failed err=%lu\n", (unsigned long)e);
        fprintf(stderr, "%s-win-run: cannot start '%s' (Win32 error %lu)\n",
                MW_PRODUCT_SLUG, argv[0], (unsigned long)e);
        goto done;
    }
    trace("CreateProcess pid=%lu\n", (unsigned long)pi.dwProcessId);
    if (!AssignProcessToJobObject(job, pi.hProcess)) {
        trace("AssignJob failed err=%lu\n", (unsigned long)GetLastError());
        (void)TerminateProcess(pi.hProcess, 1);
        (void)WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        goto done;
    }
    if (ResumeThread(pi.hThread) == (DWORD)-1) {
        trace("Resume failed err=%lu\n", (unsigned long)GetLastError());
        (void)TerminateJobObject(job, 1);
        (void)WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        goto done;
    }
    wait_rc = WaitForSingleObject(pi.hProcess, INFINITE);
    trace("Wait returned %lu\n", (unsigned long)wait_rc);
    if (wait_rc == WAIT_OBJECT_0) {
        DWORD code = 1;

        if (GetExitCodeProcess(pi.hProcess, &code)) {
            *code_out = (int)code;
            ok = 1;
        }
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
done:
    if (job)
        CloseHandle(job);
    free(wapp);
    free(cmd);
    return ok;
}

int main(int argc, char **argv)
{
    const char *socket_opt, *cgroup_root_opt, *profile_name;
    const char *browser_root_opt;
    int browser_kind = MW_BROWSER_NONE;
    int cmd_at = -1, netns = 0, parsed;
    char socket_path[512];
    char tz_value[MW_TZ_ID_MAX], geo_tz[MW_TZ_ID_MAX] = "";
    char browser_root[1400] = "", browser_dir[1400] = "";
    char browser_path[1400] = "";
    char lang_value[48] = "", lang_arg[64], data_arg[1500];
    char *child_argv[80];
    int child_argc = 0;
    int exit_code = 1;
    mw_profile_set profiles;
    mw_json_obj reply;
    const mw_profile *profile = NULL;
    const char *text;
    int have_tz;
    wchar_t *env = NULL;
    size_t i;

    parsed = parse_run_args(argc, argv, &socket_opt, &cgroup_root_opt,
                            &netns, &browser_kind, &browser_root_opt,
                            &profile_name, &cmd_at);
    if (parsed < 0) {
        usage();
        return 0;
    }
    if (!parsed) {
        usage();
        return 2;
    }
    if (netns) {
        fprintf(stderr,
                "%s-win-run: --netns network namespace isolation is not"
                " supported on Windows; refusing to launch connected\n",
                MW_PRODUCT_SLUG);
        return 125;
    }
    (void)cgroup_root_opt;
    if (socket_opt) {
        if (strlen(socket_opt) >= sizeof socket_path) {
            fprintf(stderr, "%s-win-run: socket path too long\n",
                    MW_PRODUCT_SLUG);
            return 2;
        }
        (void)snprintf(socket_path, sizeof socket_path, "%s", socket_opt);
    } else if (mw_ipc_default_path(socket_path, sizeof socket_path) !=
               MW_OK) {
        fprintf(stderr, "%s-win-run: socket path too long\n",
                MW_PRODUCT_SLUG);
        return 2;
    }
    if (call_daemon(socket_path,
                    "{\"" MW_IPC_F_ID "\":27,\"" MW_IPC_F_CMD "\":\""
                    MW_IPC_CMD_PROFILES "\"}", 27, &reply) != 1) {
        fprintf(stderr,
                "%s-win-run: cannot read profiles from the service at %s"
                " (is it running?)\n", MW_PRODUCT_SLUG, socket_path);
        return 1;
    }
    text = mw_json_str(&reply, MW_IPC_F_PROFILES);
    if (!text || mw_profiles_parse(&profiles, text, strlen(text)) != MW_OK) {
        fprintf(stderr, "%s-win-run: service sent an unusable profile list\n",
                MW_PRODUCT_SLUG);
        return 1;
    }
    for (i = 0; i < profiles.count; i++)
        if (strcmp(profiles.items[i].name, profile_name) == 0)
            profile = &profiles.items[i];
    if (!profile) {
        fprintf(stderr, "%s-win-run: no such profile '%s'\n", MW_PRODUCT_SLUG,
                profile_name);
        return 1;
    }

    if (browser_kind != MW_BROWSER_NONE) {
        const char *kind_name =
            browser_kind == MW_BROWSER_FIREFOX ? "firefox" : "chromium";
        int extra = argc - cmd_at;
        char profile_dir[1400];
        int n;

        if (strchr(profile_name, '/') || strchr(profile_name, '\\') ||
            strcmp(profile_name, ".") == 0 ||
            strcmp(profile_name, "..") == 0) {
            fprintf(stderr, "%s-win-run: profile name cannot be used as a"
                    " browser directory\n", MW_PRODUCT_SLUG);
            return 1;
        }
        if (extra > 48) {
            fprintf(stderr, "%s-win-run: too many browser arguments\n",
                    MW_PRODUCT_SLUG);
            return 1;
        }
        if (browser_root_opt) {
            if (strlen(browser_root_opt) >= sizeof browser_root) {
                fprintf(stderr, "%s-win-run: browser root path too long\n",
                        MW_PRODUCT_SLUG);
                return 2;
            }
            (void)snprintf(browser_root, sizeof browser_root, "%s",
                           browser_root_opt);
        } else {
            char base[1024];

            if (mw_win_paths_user_data(base, sizeof base) != MW_OK ||
                mw_win_path_join(base, "browsers", browser_root,
                                 sizeof browser_root) != MW_OK) {
                fprintf(stderr, "%s-win-run: no %%LOCALAPPDATA%% for browser"
                        " profiles (see --browser-root)\n",
                        MW_PRODUCT_SLUG);
                return 1;
            }
            if (mw_win_path_mkdir_private(base) != MW_OK) {
                fprintf(stderr, "%s-win-run: cannot create private user"
                        " data directory %s\n",
                        MW_PRODUCT_SLUG, base);
                return 1;
            }
        }
        if (!ensure_private_tree(browser_root) ||
            mw_win_path_join(browser_root, profile_name, profile_dir,
                             sizeof profile_dir) != MW_OK ||
            mw_win_path_mkdir_private(profile_dir) != MW_OK ||
            mw_win_path_join(profile_dir, kind_name, browser_dir,
                             sizeof browser_dir) != MW_OK ||
            mw_win_path_mkdir_private(browser_dir) != MW_OK) {
            fprintf(stderr, "%s-win-run: cannot create private browser"
                    " profile directory under %s\n", MW_PRODUCT_SLUG,
                    browser_root);
            return 1;
        }
        (void)locale_bcp47(profile->locale, lang_value, sizeof lang_value);
        child_argc = 0;
        if (browser_kind == MW_BROWSER_FIREFOX) {
            if (!write_firefox_prefs(browser_dir, lang_value)) {
                fprintf(stderr, "%s-win-run: cannot write Firefox prefs in"
                        " %s\n", MW_PRODUCT_SLUG, browser_dir);
                return 1;
            }
            child_argv[child_argc++] = (char *)"-profile";
            child_argv[child_argc++] = browser_dir;
        } else {
            n = snprintf(data_arg, sizeof data_arg, "--user-data-dir=%s",
                         browser_dir);
            if (n < 0 || (size_t)n >= sizeof data_arg)
                return 2;
            child_argv[child_argc++] = data_arg;
            if (lang_value[0]) {
                n = snprintf(lang_arg, sizeof lang_arg, "--lang=%s",
                             lang_value);
                if (n < 0 || (size_t)n >= sizeof lang_arg)
                    return 2;
                child_argv[child_argc++] = lang_arg;
            }
        }
        while (cmd_at < argc)
            child_argv[child_argc++] = argv[cmd_at++];
        if (!find_browser(browser_kind, browser_path, sizeof browser_path)) {
            fprintf(stderr, "%s-win-run: no %s browser found\n",
                    MW_PRODUCT_SLUG,
                    browser_kind == MW_BROWSER_FIREFOX ? "Firefox"
                                                       : "Chromium/Chrome/Edge/"
                                                         "Brave");
            return 127;
        }
        memmove(child_argv + 1, child_argv,
                (size_t)child_argc * sizeof child_argv[0]);
        child_argv[0] = browser_path;
        child_argc++;
    } else {
        child_argc = argc - cmd_at;
        if (child_argc <= 0 || child_argc > 64)
            return 2;
        for (i = 0; i < (size_t)child_argc; i++)
            child_argv[i] = argv[cmd_at + (int)i];
    }
    if (child_argc > 78)
        return 2;

    if (call_daemon(socket_path,
                    "{\"" MW_IPC_F_ID "\":1,\"" MW_IPC_F_CMD "\":\""
                    MW_IPC_CMD_STATUS "\"}", 1, &reply) == 1) {
        text = mw_json_str(&reply, MW_IPC_F_TIMEZONE);
        if (text)
            (void)snprintf(geo_tz, sizeof geo_tz, "%s", text);
    }
    have_tz = profile_tz(profile, geo_tz, tz_value, sizeof tz_value);
    if (!have_tz && profile->tz_mode == MW_TZ_CUSTOM)
        fprintf(stderr, "%s-win-run: warning: profile timezone '%s' is not"
                " usable; inheriting the system environment TZ\n",
                MW_PRODUCT_SLUG, profile->tz);
    if (!have_tz && profile->tz_mode == MW_TZ_FOLLOW_IP)
        fprintf(stderr, "%s-win-run: warning: no geo timezone known;"
                " inheriting the system environment TZ\n",
                MW_PRODUCT_SLUG);
    env = build_env_block(have_tz, tz_value, profile->locale);
    if (!env) {
        fprintf(stderr, "%s-win-run: cannot build environment block\n",
                MW_PRODUCT_SLUG);
        return 1;
    }
    trace("browser=%s kind=%d argc=%d\n", browser_path, browser_kind,
          child_argc);
    {
        int i;
        for (i = 0; i < child_argc; i++)
            trace(" argv[%d]=%s\n", i, child_argv[i]);
    }
    if (!spawn_and_wait(child_argv, child_argc, env, &exit_code)) {
        trace("spawn failed\n");
        free(env);
        return 1;
    }
    trace("spawn ok exit=%d\n", exit_code);
    free(env);
    return exit_code;
}
