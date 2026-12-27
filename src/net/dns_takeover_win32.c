/* Windows per-interface DNS takeover, durable journal and recovery (WP10b).
 * The journal is written before any interface changes and only removed after
 * every original setting and the resolver cache flush succeed. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "win_dns_internal.h"
#include "net_sock.h"
#include "../common/win32_internal.h"
#include <mw/atomic_file.h>
#include <mw/branding.h>
#include <mw/mem.h>
#include <mw/win_path.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MW_DNS_IF_VERSION1 1u
#define MW_DNS_SETTING_IPV6 0x0001u
#define MW_DNS_SETTING_NAMESERVER 0x0002u
#define MW_DNS_SETTING_PROFILE_NAMESERVER 0x0200u
#define MW_WIN_DNS_JOURNAL_MAX (256u * 1024u)

typedef struct mw_dns_if_settings {
    ULONG Version;
    ULONG64 Flags;
    PWSTR Domain;
    PWSTR NameServer;
    PWSTR SearchList;
    ULONG RegistrationEnabled;
    ULONG RegisterAdapterName;
    ULONG EnableLLMNR;
    ULONG QueryAdapterName;
    PWSTR ProfileNameServer;
} mw_dns_if_settings;

typedef DWORD (WINAPI *mw_get_dns_fn)(GUID, mw_dns_if_settings *);
typedef DWORD (WINAPI *mw_set_dns_fn)(GUID,
                                      const mw_dns_if_settings *);
typedef void (WINAPI *mw_free_dns_fn)(mw_dns_if_settings *);
typedef BOOL (WINAPI *mw_flush_dns_fn)(void);

struct orig_iface {
    unsigned char guid[MW_WIN_DNS_GUID_LEN];
    int has_v4;
    int has_v6;
    char v4_name[MW_WIN_DNS_ORIG_MAX];
    char v4_profile[MW_WIN_DNS_ORIG_MAX];
    char v6_name[MW_WIN_DNS_ORIG_MAX];
    char v6_profile[MW_WIN_DNS_ORIG_MAX];
};

struct dns_journal {
    char v4_server[MW_WIN_DNS_SERVER_MAX];
    char v6_server[MW_WIN_DNS_SERVER_MAX];
    size_t count;
    struct orig_iface items[MW_WIN_DNS_MAX_INTERFACES];
};

static uint32_t take_u32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t take_u64(const unsigned char *p)
{
    return ((uint64_t)take_u32(p) << 32) | take_u32(p + 4);
}

static void put_u32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
}

static void put_u64(unsigned char *p, uint64_t v)
{
    put_u32(p, (uint32_t)(v >> 32));
    put_u32(p + 4, (uint32_t)v);
}

static uint64_t fnv1a(const unsigned char *data, size_t len)
{
    uint64_t h = 14695981039346656037ULL;
    size_t i;

    for (i = 0; i < len; i++) {
        h ^= data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int text_printable(const char *s, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        if ((unsigned char)s[i] < 0x20 || (unsigned char)s[i] > 0x7e)
            return 0;
    }
    return 1;
}

static int addr_bytes(int v6, const char *s, unsigned char out[16])
{
    int ok = 0;

    memset(out, 0, 16);
    if (!s || !s[0] || net_sock_start() != MW_OK)
        return 0;
    if (v6)
        ok = inet_pton(AF_INET6, s, (struct in6_addr *)out) == 1;
    else
        ok = inet_pton(AF_INET, s, (struct in_addr *)out) == 1;
    net_sock_stop();
    return ok;
}

static int literal_valid(int v6, const char *s)
{
    unsigned char bytes[16];

    return addr_bytes(v6, s, bytes);
}

static int canonical_literal(int v6, const char *s, char *out, size_t cap)
{
    unsigned char bytes[16];
    char text[INET6_ADDRSTRLEN];
    int ok;

    if (!out || cap == 0 || !addr_bytes(v6, s, bytes))
        return 0;
    if (net_sock_start() != MW_OK)
        return 0;
    ok = inet_ntop(v6 ? AF_INET6 : AF_INET, bytes, text, sizeof text) != NULL;
    net_sock_stop();
    if (!ok || strlen(text) >= cap)
        return 0;
    memcpy(out, text, strlen(text) + 1);
    return 1;
}

static int journal_struct_valid(const struct dns_journal *j)
{
    size_t i;

    if (!j || j->count == 0 || j->count > MW_WIN_DNS_MAX_INTERFACES)
        return 0;
    if (strlen(j->v4_server) >= sizeof j->v4_server ||
        strlen(j->v6_server) >= sizeof j->v6_server)
        return 0;
    if (!j->v4_server[0] && !j->v6_server[0])
        return 0;
    if (j->v4_server[0] && !literal_valid(0, j->v4_server))
        return 0;
    if (j->v6_server[0] && !literal_valid(1, j->v6_server))
        return 0;
    for (i = 0; i < j->count; i++) {
        const struct orig_iface *it = &j->items[i];
        size_t k;

        if (!it->has_v4 && !it->has_v6)
            return 0;
        for (k = 0; k < i; k++) {
            if (memcmp(j->items[k].guid, it->guid,
                       MW_WIN_DNS_GUID_LEN) == 0)
                return 0;
        }
        if (strlen(it->v4_name) >= MW_WIN_DNS_ORIG_MAX ||
            strlen(it->v4_profile) >= MW_WIN_DNS_ORIG_MAX ||
            strlen(it->v6_name) >= MW_WIN_DNS_ORIG_MAX ||
            strlen(it->v6_profile) >= MW_WIN_DNS_ORIG_MAX)
            return 0;
        if (!text_printable(it->v4_name, strlen(it->v4_name)) ||
            !text_printable(it->v4_profile, strlen(it->v4_profile)) ||
            !text_printable(it->v6_name, strlen(it->v6_name)) ||
            !text_printable(it->v6_profile, strlen(it->v6_profile)))
            return 0;
        if ((!it->has_v4 && (it->v4_name[0] || it->v4_profile[0])) ||
            (!it->has_v6 && (it->v6_name[0] || it->v6_profile[0])))
            return 0;
    }
    return 1;
}

static mw_err journal_serialize(const struct dns_journal *j,
                                unsigned char **out, size_t *out_len)
{
    static const unsigned char magic[8] = { 'M', 'W', 'D', 'N', 'S', 'J', '1', 0 };
    unsigned char *buf;
    size_t cap = MW_WIN_DNS_JOURNAL_MAX;
    size_t pos = 0, i, k;
    const char *fields[4];

    *out = NULL;
    *out_len = 0;
    if (!journal_struct_valid(j))
        return MW_ERR_PARSE;
    buf = mw_calloc(cap, 1);
    if (!buf)
        return MW_ERR_NOMEM;
    memcpy(buf, magic, sizeof magic);
    pos = sizeof magic;
#define PUT_LEN_TEXT(text)                                                    \
    do {                                                                      \
        size_t _n = strlen(text);                                             \
        if (_n >= cap - pos - 8)                                              \
            goto too_big;                                                     \
        put_u32(buf + pos, (uint32_t)_n);                                     \
        pos += 4;                                                             \
        memcpy(buf + pos, (text), _n);                                        \
        pos += _n;                                                            \
    } while (0)
    PUT_LEN_TEXT(j->v4_server);
    PUT_LEN_TEXT(j->v6_server);
    put_u32(buf + pos, (uint32_t)j->count);
    pos += 4;
    for (i = 0; i < j->count; i++) {
        const struct orig_iface *it = &j->items[i];

        if (cap - pos < 20)
            goto too_big;
        memcpy(buf + pos, it->guid, MW_WIN_DNS_GUID_LEN);
        buf[pos + 16] = (unsigned char)(it->has_v4 ? 1 : 0);
        buf[pos + 17] = (unsigned char)(it->has_v6 ? 1 : 0);
        buf[pos + 18] = buf[pos + 19] = 0;
        pos += 20;
        fields[0] = it->v4_name;
        fields[1] = it->v4_profile;
        fields[2] = it->v6_name;
        fields[3] = it->v6_profile;
        for (k = 0; k < 4; k++)
            PUT_LEN_TEXT(fields[k]);
    }
#undef PUT_LEN_TEXT
    if (cap - pos < 8)
        goto too_big;
    put_u64(buf + pos, fnv1a(buf, pos));
    pos += 8;
    *out = buf;
    *out_len = pos;
    return MW_OK;

too_big:
    free(buf);
    return MW_ERR_RANGE;
}

static size_t take_text(const unsigned char **p, const unsigned char *end,
                        char *dst, size_t cap, int present)
{
    uint32_t n;
    const unsigned char *q = *p;

    if ((size_t)(end - q) < 4)
        return 0;
    n = take_u32(q);
    q += 4;
    if ((size_t)n >= cap || (size_t)(end - q) < (size_t)n)
        return 0;
    if (!present && n != 0)
        return 0;
    if (n > 0 && !text_printable((const char *)q, n))
        return 0;
    if (n > 0)
        memcpy(dst, q, n);
    dst[n] = '\0';
    *p = q + n;
    return 1;
}

static mw_err journal_parse(const unsigned char *buf, size_t len,
                            struct dns_journal *j)
{
    static const unsigned char magic[8] = { 'M', 'W', 'D', 'N', 'S', 'J', '1', 0 };
    const unsigned char *p, *end;
    uint32_t count;
    size_t i, k;

    memset(j, 0, sizeof *j);
    if (!buf || len < sizeof magic + 8 ||
        memcmp(buf, magic, sizeof magic) != 0)
        return MW_ERR_PARSE;
    if (take_u64(buf + len - 8) != fnv1a(buf, len - 8))
        return MW_ERR_PARSE;
    p = buf + sizeof magic;
    end = buf + len - 8;
    if ((size_t)(end - p) < 4)
        return MW_ERR_PARSE;
    {
        uint32_t n = take_u32(p);

        p += 4;
        if ((size_t)n >= sizeof j->v4_server ||
            (size_t)(end - p) < (size_t)n ||
            (n > 0 && !text_printable((const char *)p, n)))
            return MW_ERR_PARSE;
        memcpy(j->v4_server, p, n);
        j->v4_server[n] = '\0';
        p += n;
    }
    if ((size_t)(end - p) < 4)
        return MW_ERR_PARSE;
    {
        uint32_t n = take_u32(p);

        p += 4;
        if ((size_t)n >= sizeof j->v6_server ||
            (size_t)(end - p) < (size_t)n ||
            (n > 0 && !text_printable((const char *)p, n)))
            return MW_ERR_PARSE;
        memcpy(j->v6_server, p, n);
        j->v6_server[n] = '\0';
        p += n;
    }
    if ((size_t)(end - p) < 4)
        return MW_ERR_PARSE;
    count = take_u32(p);
    p += 4;
    if (count == 0 || count > MW_WIN_DNS_MAX_INTERFACES)
        return MW_ERR_PARSE;
    j->count = (size_t)count;
    for (i = 0; i < j->count; i++) {
        struct orig_iface *it = &j->items[i];

        if ((size_t)(end - p) < 20)
            return MW_ERR_PARSE;
        memcpy(it->guid, p, MW_WIN_DNS_GUID_LEN);
        it->has_v4 = p[16] == 1;
        it->has_v6 = p[17] == 1;
        if (p[16] > 1 || p[17] > 1 || p[18] != 0 || p[19] != 0)
            return MW_ERR_PARSE;
        p += 20;
        if (!take_text(&p, end, it->v4_name, sizeof it->v4_name,
                       it->has_v4) ||
            !take_text(&p, end, it->v4_profile, sizeof it->v4_profile,
                       it->has_v4) ||
            !take_text(&p, end, it->v6_name, sizeof it->v6_name,
                       it->has_v6) ||
            !take_text(&p, end, it->v6_profile, sizeof it->v6_profile,
                       it->has_v6))
            return MW_ERR_PARSE;
        for (k = 0; k < i; k++) {
            if (memcmp(j->items[k].guid, it->guid,
                       MW_WIN_DNS_GUID_LEN) == 0)
                return MW_ERR_PARSE;
        }
    }
    if (p != end)
        return MW_ERR_PARSE;
    if (j->v4_server[0]) {
        char canon[MW_WIN_DNS_SERVER_MAX];

        if (!canonical_literal(0, j->v4_server, canon, sizeof canon))
            return MW_ERR_PARSE;
        memcpy(j->v4_server, canon, strlen(canon) + 1);
    }
    if (j->v6_server[0]) {
        char canon[MW_WIN_DNS_SERVER_MAX];

        if (!canonical_literal(1, j->v6_server, canon, sizeof canon))
            return MW_ERR_PARSE;
        memcpy(j->v6_server, canon, strlen(canon) + 1);
    }
    if (!j->v4_server[0] && !j->v6_server[0])
        return MW_ERR_PARSE;
    return MW_OK;
}

/* Read-only verified directory handle: truth/self-test runs as a normal user
 * while the private ProgramData directory DACL grants SYSTEM/Administrators
 * full control; reading must not require FILE_ADD_FILE/WRITE_ATTRIBUTES. */
static mw_err open_verified_dir_read(const char *path, HANDLE *out)
{
    wchar_t *wide = NULL;
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    mw_err rc;

    *out = INVALID_HANDLE_VALUE;
    if (!path || !path[0])
        return MW_ERR_INVALID;
    rc = mw_win_wide_alloc(path, &wide);
    if (rc != MW_OK)
        return rc;
    h = CreateFileW(wide,
                    FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES |
                        FILE_TRAVERSE | READ_CONTROL | SYNCHRONIZE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    NULL);
    free(wide);
    if (h == INVALID_HANDLE_VALUE)
        return MW_ERR_IO;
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
        return rc;
    }
    *out = h;
    return MW_OK;
}

static mw_err read_verified_file(const char *data_dir, const char *leaf,
                                 int *found, unsigned char **data,
                                 size_t *len)
{
    HANDLE hdir = INVALID_HANDLE_VALUE, h = INVALID_HANDLE_VALUE;
    wchar_t *final = NULL, *full = NULL;
    LARGE_INTEGER size;
    BY_HANDLE_FILE_INFORMATION info;
    unsigned char *buf = NULL;
    DWORD got;
    size_t done = 0;
    mw_err rc;

    *found = 0;
    *data = NULL;
    *len = 0;
    if (!data_dir || !data_dir[0] || !leaf)
        return MW_ERR_INVALID;
    rc = mw_win_path_check_not_reparse(data_dir);
    if (rc == MW_ERR_NOTFOUND)
        return MW_OK;
    if (rc != MW_OK)
        return rc;
    rc = open_verified_dir_read(data_dir, &hdir);
    if (rc != MW_OK)
        return rc;
    rc = mw_win_final_path(hdir, &final);
    if (rc != MW_OK)
        goto out;
    rc = mw_win_join_wide_leaf(final, leaf, &full);
    if (rc != MW_OK)
        goto out;
    h = CreateFileW(full, GENERIC_READ | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ, NULL, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();

        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) {
            rc = MW_OK;
            goto out;
        }
        rc = MW_ERR_IO;
        goto out;
    }
    rc = mw_win_handle_not_reparse(h);
    if (rc == MW_OK)
        rc = mw_win_handle_owner_trusted(h);
    if (rc == MW_OK)
        rc = mw_win_handle_dacl_safe(h);
    if (rc != MW_OK)
        goto out;
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        rc = MW_ERR_PARSE;
        goto out;
    }
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0 ||
        size.QuadPart > (LONGLONG)MW_WIN_DNS_JOURNAL_MAX) {
        rc = MW_ERR_PARSE;
        goto out;
    }
    if ((uint64_t)size.QuadPart > (uint64_t)(size_t)-1) {
        rc = MW_ERR_RANGE;
        goto out;
    }
    buf = mw_calloc((size_t)size.QuadPart + 1, 1);
    if (!buf) {
        rc = MW_ERR_NOMEM;
        goto out;
    }
    while (done < (size_t)size.QuadPart) {
        DWORD want = (DWORD)((size_t)size.QuadPart - done > 0x7fffffffu
                                 ? 0x7fffffffu
                                 : (size_t)size.QuadPart - done);

        if (!ReadFile(h, buf + done, want, &got, NULL) || got == 0) {
            rc = MW_ERR_IO;
            free(buf);
            buf = NULL;
            goto out;
        }
        done += (size_t)got;
    }
    *data = buf;
    *len = done;
    *found = 1;
    rc = MW_OK;

out:
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    if (hdir != INVALID_HANDLE_VALUE)
        CloseHandle(hdir);
    free(final);
    free(full);
    return rc;
}

static mw_err journal_load(const char *data_dir, struct dns_journal *j,
                           int *found)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    mw_err rc;

    *found = 0;
    memset(j, 0, sizeof *j);
    rc = read_verified_file(data_dir, MW_WIN_DNS_JOURNAL_FILE, found, &buf,
                            &len);
    if (rc != MW_OK || !*found)
        return rc;
    rc = journal_parse(buf, len, j);
    free(buf);
    if (rc != MW_OK) {
        memset(j, 0, sizeof *j);
        return rc;
    }
    return MW_OK;
}

static mw_err journal_store(const char *data_dir,
                            const struct dns_journal *j)
{
    char path[1400];
    unsigned char *buf = NULL;
    size_t len = 0;
    mw_err rc;

    if (!data_dir || !data_dir[0])
        return MW_ERR_INVALID;
    rc = mw_win_path_join(data_dir, MW_WIN_DNS_JOURNAL_FILE, path,
                          sizeof path);
    if (rc != MW_OK)
        return rc;
    rc = journal_serialize(j, &buf, &len);
    if (rc != MW_OK)
        return rc;
    rc = mw_atomic_write(path, buf, len);
    free(buf);
    return rc;
}

static mw_err journal_delete(const char *data_dir)
{
    HANDLE hdir = INVALID_HANDLE_VALUE, h = INVALID_HANDLE_VALUE;
    wchar_t *final = NULL, *full = NULL;
    BY_HANDLE_FILE_INFORMATION info;
    FILE_DISPOSITION_INFO di;
    mw_err rc;

    if (!data_dir || !data_dir[0])
        return MW_ERR_INVALID;
    rc = mw_win_path_check_not_reparse(data_dir);
    if (rc == MW_ERR_NOTFOUND)
        return MW_OK;
    if (rc != MW_OK)
        return rc;
    rc = mw_win_open_verified_dir(data_dir, &hdir);
    if (rc != MW_OK)
        return rc;
    rc = mw_win_final_path(hdir, &final);
    if (rc != MW_OK)
        goto out;
    rc = mw_win_join_wide_leaf(final, MW_WIN_DNS_JOURNAL_FILE, &full);
    if (rc != MW_OK)
        goto out;
    h = CreateFileW(full,
                    DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL |
                        SYNCHRONIZE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();

        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND)
            rc = MW_OK;
        else
            rc = MW_ERR_IO;
        goto out;
    }
    rc = mw_win_handle_not_reparse(h);
    if (rc == MW_OK)
        rc = mw_win_handle_owner_trusted(h);
    if (rc == MW_OK)
        rc = mw_win_handle_dacl_safe(h);
    if (rc != MW_OK)
        goto out;
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        rc = MW_ERR_PARSE;
        goto out;
    }
    memset(&di, 0, sizeof di);
    di.DeleteFile = TRUE;
    if (!SetFileInformationByHandle(h, FileDispositionInfo, &di,
                                    (DWORD)sizeof di))
        rc = MW_ERR_IO;
    else
        rc = MW_OK;

out:
    if (h != INVALID_HANDLE_VALUE) {
        if (!CloseHandle(h) && rc == MW_OK)
            rc = MW_ERR_IO;
        h = INVALID_HANDLE_VALUE;
    }
    if (rc == MW_OK && hdir != INVALID_HANDLE_VALUE &&
        !FlushFileBuffers(hdir))
        rc = MW_ERR_DURABILITY;
    if (hdir != INVALID_HANDLE_VALUE)
        CloseHandle(hdir);
    free(final);
    free(full);
    return rc;
}

/* --- Real Windows platform backend ------------------------------------ */

static mw_err load_dns_api(mw_get_dns_fn *get, mw_set_dns_fn *set,
                           mw_free_dns_fn *free_fn)
{
    HMODULE mod = GetModuleHandleW(L"iphlpapi.dll");
    union fn_proc {
        FARPROC proc;
        mw_get_dns_fn get;
        mw_set_dns_fn set;
        mw_free_dns_fn free_fn;
    } pg, ps, pf;

    if (!mod)
        mod = LoadLibraryExW(L"iphlpapi.dll", NULL,
                             LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!mod)
        return MW_ERR_IO;
    pg.proc = GetProcAddress(mod, "GetInterfaceDnsSettings");
    ps.proc = GetProcAddress(mod, "SetInterfaceDnsSettings");
    pf.proc = GetProcAddress(mod, "FreeInterfaceDnsSettings");
    if (!pg.proc || !ps.proc || !pf.proc)
        return MW_ERR_UNSUPPORTED;
    *get = pg.get;
    *set = ps.set;
    *free_fn = pf.free_fn;
    return MW_OK;
}

static mw_err map_win_dns_error(DWORD e)
{
    switch (e) {
    case ERROR_SUCCESS:
        return MW_OK;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_NOT_FOUND:
        return MW_ERR_NOTFOUND;
    case ERROR_ACCESS_DENIED:
        return MW_ERR_PERM;
    case ERROR_NOT_SUPPORTED:
    case ERROR_CALL_NOT_IMPLEMENTED:
        return MW_ERR_UNSUPPORTED;
    case ERROR_INVALID_PARAMETER:
        return MW_ERR_INVALID;
    default:
        return MW_ERR_IO;
    }
}

static mw_err ws_append_server(char *buf, size_t cap, const char *addr)
{
    size_t len = strlen(buf);
    size_t alen = strlen(addr);
    size_t need = alen + (len > 0 ? 1 : 0) + 1;

    if (need > cap - len)
        return MW_ERR_RANGE;
    if (len > 0)
        buf[len++] = ',';
    memcpy(buf + len, addr, alen + 1);
    return MW_OK;
}

static mw_err platform_list(mw_win_dns_iface_rt *out, size_t max,
                            size_t *count)
{
    PIP_ADAPTER_ADDRESSES addrs = NULL;
    ULONG size = 15 * 1024;
    ULONG rc;
    int attempt;
    PIP_ADAPTER_ADDRESSES a;
    mw_err wrc;

    if (!out || !count || max == 0)
        return MW_ERR_INVALID;
    *count = 0;
    wrc = net_sock_start();
    if (wrc != MW_OK)
        return wrc;
    for (attempt = 0; attempt < 6; attempt++) {
        addrs = (PIP_ADAPTER_ADDRESSES)malloc((size_t)size);
        if (!addrs) {
            net_sock_stop();
            return MW_ERR_NOMEM;
        }
        rc = GetAdaptersAddresses(
            AF_UNSPEC,
            GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST |
                GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME,
            NULL, addrs, &size);
        if (rc == ERROR_BUFFER_OVERFLOW) {
            free(addrs);
            addrs = NULL;
            continue;
        }
        break;
    }
    if (!addrs) {
        net_sock_stop();
        return MW_ERR_RANGE;
    }
    if (rc != NO_ERROR) {
        free(addrs);
        net_sock_stop();
        return rc == ERROR_NO_DATA ? MW_OK : MW_ERR_IO;
    }
    for (a = addrs; a; a = a->Next) {
        mw_win_dns_iface_rt *rt;
        GUID guid;
        PIP_ADAPTER_DNS_SERVER_ADDRESS dns;

        if (a->OperStatus != IfOperStatusUp ||
            a->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
            continue;
        if (*count >= max) {
            free(addrs);
            net_sock_stop();
            return MW_ERR_RANGE;
        }
        if (!a->AdapterName ||
            FAILED(CLSIDFromString((LPCOLESTR)a->AdapterName, &guid))) {
            free(addrs);
            net_sock_stop();
            return MW_ERR_IO;
        }
        rt = &out[*count];
        memset(rt, 0, sizeof *rt);
        memcpy(rt->guid, &guid, MW_WIN_DNS_GUID_LEN);
        for (dns = a->FirstDnsServerAddress; dns; dns = dns->Next) {
            char text[INET6_ADDRSTRLEN];

            if (!dns->Address.lpSockaddr ||
                dns->Address.iSockaddrLength <= 0)
                continue;
            if (dns->Address.lpSockaddr->sa_family == AF_INET) {
                const struct sockaddr_in *v4 =
                    (const struct sockaddr_in *)dns->Address.lpSockaddr;

                if (dns->Address.iSockaddrLength <
                        (int)sizeof *v4 ||
                    !inet_ntop(AF_INET, &v4->sin_addr, text,
                               sizeof text))
                    goto list_fail;
                if (ws_append_server(rt->eff_v4, sizeof rt->eff_v4,
                                     text) != MW_OK)
                    goto list_fail;
            } else if (dns->Address.lpSockaddr->sa_family == AF_INET6) {
                const struct sockaddr_in6 *v6 =
                    (const struct sockaddr_in6 *)dns->Address.lpSockaddr;

                if (dns->Address.iSockaddrLength <
                        (int)sizeof *v6 ||
                    !inet_ntop(AF_INET6, &v6->sin6_addr, text,
                               sizeof text))
                    goto list_fail;
                if (ws_append_server(rt->eff_v6, sizeof rt->eff_v6,
                                     text) != MW_OK)
                    goto list_fail;
            }
        }
        (*count)++;
    }
    free(addrs);
    net_sock_stop();
    return MW_OK;

list_fail:
    free(addrs);
    net_sock_stop();
    return MW_ERR_IO;
}

static mw_err platform_get(const unsigned char guid_bytes[MW_WIN_DNS_GUID_LEN],
                           int v6, char *name, size_t name_cap,
                           char *profile, size_t profile_cap)
{
    mw_get_dns_fn get;
    mw_set_dns_fn set;
    mw_free_dns_fn free_fn;
    mw_dns_if_settings settings;
    GUID guid;
    DWORD rc;
    mw_err err;

    if (!guid_bytes || !name || !profile || name_cap == 0 ||
        profile_cap == 0)
        return MW_ERR_INVALID;
    err = load_dns_api(&get, &set, &free_fn);
    (void)set;
    if (err != MW_OK)
        return err;
    memset(&guid, 0, sizeof guid);
    memcpy(&guid, guid_bytes, MW_WIN_DNS_GUID_LEN);
    memset(&settings, 0, sizeof settings);
    settings.Version = MW_DNS_IF_VERSION1;
    settings.Flags = v6 ? MW_DNS_SETTING_IPV6 : 0;
    rc = get(guid, &settings);
    err = map_win_dns_error(rc);
    if (err != MW_OK)
        return err;
    name[0] = '\0';
    profile[0] = '\0';
    if (settings.NameServer) {
        err = mw_win_wide_to_utf8(settings.NameServer, name, name_cap);
        if (err != MW_OK) {
            free_fn(&settings);
            return err;
        }
    }
    if (settings.ProfileNameServer) {
        err = mw_win_wide_to_utf8(settings.ProfileNameServer, profile,
                                  profile_cap);
        if (err != MW_OK) {
            free_fn(&settings);
            return err;
        }
    }
    free_fn(&settings);
    return MW_OK;
}

static mw_err platform_set(const unsigned char guid_bytes[MW_WIN_DNS_GUID_LEN],
                           int v6, const char *name, const char *profile)
{
    mw_get_dns_fn get;
    mw_set_dns_fn set;
    mw_free_dns_fn free_fn;
    mw_dns_if_settings settings;
    GUID guid;
    wchar_t *wname = NULL, *wprofile = NULL;
    DWORD rc;
    mw_err err;

    if (!guid_bytes || !name || !profile)
        return MW_ERR_INVALID;
    err = load_dns_api(&get, &set, &free_fn);
    (void)get;
    if (err != MW_OK)
        return err;
    memset(&guid, 0, sizeof guid);
    memcpy(&guid, guid_bytes, MW_WIN_DNS_GUID_LEN);
    err = mw_win_wide_alloc(name, &wname);
    if (err != MW_OK)
        return err;
    err = mw_win_wide_alloc(profile, &wprofile);
    if (err != MW_OK) {
        free(wname);
        return err;
    }
    memset(&settings, 0, sizeof settings);
    settings.Version = MW_DNS_IF_VERSION1;
    settings.Flags = MW_DNS_SETTING_NAMESERVER |
                     MW_DNS_SETTING_PROFILE_NAMESERVER |
                     (v6 ? MW_DNS_SETTING_IPV6 : 0);
    settings.NameServer = wname;
    settings.ProfileNameServer = wprofile;
    rc = set(guid, &settings);
    free(wname);
    free(wprofile);
    return map_win_dns_error(rc);
}

static mw_err platform_flush(void)
{
    HMODULE mod = GetModuleHandleW(L"dnsapi.dll");
    union flush_proc {
        FARPROC proc;
        mw_flush_dns_fn flush;
    } pf;

    if (!mod)
        mod = LoadLibraryExW(L"dnsapi.dll", NULL,
                             LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!mod)
        return MW_ERR_IO;
    pf.proc = GetProcAddress(mod, "DnsFlushResolverCache");
    if (!pf.proc)
        return MW_ERR_UNSUPPORTED;
    return pf.flush() ? MW_OK : MW_ERR_IO;
}

static const mw_win_dns_platform platform_win32 = {
    platform_list, platform_get, platform_set, platform_flush
};

const mw_win_dns_platform *mw_win_dns_platform_win32(void)
{
    return &platform_win32;
}

/* --- Journal transaction lock ----------------------------------------- */

#define MW_WIN_DNS_LOCK_WAIT_MS 5000u

/* An exclusive delete-on-close handle on a lock file inside the verified
 * ProgramData directory. Unlike a global named mutex the object lives in a
 * SYSTEM/Administrators-only directory, so an unprivileged user cannot squat
 * or block it; a stale file after a crash is reopened and cleaned up. */
static mw_err lock_acquire(const char *data_dir, HANDLE *out)
{
    HANDLE hdir = INVALID_HANDLE_VALUE, h = INVALID_HANDLE_VALUE;
    wchar_t *final = NULL, *full = NULL;
    SECURITY_DESCRIPTOR *sd = NULL;
    SECURITY_ATTRIBUTES sa;
    uint64_t deadline;
    mw_err rc;

    *out = NULL;
    if (!data_dir || !data_dir[0])
        return MW_ERR_INVALID;
    rc = mw_win_path_check_not_reparse(data_dir);
    if (rc != MW_OK)
        return rc;
    rc = mw_win_open_verified_dir(data_dir, &hdir);
    if (rc != MW_OK)
        return rc;
    rc = mw_win_final_path(hdir, &final);
    if (rc != MW_OK)
        goto out;
    rc = mw_win_join_wide_leaf(final, MW_WIN_DNS_LOCK_FILE, &full);
    if (rc != MW_OK)
        goto out;
    rc = mw_win_make_private_sd(&sd, 0);
    if (rc != MW_OK)
        goto out;
    memset(&sa, 0, sizeof sa);
    sa.nLength = (DWORD)sizeof sa;
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    deadline = GetTickCount64() + MW_WIN_DNS_LOCK_WAIT_MS;
    for (;;) {
        DWORD err;

        h = CreateFileW(full, GENERIC_READ | GENERIC_WRITE | DELETE, 0, &sa,
                        OPEN_ALWAYS,
                        FILE_ATTRIBUTE_TEMPORARY |
                            FILE_FLAG_OPEN_REPARSE_POINT |
                            FILE_FLAG_DELETE_ON_CLOSE,
                        NULL);
        if (h != INVALID_HANDLE_VALUE)
            break;
        err = GetLastError();
        if (err != ERROR_SHARING_VIOLATION && err != ERROR_ACCESS_DENIED) {
            rc = MW_ERR_IO;
            goto out;
        }
        if (GetTickCount64() >= deadline) {
            rc = MW_ERR_BUSY;
            goto out;
        }
        Sleep(25);
    }
    rc = mw_win_handle_not_reparse(h);
    if (rc == MW_OK)
        rc = mw_win_handle_owner_trusted(h);
    if (rc == MW_OK)
        rc = mw_win_handle_dacl_safe(h);
    if (rc == MW_OK) {
        BY_HANDLE_FILE_INFORMATION info;

        if (!GetFileInformationByHandle(h, &info) ||
            (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
            rc = MW_ERR_IO;
    }
    if (rc != MW_OK) {
        CloseHandle(h);
        h = INVALID_HANDLE_VALUE;
        goto out;
    }
    *out = h;
    h = INVALID_HANDLE_VALUE;
    rc = MW_OK;

out:
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    if (hdir != INVALID_HANDLE_VALUE)
        CloseHandle(hdir);
    free(final);
    free(full);
    free(sd);
    return rc;
}

static void lock_release(HANDLE h)
{
    if (h)
        CloseHandle(h);
}

/* --- Core logic -------------------------------------------------------- */

static int platform_valid(const mw_win_dns_platform *p)
{
    return p && p->list && p->get && p->set && p->flush;
}

static struct orig_iface *find_record(struct dns_journal *j,
                                      const unsigned char *guid)
{
    size_t i;

    for (i = 0; i < j->count; i++) {
        if (memcmp(j->items[i].guid, guid, MW_WIN_DNS_GUID_LEN) == 0)
            return &j->items[i];
    }
    return NULL;
}

static mw_err capture_record(const mw_win_dns_platform *p,
                             const unsigned char *guid,
                             struct orig_iface *rec)
{
    mw_err rc;

    memset(rec, 0, sizeof *rec);
    memcpy(rec->guid, guid, MW_WIN_DNS_GUID_LEN);
    rc = p->get(guid, 0, rec->v4_name, sizeof rec->v4_name,
                rec->v4_profile, sizeof rec->v4_profile);
    if (rc == MW_OK)
        rec->has_v4 = 1;
    else if (rc == MW_ERR_NOTFOUND)
        rec->v4_name[0] = rec->v4_profile[0] = '\0';
    else
        return rc;
    rc = p->get(guid, 1, rec->v6_name, sizeof rec->v6_name,
                rec->v6_profile, sizeof rec->v6_profile);
    if (rc == MW_OK)
        rec->has_v6 = 1;
    else if (rc == MW_ERR_NOTFOUND)
        rec->v6_name[0] = rec->v6_profile[0] = '\0';
    else
        return rc;
    if (!rec->has_v4 && !rec->has_v6)
        return MW_ERR_NOTFOUND;
    return MW_OK;
}

static mw_err restore_unlocked(const mw_win_dns_platform *plat,
                               const char *data_dir)
{
    struct dns_journal *j;
    int found = 0;
    mw_err rc, first = MW_OK;
    size_t i;

    if (!platform_valid(plat) || !data_dir || !data_dir[0])
        return MW_ERR_INVALID;
    j = mw_calloc(1, sizeof *j);
    if (!j)
        return MW_ERR_NOMEM;
    rc = journal_load(data_dir, j, &found);
    if (rc != MW_OK || !found) {
        free(j);
        return rc;
    }
    for (i = 0; i < j->count; i++) {
        const struct orig_iface *it = &j->items[i];

        if (it->has_v4) {
            rc = plat->set(it->guid, 0, it->v4_name, it->v4_profile);
            if (rc != MW_OK && rc != MW_ERR_NOTFOUND && first == MW_OK)
                first = rc;
        }
        if (it->has_v6) {
            rc = plat->set(it->guid, 1, it->v6_name, it->v6_profile);
            if (rc != MW_OK && rc != MW_ERR_NOTFOUND && first == MW_OK)
                first = rc;
        }
    }
    if (first != MW_OK) {
        free(j);
        return first;
    }
    rc = plat->flush();
    if (rc != MW_OK) {
        free(j);
        return rc;
    }
    rc = journal_delete(data_dir);
    free(j);
    return rc;
}

static mw_err apply_unlocked(const mw_win_dns_platform *plat,
                             const char *data_dir,
                             const char *v4_server,
                             const char *v6_server)
{
    struct dns_journal *j = NULL;
    mw_win_dns_iface_rt *live = NULL;
    size_t count = 0, i;
    char v4_canon[MW_WIN_DNS_SERVER_MAX] = "";
    char v6_canon[MW_WIN_DNS_SERVER_MAX] = "";
    int any_set = 0;
    mw_err rc, first = MW_OK;

    if (!platform_valid(plat) || !data_dir || !data_dir[0])
        return MW_ERR_INVALID;
    if ((!v4_server || !v4_server[0]) && (!v6_server || !v6_server[0]))
        return MW_ERR_INVALID;
    if (v4_server && v4_server[0] &&
        !canonical_literal(0, v4_server, v4_canon, sizeof v4_canon))
        return MW_ERR_INVALID;
    if (v6_server && v6_server[0] &&
        !canonical_literal(1, v6_server, v6_canon, sizeof v6_canon))
        return MW_ERR_INVALID;
    rc = restore_unlocked(plat, data_dir);
    if (rc != MW_OK)
        return rc;
    j = mw_calloc(1, sizeof *j);
    live = mw_calloc(MW_WIN_DNS_MAX_INTERFACES, sizeof *live);
    if (!j || !live) {
        free(j);
        free(live);
        return MW_ERR_NOMEM;
    }
    (void)snprintf(j->v4_server, sizeof j->v4_server, "%s", v4_canon);
    (void)snprintf(j->v6_server, sizeof j->v6_server, "%s", v6_canon);
    rc = plat->list(live, MW_WIN_DNS_MAX_INTERFACES, &count);
    if (rc != MW_OK || count == 0) {
        free(j);
        free(live);
        return rc != MW_OK ? rc : MW_ERR_NOTFOUND;
    }
    for (i = 0; i < count && rc == MW_OK; i++) {
        struct orig_iface rec;

        rc = capture_record(plat, live[i].guid, &rec);
        if (rc != MW_OK)
            break;
        if (j->count >= MW_WIN_DNS_MAX_INTERFACES) {
            rc = MW_ERR_RANGE;
            break;
        }
        j->items[j->count++] = rec;
    }
    if (rc != MW_OK || j->count == 0) {
        free(j);
        free(live);
        return rc != MW_OK ? rc : MW_ERR_NOTFOUND;
    }
    rc = journal_store(data_dir, j);
    if (rc != MW_OK) {
        free(j);
        free(live);
        return rc;
    }
    for (i = 0; i < j->count && first == MW_OK; i++) {
        const struct orig_iface *it = &j->items[i];
        const char *srv;

        if (it->has_v4 && j->v4_server[0]) {
            srv = j->v4_server;
            rc = plat->set(it->guid, 0, srv, srv);
            if (rc == MW_OK)
                any_set = 1;
            else if (rc != MW_ERR_NOTFOUND)
                first = rc;
        }
        if (first == MW_OK && it->has_v6 && j->v6_server[0]) {
            srv = j->v6_server;
            rc = plat->set(it->guid, 1, srv, srv);
            if (rc == MW_OK)
                any_set = 1;
            else if (rc != MW_ERR_NOTFOUND)
                first = rc;
        }
    }
    if (first == MW_OK && !any_set)
        first = MW_ERR_NOTFOUND;
    if (first == MW_OK) {
        rc = plat->flush();
        if (rc != MW_OK)
            first = rc;
    }
    free(j);
    free(live);
    if (first != MW_OK) {
        mw_err rb = restore_unlocked(plat, data_dir);

        return rb == MW_OK ? first : MW_ERR_IO;
    }
    return MW_OK;
}

static mw_err reapply_unlocked(const mw_win_dns_platform *plat,
                               const char *data_dir)
{
    struct dns_journal *j;
    mw_win_dns_iface_rt *live = NULL;
    int found = 0, changed = 0;
    size_t count = 0, i;
    mw_err rc, first = MW_OK;

    if (!platform_valid(plat) || !data_dir || !data_dir[0])
        return MW_ERR_INVALID;
    j = mw_calloc(1, sizeof *j);
    if (!j)
        return MW_ERR_NOMEM;
    rc = journal_load(data_dir, j, &found);
    if (rc != MW_OK || !found) {
        free(j);
        return rc;
    }
    live = mw_calloc(MW_WIN_DNS_MAX_INTERFACES, sizeof *live);
    if (!live) {
        free(j);
        return MW_ERR_NOMEM;
    }
    rc = plat->list(live, MW_WIN_DNS_MAX_INTERFACES, &count);
    if (rc != MW_OK) {
        free(j);
        free(live);
        return rc;
    }
    for (i = 0; i < count; i++) {
        struct orig_iface rec;

        if (find_record(j, live[i].guid))
            continue;
        if (j->count >= MW_WIN_DNS_MAX_INTERFACES) {
            free(j);
            free(live);
            return MW_ERR_RANGE;
        }
        rc = capture_record(plat, live[i].guid, &rec);
        if (rc != MW_OK) {
            free(j);
            free(live);
            return rc;
        }
        j->items[j->count++] = rec;
        changed = 1;
    }
    if (changed) {
        rc = journal_store(data_dir, j);
        if (rc != MW_OK) {
            free(j);
            free(live);
            return rc;
        }
    }
    for (i = 0; i < count; i++) {
        const struct orig_iface *it = find_record(j, live[i].guid);

        if (!it)
            continue;
        if (it->has_v4 && j->v4_server[0]) {
            rc = plat->set(it->guid, 0, j->v4_server, j->v4_server);
            if (rc == MW_OK)
                changed = 1;
            else if (rc != MW_ERR_NOTFOUND && first == MW_OK)
                first = rc;
        }
        if (it->has_v6 && j->v6_server[0]) {
            rc = plat->set(it->guid, 1, j->v6_server, j->v6_server);
            if (rc == MW_OK)
                changed = 1;
            else if (rc != MW_ERR_NOTFOUND && first == MW_OK)
                first = rc;
        }
    }
    if (changed) {
        rc = plat->flush();
        if (rc != MW_OK && first == MW_OK)
            first = rc;
    }
    free(j);
    free(live);
    return first;
}

static int addr_token_equal(int v6, const char *token, size_t n,
                            const char *expected)
{
    char buf[64];
    unsigned char a[16], b[16];

    if (n == 0 || n >= sizeof buf || !expected || !expected[0])
        return 0;
    memcpy(buf, token, n);
    buf[n] = '\0';
    return addr_bytes(v6, buf, a) && addr_bytes(v6, expected, b) &&
           memcmp(a, b, 16) == 0;
}

static void token_scan(int v6, const char *text, const char *expected,
                       int *seen, int *bad)
{
    const char *p = text ? text : "";

    while (*p) {
        const char *q;

        while (*p == ' ' || *p == '\t' || *p == ',' || *p == ';')
            p++;
        if (!*p)
            break;
        q = p;
        while (*q && *q != ' ' && *q != '\t' && *q != ',' && *q != ';')
            q++;
        if (addr_token_equal(v6, p, (size_t)(q - p), expected))
            *seen = 1;
        else
            *bad = 1;
        p = q;
    }
}

mw_err mw_win_dns_takeover_truth_plat(const mw_win_dns_platform *plat,
                                      const char *data_dir,
                                      mw_win_dns_truth *out)
{
    struct dns_journal *j;
    mw_win_dns_iface_rt *live = NULL;
    int found = 0;
    size_t count = 0, i;
    mw_err rc;

    if (!platform_valid(plat) || !data_dir || !data_dir[0] || !out)
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);
    j = mw_calloc(1, sizeof *j);
    if (!j)
        return MW_ERR_NOMEM;
    rc = journal_load(data_dir, j, &found);
    if (rc != MW_OK) {
        if (found) {
            out->journal_present = 1;
            out->journal_valid = 0;
        }
        free(j);
        return rc;
    }
    if (!found) {
        out->journal_valid = 1;
        free(j);
        return MW_OK;
    }
    out->journal_present = 1;
    out->journal_valid = 1;
    out->recorded = j->count;
    (void)snprintf(out->v4_server, sizeof out->v4_server, "%s",
                   j->v4_server);
    (void)snprintf(out->v6_server, sizeof out->v6_server, "%s",
                   j->v6_server);
    live = mw_calloc(MW_WIN_DNS_MAX_INTERFACES, sizeof *live);
    if (!live) {
        free(j);
        return MW_ERR_NOMEM;
    }
    rc = plat->list(live, MW_WIN_DNS_MAX_INTERFACES, &count);
    if (rc != MW_OK) {
        free(j);
        free(live);
        return rc;
    }
    out->live = count;
    for (i = 0; i < count; i++) {
        const struct orig_iface *rec = find_record(j, live[i].guid);
        char v4n[MW_WIN_DNS_ORIG_MAX], v4p[MW_WIN_DNS_ORIG_MAX];
        char v6n[MW_WIN_DNS_ORIG_MAX], v6p[MW_WIN_DNS_ORIG_MAX];
        int seen = 0, bad = 0;

        if (!rec) {
            out->leaks++;
            continue;
        }
        out->managed++;
        rc = plat->get(live[i].guid, 0, v4n, sizeof v4n, v4p,
                       sizeof v4p);
        if (rc == MW_ERR_NOTFOUND) {
            v4n[0] = v4p[0] = '\0';
            rc = MW_OK;
        }
        if (rc == MW_OK)
            rc = plat->get(live[i].guid, 1, v6n, sizeof v6n, v6p,
                           sizeof v6p);
        if (rc == MW_ERR_NOTFOUND) {
            v6n[0] = v6p[0] = '\0';
            rc = MW_OK;
        }
        if (rc != MW_OK) {
            free(j);
            free(live);
            return rc;
        }
        token_scan(0, v4n, j->v4_server, &seen, &bad);
        token_scan(0, v4p, j->v4_server, &seen, &bad);
        token_scan(0, live[i].eff_v4, j->v4_server, &seen, &bad);
        token_scan(1, v6n, j->v6_server, &seen, &bad);
        token_scan(1, v6p, j->v6_server, &seen, &bad);
        token_scan(1, live[i].eff_v6, j->v6_server, &seen, &bad);
        if (seen && !bad)
            out->applied++;
        else
            out->leaks++;
    }
    out->active = out->journal_valid && out->leaks == 0 &&
                  out->managed == out->live && out->live > 0 &&
                  out->applied == out->live;
    free(j);
    free(live);
    return MW_OK;
}

/* --- Platform-fakeable wrappers --------------------------------------- */

mw_err mw_win_dns_takeover_apply_plat(const mw_win_dns_platform *plat,
                                      const char *data_dir,
                                      const char *v4_server,
                                      const char *v6_server)
{
    HANDLE lock = NULL;
    mw_err rc;

    if (!platform_valid(plat) || !data_dir || !data_dir[0])
        return MW_ERR_INVALID;
    rc = lock_acquire(data_dir, &lock);
    if (rc != MW_OK)
        return rc;
    rc = apply_unlocked(plat, data_dir, v4_server, v6_server);
    lock_release(lock);
    return rc;
}

mw_err mw_win_dns_takeover_reapply_plat(const mw_win_dns_platform *plat,
                                        const char *data_dir)
{
    HANDLE lock = NULL;
    mw_err rc;

    if (!platform_valid(plat) || !data_dir || !data_dir[0])
        return MW_ERR_INVALID;
    rc = lock_acquire(data_dir, &lock);
    if (rc == MW_ERR_NOTFOUND)
        return MW_OK;
    if (rc != MW_OK)
        return rc;
    rc = reapply_unlocked(plat, data_dir);
    lock_release(lock);
    return rc;
}

mw_err mw_win_dns_takeover_restore_plat(const mw_win_dns_platform *plat,
                                        const char *data_dir)
{
    HANDLE lock = NULL;
    mw_err rc;

    if (!platform_valid(plat) || !data_dir || !data_dir[0])
        return MW_ERR_INVALID;
    rc = lock_acquire(data_dir, &lock);
    if (rc == MW_ERR_NOTFOUND)
        return MW_OK;
    if (rc != MW_OK)
        return rc;
    rc = restore_unlocked(plat, data_dir);
    lock_release(lock);
    return rc;
}

/* --- Public wrappers --------------------------------------------------- */

mw_err mw_win_dns_takeover_apply(const char *data_dir,
                                 const char *v4_server,
                                 const char *v6_server)
{
    return mw_win_dns_takeover_apply_plat(mw_win_dns_platform_win32(),
                                          data_dir, v4_server, v6_server);
}

mw_err mw_win_dns_takeover_reapply(const char *data_dir)
{
    return mw_win_dns_takeover_reapply_plat(mw_win_dns_platform_win32(),
                                            data_dir);
}

mw_err mw_win_dns_takeover_restore(const char *data_dir)
{
    return mw_win_dns_takeover_restore_plat(mw_win_dns_platform_win32(),
                                            data_dir);
}

mw_err mw_win_dns_takeover_recover(const char *data_dir)
{
    return mw_win_dns_takeover_restore_plat(mw_win_dns_platform_win32(),
                                            data_dir);
}

mw_err mw_win_dns_takeover_truth(const char *data_dir, mw_win_dns_truth *out)
{
    return mw_win_dns_takeover_truth_plat(mw_win_dns_platform_win32(),
                                          data_dir, out);
}

mw_err mw_win_dns_flush_cache(void)
{
    return platform_flush();
}
