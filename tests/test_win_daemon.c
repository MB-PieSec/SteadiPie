#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mw_test.h"
#include "../src/win/win_daemon_internal.h"
#include "../src/win/win_service_loop.h"
#include "../src/win/win_daemon_state.h"
#include <mw/atomic_file.h>
#include <mw/config.h>
#include <mw/eventlog.h>
#include <mw/file_io.h>
#include <mw/ipc.h>
#include <mw/ipc_auth.h>
#include <mw/json.h>
#include <mw/mono.h>
#include <mw/netmon.h>
#include <mw/random.h>
#include <mw/tz_map.h>
#include <mw/version.h>
#include <mw/win_path.h>
#include <mw/win_service.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <sddl.h>

struct fake_tz {
    char current[MW_TZ_ID_MAX];
    int sets;
    int fail_set;
};

struct fake_dns {
    char listen[MW_IPC_DNS_LISTEN_MAX];
    int mode;
};

struct fake_state {
    char ip[64];
    int fetch_fail;
    volatile LONG fetch_calls;
    int fetch_delay_ms;
    int tunnel;
    int gw_known;
    char gw_addr[64];
    uint64_t mono;
    uint64_t wall;
    struct fake_tz tz;
    int dns_open_calls;
    int dns_close_calls;
    int dns_apply_calls;
    int dns_reapply_calls;
    int dns_restore_calls;
    int dns_truth_calls;
    int dns_active;
    int dns_set_rules_calls;
    int dns_set_exempt_calls;
    size_t last_dns_rule_count;
    size_t last_dns_profile_count;
    mw_rule_set last_rules;
    mw_profile_set last_profiles;
    int last_rules_valid;
    char last_dns_ip[64];
    char last_dns_country[8];
    char make_marker_path[1400];
    int make_marker_done;
    int dns_set_history_calls;
    int dns_history_unlocked;
    mw_dns_site_cb dns_history_cb;
    int dns_set_allow_calls;
    size_t last_allow_count;
    char last_allow[MW_DNS_ALLOW_MAX][MW_DNS_HOST_MAX];
    size_t last_exempt_count;
    char last_exempt[MW_DNS_EXEMPT_MAX][MW_DNS_HOST_MAX];
    int dns_apply_fail;
    int dns_restore_fail;
    int dns_restore_skip;
    int dns_reapply_fail;
    int dns_open_fail;
    char last_v4[64];
    char last_v6[64];
    volatile LONG geo_calls;
    volatile LONG geo_db_calls;
    volatile LONG rep_calls;
    volatile LONG geo_cancelled;
    volatile LONG rep_cancelled;
    int geo_fail;
    int geo_db_open_fail;
    int rep_fail;
    int rep_flagged;
    int geo_delay_ms;
    int rep_delay_ms;
};

static struct fake_state *g_fake;

static mw_err fake_tz_get(char *id, size_t cap)
{
    if (!g_fake || !id || cap == 0)
        return MW_ERR_INVALID;
    if (strlen(g_fake->tz.current) >= cap)
        return MW_ERR_RANGE;
    (void)snprintf(id, cap, "%s", g_fake->tz.current);
    return MW_OK;
}

static mw_err fake_tz_set(const char *id)
{
    if (!g_fake || !id)
        return MW_ERR_INVALID;
    if (g_fake->tz.fail_set)
        return MW_ERR_IO;
    (void)snprintf(g_fake->tz.current, sizeof g_fake->tz.current, "%s", id);
    g_fake->tz.sets++;
    return MW_OK;
}

static const mw_tz_backend fake_tz_backend = {
    "fake", fake_tz_get, fake_tz_set
};

static mw_err fake_fetch_ip(void *ctx, const char *const *urls, size_t count,
                            mw_public_ip *out)
{
    struct fake_state *s = ctx;
    char ip[64];
    int fail, delay;

    (void)urls;
    (void)count;
    if (!s || !out)
        return MW_ERR_INVALID;
    (void)snprintf(ip, sizeof ip, "%s", s->ip);
    fail = s->fetch_fail;
    delay = s->fetch_delay_ms;
    InterlockedIncrement(&s->fetch_calls);
    if (delay)
        Sleep((DWORD)delay);
    if (fail)
        return MW_ERR_IO;
    return mw_ip_parse(ip, strlen(ip), out);
}

static mw_err fake_gw_lookup(void *ctx, mw_ip_family family, mw_gw_state *out)
{
    struct fake_state *s = ctx;

    (void)family;
    if (!s || !out)
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);
    if (s->gw_known) {
        out->known = 1;
        if (mw_ip_parse(s->gw_addr, strlen(s->gw_addr), &out->gw) != MW_OK)
            memset(out, 0, sizeof *out);
    }
    return MW_OK;
}

static int fake_tunnel_present(void *ctx)
{
    return ((struct fake_state *)ctx)->tunnel;
}

static uint64_t fake_mono_ms(void *ctx)
{
    return ((struct fake_state *)ctx)->mono;
}

static uint64_t fake_wall_s(void *ctx)
{
    return ((struct fake_state *)ctx)->wall;
}

static mw_err fake_dns_open(void *ctx, const char *listen, int mode,
                            const char *upstream, const char *doh,
                            const char *dot, void **out)
{
    struct fake_state *s = ctx;
    struct fake_dns *d;

    if (!s || !listen || !out || !upstream || !doh || !dot)
        return MW_ERR_INVALID;
    if (s->dns_open_fail > 0) {
        s->dns_open_fail--;
        return MW_ERR_IO;
    }
    d = calloc(1, sizeof *d);
    if (!d)
        return MW_ERR_NOMEM;
    (void)snprintf(d->listen, sizeof d->listen, "%s", listen);
    d->mode = mode;
    s->dns_open_calls++;
    *out = d;
    return MW_OK;
}

static void fake_dns_close(void *ctx, void *dns)
{
    struct fake_state *s = ctx;

    if (s)
        s->dns_close_calls++;
    free(dns);
}

static mw_err fake_dns_nameserver(void *ctx, const void *dns, char *out,
                                  size_t cap)
{
    (void)ctx;
    (void)dns;
    if (!out || cap < 10)
        return MW_ERR_RANGE;
    (void)snprintf(out, cap, "127.0.0.1");
    return MW_OK;
}

static mw_err fake_dns_handle(void *ctx, void *dns)
{
    (void)ctx;
    (void)dns;
    return MW_OK;
}

static mw_err fake_dns_apply(void *ctx, const char *data_dir,
                             const char *v4, const char *v6)
{
    struct fake_state *s = ctx;

    (void)data_dir;
    if (!s)
        return MW_ERR_INVALID;
    s->dns_apply_calls++;
    (void)snprintf(s->last_v4, sizeof s->last_v4, "%s", v4 ? v4 : "");
    (void)snprintf(s->last_v6, sizeof s->last_v6, "%s", v6 ? v6 : "");
    if (s->dns_apply_fail > 0) {
        s->dns_apply_fail--;
        return MW_ERR_IO;
    }
    s->dns_active = 1;
    return MW_OK;
}

static mw_err fake_dns_reapply(void *ctx, const char *data_dir)
{
    struct fake_state *s = ctx;

    (void)data_dir;
    if (!s)
        return MW_ERR_INVALID;
    s->dns_reapply_calls++;
    if (s->dns_reapply_fail)
        return MW_ERR_IO;
    s->dns_active = 1;
    return MW_OK;
}

static mw_err fake_dns_restore(void *ctx, const char *data_dir)
{
    struct fake_state *s = ctx;

    (void)data_dir;
    if (!s)
        return MW_ERR_INVALID;
    s->dns_restore_calls++;
    if (s->dns_restore_skip > 0) {
        s->dns_restore_skip--;
    } else if (s->dns_restore_fail) {
        return MW_ERR_IO;
    }
    s->dns_active = 0;
    return MW_OK;
}

static mw_err fake_dns_truth(void *ctx, const char *data_dir,
                             mw_win_dns_truth *out)
{
    struct fake_state *s = ctx;

    (void)data_dir;
    if (!s || !out)
        return MW_ERR_INVALID;
    s->dns_truth_calls++;
    memset(out, 0, sizeof *out);
    out->journal_present = s->dns_active;
    out->journal_valid = 1;
    out->active = s->dns_active;
    out->leaks = 0;
    return MW_OK;
}

static mw_err fake_dns_set_rules(void *ctx, void *dns,
                                 const mw_rule_set *rules,
                                 const mw_profile_set *profiles,
                                 const char *ip, const char *country)
{
    struct fake_state *s = ctx;

    (void)dns;
    if (!s || !profiles || !ip || !country)
        return MW_ERR_INVALID;
    s->dns_set_rules_calls++;
    if (s->make_marker_path[0] && !s->make_marker_done) {
        if (mw_atomic_write(s->make_marker_path, "", 0) == MW_OK)
            s->make_marker_done = 1;
    }
    if (rules)
        s->last_rules = *rules;
    else
        memset(&s->last_rules, 0, sizeof s->last_rules);
    s->last_profiles = *profiles;
    s->last_rules_valid = 1;
    s->last_dns_rule_count = rules ? rules->count : 0;
    s->last_dns_profile_count = profiles->count;
    (void)snprintf(s->last_dns_ip, sizeof s->last_dns_ip, "%s", ip);
    (void)snprintf(s->last_dns_country, sizeof s->last_dns_country, "%s",
                   country);
    return MW_OK;
}

static mw_err fake_dns_set_exempt(void *ctx, void *dns,
                                  const char *const *hosts, size_t count)
{
    struct fake_state *s = ctx;
    size_t i;

    (void)dns;
    if (!s || (!hosts && count > 0) || count > MW_DNS_EXEMPT_MAX)
        return MW_ERR_INVALID;
    s->dns_set_exempt_calls++;
    s->last_exempt_count = count;
    for (i = 0; i < count; i++)
        (void)snprintf(s->last_exempt[i], sizeof s->last_exempt[i], "%s",
                       hosts[i]);
    return MW_OK;
}

static int rules_equal(const mw_rule_set *a, const mw_rule_set *b)
{
    size_t i;

    if (a->count != b->count)
        return 0;
    for (i = 0; i < a->count; i++) {
        const mw_rule *x = &a->items[i];
        const mw_rule *y = &b->items[i];

        if (x->match != y->match || x->action != y->action ||
            strcmp(x->pattern, y->pattern) != 0 ||
            strcmp(x->target, y->target) != 0)
            return 0;
    }
    return 1;
}

static int profiles_equal(const mw_profile_set *a, const mw_profile_set *b)
{
    size_t i;

    if (a->count != b->count)
        return 0;
    for (i = 0; i < a->count; i++) {
        const mw_profile *x = &a->items[i];
        const mw_profile *y = &b->items[i];

        if (x->tz_mode != y->tz_mode ||
            strcmp(x->name, y->name) != 0 ||
            strcmp(x->expect_ip, y->expect_ip) != 0 ||
            strcmp(x->country, y->country) != 0 ||
            strcmp(x->tz, y->tz) != 0 ||
            strcmp(x->locale, y->locale) != 0)
            return 0;
    }
    return 1;
}

static const char *fake_dns_rules_truth(void *ctx, void *dns,
                                        const mw_rule_set *rules,
                                        const mw_profile_set *profiles,
                                        const char *ip, const char *country)
{
    struct fake_state *s = ctx;
    size_t i;

    if (!s || !profiles || !ip || !country)
        return "mismatch";
    if (!dns) {
        if (rules) {
            for (i = 0; i < rules->count; i++) {
                if (rules->items[i].match == MW_RULE_SITE ||
                    rules->items[i].match == MW_RULE_DOMAIN)
                    return "mismatch";
            }
        }
        return "match";
    }
    if (!s->last_rules_valid ||
        !rules_equal(&s->last_rules,
                     rules ? rules : &(mw_rule_set){ 0 }) ||
        !profiles_equal(&s->last_profiles, profiles) ||
        strcmp(s->last_dns_ip, ip) != 0 ||
        strcmp(s->last_dns_country, country) != 0)
        return "mismatch";
    return "match";
}

static mw_err fake_dns_set_history(void *ctx, void *dns,
                                   const mw_history *history,
                                   mw_dns_site_cb cb, void *user)
{
    struct fake_state *s = ctx;

    (void)dns;
    if (!s)
        return MW_ERR_INVALID;
    s->dns_set_history_calls++;
    s->dns_history_unlocked = history != NULL && cb != NULL;
    s->dns_history_cb = cb;
    (void)user;
    return MW_OK;
}

static mw_err fake_dns_set_allow(void *ctx, void *dns,
                                 const char *const *hosts, size_t count)
{
    struct fake_state *s = ctx;
    size_t i;

    (void)dns;
    if (!s || count > MW_DNS_ALLOW_MAX || (count && !hosts))
        return MW_ERR_INVALID;
    s->dns_set_allow_calls++;
    s->last_allow_count = count;
    for (i = 0; i < count; i++)
        (void)snprintf(s->last_allow[i], sizeof s->last_allow[i], "%s",
                       hosts[i]);
    return MW_OK;
}

static void fake_geo_fill(struct fake_state *s, int offline,
                          const char *url, mw_geo *out)
{
    memset(out, 0, sizeof *out);
    if (s->geo_fail)
        return;
    if (offline) {
        (void)snprintf(out->country, sizeof out->country, "DE");
        (void)snprintf(out->region, sizeof out->region, "Berlin");
        (void)snprintf(out->city, sizeof out->city, "Berlin");
        (void)snprintf(out->timezone, sizeof out->timezone, "Europe/Berlin");
        out->lat = 52.52;
        out->lon = 13.405;
        out->has_coords = 1;
    } else if (url && strstr(url, "geo-a.test")) {
        (void)snprintf(out->country, sizeof out->country, "US");
        (void)snprintf(out->region, sizeof out->region, "New York");
        (void)snprintf(out->city, sizeof out->city, "New York");
        (void)snprintf(out->timezone, sizeof out->timezone,
                       "America/New_York");
        out->lat = 40.7128;
        out->lon = -74.0060;
        out->has_coords = 1;
    } else {
        (void)snprintf(out->country, sizeof out->country, "NL");
        (void)snprintf(out->region, sizeof out->region, "North Holland");
        (void)snprintf(out->city, sizeof out->city, "Amsterdam");
        (void)snprintf(out->timezone, sizeof out->timezone,
                       "Europe/Amsterdam");
        out->lat = 52.3676;
        out->lon = 4.9041;
        out->has_coords = 1;
    }
}

static mw_err fake_geo_fetch(void *ctx, const char *url_template,
                             const char *ip, mw_geo *out,
                             mw_cancel_fn cancelled, void *cancel_ctx)
{
    struct fake_state *s = ctx;
    int elapsed = 0;

    (void)ip;
    if (!s || !out)
        return MW_ERR_INVALID;
    InterlockedIncrement(&s->geo_calls);
    while (elapsed < s->geo_delay_ms) {
        if (cancelled && cancelled(cancel_ctx)) {
            InterlockedIncrement(&s->geo_cancelled);
            return MW_ERR_IO;
        }
        Sleep(10);
        elapsed += 10;
    }
    if (cancelled && cancelled(cancel_ctx)) {
        InterlockedIncrement(&s->geo_cancelled);
        return MW_ERR_IO;
    }
    if (s->geo_fail)
        return MW_ERR_IO;
    fake_geo_fill(s, 0, url_template, out);
    return MW_OK;
}

static mw_err fake_geo_db_open(void *ctx, const char *path, void **out)
{
    struct fake_state *s = ctx;

    if (!s || !path || !path[0] || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (s->geo_db_open_fail || strcmp(path, "missing.mmdb") == 0)
        return MW_ERR_IO;
    *out = (void *)(uintptr_t)0x1234;
    InterlockedIncrement(&s->geo_db_calls);
    return MW_OK;
}

static void fake_geo_db_close(void *ctx, void *db)
{
    (void)ctx;
    (void)db;
}

static mw_err fake_geo_db_lookup(void *ctx, void *db, const char *ip,
                                 mw_geo *out)
{
    struct fake_state *s = ctx;

    if (!s || !db || !ip || !out)
        return MW_ERR_INVALID;
    InterlockedIncrement(&s->geo_db_calls);
    fake_geo_fill(s, 1, NULL, out);
    if (s->geo_fail)
        return MW_ERR_IO;
    return MW_OK;
}

static mw_err fake_reputation_check(void *ctx, const char *const *templates,
                                    size_t count, const char *ip,
                                    mw_reputation_result *out,
                                    mw_cancel_fn cancelled,
                                    void *cancel_ctx)
{
    struct fake_state *s = ctx;
    int elapsed = 0;

    if (!s || !templates || !out)
        return MW_ERR_INVALID;
    InterlockedIncrement(&s->rep_calls);
    while (elapsed < s->rep_delay_ms) {
        if (cancelled && cancelled(cancel_ctx)) {
            InterlockedIncrement(&s->rep_cancelled);
            return MW_ERR_IO;
        }
        Sleep(10);
        elapsed += 10;
    }
    if (cancelled && cancelled(cancel_ctx)) {
        InterlockedIncrement(&s->rep_cancelled);
        return MW_ERR_IO;
    }
    memset(out, 0, sizeof *out);
    out->state = MW_REPUTATION_UNKNOWN;
    (void)snprintf(out->ip, sizeof out->ip, "%s", ip);
    if (s->rep_fail)
        return MW_ERR_IO;
    (void)count;
    out->state = s->rep_flagged ? MW_REPUTATION_FLAGGED :
                                  MW_REPUTATION_CLEAN;
    (void)snprintf(out->detail, sizeof out->detail, "%s",
                   s->rep_flagged ? "Fake flagged 90" : "Fake clean 95");
    return MW_OK;
}

static const mw_win_daemon_ops fake_ops = {
    .fw_backend = "mock",
    .fetch_ip = fake_fetch_ip,
    .gw_lookup = fake_gw_lookup,
    .tunnel_present = fake_tunnel_present,
    .tz = &fake_tz_backend,
    .mono_ms = fake_mono_ms,
    .wall_s = fake_wall_s,
    .dns_open = fake_dns_open,
    .dns_close = fake_dns_close,
    .dns_nameserver = fake_dns_nameserver,
    .dns_handle_udp = fake_dns_handle,
    .dns_handle_tcp = fake_dns_handle,
    .dns_apply = fake_dns_apply,
    .dns_reapply = fake_dns_reapply,
    .dns_restore = fake_dns_restore,
    .dns_truth = fake_dns_truth,
    .dns_set_rules = fake_dns_set_rules,
    .dns_set_exempt = fake_dns_set_exempt,
    .dns_rules_truth = fake_dns_rules_truth,
    .dns_set_history = fake_dns_set_history,
    .dns_set_allow = fake_dns_set_allow,
    .geo_fetch = fake_geo_fetch,
    .geo_db_open = fake_geo_db_open,
    .geo_db_close = fake_geo_db_close,
    .geo_db_lookup = fake_geo_db_lookup,
    .reputation_check = fake_reputation_check,
};

static void fake_reset(struct fake_state *s)
{
    memset(s, 0, sizeof *s);
    (void)snprintf(s->ip, sizeof s->ip, "198.51.100.7");
    (void)snprintf(s->tz.current, sizeof s->tz.current, "UTC");
    s->mono = 1000000;
    s->wall = 1700000000;
    g_fake = s;
}

static int fetch_count(struct fake_state *s)
{
    return (int)InterlockedCompareExchange(&s->fetch_calls, 0, 0);
}

static int config_value_is(const char *path, const char *key,
                           const char *want)
{
    mw_config *cfg = NULL;
    const char *v;
    int ok = 0;

    if (mw_config_load(path, &cfg) == MW_OK) {
        v = mw_config_get(cfg, key);
        ok = v && strcmp(v, want) == 0;
    }
    mw_config_free(cfg);
    return ok;
}

static int verified_file_exists(const char *path)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    mw_err rc = mw_file_read_all(path, &buf, &len, 4096);

    free(buf);
    return rc == MW_OK || rc == MW_ERR_RANGE;
}

static size_t verified_file_len(const char *path)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    mw_err rc = mw_file_read_all(path, &buf, &len, 65536);

    free(buf);
    return rc == MW_OK ? len : 0;
}

static uint64_t real_mono_ms_cb(void *ctx)
{
    (void)ctx;
    return mw_mono_ms();
}

static int exempt_has(const struct fake_state *s, const char *host)
{
    size_t i;

    for (i = 0; i < s->last_exempt_count; i++) {
        if (strcmp(s->last_exempt[i], host) == 0)
            return 1;
    }
    return 0;
}

static int count_substr(const char *haystack, const char *needle)
{
    int n = 0;
    size_t len = strlen(needle);

    while ((haystack = strstr(haystack, needle)) != NULL) {
        n++;
        haystack += len;
    }
    return n;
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

static int read_int_field(const char *reply, const char *key, long long *out)
{
    mw_json_obj obj;
    uint64_t v;

    if (mw_json_parse(reply, strlen(reply), &obj) != MW_OK)
        return 0;
    if (!mw_json_uint(&obj, key, &v))
        return 0;
    *out = (long long)v;
    return 1;
}

static int json_str_eq(const char *reply, const char *key, const char *want)
{
    mw_json_obj obj;
    const char *v;

    if (mw_json_parse(reply, strlen(reply), &obj) != MW_OK)
        return 0;
    v = mw_json_str(&obj, key);
    return v && strcmp(v, want) == 0;
}

static mw_err request(mw_win_daemon *d, const char *json, const char *sid,
                      int admin, char *reply, size_t cap, size_t *rlen,
                      unsigned *flags)
{
    return mw_win_daemon_request(d, sid, 1, admin, json, strlen(json), reply,
                                 cap, rlen, flags);
}

static int request_ok(mw_win_daemon *d, const char *json, const char *sid,
                      int admin, char *reply, size_t cap)
{
    size_t len = 0;
    mw_err rc = request(d, json, sid, admin, reply, cap, &len, NULL);
    long long ok;

    if (rc != MW_OK || len == 0 || !read_int_field(reply, "ok", &ok))
        return 0;
    return ok == 1;
}

static void test_tz_map(void)
{
    char out[MW_TZ_ID_MAX];

    MW_CHECK(mw_tz_iana_to_windows("America/New_York", out,
                                   sizeof out) == MW_OK);
    MW_CHECK_STR(out, "Eastern Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("Europe/Berlin", out, sizeof out) ==
             MW_OK);
    MW_CHECK_STR(out, "W. Europe Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("UTC", out, sizeof out) == MW_OK);
    MW_CHECK_STR(out, "UTC");
    MW_CHECK(mw_tz_iana_to_windows("Asia/Kolkata", out, sizeof out) ==
             MW_OK);
    MW_CHECK_STR(out, "India Standard Time");
    MW_CHECK(mw_tz_windows_to_iana("Eastern Standard Time", out,
                                   sizeof out) == MW_OK);
    MW_CHECK_STR(out, "America/New_York");
    MW_CHECK(mw_tz_windows_to_iana("India Standard Time", out,
                                   sizeof out) == MW_OK);
    MW_CHECK_STR(out, "Asia/Kolkata");
    MW_CHECK(mw_tz_windows_to_iana("UTC", out, sizeof out) == MW_OK);
    MW_CHECK_STR(out, "UTC");
    MW_CHECK(mw_tz_iana_to_windows("No/Such_Zone", out, sizeof out) ==
             MW_ERR_NOTFOUND);
    MW_CHECK(mw_tz_windows_to_iana("No Such Windows Zone", out,
                                   sizeof out) == MW_ERR_NOTFOUND);
    MW_CHECK(mw_tz_iana_to_windows("America/Argentina/Buenos_Aires", out,
                                   sizeof out) == MW_OK);
    MW_CHECK_STR(out, "Argentina Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("Asia/Kathmandu", out, sizeof out) ==
             MW_OK);
    MW_CHECK_STR(out, "Nepal Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("Europe/Kyiv", out, sizeof out) == MW_OK);
    MW_CHECK_STR(out, "FLE Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("Asia/Ho_Chi_Minh", out, sizeof out) ==
             MW_OK);
    MW_CHECK_STR(out, "SE Asia Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("Asia/Gaza", out, sizeof out) == MW_OK);
    MW_CHECK_STR(out, "West Bank Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("Asia/Yangon", out, sizeof out) == MW_OK);
    MW_CHECK_STR(out, "Myanmar Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("America/Nuuk", out, sizeof out) == MW_OK);
    MW_CHECK_STR(out, "Greenland Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("Pacific/Chatham", out, sizeof out) ==
             MW_OK);
    MW_CHECK_STR(out, "Chatham Islands Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("Australia/Lord_Howe", out, sizeof out) ==
             MW_OK);
    MW_CHECK_STR(out, "Lord Howe Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("Atlantic/Faroe", out, sizeof out) ==
             MW_OK);
    MW_CHECK_STR(out, "GMT Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("Africa/Asmara", out, sizeof out) ==
             MW_OK);
    MW_CHECK_STR(out, "E. Africa Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("Etc/GMT+9", out, sizeof out) == MW_OK);
    MW_CHECK_STR(out, "UTC-09");
    MW_CHECK(mw_tz_iana_to_windows("Etc/GMT-14", out, sizeof out) == MW_OK);
    MW_CHECK_STR(out, "Line Islands Standard Time");
    MW_CHECK(mw_tz_windows_to_iana("India Standard Time", out,
                                   sizeof out) == MW_OK);
    MW_CHECK_STR(out, "Asia/Kolkata");
    MW_CHECK(mw_tz_canonical_windows("central standard time", out,
                                     sizeof out) == MW_OK);
    MW_CHECK_STR(out, "Central Standard Time");
    MW_CHECK(mw_tz_iana_to_windows("UTC", out, 2) == MW_ERR_RANGE);
    MW_CHECK(mw_tz_iana_to_windows(NULL, out, sizeof out) == MW_ERR_INVALID);
}

static int wait_status_str(mw_win_daemon *d, const char *sid,
                           struct fake_state *s, const char *key,
                           const char *want)
{
    char reply[8192];
    char json[128];
    int i;

    (void)snprintf(json, sizeof json,
                   "{\"id\":9,\"cmd\":\"status\"}");
    for (i = 0; i < 200; i++) {
        size_t len = 0;
        mw_err rc;

        mw_win_daemon_tick(d, (int64_t)s->mono);
        rc = request(d, json, sid, 0, reply, sizeof reply, &len, NULL);
        if (rc == MW_OK && len > 0 && json_str_eq(reply, key, want))
            return 1;
        Sleep(10);
    }
    return 0;
}

static int wait_status_ip(mw_win_daemon *d, const char *sid,
                          struct fake_state *s, const char *want)
{
    return wait_status_str(d, sid, s, "ip", want);
}

static int current_sid_string(char *out, size_t cap)
{
    HANDLE tok = NULL;
    BYTE buf[TOKEN_USER_MAX_SIZE];
    DWORD len = (DWORD)sizeof buf;
    TOKEN_USER *user = (TOKEN_USER *)buf;
    char *sid = NULL;
    int ok = 0;

    if (!out || cap == 0)
        return 0;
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

struct loop_thread_ctx {
    mw_win_daemon *d;
    mw_ipc_server *ipc;
    HANDLE stop;
    unsigned reaped;
    int clean;
    mw_err rc;
};

static DWORD WINAPI loop_thread_fn(LPVOID arg)
{
    struct loop_thread_ctx *l = arg;

    l->rc = mw_win_service_loop_run(l->d, l->ipc, NULL, NULL, l->stop, 100,
                                    &l->reaped, &l->clean);
    return 0;
}

static int loop_call_conn(mw_ipc_conn *c, uint64_t id, const char *cmd,
                          mw_json_obj *reply)
{
    char req[128];
    const void *body = NULL;
    size_t len = 0;
    uint64_t got_id;

    (void)snprintf(req, sizeof req,
                   "{\"id\":%llu,\"cmd\":\"%s\"}",
                   (unsigned long long)id, cmd);
    if (mw_ipc_conn_send(c, req, strlen(req)) != MW_OK ||
        mw_ipc_conn_recv(c, &body, &len) != MW_OK ||
        mw_json_parse(body, len, reply) != MW_OK ||
        !mw_json_uint(reply, MW_IPC_F_ID, &got_id) || got_id != id)
        return 0;
    return 1;
}

static int loop_call(const char *path, uint64_t id, const char *cmd,
                     mw_json_obj *reply)
{
    mw_ipc_conn *c = NULL;
    int ok;

    if (mw_ipc_client_connect_timeout(path, 2000, &c) != MW_OK)
        return 0;
    ok = loop_call_conn(c, id, cmd, reply);
    mw_ipc_conn_close(c);
    return ok;
}

static int loop_send_json(const char *path, const char *json,
                          mw_json_obj *reply)
{
    mw_ipc_conn *c = NULL;
    const void *body = NULL;
    size_t len = 0;
    int ok = 0;

    if (mw_ipc_client_connect_timeout(path, 2000, &c) != MW_OK)
        return 0;
    if (mw_ipc_conn_send(c, json, strlen(json)) == MW_OK &&
        mw_ipc_conn_recv(c, &body, &len) == MW_OK &&
        mw_json_parse(body, len, reply) == MW_OK)
        ok = 1;
    mw_ipc_conn_close(c);
    return ok;
}

static void test_service_loop(void)
{
    char temp[900], leaf[128], root[1200], users_path[1400], path[256];
    char config_path[1400];
    uint64_t nonce = 0;
    char sid[MW_IPC_SID_MAX];
    char usertxt[MW_IPC_SID_MAX + 4];
    struct fake_state fake;
    mw_win_daemon_ops loop_ops = fake_ops;
    mw_win_daemon *d = NULL;
    mw_ipc_server *ipc = NULL;
    struct loop_thread_ctx l;
    HANDLE thread;
    HANDLE stop;
    mw_ipc_conn *idle = NULL;
    mw_ipc_conn *subs[5];
    mw_json_obj reply;
    uint64_t ok = 0;
    size_t i;
    int okc, got;

    memset(subs, 0, sizeof subs);
    MW_CHECK(mw_win_paths_temp(temp, sizeof temp) == MW_OK);
    MW_CHECK(mw_random_bytes(&nonce, sizeof nonce) == MW_OK);
    (void)snprintf(leaf, sizeof leaf, "steadipie-wp11a-loop-%lu-%016llx",
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)nonce);
    MW_CHECK(mw_win_path_join(temp, leaf, root, sizeof root) == MW_OK);
    MW_CHECK(mw_win_path_mkdir_private(root) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "users.conf", users_path,
                              sizeof users_path) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "settings.conf", config_path,
                              sizeof config_path) == MW_OK);
    MW_CHECK(current_sid_string(sid, sizeof sid));
    (void)snprintf(usertxt, sizeof usertxt, "%s\n", sid);
    MW_CHECK(mw_atomic_write(users_path, usertxt, strlen(usertxt)) == MW_OK);

    fake_reset(&fake);
    loop_ops.ctx = &fake;
    loop_ops.mono_ms = real_mono_ms_cb;
    MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &loop_ops, &d) ==
             MW_OK);
    (void)snprintf(path, sizeof path,
                   "\\\\.\\pipe\\steadipie-test-loop-%lu",
                   (unsigned long)GetCurrentProcessId());
    MW_CHECK(mw_ipc_server_open(path, &ipc) == MW_OK);
    stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    MW_CHECK(stop != NULL && d != NULL && ipc != NULL);
    if (!d || !ipc || !stop) {
        if (ipc)
            mw_ipc_server_close(ipc);
        if (d)
            mw_win_daemon_close(d);
        if (stop)
            CloseHandle(stop);
        delete_file(users_path);
        delete_file(config_path);
        remove_dir(root);
        return;
    }
    /* Drain the per-SID bucket: accept must reject the next connection and
     * recover after the 1 s refill. */
    {
        int64_t tnow = (int64_t)mw_mono_ms();

        for (i = 0; i < MW_IPC_AUTH_RATE_BURST; i++)
            MW_CHECK(mw_win_daemon_rate_allow(d, sid, tnow) == 1);
        MW_CHECK(mw_win_daemon_rate_allow(d, sid, tnow) == 0);
    }
    memset(&l, 0, sizeof l);
    l.d = d;
    l.ipc = ipc;
    l.stop = stop;
    thread = CreateThread(NULL, 8u * 1024u * 1024u, loop_thread_fn, &l, 0, NULL);
    MW_CHECK(thread != NULL);
    if (!thread)
        return;
    MW_CHECK(!loop_call(path, 1, "status", &reply));
    Sleep(1100);
    MW_CHECK(loop_call(path, 2, "status", &reply));
    MW_CHECK(mw_json_uint(&reply, MW_IPC_F_OK, &ok) && ok == 1);

    /* A silent connection must be reaped on timeout without needing another
     * event to wake the loop (ready==0 path). Poll instead of fixed sleep. */
    MW_CHECK(mw_ipc_client_connect_timeout(path, 2000, &idle) == MW_OK);
    for (i = 0; i < 250; i++) {
        if (InterlockedCompareExchange((volatile LONG *)&l.reaped, 0, 0) >= 1)
            break;
        Sleep(20);
    }
    MW_CHECK(InterlockedCompareExchange((volatile LONG *)&l.reaped, 0, 0) >=
             1);
    if (idle)
        mw_ipc_conn_close(idle);

    /* Per-SID subscriber cap is enforced at the IPC layer. */
    okc = 0;
    for (i = 0; i < 5; i++) {
        mw_ipc_conn *c = NULL;

        if (mw_ipc_client_connect_timeout(path, 2000, &c) != MW_OK)
            break;
        if (!loop_call_conn(c, 20 + i, "subscribe", &reply)) {
            mw_ipc_conn_close(c);
            break;
        }
        if (mw_json_uint(&reply, MW_IPC_F_OK, &ok) && ok == 1) {
            okc++;
        } else {
            const char *code = mw_json_str(&reply, MW_IPC_F_CODE);

            MW_CHECK(code && strcmp(code, "too_many_subscribers") == 0);
        }
        if (i < 4)
            subs[i] = c;
        else
            mw_ipc_conn_close(c);
    }
    MW_CHECK(okc == MW_WIN_DAEMON_MAX_SUBSCRIBERS_PER_SID);
    MW_CHECK(subs[0] != NULL);
    /* Subscribed clients receive IP-changed events broadcast by the loop. */
    {
        const void *evbody = NULL;
        size_t evlen = 0;
        mw_json_obj ev;

        MW_CHECK(loop_send_json(
            path,
            "{\"id\":25,\"cmd\":\"set-settings\",\"interval\":5,"
            "\"endpoint_count\":1,"
            "\"endpoint0\":\"https://example.test/ip\"}",
            &reply));
        MW_CHECK(mw_json_uint(&reply, MW_IPC_F_OK, &ok) && ok == 1);
        if (subs[1]) {
            MW_CHECK(mw_ipc_conn_set_timeout_ms(subs[1], 5000) == MW_OK);
            MW_CHECK(mw_ipc_conn_recv(subs[1], &evbody, &evlen) == MW_OK);
            MW_CHECK(mw_json_parse(evbody, evlen, &ev) == MW_OK);
            MW_CHECK(json_str_eq("{\"event\":\"ip-changed\"}",
                                 "event", "ip-changed"));
        }
    }
    if (subs[0]) {
        mw_ipc_conn_close(subs[0]);
        subs[0] = NULL;
    }
    /* Poll until the server observes the closed subscriber and releases its
     * slot, then a new subscription succeeds. */
    got = 0;
    for (i = 0; i < 250 && !got; i++) {
        mw_ipc_conn *c = NULL;

        if (mw_ipc_client_connect_timeout(path, 2000, &c) != MW_OK) {
            Sleep(20);
            continue;
        }
        if (loop_call_conn(c, 30, "subscribe", &reply) &&
            mw_json_uint(&reply, MW_IPC_F_OK, &ok) && ok == 1) {
            got = 1;
            mw_ipc_conn_close(c);
        } else {
            const char *code = mw_json_str(&reply, MW_IPC_F_CODE);

            if (code && strcmp(code, "too_many_subscribers") != 0)
                got = -1;
            mw_ipc_conn_close(c);
            if (!got)
                Sleep(20);
        }
    }
    MW_CHECK(got == 1);
    for (i = 0; i < 5; i++) {
        if (subs[i])
            mw_ipc_conn_close(subs[i]);
    }

    /* service-stop replies and ends the loop cleanly when the peer token is
     * admin; non-admin (e.g. an unelevated Wine test process) is refused and
     * the test stops the loop through the stop event instead. */
    {
        uint64_t ok2 = 0;
        const char *code = NULL;

        MW_CHECK(loop_call(path, 40, "service-stop", &reply));
        if (!(mw_json_uint(&reply, MW_IPC_F_OK, &ok2) && ok2 == 1)) {
            code = mw_json_str(&reply, MW_IPC_F_CODE);
            MW_CHECK(code && strcmp(code, "command_not_allowed") == 0);
            mw_win_daemon_request_stop(d);
            SetEvent(stop);
        }
    }
    MW_CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
    CloseHandle(thread);
    MW_CHECK(l.rc == MW_OK);
    MW_CHECK(l.clean == 1);
    MW_CHECK(mw_win_daemon_stop_requested(d) == 1);
    CloseHandle(stop);
    mw_ipc_server_close(ipc);
    mw_win_daemon_close(d);
    d = NULL;

    /* A fresh loop exits cleanly when the stop event is signaled while
     * waiting, without any IPC request. */
    fake_reset(&fake);
    MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &loop_ops, &d) ==
             MW_OK);
    (void)snprintf(path, sizeof path,
                   "\\\\.\\pipe\\steadipie-test-loop2-%lu",
                   (unsigned long)GetCurrentProcessId());
    MW_CHECK(d != NULL && mw_ipc_server_open(path, &ipc) == MW_OK);
    stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    MW_CHECK(d != NULL && ipc != NULL && stop != NULL);
    if (d && ipc && stop) {
        memset(&l, 0, sizeof l);
        l.d = d;
        l.ipc = ipc;
        l.stop = stop;
        thread = CreateThread(NULL, 8u * 1024u * 1024u, loop_thread_fn, &l, 0, NULL);
        MW_CHECK(thread != NULL);
        if (thread) {
            MW_CHECK(loop_call(path, 41, "status", &reply));
            SetEvent(stop);
            MW_CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
            CloseHandle(thread);
            MW_CHECK(l.rc == MW_OK);
            MW_CHECK(l.clean == 1);
        }
    }
    if (stop)
        CloseHandle(stop);
    if (ipc)
        mw_ipc_server_close(ipc);
    if (d)
        mw_win_daemon_close(d);
    delete_file(users_path);
    delete_file(config_path);
    remove_dir(root);
}

int main(int argc, char **argv)
{
    char temp[900], leaf[128], root[1200];
    char users_path[1400], config_path[1400], journal_path[1400];
    char lock_path[1400];
    char profiles_file[1400], rules_file[1400], apps_file[1400];
    char marker_path[1400], log_path[1400], fw_state_path[1400];
    char history_file[1400], history_key_file[1410];
    uint64_t nonce = 0;
    struct fake_state fake;
    const char *sid = "S-1-5-21-1-2-3-1000";
    const char *other = "S-1-5-21-9-9-9-1001";
    mw_win_daemon *d = NULL;
    mw_win_daemon_ops ops = fake_ops;
    char reply[8192];
    char request_buf[4096];
    size_t rlen = 0;
    unsigned flags = 0;
    mw_err rc;
    long long nv;

    if (argc >= 2 && strcmp(argv[1], "--child-ok") == 0 && argc == 2)
        return 0;

    MW_CHECK(mw_win_paths_temp(temp, sizeof temp) == MW_OK);
    MW_CHECK(mw_random_bytes(&nonce, sizeof nonce) == MW_OK);
    (void)snprintf(leaf, sizeof leaf, "steadipie-wp11a-%lu-%016llx",
                   (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)nonce);
    MW_CHECK(mw_win_path_join(temp, leaf, root, sizeof root) == MW_OK);
    MW_CHECK(mw_win_path_mkdir_private(root) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "users.conf", users_path,
                              sizeof users_path) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "settings.conf", config_path,
                              sizeof config_path) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "dns-takeover.state", journal_path,
                              sizeof journal_path) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "dns-takeover.lock", lock_path,
                              sizeof lock_path) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "profiles.conf", profiles_file,
                              sizeof profiles_file) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "rules.conf", rules_file,
                              sizeof rules_file) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "apps.conf", apps_file,
                              sizeof apps_file) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "local-disarm", marker_path,
                              sizeof marker_path) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "events.log", log_path,
                              sizeof log_path) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "fw-state", fw_state_path,
                              sizeof fw_state_path) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "history.bin", history_file,
                              sizeof history_file) == MW_OK);
    MW_CHECK(mw_win_path_join(root, "history.bin.key", history_key_file,
                              sizeof history_key_file) == MW_OK);
    delete_file(users_path);
    delete_file(config_path);
    delete_file(journal_path);
    delete_file(lock_path);

    test_tz_map();
    {
        mw_win_daemon tmp;
        int i;

        memset(&tmp, 0, sizeof tmp);
        fake_reset(&fake);
        tmp.ops = &fake_ops;
        tmp.ctx = &fake;
        for (i = 0; i < 33; i++) {
            fake.wall = 1700000000u + (unsigned long long)i * 2u;
            tmp.ks_enabled = 0;
            daemon_track_unsafe(&tmp);
            fake.wall++;
            tmp.ks_enabled = 1;
            daemon_track_unsafe(&tmp);
        }
        MW_CHECK(tmp.unsafe_count == MW_WIN_D_UNSAFE_MAX);
        MW_CHECK(tmp.unsafe_oldest == 1);
        MW_CHECK(tmp.unsafe[tmp.unsafe_oldest].start == 1700000002u);
        MW_CHECK(tmp.unsafe[(tmp.unsafe_oldest + 31) %
                            MW_WIN_D_UNSAFE_MAX].start ==
                 1700000064u);
    }

    (void)snprintf(request_buf, sizeof request_buf, "%s\n", sid);
    MW_CHECK(mw_atomic_write(users_path, request_buf,
                             strlen(request_buf)) == MW_OK);
    fake_reset(&fake);
    ops.ctx = &fake;
    MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) ==
             MW_OK);
    MW_CHECK(d != NULL);
    if (!d)
        return 1;

    /* Hello, status, authorization, malformed/unknown requests, subscribe. */
    MW_CHECK(request_ok(d, "{\"id\":1,\"cmd\":\"hello\",\"protocol\":1}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "id", &nv) && nv == 1);
    MW_CHECK(json_str_eq(reply, "version", mw_version()));
    MW_CHECK(request_ok(d,
                        "{\"id\":2,\"cmd\":\"hello\",\"protocol\":999}",
                        sid, 0, reply, sizeof reply) == 0);
    MW_CHECK(json_str_eq(reply, "code", "version_mismatch"));
    MW_CHECK(request_ok(d, "{\"id\":3,\"cmd\":\"status\"}", sid, 0, reply,
                        sizeof reply));
    MW_CHECK(json_str_eq(reply, "status", "running"));
    MW_CHECK(json_str_eq(reply, "ip", ""));
    MW_CHECK(read_int_field(reply, "id", &nv) && nv == 3);

    MW_CHECK(request_ok(d, "{\"id\":3,\"cmd\":\"status\"}", other, 0, reply,
                        sizeof reply));
    MW_CHECK(request_ok(d,
                        "{\"id\":4,\"cmd\":\"set-settings\",\"interval\":9,"
                        "\"endpoint_count\":0}",
                        other, 0, reply, sizeof reply) == 0);
    MW_CHECK(json_str_eq(reply, "code", "command_not_allowed"));
    MW_CHECK(request_ok(d, "{\"id\":5,\"cmd\":\"pause\",\"seconds\":5}",
                        other, 0, reply, sizeof reply) == 0);
    MW_CHECK(json_str_eq(reply, "code", "command_not_allowed"));
    MW_CHECK(request_ok(d,
                        "{\"id\":5,\"cmd\":\"events-export\",\"offset\":0}",
                        other, 0, reply, sizeof reply) == 0);
    MW_CHECK(json_str_eq(reply, "code", "command_not_allowed"));
    /* Allowlisted non-admin tokens cannot configure/run privileged helpers. */
    MW_CHECK(request_ok(d,
                        "{\"id\":5,\"cmd\":\"set-reconnect\","
                        "\"enabled\":0,\"argc\":0}",
                        sid, 0, reply, sizeof reply) == 0);
    MW_CHECK(json_str_eq(reply, "code", "command_not_allowed"));
    MW_CHECK(request_ok(d, "{\"id\":5,\"cmd\":\"reconnect-run\"}",
                        sid, 0, reply, sizeof reply) == 0);
    MW_CHECK(json_str_eq(reply, "code", "command_not_allowed"));
    MW_CHECK(request_ok(d,
                        "{\"id\":5,\"cmd\":\"tz-settings\","
                        "\"revert_on_exit\":0,\"follow_profile\":0}",
                        sid, 0, reply, sizeof reply) == 0);
    MW_CHECK(json_str_eq(reply, "code", "command_not_allowed"));
    MW_CHECK(mw_win_daemon_request(d, sid, 1, 0, "{bad", 4, reply,
                                   sizeof reply, &rlen, NULL) == MW_OK);
    MW_CHECK(json_str_eq(reply, "code", "bad_request"));
    MW_CHECK(mw_win_daemon_request(d, sid, 1, 0, NULL, 0, reply,
                                   sizeof reply, &rlen, NULL) == MW_OK);
    MW_CHECK(json_str_eq(reply, "code", "bad_request"));
    MW_CHECK(mw_win_daemon_request(d, sid, 1, 0, "{}", 2, reply, 0, &rlen,
                                   NULL) == MW_ERR_RANGE);
    MW_CHECK(request_ok(d, "{\"id\":6,\"cmd\":\"nope\"}", sid, 0, reply,
                        sizeof reply) == 0);
    MW_CHECK(json_str_eq(reply, "code", "unknown_command"));
    rc = mw_win_daemon_request(d, sid, 0, 0, "{\"id\":1,\"cmd\":\"status\"}",
                               26, reply, sizeof reply, &rlen, NULL);
    MW_CHECK(rc == MW_ERR_PERM);
    rc = mw_win_daemon_request(d, "", 1, 0, "{\"id\":1,\"cmd\":\"status\"}",
                               26, reply, sizeof reply, &rlen, NULL);
    MW_CHECK(rc == MW_ERR_PERM);

    /* Profiles, rules, apps and appearance persistence/validation. */
    MW_CHECK(request_ok(d, "{\"id\":160,\"cmd\":\"profiles\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "count", &nv) && nv == 0);
    MW_CHECK(request_ok(d, "{\"id\":161,\"cmd\":\"rules\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "count", &nv) && nv == 0);
    MW_CHECK(request_ok(d, "{\"id\":162,\"cmd\":\"apps\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "count", &nv) && nv == 0);
    MW_CHECK(request_ok(d,
                        "{\"id\":163,\"cmd\":\"appearance-settings\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "theme", &nv) && nv == 1);
    MW_CHECK(read_int_field(reply, "accent", &nv) && nv == 0);
    MW_CHECK(read_int_field(reply, "reduce_motion", &nv) && nv == 0);
    MW_CHECK(!request_ok(d,
                         "{\"id\":164,\"cmd\":\"set-profiles\","
                         "\"profiles\":\"broken\"}",
                         sid, 0, reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "code", "failed"));
    MW_CHECK(request_ok(d,
                        "{\"id\":165,\"cmd\":\"set-profiles\","
                        "\"profiles\":\"home|198.51.100.7|US|follow-ip||"
                        "en_US.UTF-8\\n\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(request_ok(d, "{\"id\":166,\"cmd\":\"profiles\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "count", &nv) && nv == 1);
    MW_CHECK(strstr(reply, "home|198.51.100.7|US|follow-ip||en_US.UTF-8"));
    MW_CHECK(!request_ok(d,
                         "{\"id\":167,\"cmd\":\"set-rules\","
                         "\"rules\":\"site|x.test|profile|missing\\n\"}",
                         sid, 0, reply, sizeof reply));
    MW_CHECK(request_ok(d,
                        "{\"id\":168,\"cmd\":\"set-rules\","
                        "\"rules\":\"site|example.com|profile|home\\n"
                        "cgroup|C:\\\\Program Files\\\\App\\\\blocked.exe"
                        "|block|\\n\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(request_ok(d, "{\"id\":169,\"cmd\":\"rules\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "count", &nv) && nv == 2);
    MW_CHECK(strstr(reply, "site|example.com|profile|home"));
    MW_CHECK(strstr(reply,
                    "cgroup|C:/Program Files/App/blocked.exe|block|"));
    MW_CHECK(request_ok(d,
                        "{\"id\":178,\"cmd\":\"history-status\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "locked", &nv) && nv == 0);
    MW_CHECK(read_int_field(reply, "exists", &nv) && nv == 1);
    MW_CHECK(read_int_field(reply, "has_key", &nv) && nv == 1);
    MW_CHECK(!request_ok(d,
                         "{\"id\":179,\"cmd\":\"create-history\","
                         "\"passphrase_hex\":\"70617373776f7264\"}",
                         sid, 0, reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "error", "cannot create history"));
    MW_CHECK(request_ok(d,
                        "{\"id\":180,\"cmd\":\"history-status\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "locked", &nv) && nv == 0);
    MW_CHECK(read_int_field(reply, "exists", &nv) && nv == 1);
    MW_CHECK(request_ok(d,
                        "{\"id\":180,\"cmd\":\"lock-history\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(!request_ok(d,
                         "{\"id\":180,\"cmd\":\"unlock-history\","
                         "\"passphrase_hex\":\"736563726574\"}",
                         sid, 0, reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "error", "wrong passphrase"));
    MW_CHECK(request_ok(d,
                        "{\"id\":180,\"cmd\":\"unlock-history\","
                        "\"use_key\":1}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(!request_ok(d,
                         "{\"id\":180,\"cmd\":\"create-history\","
                         "\"passphrase_hex\":\"70617373776f7264\"}",
                         sid, 0, reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "error", "cannot create history"));
    MW_CHECK(request_ok(d, "{\"id\":177,\"cmd\":\"status\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "dns_rules_truth", "mismatch"));
    MW_CHECK(!request_ok(d,
                         "{\"id\":170,\"cmd\":\"set-apps\","
                         "\"apps\":\"bad|cmd.exe||missing|0\\n\"}",
                         sid, 0, reply, sizeof reply));
    MW_CHECK(request_ok(d,
                        "{\"id\":171,\"cmd\":\"set-apps\","
                        "\"apps\":\"browser|C:/Program Files/App/app.exe||home|0\\n\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(request_ok(d, "{\"id\":172,\"cmd\":\"apps\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "count", &nv) && nv == 1);
    MW_CHECK(strstr(reply,
                    "browser|C:/Program Files/App/app.exe||home|0"));
    MW_CHECK(!request_ok(d,
                         "{\"id\":173,\"cmd\":\"set-profiles\","
                         "\"profiles\":\"other|203.0.113.1||system||\\n\"}",
                         sid, 0, reply, sizeof reply));
    MW_CHECK(request_ok(d,
                        "{\"id\":174,\"cmd\":\"set-appearance\","
                        "\"theme\":2,\"accent\":3,"
                        "\"reduce_motion\":1}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(request_ok(d,
                        "{\"id\":175,\"cmd\":\"appearance-settings\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "theme", &nv) && nv == 2);
    MW_CHECK(read_int_field(reply, "accent", &nv) && nv == 3);
    MW_CHECK(read_int_field(reply, "reduce_motion", &nv) && nv == 1);
    MW_CHECK(!request_ok(d,
                         "{\"id\":176,\"cmd\":\"set-appearance\","
                         "\"theme\":9,\"accent\":0,"
                         "\"reduce_motion\":0}",
                         sid, 0, reply, sizeof reply));
    flags = 0;
    rc = request(d, "{\"id\":7,\"cmd\":\"subscribe\"}", sid, 0, reply,
                 sizeof reply, &rlen, &flags);
    MW_CHECK(rc == MW_OK && (flags & MW_WIN_DAEMON_FLAG_SUBSCRIBED));
    MW_CHECK(read_int_field(reply, "subscribed", &nv) && nv == 1);
    mw_win_daemon_subscribers_release(d, sid);
    {
        int i;

        for (i = 0; i < MW_WIN_DAEMON_MAX_SUBSCRIBERS_PER_SID; i++) {
            flags = 0;
            rc = request(d, "{\"id\":8,\"cmd\":\"subscribe\"}", sid, 0,
                         reply, sizeof reply, &rlen, &flags);
            MW_CHECK(rc == MW_OK &&
                     (flags & MW_WIN_DAEMON_FLAG_SUBSCRIBED));
        }
        flags = 0;
        rc = request(d, "{\"id\":8,\"cmd\":\"subscribe\"}", sid, 0,
                     reply, sizeof reply, &rlen, &flags);
        MW_CHECK(rc == MW_OK && !(flags & MW_WIN_DAEMON_FLAG_SUBSCRIBED));
        MW_CHECK(json_str_eq(reply, "code", "too_many_subscribers"));
        mw_win_daemon_subscribers_release(d, sid);
        flags = 0;
        rc = request(d, "{\"id\":8,\"cmd\":\"subscribe\"}", sid, 0,
                     reply, sizeof reply, &rlen, &flags);
        MW_CHECK(rc == MW_OK && (flags & MW_WIN_DAEMON_FLAG_SUBSCRIBED));
        for (i = 0; i < MW_WIN_DAEMON_MAX_SUBSCRIBERS_PER_SID; i++)
            mw_win_daemon_subscribers_release(d, sid);
    }
    MW_CHECK(mw_win_daemon_rate_allow(d, sid, 1000) == 1);
    MW_CHECK(mw_win_daemon_rate_allow(d, "", 1000) == 0);

    /* Endpoint settings + asynchronous IP check + event queue. */
    MW_CHECK(request_ok(d,
                        "{\"id\":10,\"cmd\":\"set-settings\",\"interval\":2,"
                        "\"endpoint_count\":1,\"endpoint0\":"
                        "\"https://example.test/ip\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(!request_ok(d,
                         "{\"id\":11,\"cmd\":\"set-settings\",\"interval\":2,"
                         "\"endpoint_count\":1,\"endpoint0\":"
                         "\"http://bad.test/ip\"}",
                         sid, 0, reply, sizeof reply));
    fake.tunnel = 1;
    MW_CHECK(wait_status_ip(d, sid, &fake, "198.51.100.7"));
    MW_CHECK(request_ok(d, "{\"id\":12,\"cmd\":\"status\"}", sid, 0, reply,
                        sizeof reply));
    MW_CHECK(read_int_field(reply, "tunnel", &nv) && nv == 1);
    {
        char ev[MW_WIN_DAEMON_EVENT_MAX];
        size_t evlen = 0;

        MW_CHECK(mw_win_daemon_next_event(d, ev, sizeof ev, &evlen) == MW_OK);
        MW_CHECK(evlen > 0 && strstr(ev, "\"event\":\"ip-changed\"") != NULL);
        MW_CHECK(strstr(ev, "198.51.100.7") != NULL);
    }
    MW_CHECK(request_ok(d,
                        "{\"id\":183,\"cmd\":\"browser-context\","
                        "\"host\":\"example.com\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "profile", "home"));
    MW_CHECK(json_str_eq(reply, "locale", "en_US.UTF-8"));
    MW_CHECK(json_str_eq(reply, "tz", ""));
    MW_CHECK(read_int_field(reply, "mode", &nv) && nv == 3);
    MW_CHECK(read_int_field(reply, "seed", &nv) && nv != 0);
    MW_CHECK(!request_ok(d,
                         "{\"id\":184,\"cmd\":\"browser-context\","
                         "\"host\":\"bad host\"}",
                         sid, 0, reply, sizeof reply));
    MW_CHECK(request_ok(d,
                        "{\"id\":185,\"cmd\":\"browser-status\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "contexts", &nv) && nv == 1);
    MW_CHECK(read_int_field(reply, "visits", &nv) && nv == 0);
    MW_CHECK(read_int_field(reply, "mode", &nv) && nv == 3);
    MW_CHECK(json_str_eq(reply, "ip", "198.51.100.7"));
    MW_CHECK(!request_ok(d,
                         "{\"id\":186,\"cmd\":\"set-browser-mode\","
                         "\"mode\":9}",
                         sid, 0, reply, sizeof reply));
    MW_CHECK(request_ok(d,
                        "{\"id\":187,\"cmd\":\"set-browser-mode\","
                        "\"mode\":0}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(request_ok(d,
                        "{\"id\":188,\"cmd\":\"site-visit\","
                        "\"host\":\"example.com\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "checked", &nv) && nv == 0);
    MW_CHECK(request_ok(d,
                        "{\"id\":189,\"cmd\":\"set-browser-mode\","
                        "\"mode\":3}",
                        sid, 0, reply, sizeof reply));

    /* A stale in-flight IP check is dropped after endpoint settings change;
     * the new endpoint is checked immediately. */
    {
        char ev[MW_WIN_DAEMON_EVENT_MAX];
        size_t evlen = 0;
        int before = fetch_count(&fake);

        fake.fetch_delay_ms = 200;
        (void)snprintf(fake.ip, sizeof fake.ip, "198.51.100.20");
        fake.mono += 3000;
        mw_win_daemon_tick(d, (int64_t)fake.mono);
        for (int i = 0; i < 100 && fetch_count(&fake) == before; i++)
            Sleep(5);
        MW_CHECK(fetch_count(&fake) > before);
        (void)snprintf(fake.ip, sizeof fake.ip, "198.51.100.21");
        MW_CHECK(request_ok(d,
                            "{\"id\":13,\"cmd\":\"set-settings\","
                            "\"interval\":2,\"endpoint_count\":1,"
                            "\"endpoint0\":\"https://example.test/ip2\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(request_ok(d, "{\"id\":14,\"cmd\":\"status\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "ip", ""));
        Sleep(300);
        mw_win_daemon_tick(d, (int64_t)fake.mono);
        MW_CHECK(request_ok(d, "{\"id\":14,\"cmd\":\"status\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "ip", ""));
        MW_CHECK(wait_status_ip(d, sid, &fake, "198.51.100.21"));
        fake.fetch_delay_ms = 0;
        (void)snprintf(fake.ip, sizeof fake.ip, "198.51.100.7");
        MW_CHECK(request_ok(d,
                            "{\"id\":15,\"cmd\":\"set-settings\","
                            "\"interval\":2,\"endpoint_count\":1,"
                            "\"endpoint0\":\"https://example.test/ip\"}",
                            sid, 0, reply, sizeof reply));
        fake.mono += 3000;
        MW_CHECK(wait_status_ip(d, sid, &fake, "198.51.100.7"));
        while (mw_win_daemon_next_event(d, ev, sizeof ev, &evlen) == MW_OK)
            ;
    }

    /* Kill switch enable, arm, pause/expire, panic/revert, resume, mismatch. */
    MW_CHECK(request_ok(
        d,
        "{\"id\":20,\"cmd\":\"set-kill-switch\",\"enabled\":1,"
        "\"expected\":\"198.51.100.7\",\"auto_resume\":5,"
        "\"allow_lan\":0,\"allow_ipv6_tunnel\":0,\"pin_count\":0,"
        "\"exempt_count\":0,\"block_on_stop\":0,\"arm_at_startup\":1}",
        sid, 0, reply, sizeof reply));
    fake.mono += 3000;
    MW_CHECK(wait_status_str(d, sid, &fake, "killswitch", "armed-ok"));
    MW_CHECK(request_ok(d, "{\"id\":21,\"cmd\":\"status\"}", sid, 0, reply,
                        sizeof reply));
    MW_CHECK(json_str_eq(reply, "fw_truth", "armed"));
    /* WP15: a Windows executable path user rule applies through the policy
     * backend and live truth matches (mock backend fixture under Wine). */
    MW_CHECK(request_ok(d,
                        "{\"id\":51,\"cmd\":\"set-rules\","
                        "\"rules\":\"site|example.com|profile|home\\n"
                        "cgroup|C:\\\\Program Files\\\\App\\\\blocked.exe"
                        "|block|\\n\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(request_ok(d, "{\"id\":52,\"cmd\":\"status\"}", sid, 0, reply,
                        sizeof reply));
    MW_CHECK(json_str_eq(reply, "app_rules_truth", "match"));
    MW_CHECK(request_ok(
        d, "{\"id\":22,\"cmd\":\"kill-switch-settings\"}", sid, 0, reply,
        sizeof reply));
    MW_CHECK(json_str_eq(reply, "expected", "198.51.100.7"));
    MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
    MW_CHECK(request_ok(d, "{\"id\":23,\"cmd\":\"pause\",\"seconds\":10}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(wait_status_str(d, sid, &fake, "killswitch",
                             "paused-by-user"));
    MW_CHECK(request_ok(d, "{\"id\":24,\"cmd\":\"status\"}", sid, 0, reply,
                        sizeof reply));
    MW_CHECK(read_int_field(reply, "pause_seconds", &nv) && nv > 0 &&
             nv <= 10);
    fake.mono += 11000;
    MW_CHECK(wait_status_str(d, sid, &fake, "killswitch", "armed-ok"));
    MW_CHECK(request_ok(d,
                        "{\"id\":25,\"cmd\":\"tz-set\",\"zone\":"
                        "\"central standard time\"}",
                        sid, 1, reply, sizeof reply));
    MW_CHECK(request_ok(d, "{\"id\":26,\"cmd\":\"tz-status\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "original", "UTC"));
    MW_CHECK(json_str_eq(reply, "applied", "Central Standard Time"));
    MW_CHECK(json_str_eq(reply, "current", "Central Standard Time"));
    MW_CHECK(request_ok(d, "{\"id\":26,\"cmd\":\"status\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "tz_truth", "match"));
    MW_CHECK(request_ok(d, "{\"id\":27,\"cmd\":\"panic\"}", sid, 0, reply,
                        sizeof reply));
    MW_CHECK(wait_status_str(d, sid, &fake, "killswitch",
                             "blocked-no-connection"));
    MW_CHECK(request_ok(d, "{\"id\":28,\"cmd\":\"status\"}", sid, 0, reply,
                        sizeof reply));
    MW_CHECK(read_int_field(reply, "panic", &nv) && nv == 1);
    MW_CHECK(strcmp(fake.tz.current, "UTC") == 0);
    MW_CHECK(request_ok(d, "{\"id\":29,\"cmd\":\"resume\"}", sid, 0, reply,
                        sizeof reply));
    MW_CHECK(wait_status_str(d, sid, &fake, "killswitch", "armed-ok"));
    fake.ip[11] = '8';
    fake.mono += 3000;
    MW_CHECK(wait_status_str(d, sid, &fake, "killswitch",
                             "blocked-ip-changed"));
    fake.ip[11] = '7';
    fake.mono += 3000;
    MW_CHECK(wait_status_str(d, sid, &fake, "killswitch", "armed-ok"));
    MW_CHECK(request_ok(d, "{\"id\":30,\"cmd\":\"status\"}", sid, 0, reply,
                        sizeof reply));
    MW_CHECK(json_str_eq(reply, "killswitch", "armed-ok"));

    /* A stale failed check is dropped too: while the old endpoint is still
     * failing, the new endpoint must start and protection stays armed. */
    {
        char ev[MW_WIN_DAEMON_EVENT_MAX];
        size_t evlen = 0;
        int before = fetch_count(&fake);

        fake.fetch_delay_ms = 200;
        fake.fetch_fail = 1;
        fake.mono += 3000;
        mw_win_daemon_tick(d, (int64_t)fake.mono);
        for (int i = 0; i < 100 && fetch_count(&fake) == before; i++)
            Sleep(5);
        MW_CHECK(fetch_count(&fake) > before);
        fake.fetch_fail = 0;
        MW_CHECK(request_ok(d,
                            "{\"id\":35,\"cmd\":\"set-settings\","
                            "\"interval\":2,\"endpoint_count\":1,"
                            "\"endpoint0\":\"https://example.test/ip-stale\"}",
                            sid, 0, reply, sizeof reply));
        Sleep(300);
        mw_win_daemon_tick(d, (int64_t)fake.mono);
        MW_CHECK(request_ok(d, "{\"id\":36,\"cmd\":\"status\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "killswitch", "armed-ok"));
        Sleep(300);
        mw_win_daemon_tick(d, (int64_t)fake.mono);
        MW_CHECK(request_ok(d,
                            "{\"id\":37,\"cmd\":\"set-settings\","
                            "\"interval\":2,\"endpoint_count\":1,"
                            "\"endpoint0\":\"https://example.test/ip\"}",
                            sid, 0, reply, sizeof reply));
        fake.fetch_delay_ms = 0;
        fake.mono += 3000;
        MW_CHECK(wait_status_ip(d, sid, &fake, "198.51.100.7"));
        while (mw_win_daemon_next_event(d, ev, sizeof ev, &evlen) == MW_OK)
            ;
    }

    /* Reconnect settings persist; explicit run executes the command. */
    {
        char self[900], self_json[1800];
        wchar_t wself[1024];
        DWORD wn = GetModuleFileNameW(NULL, wself, 1024);
        size_t si, sj = 0;

        MW_CHECK(wn > 0 && wn < 1024);
        MW_CHECK(mw_win_wide_to_utf8(wself, self, sizeof self) == MW_OK);
        for (si = 0; self[si] && sj + 2 < sizeof self_json; si++) {
            if (self[si] == '\\' || self[si] == '"')
                self_json[sj++] = '\\';
            self_json[sj++] = self[si];
        }
        self_json[sj] = '\0';
        (void)snprintf(request_buf, sizeof request_buf,
                       "{\"id\":31,\"cmd\":\"set-reconnect\","
                       "\"enabled\":1,\"argc\":2,\"arg0\":\"%s\","
                       "\"arg1\":\"--child-ok\"}",
                       self_json);
        MW_CHECK(request_ok(d, request_buf, sid, 1, reply, sizeof reply));
        MW_CHECK(request_ok(d, "{\"id\":32,\"cmd\":\"reconnect-run\"}", sid,
                            1, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "exit_ok", &nv) && nv == 1);
        MW_CHECK(!request_ok(d,
                             "{\"id\":33,\"cmd\":\"set-reconnect\","
                             "\"enabled\":1,\"argc\":1,\"arg0\":"
                             "\"bad\\\"arg\"}",
                             sid, 1, reply, sizeof reply));
    }

    /* DNS settings/takeover transaction, failure rollback, disable. */
    MW_CHECK(request_ok(d, "{\"id\":40,\"cmd\":\"dns-settings\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
    MW_CHECK(read_int_field(reply, "listening", &nv) && nv == 0);
    fake.dns_apply_fail = 1;
    MW_CHECK(!request_ok(d,
                         "{\"id\":41,\"cmd\":\"set-dns\",\"enabled\":1,"
                         "\"mode\":0,\"takeover\":1,"
                         "\"listen\":\"127.0.0.1:53\","
                         "\"upstream\":\"203.0.113.9:53\","
                         "\"doh\":\"\",\"dot\":\"\"}",
                         sid, 1, reply, sizeof reply));
    MW_CHECK(fake.dns_open_calls == fake.dns_close_calls);
    MW_CHECK(request_ok(d, "{\"id\":42,\"cmd\":\"dns-settings\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
    fake.dns_apply_fail = 0;
    MW_CHECK(request_ok(d,
                        "{\"id\":43,\"cmd\":\"set-dns\",\"enabled\":1,"
                        "\"mode\":0,\"takeover\":1,"
                        "\"listen\":\"127.0.0.1:53\","
                        "\"upstream\":\"203.0.113.9:53\","
                        "\"doh\":\"\",\"dot\":\"\"}",
                        sid, 1, reply, sizeof reply));
    MW_CHECK(fake.dns_apply_calls >= 1);
    MW_CHECK(strcmp(fake.last_v4, "127.0.0.1") == 0);
    MW_CHECK(fake.last_v6[0] == '\0');
    MW_CHECK(fake.dns_set_rules_calls >= 1);
    MW_CHECK(fake.last_dns_rule_count == 2);
    MW_CHECK(fake.last_dns_profile_count == 1);
    MW_CHECK(strcmp(fake.last_dns_ip, "198.51.100.7") == 0);
    MW_CHECK(fake.dns_set_exempt_calls >= 1);
    MW_CHECK(fake.last_exempt_count >= 1);
    MW_CHECK(strcmp(fake.last_exempt[0], "example.test") == 0);
    MW_CHECK(fake.dns_set_history_calls >= 1);
    MW_CHECK(fake.dns_history_unlocked == 1);
    MW_CHECK(request_ok(d, "{\"id\":44,\"cmd\":\"dns-settings\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
    MW_CHECK(json_str_eq(reply, "takeover_state", "ok"));
    MW_CHECK(read_int_field(reply, "takeover_active", &nv) && nv == 1);
    MW_CHECK(read_int_field(reply, "resolvconf_state", &nv) && nv == 0);
    MW_CHECK(read_int_field(reply, "nm_state", &nv) && nv == 0);
    MW_CHECK(read_int_field(reply, "resolved_state", &nv) && nv == 0);
    MW_CHECK(request_ok(d, "{\"id\":45,\"cmd\":\"status\"}", sid, 0, reply,
                        sizeof reply));
    MW_CHECK(json_str_eq(reply, "dns_truth", "ok"));
    MW_CHECK(json_str_eq(reply, "dns_rules_truth", "match"));
    {
        int calls_before = fake.dns_set_rules_calls;

        MW_CHECK(request_ok(d,
                            "{\"id\":146,\"cmd\":\"set-rules\","
                            "\"rules\":\"domain|example.org|block|\\n\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(fake.dns_set_rules_calls > calls_before);
        MW_CHECK(fake.last_dns_rule_count == 1);
        MW_CHECK(request_ok(d,
                            "{\"id\":147,\"cmd\":\"set-rules\","
                            "\"rules\":\"site|example.com|profile|home\\n"
                            "cgroup|C:\\\\Program Files\\\\App\\\\blocked.exe"
                            "|block|\\n\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(fake.last_dns_rule_count == 2);
    }

    /* Reapply failure surfaces partial truth; success clears it. */
    fake.dns_reapply_fail = 1;
    mw_win_daemon_network_event(d, MW_NET_EVENT_LINK);
    MW_CHECK(request_ok(d, "{\"id\":45,\"cmd\":\"dns-settings\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "takeover_state", "partial"));
    fake.dns_reapply_fail = 0;
    mw_win_daemon_network_event(d, MW_NET_EVENT_LINK);
    MW_CHECK(fake.dns_truth_calls > 0);
    MW_CHECK(request_ok(d, "{\"id\":45,\"cmd\":\"dns-settings\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "takeover_state", "ok"));

    /* Failure restoring the old takeover keeps the old listener/settings. */
    fake.dns_restore_fail = 1;
    MW_CHECK(!request_ok(d,
                         "{\"id\":46,\"cmd\":\"set-dns\",\"enabled\":1,"
                         "\"mode\":0,\"takeover\":1,"
                         "\"listen\":\"127.0.0.1:53\","
                         "\"upstream\":\"203.0.113.11:53\","
                         "\"doh\":\"\",\"dot\":\"\"}",
                         sid, 1, reply, sizeof reply));
    fake.dns_restore_fail = 0;
    MW_CHECK(request_ok(d, "{\"id\":46,\"cmd\":\"dns-settings\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "upstream", "203.0.113.9:53"));
    MW_CHECK(read_int_field(reply, "takeover_active", &nv) && nv == 1);

    /* New takeover failure reopens the old listener and reapplies it,
     * including resolver rules/exemptions on the reopened listener. */
    {
        int calls_before = fake.dns_set_rules_calls;

        fake.dns_apply_fail = 1;
        MW_CHECK(!request_ok(d,
                             "{\"id\":46,\"cmd\":\"set-dns\",\"enabled\":1,"
                             "\"mode\":0,\"takeover\":1,"
                             "\"listen\":\"127.0.0.1:53\","
                             "\"upstream\":\"203.0.113.12:53\","
                             "\"doh\":\"\",\"dot\":\"\"}",
                             sid, 1, reply, sizeof reply));
        MW_CHECK(fake.dns_active == 1);
        MW_CHECK(fake.dns_set_rules_calls > calls_before);
        MW_CHECK(fake.last_dns_rule_count == 2);
        MW_CHECK(fake.last_dns_profile_count == 1);
        MW_CHECK(exempt_has(&fake, "example.test"));
        MW_CHECK(request_ok(d, "{\"id\":46,\"cmd\":\"dns-settings\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "upstream", "203.0.113.9:53"));
        MW_CHECK(read_int_field(reply, "takeover_active", &nv) && nv == 1);
    }

    /* Firewall update failure rolls the swap back. */
    {
        char fail_path[1400];
        char envbuf[1500];
        int calls_before = fake.dns_set_rules_calls;

        MW_CHECK(mw_win_path_join(root, "fw-fail", fail_path,
                                  sizeof fail_path) == MW_OK);
        MW_CHECK(mw_atomic_write(fail_path, "x", 1) == MW_OK);
        (void)snprintf(envbuf, sizeof envbuf,
                       "MW_FW_MOCK_FAIL_FILE=%s", fail_path);
        MW_CHECK(_putenv(envbuf) == 0);
        MW_CHECK(!request_ok(d,
                             "{\"id\":46,\"cmd\":\"set-dns\","
                             "\"enabled\":1,\"mode\":0,\"takeover\":0,"
                             "\"listen\":\"127.0.0.1:53\","
                             "\"upstream\":\"203.0.113.13:53\","
                             "\"doh\":\"\",\"dot\":\"\"}",
                             sid, 1, reply, sizeof reply));
        (void)_putenv("MW_FW_MOCK_FAIL_FILE=");
        delete_file(fail_path);
        MW_CHECK(request_ok(d, "{\"id\":46,\"cmd\":\"dns-settings\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "upstream", "203.0.113.9:53"));
        MW_CHECK(read_int_field(reply, "takeover_active", &nv) && nv == 1);
        MW_CHECK(fake.dns_set_rules_calls > calls_before);
        MW_CHECK(fake.last_dns_rule_count == 2);
        MW_CHECK(exempt_has(&fake, "example.test"));
    }

    /* Disable failure restoring the takeover leaves the listener intact. */
    {
        int calls_before = fake.dns_set_rules_calls;

        fake.dns_restore_fail = 1;
        MW_CHECK(!request_ok(d,
                             "{\"id\":46,\"cmd\":\"set-dns\","
                             "\"enabled\":0,\"mode\":0,\"takeover\":0,"
                             "\"listen\":\"\",\"upstream\":\"\","
                             "\"doh\":\"\",\"dot\":\"\"}",
                             sid, 1, reply, sizeof reply));
        fake.dns_restore_fail = 0;
        MW_CHECK(request_ok(d, "{\"id\":46,\"cmd\":\"dns-settings\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
        MW_CHECK(read_int_field(reply, "takeover_active", &nv) && nv == 1);
        MW_CHECK(fake.dns_set_rules_calls > calls_before);
    }

    MW_CHECK(!request_ok(d,
                         "{\"id\":46,\"cmd\":\"set-dns\",\"enabled\":1,"
                         "\"mode\":1,\"takeover\":0,"
                         "\"listen\":\"127.0.0.1:53\","
                         "\"upstream\":\"\",\"doh\":\"http://bad\","
                         "\"dot\":\"\"}",
                         sid, 1, reply, sizeof reply));
    MW_CHECK(request_ok(d,
                        "{\"id\":47,\"cmd\":\"set-dns\",\"enabled\":1,"
                        "\"mode\":0,\"takeover\":0,"
                        "\"listen\":\"127.0.0.1:53\","
                        "\"upstream\":\"203.0.113.10:53\","
                        "\"doh\":\"\",\"dot\":\"\"}",
                        sid, 1, reply, sizeof reply));
    MW_CHECK(request_ok(d, "{\"id\":48,\"cmd\":\"dns-settings\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "takeover_active", &nv) && nv == 0);
    MW_CHECK(json_str_eq(reply, "upstream", "203.0.113.10:53"));
    MW_CHECK(request_ok(d,
                        "{\"id\":49,\"cmd\":\"set-dns\",\"enabled\":0,"
                        "\"mode\":0,\"takeover\":0,\"listen\":\"\","
                        "\"upstream\":\"\",\"doh\":\"\",\"dot\":\"\"}",
                        sid, 1, reply, sizeof reply));
    MW_CHECK(request_ok(d, "{\"id\":50,\"cmd\":\"dns-settings\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
    MW_CHECK(request_ok(d, "{\"id\":50,\"cmd\":\"status\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "dns_rules_truth", "mismatch"));

    /* If reopening the previous listener/takeover also fails, report the
     * actual inactive state and rollback_failed, never the stale snapshot. */
    MW_CHECK(request_ok(d,
                        "{\"id\":51,\"cmd\":\"set-dns\",\"enabled\":1,"
                        "\"mode\":0,\"takeover\":1,"
                        "\"listen\":\"127.0.0.1:53\","
                        "\"upstream\":\"203.0.113.9:53\","
                        "\"doh\":\"\",\"dot\":\"\"}",
                        sid, 1, reply, sizeof reply));
    fake.dns_open_fail = 2;
    MW_CHECK(!request_ok(d,
                         "{\"id\":52,\"cmd\":\"set-dns\",\"enabled\":1,"
                         "\"mode\":0,\"takeover\":1,"
                         "\"listen\":\"127.0.0.1:53\","
                         "\"upstream\":\"203.0.113.14:53\","
                         "\"doh\":\"\",\"dot\":\"\"}",
                         sid, 1, reply, sizeof reply));
    MW_CHECK(request_ok(d, "{\"id\":53,\"cmd\":\"dns-settings\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "listening", &nv) && nv == 0);
    MW_CHECK(read_int_field(reply, "takeover_active", &nv) && nv == 0);
    MW_CHECK(json_str_eq(reply, "takeover_state", "rollback_failed"));
    MW_CHECK(json_str_eq(reply, "upstream", "203.0.113.9:53"));
    MW_CHECK(request_ok(d, "{\"id\":53,\"cmd\":\"status\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "dns_rules_truth", "mismatch"));
    MW_CHECK(request_ok(d,
                        "{\"id\":54,\"cmd\":\"set-dns\",\"enabled\":1,"
                        "\"mode\":0,\"takeover\":1,"
                        "\"listen\":\"127.0.0.1:53\","
                        "\"upstream\":\"203.0.113.9:53\","
                        "\"doh\":\"\",\"dot\":\"\"}",
                        sid, 1, reply, sizeof reply));
    MW_CHECK(request_ok(d, "{\"id\":55,\"cmd\":\"dns-settings\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "listening", &nv) && nv == 1);
    MW_CHECK(read_int_field(reply, "takeover_active", &nv) && nv == 1);
    MW_CHECK(json_str_eq(reply, "takeover_state", "ok"));
    MW_CHECK(request_ok(d,
                        "{\"id\":56,\"cmd\":\"set-dns\",\"enabled\":0,"
                        "\"mode\":0,\"takeover\":0,\"listen\":\"\","
                        "\"upstream\":\"\",\"doh\":\"\",\"dot\":\"\"}",
                        sid, 1, reply, sizeof reply));

    /* Timezone settings, restore, and persisted original/applied state. */
    fake.tz.fail_set = 1;
    MW_CHECK(!request_ok(d,
                         "{\"id\":59,\"cmd\":\"tz-set\",\"zone\":"
                         "\"America/Chicago\"}",
                         sid, 1, reply, sizeof reply));
    fake.tz.fail_set = 0;
    MW_CHECK(request_ok(d, "{\"id\":59,\"cmd\":\"tz-status\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "changed", &nv) && nv == 0);
    MW_CHECK(json_str_eq(reply, "original", "UTC"));
    MW_CHECK(json_str_eq(reply, "applied", ""));
    MW_CHECK(json_str_eq(reply, "current", "UTC"));
    MW_CHECK(request_ok(d,
                        "{\"id\":60,\"cmd\":\"tz-set\",\"zone\":"
                        "\"America/Chicago\"}",
                        sid, 1, reply, sizeof reply));
    MW_CHECK(request_ok(d, "{\"id\":61,\"cmd\":\"tz-status\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "changed", &nv) && nv == 1);
    MW_CHECK(json_str_eq(reply, "original", "UTC"));
    MW_CHECK(json_str_eq(reply, "applied", "Central Standard Time"));
    MW_CHECK(request_ok(d,
                        "{\"id\":62,\"cmd\":\"tz-settings\","
                        "\"revert_on_exit\":1,\"follow_profile\":1}",
                        sid, 1, reply, sizeof reply));
    MW_CHECK(!request_ok(d, "{\"id\":63,\"cmd\":\"tz-set\",\"zone\":\"Nope/Nope\"}",
                         sid, 1, reply, sizeof reply));
    fake.tz.fail_set = 1;
    MW_CHECK(!request_ok(d, "{\"id\":63,\"cmd\":\"tz-restore\"}", sid, 1,
                         reply, sizeof reply));
    fake.tz.fail_set = 0;
    MW_CHECK(request_ok(d, "{\"id\":63,\"cmd\":\"tz-status\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "changed", &nv) && nv == 1);
    MW_CHECK(json_str_eq(reply, "applied", "Central Standard Time"));
    MW_CHECK(json_str_eq(reply, "current", "Central Standard Time"));
    MW_CHECK(request_ok(d, "{\"id\":64,\"cmd\":\"tz-restore\"}", sid, 1,
                        reply, sizeof reply));
    MW_CHECK(request_ok(d, "{\"id\":65,\"cmd\":\"tz-status\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "current", "UTC"));
    MW_CHECK(read_int_field(reply, "changed", &nv) && nv == 0);
    MW_CHECK(read_int_field(reply, "follow_profile", &nv) && nv == 0);

    /* Network event reapplies DNS takeover and schedules an IP check. */
    MW_CHECK(request_ok(d,
                        "{\"id\":70,\"cmd\":\"set-dns\",\"enabled\":1,"
                        "\"mode\":0,\"takeover\":1,"
                        "\"listen\":\"127.0.0.1:53\","
                        "\"upstream\":\"203.0.113.9:53\","
                        "\"doh\":\"\",\"dot\":\"\"}",
                        sid, 1, reply, sizeof reply));
    {
        int before = fake.dns_reapply_calls;
        int fetches = fetch_count(&fake);

        fake.mono += 5000;
        mw_win_daemon_network_event(d, MW_NET_EVENT_LINK);
        MW_CHECK(fake.dns_reapply_calls == before + 1);
        fake.mono += 1500;
        mw_win_daemon_tick(d, (int64_t)fake.mono);
        for (int i = 0; i < 100 && fetch_count(&fake) == fetches; i++) {
            Sleep(10);
            mw_win_daemon_tick(d, (int64_t)fake.mono);
        }
        MW_CHECK(fetch_count(&fake) > fetches);
    }

    /* Geo derivation settings, online/offline fetch paths and reputation. */
    {
        long long geo_before, rep_before;
        const char *geo_url = "https://geo.test/lookup/{ip}";
        const char *rep_a = "https://rep.test/ip/{ip}";
        const char *rep_b = "https://rep2.test/check/{ip}";
        int i;

        MW_CHECK(request_ok(d, "{\"id\":200,\"cmd\":\"geo-settings\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "mode", &nv) && nv == 0);
        MW_CHECK(json_str_eq(reply, "url", ""));
        MW_CHECK(json_str_eq(reply, "path", ""));
        MW_CHECK(request_ok(d,
                            "{\"id\":201,\"cmd\":\"reputation-settings\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
        MW_CHECK(read_int_field(reply, "count", &nv) && nv == 0);
        MW_CHECK(json_str_eq(reply, "result", "off"));
        MW_CHECK(!request_ok(d,
                             "{\"id\":202,\"cmd\":\"set-geo\",\"mode\":1,"
                             "\"url\":\"http://geo.test/{ip}\",\"path\":\"\"}",
                             sid, 1, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "error",
                             "cannot change geo source"));
        MW_CHECK(!request_ok(d,
                             "{\"id\":203,\"cmd\":\"set-geo\",\"mode\":1,"
                             "\"url\":\"https://geo.test/no-ip\",\"path\":\"\"}",
                             sid, 1, reply, sizeof reply));
        MW_CHECK(!request_ok(d,
                             "{\"id\":204,\"cmd\":\"set-geo\",\"mode\":2,"
                             "\"url\":\"\",\"path\":\"missing.mmdb\"}",
                             sid, 1, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "error",
                             "cannot change geo source"));
        MW_CHECK(!request_ok(d,
                             "{\"id\":205,\"cmd\":\"set-geo\",\"mode\":3,"
                             "\"url\":\"\",\"path\":\"\"}",
                             sid, 1, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "error", "invalid geo settings"));
        MW_CHECK(!request_ok(d,
                             "{\"id\":206,\"cmd\":\"set-geo\",\"mode\":0,"
                             "\"url\":\"\",\"path\":\"\"}",
                             other, 0, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "code", "command_not_allowed"));

        /* Enable DNS so exempt-host synchronization is observable. */
        MW_CHECK(request_ok(d,
                            "{\"id\":207,\"cmd\":\"set-dns\",\"enabled\":1,"
                            "\"mode\":0,\"takeover\":0,"
                            "\"listen\":\"127.0.0.1:5353\","
                            "\"upstream\":\"203.0.113.9:53\","
                            "\"doh\":\"\",\"dot\":\"\"}",
                            sid, 1, reply, sizeof reply));

        geo_before = fake.geo_calls;
        {
            char req[256];

            (void)snprintf(req, sizeof req,
                           "{\"id\":208,\"cmd\":\"set-geo\",\"mode\":1,"
                           "\"url\":\"%s\",\"path\":\"\"}", geo_url);
            MW_CHECK(request_ok(d, req, sid, 1, reply, sizeof reply));
        }
        MW_CHECK(wait_status_str(d, sid, &fake, "country", "NL"));
        MW_CHECK(fake.geo_calls > geo_before);
        MW_CHECK(request_ok(d, "{\"id\":209,\"cmd\":\"status\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "region", "North Holland"));
        MW_CHECK(json_str_eq(reply, "city", "Amsterdam"));
        MW_CHECK(json_str_eq(reply, "timezone", "Europe/Amsterdam"));
        MW_CHECK(json_str_eq(reply, "loc", "52.367600,4.904100"));
        MW_CHECK(json_str_eq(reply, "dns_rules_truth", "match"));
        MW_CHECK(exempt_has(&fake, "geo.test"));
        MW_CHECK(request_ok(d, "{\"id\":210,\"cmd\":\"geo-settings\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "mode", &nv) && nv == 1);
        MW_CHECK(json_str_eq(reply, "url", geo_url));
        MW_CHECK(request_ok(d,
                            "{\"id\":211,\"cmd\":\"browser-context\","
                            "\"host\":\"example.com\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "country", "NL"));
        MW_CHECK(json_str_eq(reply, "tz", "Europe/Amsterdam"));
        MW_CHECK(json_str_eq(reply, "profile", "home"));
        MW_CHECK(!json_str_eq(reply, "lat", ""));
        MW_CHECK(!json_str_eq(reply, "lon", ""));
        MW_CHECK(request_ok(d, "{\"id\":212,\"cmd\":\"browser-status\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "country", "NL"));
        MW_CHECK(json_str_eq(reply, "region", "North Holland"));
        MW_CHECK(json_str_eq(reply, "city", "Amsterdam"));
        MW_CHECK(json_str_eq(reply, "timezone", "Europe/Amsterdam"));
        MW_CHECK(json_str_eq(reply, "lat", "52.3676"));
        MW_CHECK(json_str_eq(reply, "lon", "4.9041"));

        /* Offline source opens before swapping and fills the same fields. */
        MW_CHECK(request_ok(d,
                            "{\"id\":213,\"cmd\":\"set-geo\",\"mode\":2,"
                            "\"url\":\"\",\"path\":\"fake.mmdb\"}",
                            sid, 1, reply, sizeof reply));
        MW_CHECK(request_ok(d, "{\"id\":214,\"cmd\":\"status\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "country", "DE"));
        MW_CHECK(json_str_eq(reply, "city", "Berlin"));
        MW_CHECK(json_str_eq(reply, "timezone", "Europe/Berlin"));
        MW_CHECK(request_ok(d, "{\"id\":215,\"cmd\":\"geo-settings\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "mode", &nv) && nv == 2);
        MW_CHECK(json_str_eq(reply, "path", "fake.mmdb"));

        /* Offline lookup failure also clears stale derived fields. */
        fake.geo_fail = 1;
        MW_CHECK(request_ok(d,
                            "{\"id\":2160,\"cmd\":\"set-geo\",\"mode\":2,"
                            "\"url\":\"\",\"path\":\"fake.mmdb\"}",
                            sid, 1, reply, sizeof reply));
        MW_CHECK(request_ok(d, "{\"id\":2161,\"cmd\":\"status\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(!json_str_eq(reply, "country", "DE"));
        fake.geo_fail = 0;

        /* A settings change cancels the old online fetch and discards its
         * result; only the new source's country lands. */
        fake.geo_delay_ms = 5000;
        geo_before = fake.geo_calls;
        MW_CHECK(request_ok(d,
                            "{\"id\":2162,\"cmd\":\"set-geo\",\"mode\":1,"
                            "\"url\":\"https://geo-a.test/{ip}\","
                            "\"path\":\"\"}",
                            sid, 1, reply, sizeof reply));
        for (i = 0; i < 100 && fake.geo_calls == geo_before; i++)
            Sleep(5);
        MW_CHECK(fake.geo_calls > geo_before);
        MW_CHECK(request_ok(d,
                            "{\"id\":2163,\"cmd\":\"set-geo\",\"mode\":1,"
                            "\"url\":\"https://geo-b.test/{ip}\","
                            "\"path\":\"\"}",
                            sid, 1, reply, sizeof reply));
        fake.geo_delay_ms = 0;
        MW_CHECK(wait_status_str(d, sid, &fake, "country", "NL"));
        for (i = 0; i < 100 && fake.geo_cancelled == 0; i++) {
            Sleep(5);
            mw_win_daemon_tick(d, (int64_t)fake.mono);
        }
        MW_CHECK(fake.geo_cancelled > 0);

        /* Failed geo lookup clears stale data and its result still runs. */
        fake.geo_fail = 1;
        geo_before = fake.geo_calls;
        MW_CHECK(request_ok(d,
                            "{\"id\":216,\"cmd\":\"set-geo\",\"mode\":1,"
                            "\"url\":\"https://geo.test/lookup/{ip}\","
                            "\"path\":\"\"}",
                            sid, 1, reply, sizeof reply));
        for (i = 0; i < 100 && fake.geo_calls == geo_before; i++) {
            mw_win_daemon_tick(d, (int64_t)fake.mono);
            Sleep(5);
        }
        MW_CHECK(fake.geo_calls > geo_before);
        for (i = 0; i < 100; i++) {
            mw_win_daemon_tick(d, (int64_t)fake.mono);
            MW_CHECK(request_ok(d, "{\"id\":217,\"cmd\":\"status\"}", sid,
                                0, reply, sizeof reply));
            if (!json_str_eq(reply, "country", "NL"))
                break;
            Sleep(10);
        }
        MW_CHECK(!json_str_eq(reply, "country", "NL"));
        fake.geo_fail = 0;
        MW_CHECK(request_ok(d,
                            "{\"id\":218,\"cmd\":\"set-geo\",\"mode\":0,"
                            "\"url\":\"\",\"path\":\"\"}",
                            sid, 1, reply, sizeof reply));
        MW_CHECK(request_ok(d, "{\"id\":219,\"cmd\":\"geo-settings\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "mode", &nv) && nv == 0);
        MW_CHECK(!exempt_has(&fake, "geo.test"));

        /* Reputation settings validation, async run, flagged and stale-IP
         * clearing. */
        MW_CHECK(!request_ok(d,
                             "{\"id\":220,\"cmd\":\"set-reputation\","
                             "\"enabled\":1,\"count\":0}",
                             sid, 0, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "error",
                             "invalid reputation settings"));
        MW_CHECK(!request_ok(d,
                             "{\"id\":221,\"cmd\":\"set-reputation\","
                             "\"enabled\":1,\"count\":1,"
                             "\"url0\":\"http://rep.test/{ip}\"}",
                             sid, 0, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "error",
                             "invalid reputation source"));
        MW_CHECK(!request_ok(d,
                             "{\"id\":222,\"cmd\":\"set-reputation\","
                             "\"enabled\":1,\"count\":5,"
                             "\"url0\":\"https://rep.test/{ip}\"}",
                             sid, 0, reply, sizeof reply));
        MW_CHECK(!request_ok(d,
                             "{\"id\":223,\"cmd\":\"reputation-run\"}",
                             sid, 0, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "error",
                             "reputation check is off"));
        {
            char req[1200];

            (void)snprintf(req, sizeof req,
                           "{\"id\":224,\"cmd\":\"set-reputation\","
                           "\"enabled\":1,\"count\":2,"
                           "\"url0\":\"%s\",\"url1\":\"%s\"}",
                           rep_a, rep_b);
            MW_CHECK(request_ok(d, req, sid, 0, reply, sizeof reply));
        }
        MW_CHECK(exempt_has(&fake, "rep.test"));
        MW_CHECK(exempt_has(&fake, "rep2.test"));
        rep_before = fake.rep_calls;
        for (i = 0; i < 100; i++) {
            mw_win_daemon_tick(d, (int64_t)fake.mono);
            MW_CHECK(request_ok(d,
                                "{\"id\":225,\"cmd\":\"reputation-settings\"}",
                                sid, 0, reply, sizeof reply));
            if (json_str_eq(reply, "result", "clean"))
                break;
            Sleep(10);
        }
        MW_CHECK(fake.rep_calls > rep_before);
        MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
        MW_CHECK(read_int_field(reply, "count", &nv) && nv == 2);
        MW_CHECK(json_str_eq(reply, "url0", rep_a));
        MW_CHECK(json_str_eq(reply, "url1", rep_b));
        MW_CHECK(json_str_eq(reply, "detail", "Fake clean 95"));
        MW_CHECK(json_str_eq(reply, "ip", "198.51.100.7"));
        MW_CHECK(read_int_field(reply, "checked", &nv) && nv == 1);
        MW_CHECK(read_int_field(reply, "running", &nv) && nv == 0);
        MW_CHECK(request_ok(d, "{\"id\":226,\"cmd\":\"status\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "reputation", "clean"));

        fake.rep_flagged = 1;
        MW_CHECK(request_ok(d, "{\"id\":227,\"cmd\":\"reputation-run\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "result", "started"));
        for (i = 0; i < 100; i++) {
            mw_win_daemon_tick(d, (int64_t)fake.mono);
            MW_CHECK(request_ok(d,
                                "{\"id\":228,\"cmd\":\"reputation-settings\"}",
                                sid, 0, reply, sizeof reply));
            if (json_str_eq(reply, "result", "flagged"))
                break;
            Sleep(10);
        }
        MW_CHECK(json_str_eq(reply, "detail", "Fake flagged 90"));
        MW_CHECK(request_ok(d, "{\"id\":229,\"cmd\":\"status\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "reputation", "flagged"));
        MW_CHECK(json_str_eq(reply, "reputation_detail", "Fake flagged 90"));

        /* A failed check yields unknown, not a stale clean verdict. */
        fake.rep_fail = 1;
        MW_CHECK(request_ok(d, "{\"id\":2290,\"cmd\":\"reputation-run\"}",
                            sid, 0, reply, sizeof reply));
        for (i = 0; i < 100; i++) {
            mw_win_daemon_tick(d, (int64_t)fake.mono);
            MW_CHECK(request_ok(d,
                                "{\"id\":2291,\"cmd\":\"reputation-settings\"}",
                                sid, 0, reply, sizeof reply));
            if (json_str_eq(reply, "result", "unknown") &&
                json_str_eq(reply, "ip", "198.51.100.7"))
                break;
            Sleep(10);
        }
        MW_CHECK(json_str_eq(reply, "result", "unknown"));
        fake.rep_fail = 0;

        /* Changing sources cancels the in-flight check; the new list runs. */
        fake.rep_flagged = 0;
        fake.rep_delay_ms = 5000;
        rep_before = fake.rep_calls;
        MW_CHECK(request_ok(d,
                            "{\"id\":2292,\"cmd\":\"set-reputation\","
                            "\"enabled\":1,\"count\":1,"
                            "\"url0\":\"https://rep.test/ip/{ip}\"}",
                            sid, 0, reply, sizeof reply));
        for (i = 0; i < 100 && fake.rep_calls == rep_before; i++)
            Sleep(5);
        MW_CHECK(fake.rep_calls > rep_before);
        MW_CHECK(request_ok(d,
                            "{\"id\":2293,\"cmd\":\"set-reputation\","
                            "\"enabled\":1,\"count\":2,"
                            "\"url0\":\"https://rep.test/ip/{ip}\","
                            "\"url1\":\"https://rep2.test/check/{ip}\"}",
                            sid, 0, reply, sizeof reply));
        fake.rep_delay_ms = 0;
        for (i = 0; i < 100; i++) {
            mw_win_daemon_tick(d, (int64_t)fake.mono);
            MW_CHECK(request_ok(d,
                                "{\"id\":2294,\"cmd\":\"reputation-settings\"}",
                                sid, 0, reply, sizeof reply));
            if (json_str_eq(reply, "result", "clean"))
                break;
            Sleep(10);
        }
        MW_CHECK(fake.rep_cancelled > 0);
        MW_CHECK(json_str_eq(reply, "result", "clean"));
        MW_CHECK(read_int_field(reply, "count", &nv) && nv == 2);

        /* IP changes clear the old verdict and trigger a fresh check. */
        fake.rep_flagged = 0;
        fake.ip[11] = '8';
        fake.mono += 3000;
        MW_CHECK(wait_status_ip(d, sid, &fake, "198.51.100.8"));
        for (i = 0; i < 100; i++) {
            mw_win_daemon_tick(d, (int64_t)fake.mono);
            MW_CHECK(request_ok(d,
                                "{\"id\":230,\"cmd\":\"reputation-settings\"}",
                                sid, 0, reply, sizeof reply));
            if (json_str_eq(reply, "result", "clean") &&
                json_str_eq(reply, "ip", "198.51.100.8"))
                break;
            Sleep(10);
        }
        MW_CHECK(json_str_eq(reply, "result", "clean"));
        MW_CHECK(json_str_eq(reply, "ip", "198.51.100.8"));
        fake.ip[11] = '7';
        fake.mono += 3000;
        MW_CHECK(wait_status_ip(d, sid, &fake, "198.51.100.7"));

        MW_CHECK(request_ok(d,
                            "{\"id\":231,\"cmd\":\"set-reputation\","
                            "\"enabled\":0,\"count\":2,"
                            "\"url0\":\"https://rep.test/ip/{ip}\","
                            "\"url1\":\"https://rep2.test/check/{ip}\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(request_ok(d,
                            "{\"id\":232,\"cmd\":\"reputation-settings\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
        MW_CHECK(read_int_field(reply, "count", &nv) && nv == 2);
        MW_CHECK(json_str_eq(reply, "result", "off"));
        MW_CHECK(request_ok(d,
                            "{\"id\":233,\"cmd\":\"set-reputation\","
                            "\"enabled\":1,\"count\":2,"
                            "\"url0\":\"https://rep.test/ip/{ip}\","
                            "\"url1\":\"https://rep2.test/check/{ip}\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(config_value_is(config_path, "geo_mode", "0"));
        MW_CHECK(config_value_is(config_path, "reputation_enabled", "1"));
        MW_CHECK(config_value_is(config_path, "reputation_count", "2"));
        MW_CHECK(config_value_is(config_path, "reputation_url1",
                                 "https://rep2.test/check/{ip}"));
        MW_CHECK(config_value_is(config_path, "reconnect_authorized", "1"));

        MW_CHECK(request_ok(d,
                            "{\"id\":234,\"cmd\":\"set-dns\",\"enabled\":0,"
                            "\"mode\":0,\"takeover\":0,"
                            "\"listen\":\"\",\"upstream\":\"\","
                            "\"doh\":\"\",\"dot\":\"\"}",
                            sid, 1, reply, sizeof reply));
    }

    /* Self-test pages, drill, public access and Windows-unavailable cgroup
     * launch-prep reply. */
    MW_CHECK(request_ok(d,
                        "{\"id\":240,\"cmd\":\"selftest\",\"index\":0}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "count", &nv) && nv == 7);
    MW_CHECK(read_int_field(reply, "index", &nv) && nv == 0);
    MW_CHECK(json_str_eq(reply, "name", "public-ip"));
    MW_CHECK(json_str_eq(reply, "status", "pass"));
    MW_CHECK(strstr(reply, "198.51.100.7") != NULL);
    MW_CHECK(request_ok(d,
                        "{\"id\":241,\"cmd\":\"selftest\",\"index\":6}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "name", "locale"));
    MW_CHECK(json_str_eq(reply, "status", "skip"));
    MW_CHECK(!request_ok(d,
                         "{\"id\":242,\"cmd\":\"selftest\",\"index\":7}",
                         sid, 0, reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "error", "no such check"));
    MW_CHECK(request_ok(d,
                        "{\"id\":243,\"cmd\":\"selftest\",\"index\":7,"
                        "\"drill\":1}", sid, 0, reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "count", &nv) && nv == 8);
    MW_CHECK(json_str_eq(reply, "name", "drill"));
    MW_CHECK(json_str_eq(reply, "status", "pass"));
    MW_CHECK(request_ok(d,
                        "{\"id\":244,\"cmd\":\"selftest\",\"index\":8,"
                        "\"drill\":1}", sid, 0, reply, sizeof reply) == 0);
    MW_CHECK(json_str_eq(reply, "error", "no such check"));
    MW_CHECK(request_ok(d,
                        "{\"id\":245,\"cmd\":\"selftest\",\"index\":0}",
                        other, 0, reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "status", "pass"));
    MW_CHECK(!request_ok(d,
                         "{\"id\":246,\"cmd\":\"launch-prep\","
                         "\"profile\":\"home\"}",
                         sid, 0, reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "error",
                         "launch preparation is not supported on Windows"));
    MW_CHECK(!request_ok(d,
                         "{\"id\":247,\"cmd\":\"launch-prep\","
                         "\"profile\":\"home\"}",
                         other, 0, reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "code", "command_not_allowed"));

    /* Service stop lifecycle and clean-stop hooks. */
    MW_CHECK(request_ok(d, "{\"id\":80,\"cmd\":\"service-stop\"}", sid, 1,
                        reply, sizeof reply));
    MW_CHECK(mw_win_daemon_service_stop_due(d, (int64_t)fake.mono, 1) == 0);
    MW_CHECK(mw_win_daemon_service_stop_due(d, (int64_t)fake.mono + 600,
                                            1) == 1);
    MW_CHECK(mw_win_daemon_stop_requested(d) == 0);
    mw_win_daemon_request_stop(d);
    MW_CHECK(mw_win_daemon_stop_requested(d) == 1);
    {
        int restores = fake.dns_restore_calls;

        MW_CHECK(mw_win_daemon_stop_restore_dns(d) == MW_OK);
        MW_CHECK(fake.dns_restore_calls == restores + 1);
    }
    MW_CHECK(mw_win_daemon_stop_restore_tz(d) == MW_OK);
    MW_CHECK(strcmp(fake.tz.current, "UTC") == 0);
    MW_CHECK(mw_win_daemon_stop_disarm_fw(d) == MW_OK);

    /* Persist fields and restart: leftover timezone state is restored, and
     * settings survive the reopen. */
    MW_CHECK(request_ok(d,
                        "{\"id\":90,\"cmd\":\"tz-set\",\"zone\":"
                        "\"America/Chicago\"}",
                        sid, 1, reply, sizeof reply));
    MW_CHECK(request_ok(d,
                        "{\"id\":91,\"cmd\":\"set-kill-switch\",\"enabled\":1,"
                        "\"expected\":\"198.51.100.7\",\"auto_resume\":9,"
                        "\"allow_lan\":1,\"allow_ipv6_tunnel\":0,"
                        "\"pin_count\":1,"
                        "\"pin0\":\"203.0.113.9:51820\","
                        "\"exempt_count\":1,\"exempt0\":\"Wi-Fi\","
                        "\"block_on_stop\":0,\"arm_at_startup\":1}",
                        sid, 0, reply, sizeof reply));
    mw_win_daemon_close(d);
    d = NULL;
    fake.tz.sets = 0;
    ops.ctx = &fake;
    MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) ==
             MW_OK);
    MW_CHECK(d != NULL);
    if (!d)
        return 1;
    MW_CHECK(fake.tz.sets >= 1);
    MW_CHECK(strcmp(fake.tz.current, "UTC") == 0);
    MW_CHECK(request_ok(d, "{\"id\":92,\"cmd\":\"tz-status\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(json_str_eq(reply, "original", "UTC"));
    MW_CHECK(read_int_field(reply, "changed", &nv) && nv == 0);
    MW_CHECK(request_ok(d,
                        "{\"id\":191,\"cmd\":\"profiles\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "count", &nv) && nv == 1);
    MW_CHECK(strstr(reply, "home|198.51.100.7|US|follow-ip||en_US.UTF-8"));
    MW_CHECK(request_ok(d, "{\"id\":192,\"cmd\":\"rules\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "count", &nv) && nv == 2);
    MW_CHECK(request_ok(d, "{\"id\":193,\"cmd\":\"apps\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "count", &nv) && nv == 1);
    MW_CHECK(request_ok(d,
                        "{\"id\":194,\"cmd\":\"appearance-settings\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "theme", &nv) && nv == 2);
    MW_CHECK(read_int_field(reply, "accent", &nv) && nv == 3);
    MW_CHECK(read_int_field(reply, "reduce_motion", &nv) && nv == 1);
    MW_CHECK(request_ok(d, "{\"id\":196,\"cmd\":\"geo-settings\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "mode", &nv) && nv == 0);
    MW_CHECK(request_ok(d,
                        "{\"id\":197,\"cmd\":\"reputation-settings\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
    MW_CHECK(read_int_field(reply, "count", &nv) && nv == 2);
    MW_CHECK(json_str_eq(reply, "url1", "https://rep2.test/check/{ip}"));
    MW_CHECK(json_str_eq(reply, "result", "unknown"));
    MW_CHECK(read_int_field(reply, "checked", &nv) && nv == 0);
    MW_CHECK(request_ok(d,
                        "{\"id\":195,\"cmd\":\"history-status\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "locked", &nv) && nv == 0);
    MW_CHECK(read_int_field(reply, "exists", &nv) && nv == 1);
    MW_CHECK(read_int_field(reply, "has_key", &nv) && nv == 1);
    MW_CHECK(request_ok(d, "{\"id\":93,\"cmd\":\"kill-switch-settings\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
    MW_CHECK(json_str_eq(reply, "expected", "198.51.100.7"));
    MW_CHECK(read_int_field(reply, "auto_resume", &nv) && nv == 9);
    MW_CHECK(read_int_field(reply, "allow_lan", &nv) && nv == 1);
    MW_CHECK(read_int_field(reply, "pin_count", &nv) && nv == 1);
    MW_CHECK(json_str_eq(reply, "pin0", "203.0.113.9:51820"));
    MW_CHECK(json_str_eq(reply, "exempt0", "Wi-Fi"));
    MW_CHECK(request_ok(d, "{\"id\":94,\"cmd\":\"settings\"}", sid, 0,
                        reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "interval", &nv) && nv ==2);
    MW_CHECK(read_int_field(reply, "endpoint_count", &nv) && nv == 1);
    MW_CHECK(json_str_eq(reply, "endpoint0", "https://example.test/ip"));
    MW_CHECK(request_ok(d, "{\"id\":95,\"cmd\":\"reconnect-settings\"}",
                        sid, 0, reply, sizeof reply));
    MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
    MW_CHECK(read_int_field(reply, "argc", &nv) && nv == 2);
    MW_CHECK(mw_win_daemon_block_on_stop(d) == 0);
    mw_win_daemon_close(d);
    d = NULL;

    /* VF-001 upgrade migration: legacy persisted reconnect command without
     * the authorization marker is ignored until an administrator re-authorizes. */
    delete_file(config_path);
    {
        static const char legacy[] =
            "reconnect_enabled = 1\n"
            "reconnect_argc = 2\n"
            "reconnect_arg0 = legacy.exe\n"
            "reconnect_arg1 = --x\n";

        MW_CHECK(mw_atomic_write(config_path, legacy, strlen(legacy)) ==
                 MW_OK);
        fake_reset(&fake);
        ops.ctx = &fake;
        MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) ==
                 MW_OK);
        if (d) {
            MW_CHECK(request_ok(d,
                                "{\"id\":96,\"cmd\":\"reconnect-settings\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
            MW_CHECK(read_int_field(reply, "argc", &nv) && nv == 0);
            mw_win_daemon_close(d);
            d = NULL;
        }
    }

    /* No users.conf: admin fallback allows mutating commands, non-admin
     * cannot mutate, public queries still work. */
    delete_file(users_path);
    delete_file(config_path);
    delete_file(journal_path);
    delete_file(lock_path);
    fake_reset(&fake);
    ops.ctx = &fake;
    MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) ==
             MW_OK);
    if (d) {
        MW_CHECK(request_ok(d, "{\"id\":100,\"cmd\":\"status\"}", other, 0,
                            reply, sizeof reply));
        MW_CHECK(!request_ok(d,
                             "{\"id\":101,\"cmd\":\"set-settings\","
                             "\"interval\":5,\"endpoint_count\":0}",
                             other, 0, reply, sizeof reply));
        MW_CHECK(request_ok(d,
                            "{\"id\":102,\"cmd\":\"set-settings\","
                            "\"interval\":5,\"endpoint_count\":0}",
                            other, 1, reply, sizeof reply));
        mw_win_daemon_close(d);
        d = NULL;
    }

    delete_file(users_path);
    delete_file(config_path);
    delete_file(journal_path);
    delete_file(lock_path);

    /* Empty/corrupt settings file forces fail-closed kill-switch state. */
    MW_CHECK(mw_atomic_write(config_path, "", 0) == MW_OK);
    fake_reset(&fake);
    ops.ctx = &fake;
    MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) == MW_OK);
    if (d) {
        MW_CHECK(request_ok(d,
                            "{\"id\":110,\"cmd\":\"kill-switch-settings\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
        MW_CHECK(request_ok(d, "{\"id\":111,\"cmd\":\"status\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "killswitch", "init"));
        /* An ordinary settings save must persist the fail-closed intent. */
        MW_CHECK(request_ok(d,
                            "{\"id\":113,\"cmd\":\"set-settings\","
                            "\"interval\":5,\"endpoint_count\":0}",
                            sid, 1, reply, sizeof reply));
        MW_CHECK(config_value_is(config_path, "ks_arm_at_startup", "1"));
        mw_win_daemon_close(d);
        d = NULL;
        fake_reset(&fake);
        ops.ctx = &fake;
        MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) ==
                 MW_OK);
        if (d) {
            MW_CHECK(request_ok(d,
                                "{\"id\":114,\"cmd\":\"kill-switch-settings\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
            mw_win_daemon_close(d);
            d = NULL;
        }
    }
    delete_file(config_path);

    /* A surviving mock WFP ruleset is adopted fail-closed at startup. */
    {
        char state_path[1400];
        char envbuf[1500];

        MW_CHECK(mw_win_path_join(root, "fw-state", state_path,
                                  sizeof state_path) == MW_OK);
        MW_CHECK(mw_atomic_write(state_path, "surviving-rules", 15) == MW_OK);
        (void)snprintf(envbuf, sizeof envbuf, "MW_FW_MOCK_STATE_FILE=%s",
                       state_path);
        MW_CHECK(_putenv(envbuf) == 0);
        fake_reset(&fake);
        ops.ctx = &fake;
        MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) ==
                 MW_OK);
        if (d) {
            MW_CHECK(request_ok(d,
                                "{\"id\":112,\"cmd\":\"kill-switch-settings\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
            mw_win_daemon_close(d);
            d = NULL;
        }
        (void)_putenv("MW_FW_MOCK_STATE_FILE=");
        delete_file(state_path);
        delete_file(config_path);
    }

    /* Leftover timezone restore failure locks tz-set until tz-restore. */
    (void)snprintf(request_buf, sizeof request_buf, "%s\n", sid);
    MW_CHECK(mw_atomic_write(users_path, request_buf,
                             strlen(request_buf)) == MW_OK);
    fake_reset(&fake);
    ops.ctx = &fake;
    MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) == MW_OK);
    if (d) {
        MW_CHECK(request_ok(d,
                            "{\"id\":120,\"cmd\":\"tz-set\",\"zone\":"
                            "\"America/Chicago\"}",
                            sid, 1, reply, sizeof reply));
        mw_win_daemon_close(d);
        d = NULL;
        fake.tz.fail_set = 1;
        ops.ctx = &fake;
        MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) ==
                 MW_OK);
        if (d) {
            MW_CHECK(strcmp(fake.tz.current, "Central Standard Time") == 0);
            MW_CHECK(!request_ok(d,
                                 "{\"id\":121,\"cmd\":\"tz-set\","
                                 "\"zone\":\"UTC\"}",
                                 sid, 1, reply, sizeof reply));
            fake.tz.fail_set = 0;
            MW_CHECK(request_ok(d, "{\"id\":122,\"cmd\":\"tz-restore\"}",
                                sid, 1, reply, sizeof reply));
            MW_CHECK(strcmp(fake.tz.current, "UTC") == 0);
            MW_CHECK(request_ok(d,
                                "{\"id\":123,\"cmd\":\"tz-set\","
                                "\"zone\":\"America/Chicago\"}",
                                sid, 1, reply, sizeof reply));
            MW_CHECK(request_ok(d, "{\"id\":124,\"cmd\":\"tz-restore\"}",
                                sid, 1, reply, sizeof reply));
            mw_win_daemon_close(d);
            d = NULL;
        }
        delete_file(config_path);
    }

    /* Startup DNS takeover failure retries from the daemon tick. */
    fake_reset(&fake);
    ops.ctx = &fake;
    MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) == MW_OK);
    if (d) {
        MW_CHECK(request_ok(d,
                            "{\"id\":130,\"cmd\":\"set-dns\","
                            "\"enabled\":1,\"mode\":0,\"takeover\":1,"
                            "\"listen\":\"127.0.0.1:53\","
                            "\"upstream\":\"203.0.113.9:53\","
                            "\"doh\":\"\",\"dot\":\"\"}",
                            sid, 1, reply, sizeof reply));
        mw_win_daemon_close(d);
        d = NULL;
        fake.dns_apply_fail = 1;
        ops.ctx = &fake;
        MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) ==
                 MW_OK);
        if (d) {
            MW_CHECK(request_ok(d,
                                "{\"id\":131,\"cmd\":\"dns-settings\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(read_int_field(reply, "takeover_active", &nv) &&
                     nv == 0);
            MW_CHECK(json_str_eq(reply, "takeover_state", "degraded"));
            fake.mono += 1500;
            mw_win_daemon_tick(d, (int64_t)fake.mono);
            MW_CHECK(request_ok(d,
                                "{\"id\":132,\"cmd\":\"dns-settings\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(read_int_field(reply, "takeover_active", &nv) &&
                     nv == 1);
            MW_CHECK(json_str_eq(reply, "takeover_state", "ok"));
            MW_CHECK(request_ok(d,
                                "{\"id\":133,\"cmd\":\"set-dns\","
                                "\"enabled\":0,\"mode\":0,\"takeover\":0,"
                                "\"listen\":\"\",\"upstream\":\"\","
                                "\"doh\":\"\",\"dot\":\"\"}",
                                sid, 1, reply, sizeof reply));
            mw_win_daemon_close(d);
            d = NULL;
        }
    }

    /* Failed startup rollback is retried until both restore and apply work. */
    fake_reset(&fake);
    ops.ctx = &fake;
    MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) == MW_OK);
    if (d) {
        MW_CHECK(request_ok(d,
                            "{\"id\":134,\"cmd\":\"set-dns\","
                            "\"enabled\":1,\"mode\":0,\"takeover\":1,"
                            "\"listen\":\"127.0.0.1:53\","
                            "\"upstream\":\"203.0.113.9:53\","
                            "\"doh\":\"\",\"dot\":\"\"}",
                            sid, 1, reply, sizeof reply));
        mw_win_daemon_close(d);
        d = NULL;
        fake.dns_apply_fail = 1;
        fake.dns_restore_fail = 1;
        fake.dns_restore_skip = 1; /* initial startup recovery call */
        ops.ctx = &fake;
        MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) ==
                 MW_OK);
        if (d) {
            MW_CHECK(request_ok(d,
                                "{\"id\":135,\"cmd\":\"dns-settings\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(read_int_field(reply, "takeover_active", &nv) &&
                     nv == 0);
            MW_CHECK(json_str_eq(reply, "takeover_state",
                                 "rollback_failed"));
            fake.dns_restore_fail = 0;
            fake.mono += 1500;
            mw_win_daemon_tick(d, (int64_t)fake.mono);
            MW_CHECK(request_ok(d,
                                "{\"id\":136,\"cmd\":\"dns-settings\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(read_int_field(reply, "takeover_active", &nv) &&
                     nv == 1);
            MW_CHECK(json_str_eq(reply, "takeover_state", "ok"));
            MW_CHECK(request_ok(d,
                                "{\"id\":137,\"cmd\":\"set-dns\","
                                "\"enabled\":0,\"mode\":0,\"takeover\":0,"
                                "\"listen\":\"\",\"upstream\":\"\","
                                "\"doh\":\"\",\"dot\":\"\"}",
                                sid, 1, reply, sizeof reply));
            mw_win_daemon_close(d);
            d = NULL;
        }
    }

    /* Kill-switch enable/disable backend failure restores settings and
     * persisted configuration. */
    delete_file(config_path);
    delete_file(journal_path);
    delete_file(lock_path);
    {
        char fail_path[1400];
        char envbuf[1500];

        MW_CHECK(mw_win_path_join(root, "fw-fail-ks", fail_path,
                                  sizeof fail_path) == MW_OK);
        fake_reset(&fake);
        ops.ctx = &fake;
        MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) ==
                 MW_OK);
        if (d) {
            MW_CHECK(mw_atomic_write(fail_path, "x", 1) == MW_OK);
            (void)snprintf(envbuf, sizeof envbuf,
                           "MW_FW_MOCK_FAIL_FILE=%s", fail_path);
            MW_CHECK(_putenv(envbuf) == 0);
            MW_CHECK(!request_ok(d,
                                 "{\"id\":140,\"cmd\":\"set-kill-switch\","
                                 "\"enabled\":1,\"expected\":\"198.51.100.7\","
                                 "\"auto_resume\":0,\"allow_lan\":0,"
                                 "\"allow_ipv6_tunnel\":0,\"pin_count\":0,"
                                 "\"exempt_count\":0,\"block_on_stop\":0,"
                                 "\"arm_at_startup\":0}",
                                 sid, 0, reply, sizeof reply));
            MW_CHECK(request_ok(d,
                                "{\"id\":141,\"cmd\":\"kill-switch-settings\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
            /* A second failed enable must not inherit a stale controller. */
            MW_CHECK(!request_ok(d,
                                 "{\"id\":141,\"cmd\":\"set-kill-switch\","
                                 "\"enabled\":1,\"expected\":\"198.51.100.7\","
                                 "\"auto_resume\":0,\"allow_lan\":0,"
                                 "\"allow_ipv6_tunnel\":0,\"pin_count\":0,"
                                 "\"exempt_count\":0,\"block_on_stop\":0,"
                                 "\"arm_at_startup\":0}",
                                 sid, 0, reply, sizeof reply));
            MW_CHECK(request_ok(d,
                                "{\"id\":141,\"cmd\":\"kill-switch-settings\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
            (void)_putenv("MW_FW_MOCK_FAIL_FILE=");
            delete_file(fail_path);
            MW_CHECK(request_ok(d,
                                "{\"id\":142,\"cmd\":\"set-kill-switch\","
                                "\"enabled\":1,\"expected\":\"198.51.100.7\","
                                "\"auto_resume\":0,\"allow_lan\":0,"
                                "\"allow_ipv6_tunnel\":0,\"pin_count\":0,"
                                "\"exempt_count\":0,\"block_on_stop\":0,"
                                "\"arm_at_startup\":0}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(mw_atomic_write(fail_path, "x", 1) == MW_OK);
            (void)snprintf(envbuf, sizeof envbuf,
                           "MW_FW_MOCK_FAIL_FILE=%s", fail_path);
            MW_CHECK(_putenv(envbuf) == 0);
            MW_CHECK(!request_ok(d,
                                 "{\"id\":143,\"cmd\":\"set-kill-switch\","
                                 "\"enabled\":0,\"expected\":\"\","
                                 "\"auto_resume\":0,\"allow_lan\":0,"
                                 "\"allow_ipv6_tunnel\":0,\"pin_count\":0,"
                                 "\"exempt_count\":0,\"block_on_stop\":0,"
                                 "\"arm_at_startup\":0}",
                                 sid, 0, reply, sizeof reply));
            MW_CHECK(request_ok(d,
                                "{\"id\":144,\"cmd\":\"kill-switch-settings\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
            MW_CHECK(config_value_is(config_path, "ks_enabled", "1"));
            (void)_putenv("MW_FW_MOCK_FAIL_FILE=");
            delete_file(fail_path);
            mw_win_daemon_close(d);
            d = NULL;
            fake_reset(&fake);
            ops.ctx = &fake;
            MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) ==
                     MW_OK);
            if (d) {
                /* TD4: arm_at_startup=0 means a clean restart starts
                 * disarmed even if the persisted live setting was on. */
                MW_CHECK(request_ok(d,
                                    "{\"id\":145,\"cmd\":\"kill-switch-settings\"}",
                                    sid, 0, reply, sizeof reply));
                MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
                MW_CHECK(config_value_is(config_path, "ks_enabled", "1"));
                MW_CHECK(request_ok(d,
                                    "{\"id\":146,\"cmd\":\"set-kill-switch\","
                                    "\"enabled\":1,\"expected\":\"198.51.100.7\","
                                    "\"auto_resume\":0,\"allow_lan\":0,"
                                    "\"allow_ipv6_tunnel\":0,\"pin_count\":0,"
                                    "\"exempt_count\":0,\"block_on_stop\":0,"
                                    "\"arm_at_startup\":0}",
                                    sid, 0, reply, sizeof reply));
                MW_CHECK(request_ok(d,
                                    "{\"id\":147,\"cmd\":\"kill-switch-settings\"}",
                                    sid, 0, reply, sizeof reply));
                MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
                MW_CHECK(request_ok(d,
                                    "{\"id\":148,\"cmd\":\"set-kill-switch\","
                                    "\"enabled\":0,\"expected\":\"\","
                                    "\"auto_resume\":0,\"allow_lan\":0,"
                                    "\"allow_ipv6_tunnel\":0,\"pin_count\":0,"
                                    "\"exempt_count\":0,\"block_on_stop\":0,"
                                    "\"arm_at_startup\":0}",
                                    sid, 0, reply, sizeof reply));
                MW_CHECK(request_ok(d,
                                    "{\"id\":149,\"cmd\":\"kill-switch-settings\"}",
                                    sid, 0, reply, sizeof reply));
                MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
                MW_CHECK(config_value_is(config_path, "ks_enabled", "0"));
                mw_win_daemon_close(d);
                d = NULL;
            }
        }
        (void)_putenv("MW_FW_MOCK_FAIL_FILE=");
        delete_file(fail_path);
    }

    /* Config-save failure rollback + config_dirty retry, interval-only
     * rescheduling, and malformed config/allowlist startup behavior. */
    delete_file(config_path);
    delete_file(journal_path);
    delete_file(lock_path);
    delete_file(profiles_file);
    delete_file(rules_file);
    delete_file(apps_file);
    delete_file(history_file);
    delete_file(history_key_file);
    fake_reset(&fake);
    ops.ctx = &fake;
    MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) == MW_OK);
    if (d) {
        int before;

        MW_CHECK(request_ok(d,
                            "{\"id\":160,\"cmd\":\"set-settings\","
                            "\"interval\":5,\"endpoint_count\":1,"
                            "\"endpoint0\":\"https://example.test/ip\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(config_value_is(config_path, "interval", "5"));
        delete_file(config_path);
        MW_CHECK(mw_win_path_mkdir_private(config_path) == MW_OK);
        MW_CHECK(!request_ok(d,
                             "{\"id\":161,\"cmd\":\"set-settings\","
                             "\"interval\":9,\"endpoint_count\":1,"
                             "\"endpoint0\":\"https://example.test/ip\"}",
                             sid, 0, reply, sizeof reply));
        MW_CHECK(request_ok(d, "{\"id\":162,\"cmd\":\"settings\"}", sid,
                            0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "interval", &nv) && nv == 5);
        MW_CHECK(read_int_field(reply, "endpoint_count", &nv) && nv == 1);
        MW_CHECK(json_str_eq(reply, "endpoint0",
                             "https://example.test/ip"));
        /* Geo/reputation settings roll back when persistence fails. */
        MW_CHECK(!request_ok(d,
                             "{\"id\":1620,\"cmd\":\"set-geo\",\"mode\":1,"
                             "\"url\":\"https://geo.test/{ip}\","
                             "\"path\":\"\"}",
                             sid, 1, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "error", "cannot save settings"));
        MW_CHECK(request_ok(d, "{\"id\":1621,\"cmd\":\"geo-settings\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "mode", &nv) && nv == 0);
        MW_CHECK(json_str_eq(reply, "url", ""));
        MW_CHECK(!request_ok(d,
                             "{\"id\":1622,\"cmd\":\"set-reputation\","
                             "\"enabled\":1,\"count\":1,"
                             "\"url0\":\"https://rep.test/{ip}\"}",
                             sid, 0, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "error", "cannot save settings"));
        MW_CHECK(request_ok(d,
                            "{\"id\":1623,\"cmd\":\"reputation-settings\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
        MW_CHECK(read_int_field(reply, "count", &nv) && nv == 0);
        MW_CHECK(json_str_eq(reply, "result", "off"));
        remove_dir(config_path);
        fake.mono += 6000;
        mw_win_daemon_tick(d, (int64_t)fake.mono);
        MW_CHECK(config_value_is(config_path, "interval", "5"));
        MW_CHECK(wait_status_ip(d, sid, &fake, "198.51.100.7"));
        before = fetch_count(&fake);
        MW_CHECK(request_ok(d,
                            "{\"id\":163,\"cmd\":\"set-settings\","
                            "\"interval\":1,\"endpoint_count\":1,"
                            "\"endpoint0\":\"https://example.test/ip\"}",
                            sid, 0, reply, sizeof reply));
        mw_win_daemon_tick(d, (int64_t)fake.mono);
        for (int i = 0; i < 100 && fetch_count(&fake) == before; i++)
            Sleep(5);
        MW_CHECK(fetch_count(&fake) > before);
        Sleep(20);
        mw_win_daemon_tick(d, (int64_t)fake.mono);

        /* Resolver rules/exemptions sync on DNS enable, settings endpoint
         * change, IP change, DoH switch and numeric-label hostnames. */
        MW_CHECK(request_ok(d,
                            "{\"id\":166,\"cmd\":\"set-rules\","
                            "\"rules\":\"domain|example.org|block|\\n\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(request_ok(d, "{\"id\":168,\"cmd\":\"history-status\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "locked", &nv) && nv == 0);
        MW_CHECK(request_ok(d, "{\"id\":169,\"cmd\":\"status\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "dns_rules_truth", "mismatch"));
        MW_CHECK(request_ok(d,
                            "{\"id\":170,\"cmd\":\"site-visit\","
                            "\"host\":\"sub.example.com\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "checked", &nv) && nv == 1);
        MW_CHECK(read_int_field(reply, "blocked", &nv) && nv == 0);
        MW_CHECK(request_ok(d,
                            "{\"id\":171,\"cmd\":\"history-sites\","
                            "\"offset\":0}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "total", &nv) && nv == 1);
        MW_CHECK(strstr(reply, "example.com") != NULL);
        MW_CHECK(strstr(reply, "198.51.100.7") != NULL);
        MW_CHECK(request_ok(d,
                            "{\"id\":168,\"cmd\":\"set-dns\","
                            "\"enabled\":1,\"mode\":0,\"takeover\":0,"
                            "\"listen\":\"127.0.0.1:53\","
                            "\"upstream\":\"203.0.113.9:53\","
                            "\"doh\":\"\",\"dot\":\"\"}",
                            sid, 1, reply, sizeof reply));
        MW_CHECK(fake.dns_set_rules_calls >= 1);
        MW_CHECK(fake.last_dns_rule_count == 1);
        MW_CHECK(fake.last_dns_profile_count == 0);
        MW_CHECK(strcmp(fake.last_dns_ip, "198.51.100.7") == 0);
        MW_CHECK(exempt_has(&fake, "example.test"));
        {
            int calls_before = fake.dns_set_rules_calls;

            MW_CHECK(request_ok(d,
                                "{\"id\":169,\"cmd\":\"set-settings\","
                                "\"interval\":1,\"endpoint_count\":1,"
                                "\"endpoint0\":\"https://alt.example.test/ip\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(strcmp(fake.last_dns_ip, "") == 0);
            MW_CHECK(fake.dns_set_rules_calls > calls_before);
            MW_CHECK(exempt_has(&fake, "alt.example.test"));
            fake.mono += 3000;
            MW_CHECK(wait_status_ip(d, sid, &fake, "198.51.100.7"));
            MW_CHECK(strcmp(fake.last_dns_ip, "198.51.100.7") == 0);
            calls_before = fake.dns_set_rules_calls;
            fake.ip[11] = '8';
            fake.mono += 3000;
            MW_CHECK(wait_status_ip(d, sid, &fake, "198.51.100.8"));
            MW_CHECK(fake.dns_set_rules_calls > calls_before);
            MW_CHECK(strcmp(fake.last_dns_ip, "198.51.100.8") == 0);
        }
        MW_CHECK(request_ok(d,
                            "{\"id\":172,\"cmd\":\"site-visit\","
                            "\"host\":\"sub.example.com\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "blocked", &nv) && nv == 1);
        MW_CHECK(json_str_eq(reply, "site", "example.com"));
        MW_CHECK(json_str_eq(reply, "seen_ip", "198.51.100.7"));
        MW_CHECK(json_str_eq(reply, "now_ip", "198.51.100.8"));
        MW_CHECK(request_ok(d,
                            "{\"id\":173,\"cmd\":\"site-mismatches\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "site", "example.com"));
        MW_CHECK(request_ok(d,
                            "{\"id\":174,\"cmd\":\"site-action\","
                            "\"site\":\"example.com\",\"mode\":1}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(request_ok(d,
                            "{\"id\":175,\"cmd\":\"site-visit\","
                            "\"host\":\"sub.example.com\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "blocked", &nv) && nv == 0);
        MW_CHECK(request_ok(d,
                            "{\"id\":176,\"cmd\":\"history-sites\","
                            "\"offset\":0}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(strstr(reply, "198.51.100.8") != NULL);
        MW_CHECK(request_ok(d,
                            "{\"id\":177,\"cmd\":\"site-action\","
                            "\"site\":\"example.com\",\"mode\":0}",
                            sid, 0, reply, sizeof reply));
        fake.ip[11] = '9';
        fake.mono += 3000;
        MW_CHECK(wait_status_ip(d, sid, &fake, "198.51.100.9"));
        MW_CHECK(request_ok(d,
                            "{\"id\":177,\"cmd\":\"site-visit\","
                            "\"host\":\"sub.example.com\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "blocked", &nv) && nv == 1);
        MW_CHECK(request_ok(d,
                            "{\"id\":177,\"cmd\":\"site-action\","
                            "\"site\":\"example.com\",\"mode\":0}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(fake.last_allow_count == 1);
        MW_CHECK(strcmp(fake.last_allow[0], "example.com") == 0);
        MW_CHECK(request_ok(d,
                            "{\"id\":177,\"cmd\":\"site-visit\","
                            "\"host\":\"sub.example.com\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "blocked", &nv) && nv == 0);
        MW_CHECK(read_int_field(reply, "checked", &nv) && nv == 1);
        MW_CHECK(request_ok(d,
                            "{\"id\":177,\"cmd\":\"site-visit\","
                            "\"host\":\"sub.example.com\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "blocked", &nv) && nv == 1);
        fake.ip[11] = '6';
        fake.mono += 3000;
        MW_CHECK(wait_status_ip(d, sid, &fake, "198.51.100.6"));
        MW_CHECK(fake.last_allow_count == 0);
        MW_CHECK(request_ok(d,
                            "{\"id\":177,\"cmd\":\"site-visit\","
                            "\"host\":\"sub.example.com\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "blocked", &nv) && nv == 1);
        MW_CHECK(request_ok(d,
                            "{\"id\":177,\"cmd\":\"site-action\","
                            "\"site\":\"example.com\",\"mode\":2}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(request_ok(d, "{\"id\":177,\"cmd\":\"rules\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(strstr(reply, "site|example.com|block|") != NULL);
        MW_CHECK(request_ok(d,
                            "{\"id\":177,\"cmd\":\"wipe-history\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(request_ok(d,
                            "{\"id\":178,\"cmd\":\"history-sites\","
                            "\"offset\":0}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "total", &nv) && nv == 0);
        MW_CHECK(request_ok(d,
                            "{\"id\":170,\"cmd\":\"set-dns\","
                            "\"enabled\":1,\"mode\":1,\"takeover\":0,"
                            "\"listen\":\"127.0.0.1:53\","
                            "\"upstream\":\"\","
                            "\"doh\":\"https://doh.example.test/dns\","
                            "\"dot\":\"\"}",
                            sid, 1, reply, sizeof reply));
        MW_CHECK(exempt_has(&fake, "alt.example.test"));
        MW_CHECK(exempt_has(&fake, "doh.example.test"));
        MW_CHECK(request_ok(d,
                            "{\"id\":171,\"cmd\":\"set-settings\","
                            "\"interval\":1,\"endpoint_count\":1,"
                            "\"endpoint0\":\"https://123.456/ip\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(exempt_has(&fake, "123.456"));
        MW_CHECK(exempt_has(&fake, "doh.example.test"));
        fake.mono += 3000;
        mw_win_daemon_tick(d, (int64_t)fake.mono);
        MW_CHECK(wait_status_ip(d, sid, &fake, "198.51.100.6"));
        MW_CHECK(request_ok(d,
                            "{\"id\":179,\"cmd\":\"lock-history\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(request_ok(d,
                            "{\"id\":180,\"cmd\":\"history-status\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "locked", &nv) && nv == 1);
        MW_CHECK(read_int_field(reply, "checks_on", &nv) && nv == 1);
        MW_CHECK(config_value_is(config_path, "history_locked", "1"));
        MW_CHECK(!request_ok(d,
                             "{\"id\":179,\"cmd\":\"history-sites\","
                             "\"offset\":0}",
                             sid, 0, reply, sizeof reply));
        MW_CHECK(request_ok(d,
                            "{\"id\":181,\"cmd\":\"site-visit\","
                            "\"host\":\"sub.example.com\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "checked", &nv) && nv == 1);
        MW_CHECK(read_int_field(reply, "blocked", &nv) && nv == 0);
        MW_CHECK(request_ok(d, "{\"id\":182,\"cmd\":\"status\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "dns_rules_truth", "match"));
        MW_CHECK(fake.dns_history_unlocked == 1);
        mw_win_daemon_close(d);
        d = NULL;
    }

    /* Event log/export, unsafe periods and local-disarm marker handling. */
    {
        char fail_path[1400];
        char envbuf[1500];
        const char *marker = "wp11b2-marker";
        mw_eventlog *log = NULL;
        long long next_off = 0;

        fake_reset(&fake);
        ops.ctx = &fake;
        delete_file(marker_path);
        delete_file(log_path);
        delete_file(fw_state_path);
        MW_CHECK(mw_win_path_join(root, "fw-fail-local", fail_path,
                                  sizeof fail_path) == MW_OK);
        (void)snprintf(envbuf, sizeof envbuf, "MW_FW_MOCK_STATE_FILE=%s",
                       fw_state_path);
        MW_CHECK(_putenv(envbuf) == 0);
        MW_CHECK(mw_eventlog_open(log_path, &log) == MW_OK);
        MW_CHECK(mw_win_daemon_open_with_ops(root, log, &ops, &d) == MW_OK);
        if (d && log) {
            MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "%s", marker) ==
                     MW_OK);
            MW_CHECK(request_ok(d, "{\"id\":180,\"cmd\":\"events\"}", sid, 0,
                                reply, sizeof reply));
            MW_CHECK(strstr(reply, marker) != NULL);
            MW_CHECK(request_ok(d,
                                "{\"id\":181,\"cmd\":\"events-export\","
                                "\"offset\":0}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(strstr(reply, marker) != NULL);
            MW_CHECK(read_int_field(reply, "next", &next_off) && next_off > 0);
            (void)snprintf(request_buf, sizeof request_buf,
                           "{\"id\":182,\"cmd\":\"events-export\","
                           "\"offset\":%lld}", next_off);
            MW_CHECK(request_ok(d, request_buf, sid, 1, reply, sizeof reply));
            MW_CHECK(json_str_eq(reply, "chunk", ""));

            /* Disabled -> unsafe ongoing cause 2; enable/arm -> closed. */
            fake.mono += 100;
            mw_win_daemon_tick(d, (int64_t)fake.mono);
            MW_CHECK(request_ok(d,
                                "{\"id\":183,\"cmd\":\"unsafe-periods\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(strstr(reply, "1700000000|0|2") != NULL);
            MW_CHECK(request_ok(d,
                                "{\"id\":184,\"cmd\":\"set-settings\","
                                "\"interval\":5,\"endpoint_count\":1,"
                                "\"endpoint0\":\"https://example.test/ip\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(request_ok(d,
                                "{\"id\":185,\"cmd\":\"set-kill-switch\","
                                "\"enabled\":1,\"expected\":\"198.51.100.7\","
                                "\"auto_resume\":0,\"allow_lan\":0,"
                                "\"allow_ipv6_tunnel\":0,\"pin_count\":0,"
                                "\"exempt_count\":0,\"block_on_stop\":0,"
                                "\"arm_at_startup\":0}",
                                sid, 0, reply, sizeof reply));
            fake.wall += 10;
            fake.mono += 3000;
            MW_CHECK(wait_status_str(d, sid, &fake, "killswitch",
                                     "armed-ok"));
            fake.wall += 20;
            MW_CHECK(request_ok(d,
                                "{\"id\":186,\"cmd\":\"pause\","
                                "\"seconds\":10}",
                                sid, 0, reply, sizeof reply));
            mw_win_daemon_tick(d, (int64_t)fake.mono);
            fake.wall += 20;
            MW_CHECK(request_ok(d, "{\"id\":187,\"cmd\":\"resume\"}",
                                sid, 0, reply, sizeof reply));
            mw_win_daemon_tick(d, (int64_t)fake.mono);
            MW_CHECK(request_ok(d,
                                "{\"id\":188,\"cmd\":\"unsafe-periods\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(strstr(reply, "1700000000|1700000010|2") != NULL);
            MW_CHECK(strstr(reply, "1700000030|1700000050|1") != NULL);

            /* A marker appearing during an enable request after firewall
             * apply but before reply is honored, rolls back settings and the
             * persisted config, and returns the local-disarm error. */
            MW_CHECK(request_ok(d,
                                "{\"id\":192,\"cmd\":\"set-kill-switch\","
                                "\"enabled\":0,\"expected\":\"\","
                                "\"auto_resume\":0,\"allow_lan\":0,"
                                "\"allow_ipv6_tunnel\":0,\"pin_count\":0,"
                                "\"exempt_count\":0,\"block_on_stop\":0,"
                                "\"arm_at_startup\":0}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(request_ok(d,
                                "{\"id\":193,\"cmd\":\"set-dns\","
                                "\"enabled\":1,\"mode\":0,\"takeover\":0,"
                                "\"listen\":\"127.0.0.1:53\","
                                "\"upstream\":\"203.0.113.9:53\","
                                "\"doh\":\"\",\"dot\":\"\"}",
                                sid, 1, reply, sizeof reply));
            (void)snprintf(fake.make_marker_path,
                           sizeof fake.make_marker_path, "%s", marker_path);
            fake.make_marker_done = 0;
            MW_CHECK(!request_ok(d,
                                 "{\"id\":194,\"cmd\":\"set-kill-switch\","
                                 "\"enabled\":1,\"expected\":\"198.51.100.7\","
                                 "\"auto_resume\":0,\"allow_lan\":0,"
                                 "\"allow_ipv6_tunnel\":0,\"pin_count\":0,"
                                 "\"exempt_count\":0,\"block_on_stop\":0,"
                                 "\"arm_at_startup\":0}",
                                 sid, 0, reply, sizeof reply));
            MW_CHECK(json_str_eq(reply, "error", "local disarm in progress"));
            fake.make_marker_path[0] = '\0';
            MW_CHECK(!verified_file_exists(marker_path));
            MW_CHECK(request_ok(d,
                                "{\"id\":195,\"cmd\":\"kill-switch-settings\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
            MW_CHECK(config_value_is(config_path, "ks_enabled", "0"));
            MW_CHECK(request_ok(d,
                                "{\"id\":196,\"cmd\":\"set-kill-switch\","
                                "\"enabled\":1,\"expected\":\"198.51.100.7\","
                                "\"auto_resume\":0,\"allow_lan\":0,"
                                "\"allow_ipv6_tunnel\":0,\"pin_count\":0,"
                                "\"exempt_count\":0,\"block_on_stop\":0,"
                                "\"arm_at_startup\":0}",
                                sid, 0, reply, sizeof reply));

            /* Local disarm marker: a failed clear keeps marker+protection and
             * logs once; a successful retry clears firewall and disables it. */
            MW_CHECK(mw_atomic_write(fail_path, "x", 1) == MW_OK);
            (void)snprintf(envbuf, sizeof envbuf, "MW_FW_MOCK_FAIL_FILE=%s",
                           fail_path);
            MW_CHECK(_putenv(envbuf) == 0);
            MW_CHECK(verified_file_len(fw_state_path) > 0);
            MW_CHECK(mw_err_committed(mw_win_local_disarm_mark_at(root)));
            mw_win_daemon_tick(d, (int64_t)fake.mono);
            mw_win_daemon_tick(d, (int64_t)fake.mono + 100);
            MW_CHECK(verified_file_exists(marker_path));
            MW_CHECK(request_ok(d,
                                "{\"id\":189,\"cmd\":\"kill-switch-settings\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
            MW_CHECK(request_ok(d, "{\"id\":189,\"cmd\":\"events\"}", sid,
                                0, reply, sizeof reply));
            MW_CHECK(count_substr(reply,
                                  "cannot clear firewall for local disarm") ==
                     1);
            (void)_putenv("MW_FW_MOCK_FAIL_FILE=");
            delete_file(fail_path);
            mw_win_daemon_tick(d, (int64_t)fake.mono + 1000);
            MW_CHECK(!verified_file_exists(marker_path));
            MW_CHECK(request_ok(d,
                                "{\"id\":190,\"cmd\":\"kill-switch-settings\"}",
                                sid, 0, reply, sizeof reply));
            MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
            MW_CHECK(verified_file_len(fw_state_path) == 0);

            /* Stale marker is discarded on startup with normal TD4 policy. */
            mw_win_daemon_close(d);
            d = NULL;
            MW_CHECK(mw_atomic_write(marker_path, "", 0) == MW_OK);
            fake_reset(&fake);
            ops.ctx = &fake;
            MW_CHECK(mw_win_daemon_open_with_ops(root, log, &ops, &d) ==
                     MW_OK);
            MW_CHECK(!verified_file_exists(marker_path));
            if (d) {
                MW_CHECK(request_ok(d,
                                    "{\"id\":191,\"cmd\":\"kill-switch-settings\"}",
                                    sid, 0, reply, sizeof reply));
                MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 0);
                mw_win_daemon_close(d);
                d = NULL;
            }
        }
        mw_eventlog_close(log);
        (void)_putenv("MW_FW_MOCK_FAIL_FILE=");
        (void)_putenv("MW_FW_MOCK_STATE_FILE=");
        delete_file(fail_path);
        delete_file(marker_path);
        delete_file(log_path);
        delete_file(fw_state_path);
    }

    /* Malformed settings.conf still starts fail-closed; malformed users.conf
     * fails startup instead of silently widening access. */
    (void)snprintf(request_buf, sizeof request_buf, "%s\n", sid);
    MW_CHECK(mw_atomic_write(users_path, request_buf,
                             strlen(request_buf)) == MW_OK);
    MW_CHECK(mw_atomic_write(config_path, "not a config line\n", 19) ==
             MW_OK);
    fake_reset(&fake);
    ops.ctx = &fake;
    MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) == MW_OK);
    if (d) {
        MW_CHECK(request_ok(d,
                            "{\"id\":164,\"cmd\":\"kill-switch-settings\"}",
                            sid, 0, reply, sizeof reply));
        MW_CHECK(read_int_field(reply, "enabled", &nv) && nv == 1);
        MW_CHECK(request_ok(d, "{\"id\":165,\"cmd\":\"status\"}", sid, 0,
                            reply, sizeof reply));
        MW_CHECK(json_str_eq(reply, "killswitch", "init"));
        mw_win_daemon_close(d);
        d = NULL;
    }
    delete_file(config_path);
    MW_CHECK(mw_atomic_write(users_path, "not-a-sid\n", 10) == MW_OK);
    fake_reset(&fake);
    ops.ctx = &fake;
    MW_CHECK(mw_win_daemon_open_with_ops(root, NULL, &ops, &d) != MW_OK);
    MW_CHECK(d == NULL);

    delete_file(users_path);
    delete_file(config_path);
    delete_file(journal_path);
    delete_file(lock_path);
    delete_file(profiles_file);
    delete_file(rules_file);
    delete_file(apps_file);
    delete_file(history_file);
    delete_file(history_key_file);
    delete_file(marker_path);
    delete_file(log_path);
    delete_file(fw_state_path);
    remove_dir(root);
    test_service_loop();
    return mw_test_failures ? 1 : 0;
}
