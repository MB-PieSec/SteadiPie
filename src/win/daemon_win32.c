#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "win_daemon_state.h"
#include "../common/win32_internal.h"
#include "win_daemon_internal.h"
#include <mw/apps.h>
#include <mw/branding.h>
#include <mw/dns.h>
#include <mw/file_io.h>
#include <mw/fw.h>
#include <mw/geodb.h>
#include <mw/mem.h>
#include <mw/mono.h>
#include <mw/profile.h>
#include <mw/rules.h>
#include <mw/tz_map.h>
#include <mw/version.h>
#include <mw/win_path.h>
#include <mw/win_service.h>
#include <windows.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MW_WIN_D_CONFIG_FILE "settings.conf"
#define MW_WIN_D_USERS_FILE "users.conf"
#define MW_WIN_D_PROFILES_FILE "profiles.conf"
#define MW_WIN_D_RULES_FILE "rules.conf"
#define MW_WIN_D_APPS_FILE "apps.conf"
#define MW_WIN_D_HISTORY_FILE "history.bin"
#define MW_WIN_D_DEFAULT_INTERVAL_MS 5000

struct ip_job {
    const mw_win_daemon_ops *ops;
    void *ctx;
    char urls[MW_ENDPOINT_MAX][MW_ENDPOINT_URL_MAX];
    const char *ptrs[MW_ENDPOINT_MAX];
    size_t count;
    unsigned gen;
    mw_err rc;
    mw_public_ip ip;
    HANDLE done;
    HANDLE thread;
};

struct geo_job {
    const mw_win_daemon_ops *ops;
    void *ctx;
    char url[MW_GEO_URL_MAX];
    char ip[MW_IP_TEXT_MAX];
    unsigned gen;
    volatile LONG cancelled;
    mw_err rc;
    mw_geo geo;
    HANDLE done;
    HANDLE thread;
};

struct rep_job {
    const mw_win_daemon_ops *ops;
    void *ctx;
    char urls[MW_REPUTATION_SOURCES_MAX][MW_REPUTATION_URL_MAX];
    const char *ptrs[MW_REPUTATION_SOURCES_MAX];
    size_t count;
    char ip[MW_IP_TEXT_MAX];
    unsigned gen;
    volatile LONG cancelled;
    mw_err rc;
    mw_reputation_result result;
    HANDLE done;
    HANDLE thread;
};

static DWORD WINAPI ip_job_thread(LPVOID arg)
{
    struct ip_job *j = arg;

    j->rc = j->ops->fetch_ip(j->ctx, j->ptrs, j->count, &j->ip);
    SetEvent(j->done);
    return 0;
}

static int geo_job_was_cancelled(void *ctx)
{
    struct geo_job *j = ctx;

    return InterlockedCompareExchange(&j->cancelled, 0, 0) != 0;
}

static int rep_job_was_cancelled(void *ctx)
{
    struct rep_job *j = ctx;

    return InterlockedCompareExchange(&j->cancelled, 0, 0) != 0;
}

static DWORD WINAPI geo_job_thread(LPVOID arg)
{
    struct geo_job *j = arg;

    if (j->ops->geo_fetch)
        j->rc = j->ops->geo_fetch(j->ctx, j->url, j->ip, &j->geo,
                                  geo_job_was_cancelled, j);
    else
        j->rc = MW_ERR_UNSUPPORTED;
    SetEvent(j->done);
    return 0;
}

static DWORD WINAPI rep_job_thread(LPVOID arg)
{
    struct rep_job *j = arg;

    j->result.state = MW_REPUTATION_UNKNOWN;
    (void)snprintf(j->result.ip, sizeof j->result.ip, "%s", j->ip);
    if (j->ops->reputation_check)
        j->rc = j->ops->reputation_check(j->ctx, j->ptrs, j->count, j->ip,
                                         &j->result, rep_job_was_cancelled,
                                         j);
    else
        j->rc = MW_ERR_UNSUPPORTED;
    SetEvent(j->done);
    return 0;
}

/* --- Logging / small helpers ------------------------------------------ */

void daemon_log(mw_win_daemon *d, mw_log_level level, const char *fmt, ...)
{
    char buf[512];
    va_list ap;

    if (!d || !d->log)
        return;
    va_start(ap, fmt);
    (void)vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    (void)mw_eventlog_write(d->log, level, "%s", buf);
}

int daemon_has_control_chars(const char *s)
{
    size_t i;

    if (!s)
        return 1;
    for (i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];

        if (c < 0x20 || c == 0x7f)
            return 1;
    }
    return 0;
}

int daemon_endpoint_valid(const char *url)
{
    size_t len, i;

    if (!url || strncmp(url, "https://", 8) != 0)
        return 0;
    len = strlen(url);
    if (len >= MW_ENDPOINT_URL_MAX)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)url[i];

        if (ch <= 0x20 || ch >= 0x7f || ch == '"' || ch == '\\')
            return 0;
    }
    return 1;
}

size_t daemon_json_escape(char *out, size_t cap, const char *in, size_t len)
{
    size_t i, j = 0;

    if (!out || cap == 0)
        return 0;
    if (!in)
        len = 0;
    for (i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)in[i];
        const char *seq = NULL;
        size_t slen = 1;
        char plain[2] = { (char)ch, '\0' };

        if (ch == '\n')
            seq = "\\n", slen = 2;
        else if (ch == '\t')
            seq = "\\t", slen = 2;
        else if (ch == '\\')
            seq = "\\\\", slen = 2;
        else if (ch == '"')
            seq = "\\\"", slen = 2;
        else if (ch < 0x20)
            continue;
        else
            seq = plain;
        if (j + slen >= cap)
            break;
        memcpy(out + j, seq, slen);
        j += slen;
    }
    out[j] = '\0';
    return j;
}

void daemon_event_push(mw_win_daemon *d, const char *text)
{
    size_t slot;

    if (!d || !text || !text[0])
        return;
    if (d->ev_count >= MW_WIN_D_EVENTS)
        return; /* bounded queue: drop instead of overwriting unread events */
    slot = (d->ev_head + d->ev_count) % MW_WIN_D_EVENTS;
    (void)snprintf(d->events[slot], sizeof d->events[slot], "%s", text);
    d->ev_count++;
}

mw_err mw_win_daemon_next_event(mw_win_daemon *d, char *buf, size_t cap,
                                size_t *len)
{
    size_t n;

    if (!d || !buf || cap == 0 || !len)
        return MW_ERR_INVALID;
    *len = 0;
    if (d->ev_count == 0)
        return MW_ERR_NOTFOUND;
    n = strlen(d->events[d->ev_head]);
    if (n >= cap)
        return MW_ERR_RANGE;
    memcpy(buf, d->events[d->ev_head], n + 1);
    d->ev_head = (d->ev_head + 1) % MW_WIN_D_EVENTS;
    d->ev_count--;
    *len = n;
    return MW_OK;
}

int mw_win_daemon_subscribers_reserve(mw_win_daemon *d, const char *sid)
{
    size_t i, slot = MW_WIN_DAEMON_MAX_SUBSCRIBERS;

    if (!d || !sid || !sid[0])
        return 0;
    if (d->subscribers_total >= MW_WIN_DAEMON_MAX_SUBSCRIBERS)
        return 0;
    for (i = 0; i < MW_WIN_DAEMON_MAX_SUBSCRIBERS; i++) {
        if (d->subscribers[i].count &&
            strcmp(d->subscribers[i].sid, sid) == 0) {
            if (d->subscribers[i].count >=
                MW_WIN_DAEMON_MAX_SUBSCRIBERS_PER_SID)
                return 0;
            d->subscribers[i].count++;
            d->subscribers_total++;
            return 1;
        }
        if (d->subscribers[i].count == 0 && slot == MW_WIN_DAEMON_MAX_SUBSCRIBERS)
            slot = i;
    }
    if (slot == MW_WIN_DAEMON_MAX_SUBSCRIBERS)
        return 0;
    (void)snprintf(d->subscribers[slot].sid,
                   sizeof d->subscribers[slot].sid, "%s", sid);
    d->subscribers[slot].count = 1;
    d->subscribers_total++;
    return 1;
}

void mw_win_daemon_subscribers_release(mw_win_daemon *d, const char *sid)
{
    size_t i;

    if (!d || !sid || !sid[0])
        return;
    for (i = 0; i < MW_WIN_DAEMON_MAX_SUBSCRIBERS; i++) {
        if (d->subscribers[i].count &&
            strcmp(d->subscribers[i].sid, sid) == 0) {
            d->subscribers[i].count--;
            if (d->subscribers_total > 0)
                d->subscribers_total--;
            if (d->subscribers[i].count == 0)
                d->subscribers[i].sid[0] = '\0';
            return;
        }
    }
}

/* --- Timezone resolution / restore ------------------------------------ */

static int copy_canonical_zone(const char *zone, char *out, size_t cap)
{
    char canon[MW_TZ_ID_MAX];

    if (mw_tz_canonical_windows(zone, canon, sizeof canon) == MW_OK) {
        if (strlen(canon) >= cap)
            return 0;
        (void)snprintf(out, cap, "%s", canon);
        return 1;
    }
    if (strlen(zone) >= cap)
        return 0;
    (void)snprintf(out, cap, "%s", zone);
    return 1;
}

int daemon_tz_resolve(const char *zone, char *out, size_t cap)
{
    char mapped[MW_TZ_ID_MAX];

    if (!zone || !out || cap == 0)
        return 0;
    if (mw_tz_validate(zone) == MW_OK)
        return copy_canonical_zone(zone, out, cap);
    if (mw_tz_iana_to_windows(zone, mapped, sizeof mapped) == MW_OK &&
        mw_tz_validate(mapped) == MW_OK)
        return copy_canonical_zone(mapped, out, cap);
    return 0;
}

mw_err daemon_tz_restore_logged(mw_win_daemon *d, const char *why)
{
    mw_err rc;

    if (!d || !d->ops || !d->ops->tz || !d->ops->tz->set)
        return MW_ERR_INVALID;
    if (d->tz_locked) {
        if (!d->tz_saved_original[0] ||
            mw_tz_validate(d->tz_saved_original) != MW_OK)
            return MW_ERR_INVALID;
        rc = d->ops->tz->set(d->tz_saved_original);
        if (rc != MW_OK) {
            daemon_log(d, MW_LOG_ERROR,
                       "timezone: cannot restore %s left from a previous run"
                       " (%s): %s", d->tz_saved_original, why,
                       mw_strerror(rc));
            return rc;
        }
        d->tz_locked = 0;
        d->tz_saved_applied[0] = '\0';
        mw_tz_state_init(&d->tz, d->ops->tz);
        (void)mw_tz_capture(&d->tz);
        daemon_log(d, MW_LOG_INFO,
                   "timezone: restored %s left from a previous run (%s)",
                   d->tz.original, why);
        (void)daemon_persist(d);
        return MW_OK;
    }
    if (!mw_tz_changed(&d->tz))
        return MW_OK;
    rc = mw_tz_restore(&d->tz);
    if (rc != MW_OK) {
        daemon_log(d, MW_LOG_ERROR,
                   "timezone: cannot restore %s (%s): %s; it stays applied"
                   " and will be retried at next start",
                   d->tz.original, why, mw_strerror(rc));
        return rc;
    }
    (void)snprintf(d->tz_saved_original, sizeof d->tz_saved_original, "%s",
                   d->tz.original);
    d->tz_saved_applied[0] = '\0';
    daemon_log(d, MW_LOG_INFO, "timezone: restored to %s (%s)",
               d->tz.original, why);
    (void)daemon_persist(d);
    return MW_OK;
}

/* --- Config persistence ------------------------------------------------ */

static int64_t now_ms(mw_win_daemon *d);

static int cfg_int(const mw_config *cfg, const char *key, long min, long max,
                   long *out)
{
    const char *v = mw_config_get(cfg, key);
    char *end = NULL;
    long n;

    if (!v || !v[0])
        return 0;
    errno = 0;
    n = strtol(v, &end, 10);
    if (errno != 0 || end == v || (end && *end != '\0') || n < min || n > max)
        return 0;
    *out = n;
    return 1;
}

static void set_cfg_str(mw_config *cfg, const char *key, const char *value)
{
    (void)mw_config_set(cfg, key, value ? value : "");
}

mw_err daemon_persist(mw_win_daemon *d)
{
    mw_config *cfg = NULL;
    char nbuf[32];
    char pinbuf[MW_FW_ADDR_MAX + 16];
    size_t i;
    mw_err rc;

    if (!d || !d->config_path[0])
        return MW_OK;
    rc = mw_config_new(&cfg);
    if (rc != MW_OK)
        return rc;
    (void)snprintf(nbuf, sizeof nbuf, "%llu",
                   (unsigned long long)d->endpoint_count);
    set_cfg_str(cfg, "endpoint_count", nbuf);
    for (i = 0; i < d->endpoint_count; i++) {
        char key[48];

        (void)snprintf(key, sizeof key, "endpoint%llu",
                           (unsigned long long)i);
        set_cfg_str(cfg, key, d->endpoints[i]);
    }
    (void)snprintf(nbuf, sizeof nbuf, "%lld",
                   (long long)(d->interval_ms / 1000));
    set_cfg_str(cfg, "interval", nbuf);

    (void)snprintf(nbuf, sizeof nbuf, "%d", d->ks_enabled);
    set_cfg_str(cfg, "ks_enabled", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->arm_at_startup);
    set_cfg_str(cfg, "ks_arm_at_startup", nbuf);
    set_cfg_str(cfg, "ks_expected", d->ks_expected_text);
    (void)snprintf(nbuf, sizeof nbuf, "%u", d->auto_resume);
    set_cfg_str(cfg, "ks_auto_resume", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->fw_cfg.allow_lan);
    set_cfg_str(cfg, "ks_allow_lan", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->fw_cfg.ipv6_allow_tunnel);
    set_cfg_str(cfg, "ks_allow_ipv6_tunnel", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->block_on_stop);
    set_cfg_str(cfg, "ks_block_on_stop", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%llu",
                   (unsigned long long)d->fw_cfg.pin_count);
    set_cfg_str(cfg, "ks_pin_count", nbuf);
    for (i = 0; i < d->fw_cfg.pin_count; i++) {
        char key[48];

        (void)snprintf(key, sizeof key, "ks_pin%llu",
                       (unsigned long long)i);
        if (mw_fw_pin_format(&d->fw_cfg.pins[i], pinbuf, sizeof pinbuf) ==
            MW_OK)
            set_cfg_str(cfg, key, pinbuf);
    }
    (void)snprintf(nbuf, sizeof nbuf, "%llu",
                   (unsigned long long)d->fw_cfg.exempt_count);
    set_cfg_str(cfg, "ks_exempt_count", nbuf);
    for (i = 0; i < d->fw_cfg.exempt_count; i++) {
        char key[48];

        (void)snprintf(key, sizeof key, "ks_exempt%llu",
                           (unsigned long long)i);
        set_cfg_str(cfg, key, d->fw_cfg.exempt[i]);
    }

    if (d->reconnect_authorized)
        set_cfg_str(cfg, "reconnect_authorized", "1");
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->reconnect.enabled);
    set_cfg_str(cfg, "reconnect_enabled", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%llu",
                   (unsigned long long)d->reconnect.argc);
    set_cfg_str(cfg, "reconnect_argc", nbuf);
    for (i = 0; i < d->reconnect.argc; i++) {
        char key[48];

        (void)snprintf(key, sizeof key, "reconnect_arg%llu",
                           (unsigned long long)i);
        set_cfg_str(cfg, key, d->reconnect.args[i]);
    }

    (void)snprintf(nbuf, sizeof nbuf, "%d", d->dns_mode);
    set_cfg_str(cfg, "dns_mode", nbuf);
    set_cfg_str(cfg, "dns_listen", d->dns_listen_text);
    set_cfg_str(cfg, "dns_upstream", d->dns_upstream_text);
    set_cfg_str(cfg, "dns_doh", d->dns_doh_text);
    set_cfg_str(cfg, "dns_dot", d->dns_dot_text);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->dns_takeover);
    set_cfg_str(cfg, "dns_takeover", nbuf);

    (void)snprintf(nbuf, sizeof nbuf, "%d", d->geo_mode);
    set_cfg_str(cfg, "geo_mode", nbuf);
    set_cfg_str(cfg, "geo_url", d->geo_url_text);
    set_cfg_str(cfg, "geo_db", d->geodb_path_text);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->reputation_enabled);
    set_cfg_str(cfg, "reputation_enabled", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%llu",
                   (unsigned long long)d->reputation_count);
    set_cfg_str(cfg, "reputation_count", nbuf);
    for (i = 0; i < d->reputation_count; i++) {
        char key[48];

        (void)snprintf(key, sizeof key, "reputation_url%llu",
                       (unsigned long long)i);
        set_cfg_str(cfg, key, d->reputation_urls[i]);
    }
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->browser_mode);
    set_cfg_str(cfg, "browser_mode", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->history_locked);
    set_cfg_str(cfg, "history_locked", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->ui_theme);
    set_cfg_str(cfg, "ui_theme", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->ui_accent);
    set_cfg_str(cfg, "ui_accent", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->ui_reduce_motion);
    set_cfg_str(cfg, "ui_reduce_motion", nbuf);

    (void)snprintf(nbuf, sizeof nbuf, "%d", d->tz_revert_on_exit);
    set_cfg_str(cfg, "tz_revert_on_exit", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->tz_follow_profile);
    set_cfg_str(cfg, "tz_follow_profile", nbuf);
    set_cfg_str(cfg, "tz_original", d->tz_saved_original);
    set_cfg_str(cfg, "tz_applied", d->tz_saved_applied);

    rc = mw_config_save(d->config_path, cfg);
    mw_config_free(cfg);
    if (!mw_err_committed(rc)) {
        daemon_log(d, MW_LOG_ERROR, "cannot save settings to %s: %s",
                   d->config_path, mw_strerror(rc));
        /* Keep retrying from the next tick so an in-memory rollback after a
         * failed apply still reaches disk even if this write failed too. */
        d->config_dirty = 1;
        d->config_retry_at = now_ms(d) + 5000;
    } else {
        if (rc == MW_ERR_DURABILITY)
            daemon_log(d, MW_LOG_WARN, "settings: %s", mw_strerror(rc));
        d->config_dirty = 0;
        d->config_retry_at = 0;
        d->config_error = 0;
    }
    return rc;
}

static void load_config(mw_win_daemon *d)
{
    mw_config *cfg = NULL;
    const char *v;
    long n;
    unsigned char *raw = NULL;
    size_t raw_len = 0;
    mw_err rc;
    size_t i;

    rc = mw_file_read_all(d->config_path, &raw, &raw_len, 1024u * 1024u);
    if (rc == MW_ERR_NOTFOUND)
        return;
    if (rc != MW_OK || raw_len == 0) {
        free(raw);
        d->config_error = 1;
        daemon_log(d, MW_LOG_ERROR,
                   "cannot load settings from %s: %s; starting fail-closed",
                   d->config_path,
                   rc != MW_OK ? mw_strerror(rc) : "empty file");
        return;
    }
    free(raw);
    rc = mw_config_load(d->config_path, &cfg);
    if (rc != MW_OK) {
        d->config_error = 1;
        daemon_log(d, MW_LOG_ERROR,
                   "cannot load settings from %s: %s; starting fail-closed",
                   d->config_path, mw_strerror(rc));
        return;
    }
    if (cfg_int(cfg, "interval", MW_POLL_MIN_S, MW_POLL_MAX_S, &n))
        d->interval_ms = (int64_t)n * 1000;
    if (cfg_int(cfg, "endpoint_count", 0, MW_ENDPOINT_MAX, &n)) {
        char urls[MW_ENDPOINT_MAX][MW_ENDPOINT_URL_MAX];
        size_t count = 0;
        int ok = 1;

        for (i = 0; i < (size_t)n; i++) {
            char key[48];

            (void)snprintf(key, sizeof key, "endpoint%llu",
                           (unsigned long long)i);
            v = mw_config_get(cfg, key);
            if (!daemon_endpoint_valid(v)) {
                ok = 0;
                break;
            }
            (void)snprintf(urls[i], sizeof urls[i], "%s", v);
            count++;
        }
        if (ok && count == (size_t)n) {
            for (i = 0; i < count; i++) {
                (void)snprintf(d->endpoint_text[i],
                               sizeof d->endpoint_text[i], "%s", urls[i]);
                d->endpoints[i] = d->endpoint_text[i];
            }
            d->endpoint_count = count;
        } else {
            daemon_log(d, MW_LOG_WARN,
                       "ignoring invalid endpoint settings in %s",
                       d->config_path);
        }
    }
    if (cfg_int(cfg, "geo_mode", 0, 2, &n)) {
        const char *url = mw_config_get(cfg, "geo_url");
        const char *path = mw_config_get(cfg, "geo_db");

        if (n == 1 && url && strlen(url) < sizeof d->geo_url_text &&
            strncmp(url, "https://", 8) == 0 && strstr(url, "{ip}") &&
            !daemon_has_control_chars(url)) {
            d->geo_mode = 1;
            (void)snprintf(d->geo_url_text, sizeof d->geo_url_text, "%s",
                           url);
        } else if (n == 2 && path && path[0] &&
                   strlen(path) < sizeof d->geodb_path_text &&
                   !daemon_has_control_chars(path)) {
            d->geo_mode = 2;
            (void)snprintf(d->geodb_path_text, sizeof d->geodb_path_text,
                           "%s", path);
        } else if (n != 0) {
            daemon_log(d, MW_LOG_WARN,
                       "ignoring invalid geo settings in %s",
                       d->config_path);
        }
    }
    if (cfg_int(cfg, "reputation_count", 0,
                MW_REPUTATION_SOURCES_MAX, &n)) {
        char urls[MW_REPUTATION_SOURCES_MAX][MW_REPUTATION_URL_MAX];
        size_t count = 0;
        int ok = 1;

        for (i = 0; i < (size_t)n; i++) {
            char key[48];

            (void)snprintf(key, sizeof key, "reputation_url%llu",
                           (unsigned long long)i);
            v = mw_config_get(cfg, key);
            if (!mw_reputation_url_valid(v)) {
                ok = 0;
                break;
            }
            (void)snprintf(urls[i], sizeof urls[i], "%s", v);
            count++;
        }
        if (ok && count == (size_t)n) {
            long enabled = 0;

            for (i = 0; i < count; i++)
                (void)snprintf(d->reputation_urls[i],
                               sizeof d->reputation_urls[i], "%s",
                               urls[i]);
            d->reputation_count = count;
            if (cfg_int(cfg, "reputation_enabled", 0, 1, &enabled))
                d->reputation_enabled = (int)enabled;
            if (d->reputation_enabled && d->reputation_count == 0)
                d->reputation_enabled = 0;
        } else {
            daemon_log(d, MW_LOG_WARN,
                       "ignoring invalid reputation source in %s",
                       d->config_path);
        }
    }
    if (cfg_int(cfg, "ks_arm_at_startup", 0, 1, &n))
        d->arm_at_startup = (int)n;
    if (cfg_int(cfg, "ks_auto_resume", 0, MW_KS_AUTO_RESUME_MAX, &n))
        d->auto_resume = (unsigned)n;
    if (cfg_int(cfg, "ks_allow_lan", 0, 1, &n))
        d->fw_cfg.allow_lan = (int)n;
    if (cfg_int(cfg, "ks_allow_ipv6_tunnel", 0, 1, &n))
        d->fw_cfg.ipv6_allow_tunnel = (int)n;
    if (cfg_int(cfg, "ks_block_on_stop", 0, 1, &n))
        d->block_on_stop = (int)n;
    v = mw_config_get(cfg, "ks_expected");
    if (v && v[0] &&
        mw_ip_parse(v, strlen(v), &d->ks_expected) == MW_OK)
        (void)snprintf(d->ks_expected_text, sizeof d->ks_expected_text, "%s",
                       v);
    if (cfg_int(cfg, "ks_pin_count", 0, MW_FW_MAX_PINS, &n)) {
        size_t count = 0;

        for (i = 0; i < (size_t)n; i++) {
            char key[48];

            (void)snprintf(key, sizeof key, "ks_pin%llu",
                       (unsigned long long)i);
            v = mw_config_get(cfg, key);
            if (!v ||
                mw_fw_pin_parse(v, &d->fw_cfg.pins[count]) != MW_OK)
                break;
            count++;
        }
        d->fw_cfg.pin_count = count;
    }
    if (cfg_int(cfg, "ks_exempt_count", 0, MW_FW_MAX_EXEMPT, &n)) {
        size_t count = 0;

        for (i = 0; i < (size_t)n; i++) {
            char key[48];

            (void)snprintf(key, sizeof key, "ks_exempt%llu",
                           (unsigned long long)i);
            v = mw_config_get(cfg, key);
            if (!v || !v[0] || strlen(v) >= MW_FW_IFNAME_MAX ||
                daemon_has_control_chars(v))
                break;
            (void)snprintf(d->fw_cfg.exempt[count],
                           sizeof d->fw_cfg.exempt[count], "%s", v);
            count++;
        }
        d->fw_cfg.exempt_count = count;
    }
    d->reconnect_authorized = 0;
    v = mw_config_get(cfg, "reconnect_authorized");
    if (v && strcmp(v, "1") == 0)
        d->reconnect_authorized = 1;
    if (cfg_int(cfg, "reconnect_argc", 0, MW_RECONNECT_MAX_ARGS, &n)) {
        const char *args[MW_RECONNECT_MAX_ARGS];
        size_t argc = 0;
        long enabled = 0;

        if (!d->reconnect_authorized) {
            if (n > 0 || cfg_int(cfg, "reconnect_enabled", 0, 1,
                                 &enabled))
                if (n > 0 || enabled)
                    daemon_log(d, MW_LOG_WARN,
                               "ignoring legacy reconnect command in %s; "
                               "an administrator must re-authorize it",
                               d->config_path);
        } else {
            for (i = 0; i < (size_t)n; i++) {
                char key[48];

                (void)snprintf(key, sizeof key, "reconnect_arg%llu",
                               (unsigned long long)i);
                v = mw_config_get(cfg, key);
                if (!v)
                    break;
                args[argc++] = v;
            }
            if (argc == (size_t)n &&
                cfg_int(cfg, "reconnect_enabled", 0, 1, &enabled) &&
                mw_reconnect_set(&d->reconnect, (int)enabled, args, argc) !=
                    MW_OK)
                daemon_log(d, MW_LOG_WARN,
                           "ignoring invalid reconnect command in %s",
                           d->config_path);
        }
    }
    if (cfg_int(cfg, "browser_mode", 0, 3, &n))
        d->browser_mode = (int)n;
    if (cfg_int(cfg, "history_locked", 0, 1, &n))
        d->history_locked = (int)n;
    if (cfg_int(cfg, "ui_theme", 0, MW_IPC_THEME_MAX, &n))
        d->ui_theme = (int)n;
    if (cfg_int(cfg, "ui_accent", 0, MW_IPC_ACCENT_MAX, &n))
        d->ui_accent = (int)n;
    if (cfg_int(cfg, "ui_reduce_motion", 0, 1, &n))
        d->ui_reduce_motion = (int)n;
    if (cfg_int(cfg, "dns_mode", 0, 2, &n))
        d->dns_mode = (int)n;
    v = mw_config_get(cfg, "dns_listen");
    if (v && strlen(v) < sizeof d->dns_listen_text &&
        !daemon_has_control_chars(v))
        (void)snprintf(d->dns_listen_text, sizeof d->dns_listen_text, "%s", v);
    v = mw_config_get(cfg, "dns_upstream");
    if (v && strlen(v) < sizeof d->dns_upstream_text &&
        !daemon_has_control_chars(v))
        (void)snprintf(d->dns_upstream_text, sizeof d->dns_upstream_text,
                       "%s", v);
    v = mw_config_get(cfg, "dns_doh");
    if (v && strlen(v) < sizeof d->dns_doh_text &&
        !daemon_has_control_chars(v))
        (void)snprintf(d->dns_doh_text, sizeof d->dns_doh_text, "%s", v);
    v = mw_config_get(cfg, "dns_dot");
    if (v && strlen(v) < sizeof d->dns_dot_text &&
        !daemon_has_control_chars(v))
        (void)snprintf(d->dns_dot_text, sizeof d->dns_dot_text, "%s", v);
    if (cfg_int(cfg, "dns_takeover", 0, 1, &n))
        d->dns_takeover = (int)n;
    d->fw_cfg.dns_takeover = d->dns_takeover;
    if (cfg_int(cfg, "tz_revert_on_exit", 0, 1, &n))
        d->tz_revert_on_exit = (int)n;
    if (cfg_int(cfg, "tz_follow_profile", 0, 1, &n))
        d->tz_follow_profile = (int)n;
    v = mw_config_get(cfg, "tz_original");
    if (v && v[0] && strlen(v) < sizeof d->tz_saved_original &&
        mw_tz_validate(v) == MW_OK)
        (void)snprintf(d->tz_saved_original, sizeof d->tz_saved_original,
                       "%s", v);
    v = mw_config_get(cfg, "tz_applied");
    if (v && v[0] && strlen(v) < sizeof d->tz_saved_applied &&
        mw_tz_validate(v) == MW_OK)
        (void)snprintf(d->tz_saved_applied, sizeof d->tz_saved_applied, "%s",
                       v);
    mw_config_free(cfg);
}

static mw_err load_users(mw_win_daemon *d)
{
    unsigned char *buf = NULL;
    size_t len = 0, i = 0;
    mw_err rc;

    rc = mw_file_read_all(d->users_path, &buf, &len, 64u * 1024u);
    if (rc == MW_ERR_NOTFOUND) {
        d->users_present = 0;
        return MW_OK;
    }
    if (rc != MW_OK) {
        daemon_log(d, MW_LOG_ERROR, "cannot read %s: %s", d->users_path,
                   mw_strerror(rc));
        d->users_present = 1;
        return rc;
    }
    d->users_present = 1;
    while (i < len) {
        size_t start = i, end, begin, stop;
        char sid[MW_IPC_SID_MAX];
        size_t slen;

        while (i < len && buf[i] != '\n')
            i++;
        end = i;
        if (i < len)
            i++;
        while (start < end && (buf[start] == ' ' || buf[start] == '\t' ||
                               buf[start] == '\r'))
            start++;
        if (start < end && buf[start] == '#')
            continue;
        if (start == end)
            continue;
        begin = start;
        while (start < end && buf[start] != ' ' && buf[start] != '\t' &&
               buf[start] != '\r' && buf[start] != '#')
            start++;
        stop = start;
        if (stop == begin || stop - begin >= sizeof sid) {
            daemon_log(d, MW_LOG_ERROR, "invalid SID line in %s",
                       d->users_path);
            free(buf);
            return MW_ERR_PARSE;
        }
        slen = stop - begin;
        memcpy(sid, buf + begin, slen);
        sid[slen] = '\0';
        while (start < end && (buf[start] == ' ' || buf[start] == '\t' ||
                               buf[start] == '\r'))
            start++;
        if (start < end && buf[start] != '#') {
            daemon_log(d, MW_LOG_ERROR, "invalid SID line in %s",
                       d->users_path);
            free(buf);
            return MW_ERR_PARSE;
        }
        rc = mw_ipc_auth_add_sid(&d->auth, sid);
        if (rc != MW_OK) {
            daemon_log(d, MW_LOG_ERROR, "invalid/too many SIDs in %s: %s",
                       d->users_path, mw_strerror(rc));
            free(buf);
            return rc;
        }
    }
    free(buf);
    return MW_OK;
}

/* --- DNS state helpers ------------------------------------------------- */

struct dns_snapshot {
    int had_dns;
    int mode;
    int takeover_requested;
    int takeover_active;
    int rollback_failed;
    int fw_takeover;
    int failing;
    int64_t retry_at;
    int retry_logged;
    char listen[MW_IPC_DNS_LISTEN_MAX];
    char upstream[MW_IPC_DNS_UPSTREAM_MAX];
    char doh[MW_IPC_DNS_DOH_MAX];
    char dot[MW_IPC_DNS_DOT_MAX];
    char last_error[MW_IPC_LAST_ERROR_MAX];
};

static void take_dns_snapshot(const mw_win_daemon *d,
                              struct dns_snapshot *s)
{
    memset(s, 0, sizeof *s);
    s->had_dns = d->dns != NULL;
    s->mode = d->dns_mode;
    s->takeover_requested = d->dns_takeover;
    s->takeover_active = d->dns_takeover_active;
    s->rollback_failed = d->dns_rollback_failed;
    s->fw_takeover = d->fw_cfg.dns_takeover;
    s->failing = d->dns_failing;
    s->retry_at = d->dns_retry_at;
    s->retry_logged = d->dns_retry_logged;
    (void)snprintf(s->listen, sizeof s->listen, "%s", d->dns_listen_text);
    (void)snprintf(s->upstream, sizeof s->upstream, "%s",
                   d->dns_upstream_text);
    (void)snprintf(s->doh, sizeof s->doh, "%s", d->dns_doh_text);
    (void)snprintf(s->dot, sizeof s->dot, "%s", d->dns_dot_text);
    (void)snprintf(s->last_error, sizeof s->last_error, "%s",
                   d->dns_last_error);
}

static void restore_dns_fields(mw_win_daemon *d,
                               const struct dns_snapshot *s)
{
    (void)snprintf(d->dns_listen_text, sizeof d->dns_listen_text, "%s",
                   s->listen);
    (void)snprintf(d->dns_upstream_text, sizeof d->dns_upstream_text, "%s",
                   s->upstream);
    (void)snprintf(d->dns_doh_text, sizeof d->dns_doh_text, "%s", s->doh);
    (void)snprintf(d->dns_dot_text, sizeof d->dns_dot_text, "%s", s->dot);
    d->dns_mode = s->mode;
    d->dns_takeover = s->takeover_requested;
    d->dns_takeover_active = s->takeover_active;
    d->dns_rollback_failed = s->rollback_failed;
    d->dns_failing = s->failing;
    d->dns_retry_at = s->retry_at;
    d->dns_retry_logged = s->retry_logged;
    (void)snprintf(d->dns_last_error, sizeof d->dns_last_error, "%s",
                   s->last_error);
}

static void dns_set_error(mw_win_daemon *d, const char *msg)
{
    if (!d || !msg)
        return;
    (void)snprintf(d->dns_last_error, sizeof d->dns_last_error, "%s", msg);
}

static mw_err apply_takeover_handle(mw_win_daemon *d, void *dns)
{
    char ns[MW_FW_ADDR_MAX];
    mw_err rc;

    rc = d->ops->dns_nameserver(d->ctx, dns, ns, sizeof ns);
    if (rc != MW_OK)
        return rc;
    if (strchr(ns, ':'))
        return d->ops->dns_apply(d->ctx, d->data_dir, NULL, ns);
    return d->ops->dns_apply(d->ctx, d->data_dir, ns, NULL);
}

static mw_err dns_truth_probe(mw_win_daemon *d, mw_win_dns_truth *out)
{
    if (!d || !d->ops->dns_truth)
        return MW_ERR_UNSUPPORTED;
    return d->ops->dns_truth(d->ctx, d->data_dir, out);
}

static void dns_check_truth(mw_win_daemon *d)
{
    mw_win_dns_truth t;
    mw_err rc = dns_truth_probe(d, &t);

    if (rc == MW_ERR_UNSUPPORTED)
        return;
    if (rc != MW_OK) {
        dns_set_error(d, "DNS truth probe failed");
        daemon_log(d, MW_LOG_WARN, "DNS truth probe failed: %s",
                   mw_strerror(rc));
        return;
    }
    if (t.journal_present && !t.journal_valid) {
        dns_set_error(d, "DNS takeover journal is corrupt");
        daemon_log(d, MW_LOG_ERROR, "DNS takeover journal is corrupt");
    } else if (t.leaks > 0) {
        char msg[128];

        (void)snprintf(msg, sizeof msg,
                       "DNS takeover truth reports %llu leak(s)",
                       (unsigned long long)t.leaks);
        dns_set_error(d, msg);
        daemon_log(d, MW_LOG_ERROR, "%s", msg);
    }
}

static int win_url_host(const char *text, char *out, size_t cap)
{
    const char *start;
    size_t len, i;
    mw_public_ip ip;

    if (!text || !out || cap == 0)
        return 0;
    start = strstr(text, "://");
    start = start ? start + 3 : text;
    len = strcspn(start, "/:?#");
    if (len == 0 || len >= cap || memchr(start, '@', len) != NULL)
        return 0;
    if (start[0] == '[')
        return 0;
    memcpy(out, start, len);
    out[len] = '\0';
    for (i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)out[i];

        if (ch >= 'A' && ch <= 'Z')
            out[i] = (char)(ch - 'A' + 'a');
    }
    /* Numeric IP literals are never resolved, so they need no exemption.
     * Hostnames with numeric labels still do (mirrors the Linux helper). */
    if (mw_ip_parse(out, len, &ip) == MW_OK)
        return 0;
    return 1;
}

int daemon_host_exempt(mw_win_daemon *d, const char *host)
{
    char h[MW_DNS_HOST_MAX];
    size_t i;

    if (!d || !host)
        return 0;
    for (i = 0; i < d->endpoint_count; i++) {
        if (win_url_host(d->endpoints[i], h, sizeof h) &&
            strcmp(host, h) == 0)
            return 1;
    }
    if (d->geo_mode == 1 &&
        win_url_host(d->geo_url_text, h, sizeof h) && strcmp(host, h) == 0)
        return 1;
    for (i = 0; d->reputation_enabled && i < d->reputation_count; i++) {
        if (win_url_host(d->reputation_urls[i], h, sizeof h) &&
            strcmp(host, h) == 0)
            return 1;
    }
    if (d->dns_mode == 1 && win_url_host(d->dns_doh_text, h, sizeof h) &&
        strcmp(host, h) == 0)
        return 1;
    if (d->dns_mode == 2 && win_url_host(d->dns_dot_text, h, sizeof h) &&
        strcmp(host, h) == 0)
        return 1;
    return 0;
}

static void where_text(const mw_geo *geo, char *out, size_t cap)
{
    out[0] = '\0';
    if (!geo || !mw_geo_has_data(geo))
        return;
    if (geo->city[0] && geo->country[0])
        (void)snprintf(out, cap, "%s, %s", geo->city, geo->country);
    else if (geo->city[0])
        (void)snprintf(out, cap, "%s", geo->city);
    else
        (void)snprintf(out, cap, "%s", geo->country);
}

void daemon_on_site(void *user, const char *site, const char *seen_ip,
                    const char *now_ip)
{
    mw_win_daemon *d = user;

    if (!d || !site || !now_ip)
        return;
    if (!seen_ip) {
        mw_err rc = mw_history_put_save(&d->history, site, now_ip);

        if (!mw_err_committed(rc)) {
            if (!d->store_warned) {
                d->store_warned = 1;
                daemon_log(d, MW_LOG_WARN,
                           "site check: cannot remember new sites"
                           " (history full or unwritable)");
            }
        } else if (rc == MW_ERR_DURABILITY) {
            daemon_log(d, MW_LOG_WARN,
                       "site history saved but durability unconfirmed");
        }
        return;
    }
    if (strcmp(site, d->mismatch_site) == 0 &&
        strcmp(seen_ip, d->mismatch_seen_ip) == 0 &&
        strcmp(now_ip, d->mismatch_now_ip) == 0)
        return;
    d->mismatch_seq++;
    d->mismatch_outcome[0] = '\0';
    (void)snprintf(d->mismatch_site, sizeof d->mismatch_site, "%s", site);
    (void)snprintf(d->mismatch_seen_ip, sizeof d->mismatch_seen_ip, "%s",
                   seen_ip);
    (void)snprintf(d->mismatch_now_ip, sizeof d->mismatch_now_ip, "%s",
                   now_ip);
    d->mismatch_seen_where[0] = '\0';
    d->mismatch_now_where[0] = '\0';
    if (d->geo_mode == 2 && d->geodb && d->ops && d->ops->geo_db_lookup) {
        mw_geo seen;

        if (d->ops->geo_db_lookup(d->ctx, d->geodb, seen_ip, &seen) ==
            MW_OK)
            where_text(&seen, d->mismatch_seen_where,
                       sizeof d->mismatch_seen_where);
    }
    where_text(d->geo_valid ? &d->geo : NULL, d->mismatch_now_where,
               sizeof d->mismatch_now_where);
    daemon_log(d, MW_LOG_WARN, "site check: %s blocked (remembered %s, now %s)",
               site, seen_ip, now_ip);
}

void daemon_sync_dns_rules(mw_win_daemon *d)
{
    char hosts[MW_DNS_EXEMPT_MAX][MW_DNS_HOST_MAX];
    const char *ptrs[MW_DNS_EXEMPT_MAX];
    const char *ip, *country;
    size_t count = 0, i;
    mw_err rc;

    if (!d || !d->dns || !d->ops)
        return;
    ip = (d->state.flags & MW_IPSTATE_VALID) ? d->state.ip.address : "";
    country = d->geo_valid ? d->geo.country : "";
    {
        const mw_rule_set *active =
            mw_history_unlocked(&d->history) ? &d->rules : NULL;

        if (d->ops->dns_set_rules) {
            rc = d->ops->dns_set_rules(d->ctx, d->dns, active, &d->profiles,
                                       ip, country);
            if (rc != MW_OK)
                daemon_log(d, MW_LOG_WARN,
                           "rules: cannot apply resolver rules: %s",
                           mw_strerror(rc));
        }
        if (d->ops->dns_set_history) {
            rc = d->ops->dns_set_history(
                d->ctx, d->dns, active ? &d->history : NULL,
                active ? daemon_on_site : NULL, d);
            if (rc != MW_OK)
                daemon_log(d, MW_LOG_WARN,
                           "site check: cannot set history hook: %s",
                           mw_strerror(rc));
        }
    }
    if (d->ops->dns_set_allow) {
        const char *ptrs[MW_DNS_ALLOW_MAX];
        size_t ai;

        for (ai = 0; ai < d->allow_count; ai++)
            ptrs[ai] = d->allow_sites[ai];
        rc = d->ops->dns_set_allow(d->ctx, d->dns, ptrs, d->allow_count);
        if (rc != MW_OK)
            daemon_log(d, MW_LOG_WARN,
                       "site check: cannot set allowed sites: %s",
                       mw_strerror(rc));
    }
    if (!d->ops->dns_set_exempt)
        return;
    for (i = 0; i < d->endpoint_count && count < MW_DNS_EXEMPT_MAX; i++) {
        if (win_url_host(d->endpoints[i], hosts[count], MW_DNS_HOST_MAX))
            count++;
    }
    if (d->geo_mode == 1 && count < MW_DNS_EXEMPT_MAX &&
        win_url_host(d->geo_url_text, hosts[count], MW_DNS_HOST_MAX))
        count++;
    for (i = 0; d->reputation_enabled && i < d->reputation_count &&
                count < MW_DNS_EXEMPT_MAX; i++) {
        if (win_url_host(d->reputation_urls[i], hosts[count],
                         MW_DNS_HOST_MAX))
            count++;
    }
    if (d->dns_mode == 1 && count < MW_DNS_EXEMPT_MAX &&
        win_url_host(d->dns_doh_text, hosts[count], MW_DNS_HOST_MAX))
        count++;
    if (d->dns_mode == 2 && count < MW_DNS_EXEMPT_MAX &&
        win_url_host(d->dns_dot_text, hosts[count], MW_DNS_HOST_MAX))
        count++;
    for (i = 0; i < count; i++)
        ptrs[i] = hosts[i];
    rc = d->ops->dns_set_exempt(d->ctx, d->dns, ptrs, count);
    if (rc != MW_OK)
        daemon_log(d, MW_LOG_WARN, "site check: cannot set exempt hosts: %s",
                   mw_strerror(rc));
}

void daemon_apply_rules(mw_win_daemon *d)
{
    mw_fw_user_rules fw_rules;
    mw_err rc;

    if (!d)
        return;
    rc = mw_rules_compile_fw(&d->rules, &fw_rules);
    if (rc != MW_OK) {
        daemon_log(d, MW_LOG_ERROR, "rules: cannot compile user rules");
    } else if (d->ks_enabled && d->ksctl.fw) {
        rc = mw_ksctl_set_user_rules(&d->ksctl, &fw_rules);
        if (rc != MW_OK)
            daemon_log(d, MW_LOG_WARN,
                       "rules: cannot apply firewall rules: %s",
                       mw_strerror(rc));
    }
    daemon_sync_dns_rules(d);
}

const char *daemon_dns_takeover_state(const mw_win_daemon *d)
{
    if (!d)
        return "degraded";
    if (d->dns_rollback_failed)
        return "rollback_failed";
    if (d->dns_takeover) {
        if (d->dns_takeover_active && !d->dns_last_error[0])
            return "ok";
        if (d->dns_takeover_active)
            return "partial";
        return "degraded";
    }
    return d->dns_last_error[0] ? "degraded" : "ok";
}

const char *daemon_dns_truth_state(const mw_win_daemon *d)
{
    return daemon_dns_takeover_state(d);
}

static mw_err set_fw_dns_request(mw_win_daemon *d, int value)
{
    mw_fw_policy next;

    if (!d || (value != 0 && value != 1))
        return MW_ERR_INVALID;
    if (d->fw_cfg.dns_takeover == value)
        return MW_OK;
    if (d->ks_enabled) {
        next = d->fw_cfg;
        next.dns_takeover = value;
        if (mw_ksctl_set_config(&d->ksctl, &next) != MW_OK)
            return MW_ERR_IO;
        d->fw_cfg = next;
    } else {
        d->fw_cfg.dns_takeover = value;
    }
    return MW_OK;
}

static mw_err reopen_old_dns(mw_win_daemon *d, const struct dns_snapshot *s,
                             int *active_out)
{
    void *handle = NULL;
    mw_err rc;

    if (active_out)
        *active_out = 0;
    d->dns = NULL;
    d->dns_takeover_active = 0;
    if (!s->had_dns)
        return MW_OK;
    rc = d->ops->dns_open(d->ctx, s->listen, s->mode, s->upstream, s->doh,
                          s->dot, &handle);
    if (rc != MW_OK) {
        d->dns_rollback_failed = 1;
        daemon_log(d, MW_LOG_ERROR,
                   "cannot reopen previous DNS listener: %s",
                   mw_strerror(rc));
        return rc;
    }
    d->dns = handle;
    if (s->takeover_active) {
        rc = apply_takeover_handle(d, handle);
        if (rc != MW_OK) {
            d->dns_takeover_active = 0;
            d->dns_rollback_failed = 1;
            daemon_log(d, MW_LOG_ERROR,
                       "cannot reapply previous DNS takeover: %s",
                       mw_strerror(rc));
            return rc;
        }
        d->dns_takeover_active = 1;
        if (active_out)
            *active_out = 1;
    }
    return MW_OK;
}

/* Roll back the in-memory DNS fields after a failed swap while keeping the
 * actual reopen result: a listener/takeover that failed to reopen must never
 * be reported active just because the pre-call snapshot was active. */
static void restore_dns_after_reopen(mw_win_daemon *d,
                                     const struct dns_snapshot *s,
                                     int old_active)
{
    int rb = d->dns_rollback_failed || s->rollback_failed;

    restore_dns_fields(d, s);
    d->dns_takeover_active = old_active;
    d->dns_rollback_failed = rb ? 1 : 0;
}

static void copy_dns_request(mw_win_daemon *d, int mode, const char *listen,
                             const char *upstream, const char *doh,
                             const char *dot, int takeover)
{
    (void)snprintf(d->dns_listen_text, sizeof d->dns_listen_text, "%s",
                   listen);
    (void)snprintf(d->dns_upstream_text, sizeof d->dns_upstream_text, "%s",
                   upstream);
    (void)snprintf(d->dns_doh_text, sizeof d->dns_doh_text, "%s", doh);
    (void)snprintf(d->dns_dot_text, sizeof d->dns_dot_text, "%s", dot);
    d->dns_mode = mode;
    d->dns_takeover = takeover;
}

mw_err daemon_set_dns(mw_win_daemon *d, int enable, int mode,
                      const char *listen, const char *upstream,
                      const char *doh, const char *dot, int takeover)
{
    struct dns_snapshot snap;
    void *new_dns = NULL;
    int new_active = 0;
    int rb;
    char errmsg[MW_IPC_LAST_ERROR_MAX];
    mw_err rc;

    if (!d || !d->ops || !d->ops->dns_open || !d->ops->dns_close)
        return MW_ERR_INVALID;
    if (!enable) {
        take_dns_snapshot(d, &snap);
        copy_dns_request(d, 0, "", "", "", "", 0);
        rc = daemon_persist(d);
        if (!mw_err_committed(rc)) {
            restore_dns_fields(d, &snap);
            return rc;
        }
        d->dns_retry_at = 0;
        d->dns_retry_logged = 0;
        d->dns_failing = 0;
        if (d->ks_enabled && snap.fw_takeover) {
            rc = set_fw_dns_request(d, 0);
            if (rc != MW_OK) {
                restore_dns_fields(d, &snap);
                (void)daemon_persist(d);
                return rc;
            }
        }
        rc = d->ops->dns_restore(d->ctx, d->data_dir);
        if (rc != MW_OK) {
            (void)snprintf(errmsg, sizeof errmsg,
                           "cannot restore system DNS: %s",
                           mw_strerror(rc));
            if (d->ks_enabled && snap.fw_takeover &&
                set_fw_dns_request(d, snap.fw_takeover) != MW_OK) {
                d->dns_rollback_failed = 1;
                rb = d->dns_rollback_failed;
            } else {
                rb = d->dns_rollback_failed;
            }
            restore_dns_fields(d, &snap);
            if (rb)
                d->dns_rollback_failed = 1;
            daemon_sync_dns_rules(d);
            dns_set_error(d, errmsg);
            (void)daemon_persist(d);
            return rc;
        }
        if (d->dns)
            d->ops->dns_close(d->ctx, d->dns);
        d->dns = NULL;
        d->dns_takeover_active = 0;
        d->dns_rollback_failed = 0;
        d->dns_last_error[0] = '\0';
        d->fw_cfg.dns_takeover = 0;
        d->dns_retry_at = 0;
        d->dns_retry_logged = 0;
        d->dns_failing = 0;
        daemon_log(d, MW_LOG_INFO, "dns forwarder stopped");
        return MW_OK;
    }
    if (mode < 0 || mode > 2 || takeover < 0 || takeover > 1 ||
        !listen || !upstream || !doh || !dot)
        return MW_ERR_INVALID;
    if (strlen(listen) >= sizeof d->dns_listen_text ||
        strlen(upstream) >= sizeof d->dns_upstream_text ||
        strlen(doh) >= sizeof d->dns_doh_text ||
        strlen(dot) >= sizeof d->dns_dot_text ||
        daemon_has_control_chars(listen) ||
        daemon_has_control_chars(upstream) ||
        daemon_has_control_chars(doh) ||
        daemon_has_control_chars(dot))
        return MW_ERR_INVALID;
    if ((mode == 0 && upstream[0] == '\0') ||
        (mode == 1 && strncmp(doh, "https://", 8) != 0) ||
        (mode == 2 && dot[0] == '\0'))
        return MW_ERR_INVALID;

    take_dns_snapshot(d, &snap);
    copy_dns_request(d, mode, listen, upstream, doh, dot, takeover);
    d->dns_last_error[0] = '\0';
    rc = daemon_persist(d);
    if (!mw_err_committed(rc)) {
        restore_dns_fields(d, &snap);
        return rc;
    }
    /* A new request supersedes any pending startup-takeover retry; failures
     * below restore the snapshot including its retry schedule. */
    d->dns_retry_at = 0;
    d->dns_retry_logged = 0;
    if (d->dns_takeover_active) {
        rc = d->ops->dns_restore(d->ctx, d->data_dir);
        if (rc != MW_OK) {
            (void)snprintf(errmsg, sizeof errmsg,
                           "cannot restore old DNS takeover: %s",
                           mw_strerror(rc));
            restore_dns_fields(d, &snap);
            daemon_sync_dns_rules(d);
            dns_set_error(d, errmsg);
            (void)daemon_persist(d);
            return rc;
        }
        d->dns_takeover_active = 0;
    }
    if (d->dns) {
        d->ops->dns_close(d->ctx, d->dns);
        d->dns = NULL;
    }
    rc = d->ops->dns_open(d->ctx, listen, mode, upstream, doh, dot, &new_dns);
    if (rc != MW_OK) {
        (void)snprintf(errmsg, sizeof errmsg,
                       "cannot open DNS listener: %s", mw_strerror(rc));
        d->dns = NULL;
        {
            int old_active = 0;

            (void)reopen_old_dns(d, &snap, &old_active);
            restore_dns_after_reopen(d, &snap, old_active);
            daemon_sync_dns_rules(d);
        }
        dns_set_error(d, errmsg);
        (void)daemon_persist(d);
        return rc;
    }
    d->dns = new_dns;
    if (takeover) {
        rc = apply_takeover_handle(d, new_dns);
        if (rc != MW_OK) {
            (void)snprintf(errmsg, sizeof errmsg,
                           "cannot apply DNS takeover: %s",
                           mw_strerror(rc));
            d->ops->dns_close(d->ctx, new_dns);
            d->dns = NULL;
            {
                int old_active = 0;

                (void)reopen_old_dns(d, &snap, &old_active);
                restore_dns_after_reopen(d, &snap, old_active);
                daemon_sync_dns_rules(d);
            }
            dns_set_error(d, errmsg);
            (void)daemon_persist(d);
            return rc;
        }
        new_active = 1;
    }
    rc = set_fw_dns_request(d, takeover ? 1 : 0);
    if (rc != MW_OK) {
        int new_undo_failed = 0;

        (void)snprintf(errmsg, sizeof errmsg,
                       "cannot update firewall DNS rules: %s",
                       mw_strerror(rc));
        if (new_active) {
            mw_err urc = d->ops->dns_restore(d->ctx, d->data_dir);

            if (urc != MW_OK) {
                new_undo_failed = 1;
                daemon_log(d, MW_LOG_ERROR,
                           "cannot undo new DNS takeover: %s",
                           mw_strerror(urc));
            }
        }
        if (!new_undo_failed) {
            d->ops->dns_close(d->ctx, new_dns);
            d->dns = NULL;
            {
                int old_active = 0;

                (void)reopen_old_dns(d, &snap, &old_active);
                restore_dns_after_reopen(d, &snap, old_active);
                daemon_sync_dns_rules(d);
            }
            (void)daemon_persist(d);
        } else {
            /* New listener/journal remain active; keep the persisted new
             * config and surface rollback_failed truthfully. */
            d->dns_rollback_failed = 1;
            d->dns_takeover_active = new_active;
            daemon_sync_dns_rules(d);
        }
        dns_set_error(d, errmsg);
        return rc;
    }
    d->dns_takeover_active = new_active;
    d->dns_rollback_failed = 0;
    d->dns_last_error[0] = '\0';
    d->dns_retry_at = 0;
    d->dns_retry_logged = 0;
    if (new_active)
        dns_check_truth(d);
    daemon_sync_dns_rules(d);
    daemon_log(d, MW_LOG_INFO, "dns forwarder changed: mode %d listen %s%s",
               mode, listen, takeover ? " (takeover)" : "");
    return MW_OK;
}

/* --- Windows production backend --------------------------------------- */

static mw_err prod_fetch_ip(void *ctx, const char *const *urls, size_t count,
                            mw_public_ip *out)
{
    (void)ctx;
    return mw_ipcheck_fetch(urls, count, out);
}

static mw_err prod_gw_lookup(void *ctx, mw_ip_family family,
                             mw_gw_state *out)
{
    (void)ctx;
    return mw_gwmon_lookup(family, out);
}

static int prod_tunnel_present(void *ctx)
{
    mw_iface *list = NULL;
    size_t count = 0, i;
    int found = 0;

    (void)ctx;
    if (mw_iface_list(&list, &count) != MW_OK)
        return 0;
    for (i = 0; i < count; i++) {
        if (list[i].kind == MW_IFACE_TUNNEL) {
            found = 1;
            break;
        }
    }
    mw_iface_list_free(list);
    return found;
}

static uint64_t prod_mono_ms(void *ctx)
{
    (void)ctx;
    return mw_mono_ms();
}

static uint64_t prod_wall_s(void *ctx)
{
    time_t now = time(NULL);

    (void)ctx;
    return now < 0 ? 0 : (uint64_t)now;
}

static mw_err prod_dns_open(void *ctx, const char *listen, int mode,
                            const char *upstream, const char *doh,
                            const char *dot, void **out)
{
    mw_dns *dns = NULL;
    mw_err rc;

    (void)ctx;
    if (!out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (mode == 0)
        rc = mw_dns_open(listen, upstream, &dns);
    else if (mode == 1)
        rc = mw_dns_open_doh(listen, doh, &dns);
    else if (mode == 2)
        rc = mw_dns_open_dot(listen, dot, &dns);
    else
        return MW_ERR_INVALID;
    if (rc == MW_OK)
        *out = dns;
    return rc;
}

static void prod_dns_close(void *ctx, void *dns)
{
    (void)ctx;
    mw_dns_close((mw_dns *)dns);
}

static mw_err prod_dns_nameserver(void *ctx, const void *dns, char *out,
                                  size_t cap)
{
    (void)ctx;
    return mw_dns_nameserver((const mw_dns *)dns, out, cap);
}

static mw_err prod_dns_handle_udp(void *ctx, void *dns)
{
    (void)ctx;
    return mw_dns_handle((mw_dns *)dns);
}

static mw_err prod_dns_handle_tcp(void *ctx, void *dns)
{
    (void)ctx;
    return mw_dns_handle_tcp((mw_dns *)dns);
}

static mw_err prod_dns_apply(void *ctx, const char *data_dir,
                             const char *v4, const char *v6)
{
    (void)ctx;
    return mw_win_dns_takeover_apply(data_dir, v4, v6);
}

static mw_err prod_dns_reapply(void *ctx, const char *data_dir)
{
    (void)ctx;
    return mw_win_dns_takeover_reapply(data_dir);
}

static mw_err prod_dns_restore(void *ctx, const char *data_dir)
{
    (void)ctx;
    return mw_win_dns_takeover_restore(data_dir);
}

static mw_err prod_dns_truth(void *ctx, const char *data_dir,
                             mw_win_dns_truth *out)
{
    (void)ctx;
    return mw_win_dns_takeover_truth(data_dir, out);
}

static mw_err prod_dns_set_rules(void *ctx, void *dns,
                                 const mw_rule_set *rules,
                                 const mw_profile_set *profiles,
                                 const char *ip, const char *country)
{
    (void)ctx;
    return mw_dns_set_rules((mw_dns *)dns, rules, profiles, ip, country);
}

static mw_err prod_dns_set_exempt(void *ctx, void *dns,
                                  const char *const *hosts, size_t count)
{
    (void)ctx;
    return mw_dns_set_exempt((mw_dns *)dns, hosts, count);
}

static const char *prod_dns_rules_truth(void *ctx, void *dns,
                                        const mw_rule_set *rules,
                                        const mw_profile_set *profiles,
                                        const char *ip, const char *country)
{
    (void)ctx;
    return mw_dns_rules_truth((const mw_dns *)dns, rules, profiles, ip,
                              country);
}

static mw_err prod_dns_set_history(void *ctx, void *dns,
                                   const mw_history *history,
                                   mw_dns_site_cb cb, void *user)
{
    (void)ctx;
    return mw_dns_set_history((mw_dns *)dns, history, cb, user);
}

static mw_err prod_dns_set_allow(void *ctx, void *dns,
                                 const char *const *hosts, size_t count)
{
    (void)ctx;
    return mw_dns_set_allow((mw_dns *)dns, hosts, count);
}

static mw_err prod_geo_fetch(void *ctx, const char *url_template,
                             const char *ip, mw_geo *out,
                             mw_cancel_fn cancelled, void *cancel_ctx)
{
    (void)ctx;
    return mw_geo_fetch_cancel(url_template, ip, out, cancelled, cancel_ctx);
}

static mw_err prod_geo_db_open(void *ctx, const char *path, void **out)
{
    mw_geodb *db = NULL;
    mw_err rc;

    (void)ctx;
    if (!out)
        return MW_ERR_INVALID;
    *out = NULL;
    rc = mw_geodb_open(path, &db);
    if (rc == MW_OK)
        *out = db;
    return rc;
}

static void prod_geo_db_close(void *ctx, void *db)
{
    (void)ctx;
    mw_geodb_close((mw_geodb *)db);
}

static mw_err prod_geo_db_lookup(void *ctx, void *db, const char *ip,
                                 mw_geo *out)
{
    (void)ctx;
    return mw_geodb_lookup((const mw_geodb *)db, ip, out);
}

static mw_err prod_reputation_check(void *ctx, const char *const *templates,
                                    size_t count, const char *ip,
                                    mw_reputation_result *out,
                                    mw_cancel_fn cancelled, void *cancel_ctx)
{
    (void)ctx;
    return mw_reputation_check_cancel(templates, count, ip, out, cancelled,
                                      cancel_ctx);
}

static const mw_win_daemon_ops win32_ops = {
    .fw_backend = "wfp",
    .fetch_ip = prod_fetch_ip,
    .gw_lookup = prod_gw_lookup,
    .tunnel_present = prod_tunnel_present,
    .tz = &mw_tz_backend_win32,
    .mono_ms = prod_mono_ms,
    .wall_s = prod_wall_s,
    .dns_open = prod_dns_open,
    .dns_close = prod_dns_close,
    .dns_nameserver = prod_dns_nameserver,
    .dns_handle_udp = prod_dns_handle_udp,
    .dns_handle_tcp = prod_dns_handle_tcp,
    .dns_apply = prod_dns_apply,
    .dns_reapply = prod_dns_reapply,
    .dns_restore = prod_dns_restore,
    .dns_truth = prod_dns_truth,
    .dns_set_rules = prod_dns_set_rules,
    .dns_set_exempt = prod_dns_set_exempt,
    .dns_rules_truth = prod_dns_rules_truth,
    .dns_set_history = prod_dns_set_history,
    .dns_set_allow = prod_dns_set_allow,
    .geo_fetch = prod_geo_fetch,
    .geo_db_open = prod_geo_db_open,
    .geo_db_close = prod_geo_db_close,
    .geo_db_lookup = prod_geo_db_lookup,
    .reputation_check = prod_reputation_check,
    .ctx = NULL,
};

const mw_win_daemon_ops *mw_win_daemon_win32_ops(void)
{
    return &win32_ops;
}

/* --- IP monitor and kill-switch glue ---------------------------------- */

static int64_t now_ms(mw_win_daemon *d)
{
    return (int64_t)(d->ops->mono_ms ? d->ops->mono_ms(d->ctx) : mw_mono_ms());
}

static int64_t now_s(mw_win_daemon *d)
{
    return now_ms(d) / 1000;
}

/* --- Geo derivation and IP reputation --------------------------------- */

int daemon_reputation_current(const mw_win_daemon *d)
{
    return d && d->reputation_enabled && d->reputation.at != 0 &&
           (d->state.flags & MW_IPSTATE_VALID) != 0 &&
           d->reputation.ip[0] &&
           strcmp(d->reputation.ip, d->state.ip.address) == 0;
}

int daemon_reputation_running(const mw_win_daemon *d)
{
    if (!d)
        return 0;
    return d->rep_pending ||
           (d->rep_job && d->rep_job->gen == d->rep_gen);
}

const char *daemon_reputation_name(const mw_win_daemon *d)
{
    if (!d || !d->reputation_enabled)
        return "off";
    if (d->reputation.state == MW_REPUTATION_OFF ||
        !daemon_reputation_current(d))
        return mw_reputation_state_name(MW_REPUTATION_UNKNOWN);
    return mw_reputation_state_name(d->reputation.state);
}

void daemon_cancel_geo_job(mw_win_daemon *d)
{
    if (d && d->geo_job)
        InterlockedExchange(&d->geo_job->cancelled, 1);
}

void daemon_cancel_reputation_job(mw_win_daemon *d)
{
    if (d && d->rep_job)
        InterlockedExchange(&d->rep_job->cancelled, 1);
}

static void apply_geo_result(mw_win_daemon *d, mw_err rc, const mw_geo *geo)
{
    if (!d)
        return;
    if (rc != MW_OK || !geo) {
        memset(&d->geo, 0, sizeof d->geo);
        d->geo_valid = 0;
        daemon_log(d, MW_LOG_WARN, "geo lookup failed (%s): %s",
                   d->geo_mode == 2 ? "offline database" :
                   "online endpoint", mw_strerror(rc));
        if (d->dns)
            daemon_sync_dns_rules(d);
        return;
    }
    d->geo = *geo;
    d->geo_valid = 1;
    daemon_log(d, MW_LOG_INFO, "geo %s / %s / %s", geo->country, geo->city,
               geo->timezone);
    if (d->dns)
        daemon_sync_dns_rules(d);
}

static void start_geo_job(mw_win_daemon *d)
{
    struct geo_job *j;

    if (!d || !d->geo_pending || d->geo_job)
        return;
    if (d->geo_mode != 1 || !d->geo_url_text[0] ||
        (d->state.flags & MW_IPSTATE_VALID) == 0) {
        d->geo_pending = 0;
        return;
    }
    j = mw_calloc(1, sizeof *j);
    if (!j) {
        d->geo_pending = 0;
        return;
    }
    j->ops = d->ops;
    j->ctx = d->ctx;
    j->gen = d->geo_gen;
    (void)snprintf(j->url, sizeof j->url, "%s", d->geo_url_text);
    (void)snprintf(j->ip, sizeof j->ip, "%s", d->state.ip.address);
    j->done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!j->done) {
        free(j);
        d->geo_pending = 0;
        return;
    }
    j->thread = CreateThread(NULL, 0, geo_job_thread, j, 0, NULL);
    if (!j->thread) {
        CloseHandle(j->done);
        free(j);
        d->geo_pending = 0;
        daemon_log(d, MW_LOG_WARN, "geo lookup: cannot start worker");
        return;
    }
    d->geo_job = j;
    d->geo_pending = 0;
}

static void finish_geo_job(mw_win_daemon *d)
{
    struct geo_job *j = d ? d->geo_job : NULL;
    mw_err rc;
    mw_geo geo;
    unsigned gen;

    if (!j || WaitForSingleObject(j->done, 0) != WAIT_OBJECT_0)
        return;
    (void)WaitForSingleObject(j->thread, INFINITE);
    rc = j->rc;
    geo = j->geo;
    gen = j->gen;
    CloseHandle(j->thread);
    CloseHandle(j->done);
    free(j);
    d->geo_job = NULL;
    if (gen == d->geo_gen)
        apply_geo_result(d, rc, &geo);
    if (d->geo_pending)
        start_geo_job(d);
}

void daemon_fetch_geo(mw_win_daemon *d)
{
    if (!d || (d->state.flags & MW_IPSTATE_VALID) == 0)
        return;
    if (d->geo_mode == 2 && d->geodb) {
        mw_geo geo;
        mw_err rc = d->ops->geo_db_lookup
                        ? d->ops->geo_db_lookup(d->ctx, d->geodb,
                                                d->state.ip.address, &geo)
                        : MW_ERR_UNSUPPORTED;

        apply_geo_result(d, rc, &geo);
        return;
    }
    if (d->geo_mode == 1 && d->geo_url_text[0]) {
        d->geo_pending = 1;
        start_geo_job(d);
    }
}

static void apply_reputation_result(mw_win_daemon *d, mw_err rc,
                                    const mw_reputation_result *r)
{
    mw_reputation_result copy;

    if (!d || !r || (d->state.flags & MW_IPSTATE_VALID) == 0 ||
        !r->ip[0] || strcmp(r->ip, d->state.ip.address) != 0)
        return;
    copy = *r;
    copy.at = (unsigned long long)now_s(d);
    if (copy.state == MW_REPUTATION_OFF)
        copy.state = MW_REPUTATION_UNKNOWN;
    d->reputation = copy;
    if (copy.state == MW_REPUTATION_FLAGGED)
        daemon_log(d, MW_LOG_WARN, "ip reputation for %s: flagged (%s)",
                   copy.ip, copy.detail[0] ? copy.detail : "no detail given");
    else if (rc != MW_OK)
        daemon_log(d, MW_LOG_WARN, "ip reputation check for %s failed: %s",
                   copy.ip, mw_strerror(rc));
    else
        daemon_log(d, MW_LOG_INFO, "ip reputation for %s: %s", copy.ip,
                   mw_reputation_state_name(copy.state));
}

static void start_rep_job(mw_win_daemon *d)
{
    struct rep_job *j;
    size_t i;

    if (!d || !d->rep_pending || d->rep_job)
        return;
    if (!d->reputation_enabled || d->reputation_count == 0 ||
        (d->state.flags & MW_IPSTATE_VALID) == 0) {
        d->rep_pending = 0;
        return;
    }
    j = mw_calloc(1, sizeof *j);
    if (!j) {
        d->rep_pending = 0;
        return;
    }
    j->ops = d->ops;
    j->ctx = d->ctx;
    j->gen = d->rep_gen;
    j->count = d->reputation_count;
    (void)snprintf(j->ip, sizeof j->ip, "%s", d->state.ip.address);
    for (i = 0; i < j->count; i++) {
        (void)snprintf(j->urls[i], sizeof j->urls[i], "%s",
                       d->reputation_urls[i]);
        j->ptrs[i] = j->urls[i];
    }
    j->done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!j->done) {
        free(j);
        d->rep_pending = 0;
        return;
    }
    j->thread = CreateThread(NULL, 0, rep_job_thread, j, 0, NULL);
    if (!j->thread) {
        CloseHandle(j->done);
        free(j);
        d->rep_pending = 0;
        daemon_log(d, MW_LOG_WARN, "reputation: cannot start worker");
        return;
    }
    d->rep_job = j;
    d->rep_pending = 0;
}

static void finish_rep_job(mw_win_daemon *d)
{
    struct rep_job *j = d ? d->rep_job : NULL;
    mw_err rc;
    mw_reputation_result res;
    unsigned gen;

    if (!j || WaitForSingleObject(j->done, 0) != WAIT_OBJECT_0)
        return;
    (void)WaitForSingleObject(j->thread, INFINITE);
    rc = j->rc;
    res = j->result;
    gen = j->gen;
    CloseHandle(j->thread);
    CloseHandle(j->done);
    free(j);
    d->rep_job = NULL;
    if (gen == d->rep_gen)
        apply_reputation_result(d, rc, &res);
    if (d->rep_pending)
        start_rep_job(d);
}

void daemon_fetch_reputation(mw_win_daemon *d)
{
    if (!d || (d->state.flags & MW_IPSTATE_VALID) == 0 ||
        !d->reputation_enabled || d->reputation_count == 0)
        return;
    d->rep_pending = 1;
    start_rep_job(d);
}

static int marker_present(mw_win_daemon *d)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    mw_err rc;

    if (!d || !d->marker_path[0])
        return 0;
    rc = mw_file_read_all(d->marker_path, &buf, &len, 4096);
    free(buf);
    if (rc == MW_OK || rc == MW_ERR_RANGE)
        return 1;
    if (rc == MW_ERR_NOTFOUND)
        return 0;
    return -1;
}

static mw_err marker_remove(mw_win_daemon *d)
{
    wchar_t *wide = NULL;
    HANDLE h;
    FILE_DISPOSITION_INFO di;
    DWORD err;
    mw_err rc;

    if (!d || !d->marker_path[0])
        return MW_ERR_INVALID;
    rc = mw_win_wide_alloc(d->marker_path, &wide);
    if (rc != MW_OK)
        return rc;
    h = CreateFileW(wide, DELETE | READ_CONTROL | SYNCHRONIZE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT, NULL);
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
    if (rc == MW_OK) {
        di.DeleteFile = TRUE;
        if (!SetFileInformationByHandle(h, FileDispositionInfo, &di,
                                        (DWORD)sizeof di))
            rc = MW_ERR_IO;
    }
    CloseHandle(h);
    return rc;
}

int daemon_honor_local_disarm(mw_win_daemon *d)
{
    int marker;
    mw_err rc;

    if (!d || !d->fw)
        return 0;
    marker = marker_present(d);
    if (marker < 0) {
        if (!d->local_disarm_warned) {
            daemon_log(d, MW_LOG_WARN,
                       "kill switch: cannot inspect local disarm marker");
            d->local_disarm_warned = 1;
        }
        return 0;
    }
    d->local_disarm_warned = 0;
    if (marker == 0)
        return 0;
    rc = mw_fw_clear(d->fw);
    if (rc != MW_OK) {
        if (!d->local_disarm_clear_warned) {
            daemon_log(d, MW_LOG_ERROR,
                       "kill switch: cannot clear firewall for local disarm: %s",
                       mw_strerror(rc));
            d->local_disarm_clear_warned = 1;
        }
        return 0;
    }
    d->local_disarm_clear_warned = 0;
    if (!d->ks_enabled && !d->ksctl.applied && !d->ksctl.rules_applied &&
        !d->ksctl.resync_pending) {
        (void)marker_remove(d);
        return 0;
    }
    d->ks_enabled = 0;
    d->ks_adopted = 0;
    d->ksctl.applied = 0;
    d->ksctl.rules_applied = 0;
    d->ksctl.resync_pending = 0;
    d->ksctl.resync_target = MW_KS_RESYNC_NONE;
    d->ks_retry_at = 0;
    (void)marker_remove(d);
    daemon_log(d, MW_LOG_WARN,
               "kill switch: local disarm detected; firewall cleared and kill"
               " switch disabled (re-arm in the UI to enable it again)");
    return 1;
}

static unsigned long long wall_secs(mw_win_daemon *d)
{
    return d && d->ops && d->ops->wall_s ? d->ops->wall_s(d->ctx) : 0;
}

static unsigned unsafe_cause_now(const mw_win_daemon *d)
{
    if (!d->ks_enabled)
        return 2;
    if (mw_ksctl_state(&d->ksctl) == MW_KS_PAUSED_BY_USER)
        return 1;
    return 0;
}

void daemon_track_unsafe(mw_win_daemon *d)
{
    unsigned cause;
    unsigned long long now;

    if (!d)
        return;
    cause = unsafe_cause_now(d);
    if (cause == d->unsafe_cause)
        return;
    now = wall_secs(d);
    if (d->unsafe_cause != 0) {
        struct win_unsafe_period *p =
            &d->unsafe[(d->unsafe_oldest + d->unsafe_count) %
                       MW_WIN_D_UNSAFE_MAX];

        if (d->unsafe_count == MW_WIN_D_UNSAFE_MAX) {
            d->unsafe_oldest = (d->unsafe_oldest + 1) % MW_WIN_D_UNSAFE_MAX;
            d->unsafe_count--;
        }
        p->start = d->unsafe_start;
        p->end = now;
        p->cause = d->unsafe_cause;
        d->unsafe_count++;
    }
    d->unsafe_cause = cause;
    d->unsafe_start = cause != 0 ? now : 0;
}

void daemon_maybe_reconnect(mw_win_daemon *d)
{
    int ok;

    if (!d || !d->reconnect_authorized || !d->reconnect.enabled ||
        d->reconnect.argc == 0)
        return;
    if (!mw_reconnect_due(&d->reconnect,
                          (unsigned long long)now_s(d)))
        return;
    ok = mw_reconnect_run(&d->reconnect, (unsigned long long)now_s(d));
    daemon_log(d, ok ? MW_LOG_INFO : MW_LOG_WARN,
               "reconnect command after kill switch block: %s",
               ok ? "ok" : "failed");
}

void daemon_ks_log_transition(mw_win_daemon *d, const mw_ks_result *ks,
                              const char *observed_ip)
{
    if (!d || !ks || !ks->changed)
        return;
    daemon_log(d, ks->to == MW_KS_ARMED_OK ? MW_LOG_INFO : MW_LOG_WARN,
               "kill switch: %s -> %s (expected %s, observed %s)",
               mw_ks_state_name(ks->from), mw_ks_state_name(ks->to),
               mw_ksctl_expected(&d->ksctl)->address,
               observed_ip ? observed_ip : "none (connection lost)");
    if (ks->to == MW_KS_BLOCKED_IP_CHANGED ||
        ks->to == MW_KS_BLOCKED_NO_CONNECTION)
        daemon_maybe_reconnect(d);
}

void daemon_ip_check_failed(mw_win_daemon *d, const char *reason, mw_err rc)
{
    daemon_log(d, MW_LOG_WARN, "ip check failed (%s): %s", reason,
               mw_strerror(rc));
    if (d->ks_enabled) {
        mw_ks_result ks;
        mw_err krc = mw_ksctl_connection_lost(
            &d->ksctl, (unsigned long long)now_s(d), &ks);

        daemon_ks_log_transition(d, &ks, NULL);
        if (krc != MW_OK)
            daemon_log(d, MW_LOG_ERROR,
                       "kill switch: cannot update firewall: %s",
                       mw_strerror(krc));
    }
}

void daemon_apply_ip_result(mw_win_daemon *d, const char *reason, mw_err rc,
                            const mw_public_ip *result_ip)
{
    mw_public_ip ip;

    if (!d)
        return;
    (void)daemon_honor_local_disarm(d);
    if (rc != MW_OK) {
        daemon_ip_check_failed(d, reason, rc);
        return;
    }
    memset(&ip, 0, sizeof ip);
    if (result_ip)
        ip = *result_ip;
    d->state.tunnel = d->ops->tunnel_present
                          ? d->ops->tunnel_present(d->ctx)
                          : 0;
    if (d->ks_enabled) {
        mw_ks_result ks;
        mw_gw_state gw;
        mw_err grc, krc;

        memset(&gw, 0, sizeof gw);
        if (d->ops->gw_lookup)
            grc = d->ops->gw_lookup(d->ctx, ip.family, &gw);
        else
            grc = MW_ERR_UNSUPPORTED;
        if (grc != MW_OK) {
            memset(&gw, 0, sizeof gw);
            daemon_log(d, MW_LOG_WARN, "gateway lookup failed: %s",
                       mw_strerror(grc));
        }
        mw_ksctl_set_gateway(&d->ksctl, &gw);
        krc = mw_ksctl_observe(&d->ksctl, &ip,
                               (unsigned long long)now_s(d), &ks);
        daemon_ks_log_transition(d, &ks, ip.address);
        if (ks.changed && mw_ksctl_pin_blocked(&d->ksctl))
            daemon_log(d, MW_LOG_WARN,
                       "kill switch: arming withheld -- no configured pin"
                       " matches the resolved tunnel gateway (%s)",
                       gw.known ? gw.gw.address : "unknown");
        if (krc != MW_OK)
            daemon_log(d, MW_LOG_ERROR,
                       "kill switch: cannot update firewall: %s",
                       mw_strerror(krc));
    }
    if (mw_ip_state_update(&d->state, &ip,
                           d->ops->wall_s ? d->ops->wall_s(d->ctx) : 0)) {
        char body[MW_WIN_D_EVENT_MAX];

        daemon_log(d, MW_LOG_INFO, "public IP %s (v%d, tunnel %s, %s)",
                   ip.address, (int)ip.family,
                   d->state.tunnel ? "yes" : "no", reason);
        /* Allow-once entries are tied to the identity they were granted
         * under; a new IP must not bypass site checks with a stale entry. */
        d->allow_count = 0;
        memset(d->allow_visits, 0, sizeof d->allow_visits);
        /* Geo and reputation belong to the old address. Invalidate any
         * in-flight lookup for it before starting fresh ones. */
        d->geo_gen++;
        d->geo_pending = 0;
        d->geo_valid = 0;
        memset(&d->geo, 0, sizeof d->geo);
        daemon_cancel_geo_job(d);
        d->rep_gen++;
        d->rep_pending = 0;
        memset(&d->reputation, 0, sizeof d->reputation);
        daemon_cancel_reputation_job(d);
        daemon_fetch_geo(d);
        daemon_fetch_reputation(d);
        daemon_sync_dns_rules(d);
        if (mw_ip_event_json(&d->state, d->geo_valid ? &d->geo : NULL,
                             body, sizeof body) == MW_OK)
            daemon_event_push(d, body);
        else
            daemon_log(d, MW_LOG_ERROR, "cannot format ip event");
    }
}

static void start_ip_job(mw_win_daemon *d)
{
    struct ip_job *j;
    size_t i;

    if (!d->ops->fetch_ip || d->endpoint_count == 0)
        return;
    j = mw_calloc(1, sizeof *j);
    if (!j) {
        d->next_check_ms = now_ms(d) + d->interval_ms;
        return;
    }
    j->ops = d->ops;
    j->ctx = d->ctx;
    j->gen = d->ip_gen;
    j->count = d->endpoint_count;
    for (i = 0; i < d->endpoint_count; i++) {
        (void)snprintf(j->urls[i], sizeof j->urls[i], "%s",
                       d->endpoints[i]);
        j->ptrs[i] = j->urls[i];
    }
    j->done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!j->done) {
        free(j);
        d->next_check_ms = now_ms(d) + d->interval_ms;
        return;
    }
    j->thread = CreateThread(NULL, 0, ip_job_thread, j, 0, NULL);
    if (!j->thread) {
        CloseHandle(j->done);
        free(j);
        daemon_log(d, MW_LOG_WARN, "ip check: cannot start worker");
        d->next_check_ms = now_ms(d) + d->interval_ms;
        return;
    }
    d->ip_job = j;
}

static void finish_ip_job(mw_win_daemon *d)
{
    struct ip_job *j = d->ip_job;
    unsigned gen;
    mw_err rc;
    mw_public_ip ip;

    if (!j || WaitForSingleObject(j->done, 0) != WAIT_OBJECT_0)
        return;
    (void)WaitForSingleObject(j->thread, INFINITE);
    gen = j->gen;
    rc = j->rc;
    ip = j->ip;
    CloseHandle(j->thread);
    CloseHandle(j->done);
    free(j);
    d->ip_job = NULL;
    if (gen != d->ip_gen) {
        /* Endpoint settings changed while this check ran: discard both its
         * success and failure so old results cannot block the new config. */
        d->check_reschedule = 0;
        d->next_check_ms = 0;
        return;
    }
    d->next_check_ms = now_ms(d) + d->interval_ms;
    if (d->check_reschedule) {
        d->check_reschedule = 0;
        d->next_check_ms = now_ms(d) + 1000;
    }
    daemon_apply_ip_result(d, "periodic", rc, &ip);
}

/* --- Startup / teardown ----------------------------------------------- */

static void free_daemon(mw_win_daemon *d)
{
    if (!d)
        return;
    (void)mw_history_lock(&d->history);
    if (d->ip_job) {
        /* Process is exiting; give a just-finished worker a bounded join and
         * otherwise leave its private state to process teardown. */
        if (WaitForSingleObject(d->ip_job->done, 1000) ==
            WAIT_OBJECT_0) {
            (void)WaitForSingleObject(d->ip_job->thread, INFINITE);
            CloseHandle(d->ip_job->thread);
            CloseHandle(d->ip_job->done);
            free(d->ip_job);
        }
        d->ip_job = NULL;
    }
    if (d->geo_job) {
        InterlockedExchange(&d->geo_job->cancelled, 1);
        if (WaitForSingleObject(d->geo_job->done, 1000) ==
            WAIT_OBJECT_0) {
            (void)WaitForSingleObject(d->geo_job->thread, INFINITE);
            CloseHandle(d->geo_job->thread);
            CloseHandle(d->geo_job->done);
            free(d->geo_job);
        }
        d->geo_job = NULL;
    }
    if (d->rep_job) {
        InterlockedExchange(&d->rep_job->cancelled, 1);
        if (WaitForSingleObject(d->rep_job->done, 1000) ==
            WAIT_OBJECT_0) {
            (void)WaitForSingleObject(d->rep_job->thread, INFINITE);
            CloseHandle(d->rep_job->thread);
            CloseHandle(d->rep_job->done);
            free(d->rep_job);
        }
        d->rep_job = NULL;
    }
    if (d->geodb && d->ops && d->ops->geo_db_close)
        d->ops->geo_db_close(d->ctx, d->geodb);
    d->geodb = NULL;
    if (d->dns && d->ops && d->ops->dns_close)
        d->ops->dns_close(d->ctx, d->dns);
    d->dns = NULL;
    if (d->fw)
        mw_fw_close(d->fw);
    d->fw = NULL;
    free(d);
}

mw_err mw_win_daemon_open_with_ops(const char *data_dir, mw_eventlog *log,
                                   const mw_win_daemon_ops *ops,
                                   mw_win_daemon **out)
{
    mw_win_daemon *d;
    mw_err rc;
    int armed = 0;

    if (!out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (!data_dir || !data_dir[0] || !ops || !ops->fw_backend ||
        !ops->tz || !ops->tz->get || !ops->tz->set ||
        !ops->dns_open || !ops->dns_close || !ops->dns_nameserver ||
        !ops->dns_restore || !ops->dns_apply)
        return MW_ERR_INVALID;
    if (strlen(data_dir) >= MW_WIN_D_PATH_MAX)
        return MW_ERR_RANGE;
    d = mw_calloc(1, sizeof *d);
    if (!d)
        return MW_ERR_NOMEM;
    d->ops = ops;
    d->ctx = ops->ctx;
    d->log = log;
    (void)snprintf(d->data_dir, sizeof d->data_dir, "%s", data_dir);
    rc = mw_win_path_join(data_dir, MW_WIN_D_CONFIG_FILE, d->config_path,
                          sizeof d->config_path);
    if (rc != MW_OK)
        goto fail;
    rc = mw_win_path_join(data_dir, MW_WIN_D_USERS_FILE, d->users_path,
                          sizeof d->users_path);
    if (rc != MW_OK)
        goto fail;
    rc = mw_win_path_join(data_dir, MW_LOCAL_DISARM_MARKER, d->marker_path,
                          sizeof d->marker_path);
    if (rc != MW_OK)
        goto fail;
    if (mw_win_path_join(data_dir, MW_WIN_D_PROFILES_FILE, d->profiles_path,
                         sizeof d->profiles_path) != MW_OK ||
        mw_win_path_join(data_dir, MW_WIN_D_RULES_FILE, d->rules_path,
                         sizeof d->rules_path) != MW_OK ||
        mw_win_path_join(data_dir, MW_WIN_D_APPS_FILE, d->apps_path,
                         sizeof d->apps_path) != MW_OK ||
        mw_win_path_join(data_dir, MW_WIN_D_HISTORY_FILE, d->history_path,
                         sizeof d->history_path) != MW_OK) {
        rc = MW_ERR_RANGE;
        goto fail;
    }
    mw_ipc_auth_init(&d->auth);
    d->interval_ms = MW_WIN_D_DEFAULT_INTERVAL_MS;
    d->browser_mode = 3;
    d->ui_theme = 1;
    d->tz_revert_on_exit = 1;
    mw_daemon_core_init(&d->core);
    rc = load_users(d);
    if (rc != MW_OK)
        goto fail;
    load_config(d);
    if (marker_present(d) > 0) {
        rc = marker_remove(d);
        if (rc != MW_OK)
            daemon_log(d, MW_LOG_WARN,
                       "kill switch: cannot discard stale local disarm marker");
        else
            daemon_log(d, MW_LOG_INFO,
                       "kill switch: discarded stale local disarm marker");
        rc = MW_OK;
    }
    rc = mw_profiles_load(d->profiles_path, &d->profiles);
    if (rc != MW_OK) {
        d->profiles.count = 0;
        daemon_log(d, MW_LOG_ERROR,
                   "cannot load profiles from %s: %s; starting with none",
                   d->profiles_path, mw_strerror(rc));
    }
    rc = mw_rules_load(d->rules_path, &d->rules);
    if (rc != MW_OK) {
        d->rules.count = 0;
        daemon_log(d, MW_LOG_ERROR,
                   "cannot load rules from %s: %s; starting with none",
                   d->rules_path, mw_strerror(rc));
    }
    rc = mw_apps_load(d->apps_path, &d->apps);
    if (rc != MW_OK) {
        d->apps.count = 0;
        daemon_log(d, MW_LOG_ERROR,
                   "cannot load apps from %s: %s; starting with none",
                   d->apps_path, mw_strerror(rc));
    }
    rc = mw_history_open(&d->history, d->history_path);
    if (rc != MW_OK) {
        d->history.locked = 1;
        daemon_log(d, MW_LOG_ERROR, "history: cannot use %s", d->history_path);
    } else {
        mw_err hrc = mw_history_auto_unlock(&d->history);

        if (mw_err_committed(hrc)) {
            if (hrc == MW_ERR_DURABILITY)
                daemon_log(d, MW_LOG_WARN,
                           "site history saved but durability unconfirmed");
            daemon_log(d, MW_LOG_INFO,
                       "site history at %s: auto-unlocked (%llu site(s))",
                       d->history_path,
                       (unsigned long long)mw_history_count(&d->history));
        } else if (hrc == MW_ERR_NOTFOUND && d->history.exists) {
            daemon_log(d, MW_LOG_INFO,
                       "site history at %s: locked, site checks off "
                       "(no auto-unlock key; unlock once to save one)",
                       d->history_path);
        } else {
            daemon_log(d, MW_LOG_WARN,
                       "site history at %s: locked, site checks off "
                       "(auto-unlock failed: %s)",
                       d->history_path, mw_strerror(hrc));
        }
    }

    /* Restore a crash-left DNS journal before opening anything new. */
    rc = ops->dns_restore(d->ctx, d->data_dir);
    if (rc != MW_OK) {
        daemon_log(d, MW_LOG_ERROR, "cannot recover DNS takeover journal: %s",
                   mw_strerror(rc));
        goto fail;
    }
    /* Put back a timezone a previous run left applied before capturing the
     * current zone as this run's original. */
    {
        int tz_cleaned = 0;

    if (d->tz_saved_applied[0] && d->tz_saved_original[0] &&
        strcmp(d->tz_saved_applied, d->tz_saved_original) != 0) {
        rc = ops->tz->set(d->tz_saved_original);
        if (rc == MW_OK) {
            daemon_log(d, MW_LOG_INFO,
                       "timezone: restored %s left from a previous run",
                       d->tz_saved_original);
            d->tz_saved_applied[0] = '\0';
            tz_cleaned = 1;
        } else {
            d->tz_locked = 1;
            daemon_log(d, MW_LOG_ERROR,
                       "timezone: cannot restore %s from a previous run;"
                       " changing the zone is off until it is restored",
                       d->tz_saved_original);
        }
    }
    if (!d->tz_locked) {
        mw_tz_state_init(&d->tz, ops->tz);
        if (mw_tz_capture(&d->tz) == MW_OK)
            daemon_log(d, MW_LOG_INFO, "timezone: original zone is %s",
                       d->tz.original);
        else
            daemon_log(d, MW_LOG_WARN,
                       "timezone: cannot read the current zone; changing it"
                       " is off");
    }
    if (tz_cleaned)
        (void)daemon_persist(d);
    }

    if (d->dns_listen_text[0]) {
        rc = ops->dns_open(d->ctx, d->dns_listen_text, d->dns_mode,
                           d->dns_upstream_text, d->dns_doh_text,
                           d->dns_dot_text, &d->dns);
        if (rc != MW_OK) {
            daemon_log(d, MW_LOG_ERROR, "cannot open DNS forwarder: %s",
                       mw_strerror(rc));
            goto fail;
        }
    }
    rc = mw_fw_open(ops->fw_backend, &d->fw);
    if (rc != MW_OK) {
        daemon_log(d, MW_LOG_ERROR, "cannot open firewall backend %s: %s",
                   ops->fw_backend, mw_strerror(rc));
        goto fail;
    }
    rc = mw_fw_is_armed(d->fw, &armed);
    if (rc != MW_OK) {
        daemon_log(d, MW_LOG_ERROR,
                   "cannot probe surviving firewall rules: %s",
                   mw_strerror(rc));
        goto fail;
    }
    d->ks_enabled = 0;
    if (d->config_error)
        d->arm_at_startup = 1;
    if (d->arm_at_startup || d->config_error) {
        d->ks_enabled = 1;
    } else if (armed) {
        /* A crash/kill can leave product rules while arm_at_startup is off;
         * adopt them never report disarmed while they filter. */
        d->ks_enabled = 1;
        d->ks_adopted = 1;
    }
    if (d->config_error)
        daemon_log(d, MW_LOG_ERROR,
                   "settings failed to load; kill switch stays fail-closed");
    if (d->ks_enabled) {
        rc = mw_ksctl_init(&d->ksctl, d->fw, &d->fw_cfg, &d->ks_expected,
                           d->auto_resume);
        if (rc != MW_OK) {
            daemon_log(d, MW_LOG_ERROR, "cannot set up kill switch: %s",
                       mw_strerror(rc));
            goto fail;
        }
    }
    if (d->geo_mode == 2 && d->geodb_path_text[0]) {
        void *geo_db = NULL;
        mw_err grc = ops->geo_db_open
                         ? ops->geo_db_open(d->ctx, d->geodb_path_text,
                                            &geo_db)
                         : MW_ERR_UNSUPPORTED;

        if (grc == MW_OK) {
            d->geodb = geo_db;
        } else {
            /* Keep mode/path as the user saved them so a later settings
             * save doesn't silently erase the offline source; lookup simply
             * stays off until the path is fixed. */
            daemon_log(d, MW_LOG_WARN,
                       "cannot open geo database %s: %s; offline geo disabled"
                       " until the path is fixed",
                       d->geodb_path_text, mw_strerror(grc));
        }
    }
    if (d->dns && d->dns_takeover) {
        rc = apply_takeover_handle(d, d->dns);
        if (rc == MW_OK) {
            d->dns_takeover_active = 1;
            d->dns_rollback_failed = 0;
            d->dns_last_error[0] = '\0';
            dns_check_truth(d);
        } else {
            char msg[MW_IPC_LAST_ERROR_MAX];

            (void)snprintf(msg, sizeof msg,
                           "startup DNS takeover failed: %s",
                           mw_strerror(rc));
            daemon_log(d, MW_LOG_ERROR, "dns takeover incomplete: %s",
                       mw_strerror(rc));
            d->dns_takeover_active = 0;
            d->dns_retry_at = now_ms(d) + 1000;
            d->dns_retry_logged = 0;
            if (ops->dns_restore(d->ctx, d->data_dir) != MW_OK) {
                d->dns_rollback_failed = 1;
                daemon_log(d, MW_LOG_ERROR,
                           "dns startup rollback incomplete; retry pending");
            } else {
                d->dns_rollback_failed = 0;
                daemon_log(d, MW_LOG_WARN,
                           "dns startup takeover rolled back; retrying");
            }
            dns_set_error(d, msg);
        }
    }
    if (d->tz_locked)
        (void)daemon_persist(d);
    d->next_check_ms = 0;
    daemon_apply_rules(d);
    *out = d;
    return MW_OK;

fail:
    free_daemon(d);
    return rc;
}

mw_err mw_win_daemon_open(const char *data_dir, mw_eventlog *log,
                          mw_win_daemon **out)
{
    return mw_win_daemon_open_with_ops(data_dir, log,
                                       mw_win_daemon_win32_ops(), out);
}

void mw_win_daemon_close(mw_win_daemon *d)
{
    free_daemon(d);
}

/* --- Tick / network events / stop hooks ------------------------------- */

void mw_win_daemon_tick(mw_win_daemon *d, int64_t now)
{
    int64_t now_s_sec;

    if (!d)
        return;
    (void)daemon_honor_local_disarm(d);
    if (d->config_dirty && now >= d->config_retry_at)
        (void)daemon_persist(d);
    finish_ip_job(d);
    finish_geo_job(d);
    finish_rep_job(d);
    if (d->endpoint_count > 0 && !d->ip_job &&
        now >= d->next_check_ms) {
        start_ip_job(d);
        if (!d->ip_job)
            d->next_check_ms = now + d->interval_ms;
    }
    now_s_sec = now / 1000;
    if (d->ks_enabled) {
        unsigned long long until = mw_ks_pause_until(&d->ksctl.ks);

        if (until != 0 && (unsigned long long)now_s_sec >= until &&
            now >= d->ks_retry_at) {
            mw_ks_result res;
            mw_err rc = mw_ksctl_expire_pause(
                &d->ksctl, (unsigned long long)now_s_sec, &res);

            if (rc != MW_OK) {
                if (d->ks_retry_at == 0)
                    daemon_log(d, MW_LOG_ERROR,
                               "kill switch: pause expiry failed: %s",
                               mw_strerror(rc));
                d->ks_retry_at = now + 1000;
            } else {
                d->ks_retry_at = 0;
                if (res.changed)
                    daemon_log(d, MW_LOG_INFO,
                               "kill switch: pause expired -> %s",
                               mw_ks_state_name(res.to));
            }
        }
    }
    /* A disabled controller can still carry a pending clear from a failed
     * handler rollback; retry it independently of ks_enabled. */
    if (d->ksctl.resync_pending && now >= d->ks_retry_at) {
        mw_err rc = mw_ksctl_retry_sync(&d->ksctl);

        if (rc != MW_OK) {
            d->ks_retry_at = now + 1000;
        } else {
            daemon_log(d, MW_LOG_INFO,
                       "kill switch: pending firewall sync succeeded");
            d->ks_retry_at = 0;
        }
    }
    if (d->dns_retry_at != 0 && now >= d->dns_retry_at && d->dns &&
        d->dns_takeover && !d->dns_takeover_active) {
        mw_err rc = MW_OK;

        /* If the prior rollback also failed, finish restoring the system DNS
         * state before retrying takeover. */
        if (d->dns_rollback_failed) {
            rc = d->ops->dns_restore(d->ctx, d->data_dir);
            if (rc != MW_OK) {
                d->dns_retry_at = now + 1000;
                if (!d->dns_retry_logged) {
                    daemon_log(d, MW_LOG_WARN,
                               "dns startup rollback retry failed: %s",
                               mw_strerror(rc));
                    d->dns_retry_logged = 1;
                }
            } else {
                d->dns_rollback_failed = 0;
            }
        }
        if (rc == MW_OK) {
            rc = apply_takeover_handle(d, d->dns);
            if (rc == MW_OK) {
                d->dns_takeover_active = 1;
                d->dns_rollback_failed = 0;
                d->dns_last_error[0] = '\0';
                d->dns_retry_at = 0;
                d->dns_retry_logged = 0;
                daemon_log(d, MW_LOG_INFO,
                           "dns startup takeover retry succeeded");
                dns_check_truth(d);
            } else {
                char msg[MW_IPC_LAST_ERROR_MAX];

                (void)snprintf(msg, sizeof msg,
                               "dns startup takeover retry failed: %s",
                               mw_strerror(rc));
                dns_set_error(d, msg);
                if (d->ops->dns_restore(d->ctx, d->data_dir) != MW_OK) {
                    d->dns_rollback_failed = 1;
                    daemon_log(d, MW_LOG_ERROR,
                               "dns startup rollback retry failed");
                } else {
                    d->dns_rollback_failed = 0;
                }
                d->dns_retry_at = now + 1000;
                if (!d->dns_retry_logged) {
                    daemon_log(d, MW_LOG_WARN, "%s", msg);
                    d->dns_retry_logged = 1;
                }
            }
        }
    }
    if (d->dns) {
        mw_err rc = d->ops->dns_handle_udp
                        ? d->ops->dns_handle_udp(d->ctx, d->dns)
                        : MW_OK;

        if (rc != MW_OK && !d->dns_failing) {
            daemon_log(d, MW_LOG_WARN, "dns: upstream did not answer");
            d->dns_failing = 1;
        } else if (rc == MW_OK) {
            d->dns_failing = 0;
        }
        rc = d->ops->dns_handle_tcp
                 ? d->ops->dns_handle_tcp(d->ctx, d->dns)
                 : MW_OK;
        if (rc != MW_OK && !d->dns_failing) {
            daemon_log(d, MW_LOG_WARN, "dns: tcp upstream did not answer");
            d->dns_failing = 1;
        }
    }
    daemon_track_unsafe(d);
}

void mw_win_daemon_network_event(mw_win_daemon *d, unsigned events)
{
    if (!d || events == 0)
        return;
    if ((events & (MW_NET_EVENT_LINK | MW_NET_EVENT_ADDR |
                   MW_NET_EVENT_ROUTE)) != 0) {
        if (d->endpoint_count > 0) {
            if (d->ip_job)
                d->check_reschedule = 1;
            else
                d->next_check_ms = now_ms(d) + 1000;
        }
        if (d->dns_takeover || d->dns_takeover_active ||
            d->dns_rollback_failed) {
            mw_err rc = d->ops->dns_reapply
                            ? d->ops->dns_reapply(d->ctx, d->data_dir)
                            : MW_OK;

            if (rc != MW_OK) {
                char msg[MW_IPC_LAST_ERROR_MAX];

                (void)snprintf(msg, sizeof msg,
                               "DNS takeover reapply failed: %s",
                               mw_strerror(rc));
                dns_set_error(d, msg);
                daemon_log(d, MW_LOG_ERROR, "%s", msg);
            } else {
                mw_win_dns_truth t;
                mw_err trc = dns_truth_probe(d, &t);

                if (trc == MW_ERR_UNSUPPORTED) {
                    d->dns_rollback_failed = 0;
                    d->dns_last_error[0] = '\0';
                    if (d->dns_takeover)
                        d->dns_takeover_active = 1;
                    daemon_log(d, MW_LOG_INFO,
                               "DNS takeover reapply succeeded");
                } else if (trc != MW_OK) {
                    dns_set_error(d, "DNS truth probe failed");
                    daemon_log(d, MW_LOG_WARN,
                               "DNS truth probe failed: %s",
                               mw_strerror(trc));
                } else if (t.journal_present && t.journal_valid &&
                           t.leaks == 0 && t.active) {
                    d->dns_rollback_failed = 0;
                    d->dns_last_error[0] = '\0';
                    if (d->dns_takeover)
                        d->dns_takeover_active = 1;
                    daemon_log(d, MW_LOG_INFO,
                               "DNS takeover reapply succeeded");
                } else if (t.journal_present && t.journal_valid &&
                           t.leaks == 0 && !t.active &&
                           d->dns_takeover_active) {
                    /* Truth may report inactive on a host with no live
                     * adapters; the previously applied takeover stays. */
                    d->dns_rollback_failed = 0;
                    d->dns_last_error[0] = '\0';
                } else if (t.leaks > 0) {
                    char msg[128];

                    (void)snprintf(msg, sizeof msg,
                                   "DNS takeover truth reports %llu leak(s)",
                                   (unsigned long long)t.leaks);
                    dns_set_error(d, msg);
                    daemon_log(d, MW_LOG_ERROR, "%s", msg);
                } else if (!t.journal_valid) {
                    dns_set_error(d, "DNS takeover journal is corrupt");
                    daemon_log(d, MW_LOG_ERROR,
                               "DNS takeover journal is corrupt");
                }
            }
        }
    }
}

int mw_win_daemon_stop_requested(const mw_win_daemon *d)
{
    return d && mw_daemon_core_stop_requested(&d->core);
}

void mw_win_daemon_request_stop(mw_win_daemon *d)
{
    if (d)
        mw_daemon_core_request_stop(&d->core);
}

int mw_win_daemon_service_stop_due(const mw_win_daemon *d, int64_t now,
                                   int reply_pending)
{
    return d && mw_daemon_core_service_stop_due(&d->core, now,
                                                reply_pending);
}

int mw_win_daemon_block_on_stop(const mw_win_daemon *d)
{
    return d && d->block_on_stop;
}

mw_err mw_win_daemon_stop_restore_dns(mw_win_daemon *d)
{
    mw_err rc;

    if (!d || !d->ops || !d->ops->dns_restore)
        return MW_ERR_INVALID;
    rc = d->ops->dns_restore(d->ctx, d->data_dir);
    if (rc != MW_OK) {
        (void)snprintf(d->dns_last_error, sizeof d->dns_last_error,
                       "shutdown DNS restore failed: %s", mw_strerror(rc));
        d->dns_rollback_failed = 1;
        daemon_log(d, MW_LOG_ERROR, "dns restore on stop failed: %s",
                   mw_strerror(rc));
        return rc;
    }
    d->dns_takeover_active = 0;
    d->dns_rollback_failed = 0;
    return MW_OK;
}

mw_err mw_win_daemon_stop_restore_tz(mw_win_daemon *d)
{
    if (!d)
        return MW_ERR_INVALID;
    if (!d->tz_revert_on_exit)
        return MW_OK;
    return daemon_tz_restore_logged(d, "service stop");
}

mw_err mw_win_daemon_stop_disarm_fw(mw_win_daemon *d)
{
    if (!d)
        return MW_ERR_INVALID;
    if (d->block_on_stop)
        return MW_OK;
    if (!d->fw)
        return MW_OK;
    return mw_fw_clear(d->fw);
}
