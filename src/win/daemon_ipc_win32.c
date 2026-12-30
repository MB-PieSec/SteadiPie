#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "win_daemon_state.h"
#include "win_selftest.h"
#include <mw/branding.h>
#include <mw/diagnostics.h>
#include <mw/eventlog.h>
#include <mw/json.h>
#include <mw/mem.h>
#include <mw/psl.h>
#include <mw/killswitch.h>
#include <mw/reconnect.h>
#include <mw/tz_map.h>
#include <mw/version.h>
#include <mw/win_service.h>
#include <windows.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct out {
    char *buf;
    size_t cap;
    size_t len;
    int err;
};

static void out_init(struct out *o, char *buf, size_t cap)
{
    o->buf = buf;
    o->cap = cap;
    o->len = 0;
    o->err = 0;
    if (cap > 0)
        buf[0] = '\0';
}

static void out_printf(struct out *o, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (o->err || o->len >= o->cap)
        return;
    va_start(ap, fmt);
    n = vsnprintf(o->buf + o->len, o->cap - o->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= o->cap - o->len) {
        o->err = 1;
        return;
    }
    o->len += (size_t)n;
}

static void reply_ok(struct out *o, uint64_t id)
{
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1}",
               (unsigned long long)id);
}

static void reply_error_code(struct out *o, uint64_t id, const char *code,
                             const char *message)
{
    char esc[MW_IPC_MAX_ERROR * 2 + 8];
    char esc_code[MW_IPC_MAX_CODE * 2 + 8];

    daemon_json_escape(esc, sizeof esc, message, strlen(message));
    daemon_json_escape(esc_code, sizeof esc_code, code, strlen(code));
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":0,"
               "\"" MW_IPC_F_CODE "\":\"%s\",\"" MW_IPC_F_ERROR "\":\"%s\"}",
               (unsigned long long)id, esc_code, esc);
}

static void reply_error(struct out *o, uint64_t id, const char *message)
{
    reply_error_code(o, id, MW_IPC_CODE_FAILED, message);
}

int daemon_cmd_restricted(const char *cmd)
{
    static const char *const restricted[] = {
        MW_IPC_CMD_EVENTS_EXPORT,
        MW_IPC_CMD_SET_SETTINGS,
        MW_IPC_CMD_DIAGNOSTICS,
        MW_IPC_CMD_IP_CHECK,
        MW_IPC_CMD_SET_KILL_SWITCH,
        MW_IPC_CMD_SET_RECONNECT,
        MW_IPC_CMD_RECONNECT_RUN,
        MW_IPC_CMD_SET_PROFILES,
        MW_IPC_CMD_SET_RULES,
        MW_IPC_CMD_SET_APPS,
        MW_IPC_CMD_LAUNCH_PREP,
        MW_IPC_CMD_SET_APPEARANCE,
        MW_IPC_CMD_SITE_VISIT,
        MW_IPC_CMD_BROWSER_CONTEXT,
        MW_IPC_CMD_SET_BROWSER_MODE,
        MW_IPC_CMD_UNLOCK_HISTORY,
        MW_IPC_CMD_CREATE_HISTORY,
        MW_IPC_CMD_LOCK_HISTORY,
        MW_IPC_CMD_HISTORY_SITES,
        MW_IPC_CMD_FORGET_SITE,
        MW_IPC_CMD_WIPE_HISTORY,
        MW_IPC_CMD_SITE_ACTION,
        MW_IPC_CMD_TZ_SET,
        MW_IPC_CMD_TZ_RESTORE,
        MW_IPC_CMD_TZ_SETTINGS,
        MW_IPC_CMD_SET_DNS,
        MW_IPC_CMD_SET_GEO,
        MW_IPC_CMD_SET_REPUTATION,
        MW_IPC_CMD_REPUTATION_RUN,
        MW_IPC_CMD_PAUSE,
        MW_IPC_CMD_RESUME,
        MW_IPC_CMD_SERVICE_STOP,
    };
    size_t i;

    if (!cmd)
        return 0;
    for (i = 0; i < sizeof restricted / sizeof restricted[0]; i++) {
        if (strcmp(cmd, restricted[i]) == 0)
            return 1;
    }
    return 0;
}

static int zone_names_equal(const char *a, const char *b)
{
    unsigned char ca, cb;

    if (!a || !b)
        return 0;
    while (*a && *b) {
        ca = (unsigned char)*a++;
        cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z')
            ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb)
            return 0;
    }
    return *a == '\0' && *b == '\0';
}

int mw_win_daemon_rate_allow(mw_win_daemon *d, const char *sid, int64_t now_ms)
{
    if (!d || !sid)
        return 0;
    return mw_ipc_auth_rate_allow(&d->auth, sid, now_ms);
}

static int cmd_known(const char *cmd)
{
    static const char *const names[] = {
        MW_IPC_CMD_HELLO,
        MW_IPC_CMD_STATUS,
        MW_IPC_CMD_EVENTS,
        MW_IPC_CMD_EVENTS_EXPORT,
        MW_IPC_CMD_UNSAFE_PERIODS,
        MW_IPC_CMD_SELFTEST,
        MW_IPC_CMD_DIAGNOSTICS,
        MW_IPC_CMD_SETTINGS,
        MW_IPC_CMD_SET_SETTINGS,
        MW_IPC_CMD_IP_CHECK,
        MW_IPC_CMD_KILL_SWITCH_SETTINGS,
        MW_IPC_CMD_SET_KILL_SWITCH,
        MW_IPC_CMD_RECONNECT_SETTINGS,
        MW_IPC_CMD_SET_RECONNECT,
        MW_IPC_CMD_RECONNECT_RUN,
        MW_IPC_CMD_PROFILES,
        MW_IPC_CMD_SET_PROFILES,
        MW_IPC_CMD_RULES,
        MW_IPC_CMD_SET_RULES,
        MW_IPC_CMD_APPS,
        MW_IPC_CMD_SET_APPS,
        MW_IPC_CMD_LAUNCH_PREP,
        MW_IPC_CMD_APPEARANCE_SETTINGS,
        MW_IPC_CMD_SET_APPEARANCE,
        MW_IPC_CMD_HISTORY_STATUS,
        MW_IPC_CMD_HISTORY_SITES,
        MW_IPC_CMD_UNLOCK_HISTORY,
        MW_IPC_CMD_CREATE_HISTORY,
        MW_IPC_CMD_LOCK_HISTORY,
        MW_IPC_CMD_FORGET_SITE,
        MW_IPC_CMD_WIPE_HISTORY,
        MW_IPC_CMD_SITE_MISMATCHES,
        MW_IPC_CMD_SITE_VISIT,
        MW_IPC_CMD_SITE_ACTION,
        MW_IPC_CMD_BROWSER_CONTEXT,
        MW_IPC_CMD_BROWSER_STATUS,
        MW_IPC_CMD_SET_BROWSER_MODE,
        MW_IPC_CMD_TZ_STATUS,
        MW_IPC_CMD_TZ_SET,
        MW_IPC_CMD_TZ_RESTORE,
        MW_IPC_CMD_TZ_SETTINGS,
        MW_IPC_CMD_DNS_SETTINGS,
        MW_IPC_CMD_SET_DNS,
        MW_IPC_CMD_GEO_SETTINGS,
        MW_IPC_CMD_SET_GEO,
        MW_IPC_CMD_REPUTATION_SETTINGS,
        MW_IPC_CMD_SET_REPUTATION,
        MW_IPC_CMD_REPUTATION_RUN,
        MW_IPC_CMD_SUBSCRIBE,
        MW_IPC_CMD_PAUSE,
        MW_IPC_CMD_RESUME,
        MW_IPC_CMD_PANIC,
        MW_IPC_CMD_SERVICE_STOP,
    };
    size_t i;

    for (i = 0; i < sizeof names / sizeof names[0]; i++) {
        if (strcmp(cmd, names[i]) == 0)
            return 1;
    }
    return 0;
}

/* --- Replies ----------------------------------------------------------- */

static void reply_hello(mw_win_daemon *d, struct out *o,
                        const mw_json_obj *req, uint64_t id)
{
    uint64_t protocol = 0;
    (void)d;
    if (!mw_json_uint(req, MW_IPC_F_PROTOCOL, &protocol) ||
        protocol != MW_IPC_PROTO_VERSION) {
        out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
                   "\":0,\"" MW_IPC_F_CODE "\":\""
                   MW_IPC_CODE_VERSION_MISMATCH "\",\""
                   MW_IPC_F_ERROR "\":\"" MW_IPC_ERR_VERSION_MISMATCH
                   "\",\"" MW_IPC_F_PROTOCOL "\":%d,\"" MW_IPC_F_VERSION
                   "\":\"%s\"}",
                   (unsigned long long)id, (int)MW_IPC_PROTO_VERSION,
                   mw_version());
    } else {
        out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
                   "\":1,\"" MW_IPC_F_PROTOCOL "\":%d,\"" MW_IPC_F_VERSION
                   "\":\"%s\"}",
                   (unsigned long long)id, (int)MW_IPC_PROTO_VERSION,
                   mw_version());
    }
}

static void reply_status(mw_win_daemon *d, struct out *o, uint64_t id)
{
    int has_ip = (d->state.flags & MW_IPSTATE_VALID) != 0;

    out_printf(o,
               "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,"
               "\"" MW_IPC_F_PID "\":%ld,\"" MW_IPC_F_VERSION "\":\"%s\","
               "\"" MW_IPC_F_STATUS "\":\"running\",\"" MW_IPC_F_IP
               "\":\"%s\",\"" MW_IPC_F_FAMILY "\":%d,"
               "\"" MW_IPC_F_TUNNEL "\":%d,\"" MW_IPC_F_SINCE "\":%llu",
               (unsigned long long)id,
               (long)GetCurrentProcessId(),
               mw_version(), has_ip ? d->state.ip.address : "",
               has_ip ? (int)d->state.ip.family : 0,
               has_ip ? d->state.tunnel : 0,
               (unsigned long long)(has_ip ? d->state.changed_at : 0));
    if (o->err)
        return;
    if (d->ks_enabled) {
        int armed = 0;
        mw_err frc = d->fw ? mw_fw_is_armed(d->fw, &armed) : MW_ERR_INVALID;
        const char *fw_truth = frc != MW_OK ? "unknown" :
                               (armed ? "armed" : "unarmed");
        char expected[MW_IPC_EXPECTED_IP_MAX * 2 + 8];
        unsigned long long until = mw_ks_pause_until(&d->ksctl.ks);

        daemon_json_escape(expected, sizeof expected,
                           mw_ksctl_expected(&d->ksctl)->address,
                           strlen(mw_ksctl_expected(&d->ksctl)->address));
        out_printf(o, ",\"" MW_IPC_F_KILLSWITCH "\":\"%s\",\""
                   MW_IPC_F_EXPECTED "\":\"%s\",\""
                   MW_IPC_F_FW_TRUTH "\":\"%s\"",
                   mw_ks_state_name(mw_ksctl_state(&d->ksctl)), expected,
                   fw_truth);
        if (until != 0) {
            unsigned long long now =
                (unsigned long long)((int64_t)(d->ops->mono_ms
                                                   ? d->ops->mono_ms(d->ctx)
                                                   : 0) /
                                     1000);
            out_printf(o, ",\"" MW_IPC_F_PAUSE_SECONDS "\":%llu",
                       until > now ? until - now : 0);
        }
        if (mw_ks_panic_latched(&d->ksctl.ks))
            out_printf(o, ",\"" MW_IPC_F_PANIC "\":1");
    }
    {
        const char *rt = NULL, *at = NULL;

        mw_ksctl_rules_truth_pair(&d->ksctl, &rt, &at);
        if (!d->ks_enabled)
            at = NULL;
        if (rt)
            out_printf(o, ",\"" MW_IPC_F_RULESET_TRUTH "\":\"%s\"", rt);
        if (at)
            out_printf(o, ",\"" MW_IPC_F_APP_RULES_TRUTH "\":\"%s\"", at);
    }
    if (d->dns_takeover || d->dns_last_error[0] || d->dns_rollback_failed)
        out_printf(o, ",\"" MW_IPC_F_DNS_TRUTH "\":\"%s\"",
                   daemon_dns_truth_state(d));
    if (mw_tz_changed(&d->tz)) {
        char live[MW_TZ_ID_MAX] = "";
        mw_err tz_rc = d->tz.backend && d->tz.backend->get
                           ? d->tz.backend->get(live, sizeof live)
                           : MW_ERR_INVALID;
        const char *tz_truth =
            tz_rc != MW_OK ? "unknown" :
            (zone_names_equal(live, d->tz.applied) ? "match" : "mismatch");

        out_printf(o, ",\"" MW_IPC_F_TZ_TRUTH "\":\"%s\"", tz_truth);
    }
    {
        const mw_rule_set *active =
            mw_history_unlocked(&d->history) ? &d->rules : NULL;
        int has_dns_rule = 0;
        size_t ri;

        if (active) {
            for (ri = 0; ri < active->count; ri++) {
                if (active->items[ri].match == MW_RULE_SITE ||
                    active->items[ri].match == MW_RULE_DOMAIN) {
                    has_dns_rule = 1;
                    break;
                }
            }
        }
        if (d->dns || has_dns_rule) {
            const char *ip = has_ip ? d->state.ip.address : "";
            const char *country = d->geo_valid ? d->geo.country : "";
            const char *drt = d->ops->dns_rules_truth
                                  ? d->ops->dns_rules_truth(
                                        d->ctx, d->dns, active,
                                        &d->profiles, ip, country)
                                  : NULL;

            if (drt)
                out_printf(o, ",\"" MW_IPC_F_DNS_RULES_TRUTH
                           "\":\"%s\"", drt);
        }
    }
    if (d->geo_valid && mw_geo_has_data(&d->geo)) {
        char ec[MW_GEO_COUNTRY_MAX * 2 + 8];
        char er[MW_GEO_TEXT_MAX * 2 + 8];
        char ecity[MW_GEO_TEXT_MAX * 2 + 8];
        char etz[MW_GEO_TEXT_MAX * 2 + 8];
        char loc[MW_GEO_LOC_MAX];

        daemon_json_escape(ec, sizeof ec, d->geo.country,
                           strlen(d->geo.country));
        daemon_json_escape(er, sizeof er, d->geo.region,
                           strlen(d->geo.region));
        daemon_json_escape(ecity, sizeof ecity, d->geo.city,
                           strlen(d->geo.city));
        daemon_json_escape(etz, sizeof etz, d->geo.timezone,
                           strlen(d->geo.timezone));
        if (d->geo.has_coords)
            (void)snprintf(loc, sizeof loc, "%.6f,%.6f", d->geo.lat,
                           d->geo.lon);
        else
            loc[0] = '\0';
        out_printf(o, ",\"" MW_IPC_F_COUNTRY "\":\"%s\",\""
                   MW_IPC_F_REGION "\":\"%s\",\"" MW_IPC_F_CITY
                   "\":\"%s\",\"" MW_IPC_F_TIMEZONE "\":\"%s\",\""
                   MW_IPC_F_LOC "\":\"%s\"",
                   ec, er, ecity, etz, loc);
    }
    {
        const char *state = daemon_reputation_name(d);

        out_printf(o, ",\"" MW_IPC_F_REPUTATION "\":\"%s\"", state);
        if (daemon_reputation_current(d) &&
            d->reputation.state == MW_REPUTATION_FLAGGED &&
            d->reputation.detail[0]) {
            char ed[MW_REPUTATION_DETAIL_MAX * 2 + 8];

            daemon_json_escape(ed, sizeof ed, d->reputation.detail,
                               strlen(d->reputation.detail));
            out_printf(o, ",\"" MW_IPC_F_REPUTATION_DETAIL "\":\"%s\"",
                       ed);
        }
    }
    out_printf(o, "}");
}

static void reply_settings(mw_win_daemon *d, struct out *o, uint64_t id)
{
    char ifaces[1024];
    char esc[2048];
    mw_iface *list = NULL;
    size_t count = 0, used = 0, i;

    ifaces[0] = '\0';
    if (mw_iface_list(&list, &count) == MW_OK) {
        for (i = 0; i < count && used < sizeof ifaces; i++) {
            int n = snprintf(ifaces + used, sizeof ifaces - used, "%s %d\n",
                             list[i].name, (int)list[i].kind);

            if (n < 0 || (size_t)n >= sizeof ifaces - used)
                break;
            used += (size_t)n;
        }
        mw_iface_list_free(list);
    }
    daemon_json_escape(esc, sizeof esc, ifaces, used);
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\""
               MW_IPC_F_INTERVAL "\":%lld,\"" MW_IPC_F_ENDPOINT_COUNT
               "\":%llu",
               (unsigned long long)id,
               (long long)(d->interval_ms / 1000),
               (unsigned long long)d->endpoint_count);
    for (i = 0; i < d->endpoint_count; i++)
        out_printf(o, ",\"" MW_IPC_F_ENDPOINT_PREFIX "%llu\":\"%s\"",
               (unsigned long long)i, d->endpoints[i]);
    out_printf(o, ",\"" MW_IPC_F_INTERFACES "\":\"%s\"}", esc);
}

static void reply_kill_switch_settings(mw_win_daemon *d, struct out *o,
                                       uint64_t id)
{
    char pin[MW_FW_ADDR_MAX + 16];
    char esc[MW_IPC_EXPECTED_IP_MAX * 2 + 8];
    size_t i;

    daemon_json_escape(esc, sizeof esc, d->ks_expected_text,
                       strlen(d->ks_expected_text));
    out_printf(o,
               "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\""
               MW_IPC_F_ENABLED "\":%d,\"" MW_IPC_F_ARM_AT_STARTUP
               "\":%d,\"" MW_IPC_F_AUTO_RESUME "\":%u,\""
               MW_IPC_F_BLOCK_ON_STOP "\":%d,\"" MW_IPC_F_EXPECTED
               "\":\"%s\",\"" MW_IPC_F_ALLOW_LAN "\":%d,\""
               MW_IPC_F_ALLOW_IPV6_TUNNEL "\":%d,\""
               MW_IPC_F_PIN_COUNT "\":%llu",
               (unsigned long long)id, d->ks_enabled, d->arm_at_startup,
               d->auto_resume, d->block_on_stop, esc, d->fw_cfg.allow_lan,
               d->fw_cfg.ipv6_allow_tunnel,
               (unsigned long long)d->fw_cfg.pin_count);
    for (i = 0; i < d->fw_cfg.pin_count; i++) {
        if (mw_fw_pin_format(&d->fw_cfg.pins[i], pin, sizeof pin) != MW_OK) {
            out_init(o, o->buf, o->cap);
            reply_error(o, id, "invalid firewall pin");
            return;
        }
        out_printf(o, ",\"" MW_IPC_F_PIN_PREFIX "%u\":\"%s\"",
                   (unsigned)i, pin);
    }
    out_printf(o, ",\"" MW_IPC_F_EXEMPT_COUNT "\":%llu",
               (unsigned long long)d->fw_cfg.exempt_count);
    for (i = 0; i < d->fw_cfg.exempt_count; i++) {
        char e[MW_FW_IFNAME_MAX * 2 + 8];

        daemon_json_escape(e, sizeof e, d->fw_cfg.exempt[i],
                           strlen(d->fw_cfg.exempt[i]));
        out_printf(o, ",\"" MW_IPC_F_EXEMPT_PREFIX "%u\":\"%s\"",
                   (unsigned)i, e);
    }
    out_printf(o, "}");
}

static void reply_reconnect_settings(mw_win_daemon *d, struct out *o,
                                     uint64_t id)
{
    unsigned long long now = d->ops->mono_ms
                                 ? d->ops->mono_ms(d->ctx) / 1000
                                 : 0;
    unsigned long long age = 0;
    size_t i;

    if (d->reconnect.last_at != 0 && now > d->reconnect.last_at)
        age = now - d->reconnect.last_at;
    out_printf(o,
               "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\""
               MW_IPC_F_ENABLED "\":%d,\"" MW_IPC_F_ARGC "\":%llu,\""
               MW_IPC_F_ATTEMPTS "\":%u,\"" MW_IPC_F_LAST_OK "\":%d,\""
               MW_IPC_F_LAST_AGE "\":%llu",
               (unsigned long long)id, d->reconnect.enabled,
               (unsigned long long)d->reconnect.argc, d->reconnect.attempts,
               d->reconnect.last_ok, age);
    for (i = 0; i < d->reconnect.argc; i++) {
        char esc[MW_RECONNECT_ARG_MAX * 2 + 8];

        daemon_json_escape(esc, sizeof esc, d->reconnect.args[i],
                           strlen(d->reconnect.args[i]));
        out_printf(o, ",\"" MW_IPC_F_ARG_PREFIX "%llu\":\"%s\"",
                   (unsigned long long)i, esc);
    }
    out_printf(o, "}");
}

static void reply_tz_status(mw_win_daemon *d, struct out *o, uint64_t id)
{
    char current[MW_TZ_ID_MAX] = "";
    char eo[MW_TZ_ID_MAX * 2 + 8], ea[MW_TZ_ID_MAX * 2 + 8],
        ec[MW_TZ_ID_MAX * 2 + 8];
    const char *orig = d->tz.original[0] ? d->tz.original
                                         : d->tz_saved_original;
    const char *applied = d->tz.applied[0] ? d->tz.applied
                                           : d->tz_saved_applied;
    int changed = d->tz.applied[0] != '\0' ||
                  (d->tz_locked && d->tz_saved_applied[0] != '\0');

    if (d->ops->tz && d->ops->tz->get)
        (void)d->ops->tz->get(current, sizeof current);
    daemon_json_escape(eo, sizeof eo, orig, strlen(orig));
    daemon_json_escape(ea, sizeof ea, applied, strlen(applied));
    daemon_json_escape(ec, sizeof ec, current, strlen(current));
    out_printf(o,
               "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\""
               MW_IPC_F_READABLE "\":%d,\"" MW_IPC_F_CHANGED "\":%d,\""
               MW_IPC_F_REVERT_ON_EXIT "\":%d,\"" MW_IPC_F_FOLLOW_PROFILE
               "\":%d,\"" MW_IPC_F_ORIGINAL "\":\"%s\",\""
               MW_IPC_F_APPLIED "\":\"%s\",\"" MW_IPC_F_CURRENT
               "\":\"%s\"}",
               (unsigned long long)id, orig[0] != '\0', changed,
               d->tz_revert_on_exit, d->tz_follow_profile, eo, ea, ec);
}

static void reply_dns_settings(mw_win_daemon *d, struct out *o, uint64_t id)
{
    char el[MW_IPC_DNS_LISTEN_MAX * 2 + 8];
    char eu[MW_IPC_DNS_UPSTREAM_MAX * 2 + 8];
    char ed[MW_IPC_DNS_DOH_MAX * 2 + 8];
    char et[MW_IPC_DNS_DOT_MAX * 2 + 8];
    char elaste[MW_IPC_LAST_ERROR_MAX * 2 + 8];
    char active[MW_IPC_DNS_LISTEN_MAX + MW_IPC_DNS_UPSTREAM_MAX +
                 MW_IPC_DNS_DOH_MAX + MW_IPC_DNS_DOT_MAX + 32];
    char eactive[sizeof active * 2 + 8];
    int active_takeover = d->dns_takeover_active;

    daemon_json_escape(el, sizeof el, d->dns_listen_text,
                       strlen(d->dns_listen_text));
    daemon_json_escape(eu, sizeof eu, d->dns_upstream_text,
                       strlen(d->dns_upstream_text));
    daemon_json_escape(ed, sizeof ed, d->dns_doh_text,
                       strlen(d->dns_doh_text));
    daemon_json_escape(et, sizeof et, d->dns_dot_text,
                       strlen(d->dns_dot_text));
    daemon_json_escape(elaste, sizeof elaste, d->dns_last_error,
                       strlen(d->dns_last_error));
    if (d->dns)
        (void)snprintf(active, sizeof active, "%d\n%s\n%s\n%s\n%s",
                       d->dns_mode, d->dns_listen_text,
                       d->dns_upstream_text, d->dns_doh_text,
                       d->dns_dot_text);
    else
        active[0] = '\0';
    daemon_json_escape(eactive, sizeof eactive, active, strlen(active));
    out_printf(o,
               "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\""
               MW_IPC_F_ENABLED "\":%d,\"" MW_IPC_F_MODE "\":%d,\""
               MW_IPC_F_LISTENING "\":%d,\"" MW_IPC_F_TAKEOVER "\":%d,\""
               MW_IPC_F_LISTEN "\":\"%s\",\"" MW_IPC_F_UPSTREAM
               "\":\"%s\",\"" MW_IPC_F_DOH "\":\"%s\",\"" MW_IPC_F_DOT
               "\":\"%s\",\"" MW_IPC_F_REQUESTED_TAKEOVER "\":%d,\""
               MW_IPC_F_RESOLVCONF_STATE "\":%d,\"" MW_IPC_F_NM_STATE
               "\":%d,\"" MW_IPC_F_RESOLVED_STATE "\":%d,\""
               MW_IPC_F_TAKEOVER_ACTIVE "\":%d,\"" MW_IPC_F_TAKEOVER_STATE
               "\":\"%s\",\"" MW_IPC_F_ACTIVE_CONFIG "\":\"%s\",\""
               MW_IPC_F_LAST_ERROR "\":\"%s\"}",
               (unsigned long long)id, d->dns_listen_text[0] != '\0',
               d->dns_mode, d->dns != NULL, active_takeover, el, eu, ed, et,
               d->dns_takeover, 0, 0, 0, active_takeover,
               daemon_dns_takeover_state(d), eactive, elaste);
}

/* --- Handlers ---------------------------------------------------------- */

static void handle_settings(mw_win_daemon *d, struct out *o,
                            const mw_json_obj *req, uint64_t id)
{
    char urls[MW_ENDPOINT_MAX][MW_ENDPOINT_URL_MAX];
    char old_text[MW_ENDPOINT_MAX][MW_ENDPOINT_URL_MAX];
    uint64_t interval, count, i;
    size_t old_count = d->endpoint_count;
    int64_t old_interval = d->interval_ms;
    int64_t old_next = d->next_check_ms;
    mw_ip_state old_state = d->state;
    int changed = 0;
    mw_err rc;

    if (!mw_json_uint(req, MW_IPC_F_INTERVAL, &interval) ||
        interval < MW_POLL_MIN_S || interval > MW_POLL_MAX_S) {
        reply_error(o, id, "interval out of range");
        return;
    }
    if (!mw_json_uint(req, MW_IPC_F_ENDPOINT_COUNT, &count) ||
        count > MW_ENDPOINT_MAX) {
        reply_error(o, id, "bad endpoint count");
        return;
    }
    for (i = 0; i < count; i++) {
        char key[48];

        (void)snprintf(key, sizeof key, MW_IPC_F_ENDPOINT_PREFIX "%u",
                       (unsigned)i);
        if (!daemon_endpoint_valid(mw_json_str(req, key))) {
            reply_error(o, id, "endpoint must be an https:// URL");
            return;
        }
        (void)snprintf(urls[i], sizeof urls[i], "%s", mw_json_str(req, key));
    }
    if (old_count != (size_t)count)
        changed = 1;
    for (i = 0; i < old_count; i++) {
        (void)snprintf(old_text[i], sizeof old_text[i], "%s",
                       d->endpoint_text[i]);
        if (i < count && strcmp(old_text[i], urls[i]) != 0)
            changed = 1;
    }
    for (i = 0; i < (size_t)count; i++) {
        (void)snprintf(d->endpoint_text[i], sizeof d->endpoint_text[i],
                       "%s", urls[i]);
        d->endpoints[i] = d->endpoint_text[i];
    }
    d->endpoint_count = (size_t)count;
    d->interval_ms = (int64_t)interval * 1000;
    rc = daemon_persist(d);
    if (!mw_err_committed(rc)) {
        for (i = 0; i < old_count; i++) {
            (void)snprintf(d->endpoint_text[i],
                           sizeof d->endpoint_text[i], "%s", old_text[i]);
            d->endpoints[i] = d->endpoint_text[i];
        }
        for (i = old_count; i < d->endpoint_count; i++)
            d->endpoint_text[i][0] = '\0';
        d->endpoint_count = old_count;
        d->interval_ms = old_interval;
        d->next_check_ms = old_next;
        d->state = old_state;
        reply_error(o, id, "cannot save settings");
        return;
    }
    if (changed) {
        d->ip_gen++;
        memset(&d->state, 0, sizeof d->state);
        d->geo_gen++;
        d->geo_pending = 0;
        d->geo_valid = 0;
        memset(&d->geo, 0, sizeof d->geo);
        daemon_cancel_geo_job(d);
        d->rep_gen++;
        d->rep_pending = 0;
        memset(&d->reputation, 0, sizeof d->reputation);
        daemon_cancel_reputation_job(d);
        d->allow_count = 0;
        memset(d->allow_visits, 0, sizeof d->allow_visits);
        d->next_check_ms = 0;
        d->check_reschedule = 0;
        daemon_log(d, MW_LOG_INFO,
                   "public IP state cleared: endpoint settings changed");
    } else if (d->interval_ms != old_interval) {
        /* Lowering the interval must not wait out the old schedule. */
        d->next_check_ms = 0;
    }
    if (d->dns)
        daemon_sync_dns_rules(d);
    daemon_log(d, MW_LOG_INFO,
               "settings changed: %llu endpoint(s), interval %llu s",
               (unsigned long long)d->endpoint_count,
               (unsigned long long)interval);
    reply_ok(o, id);
}

static int exempt_name_valid(const char *name)
{
    if (!name || !name[0] || strlen(name) >= MW_FW_IFNAME_MAX ||
        daemon_has_control_chars(name))
        return 0;
    if (strchr(name, '"') || strchr(name, '\\'))
        return 0;
    return 1;
}

static void handle_kill_switch_settings(mw_win_daemon *d, struct out *o,
                                        const mw_json_obj *req, uint64_t id)
{
    mw_fw_policy cfg = d->fw_cfg;
    mw_public_ip expected = d->ks_expected;
    char expected_text[MW_IPC_EXPECTED_IP_MAX];
    uint64_t enabled, auto_resume, count, i, block_on_stop = d->block_on_stop;
    uint64_t arm_at_startup = d->arm_at_startup;
    const char *text;
    int have_expected = 0;
    mw_err rc;
    struct {
        int enabled;
        int adopted;
        int arm_at_startup;
        int block_on_stop;
        unsigned auto_resume;
        char expected_text[MW_IPC_EXPECTED_IP_MAX];
        mw_public_ip expected;
        mw_fw_policy cfg;
        int64_t retry_at;
    } old;

    (void)daemon_honor_local_disarm(d);
    old.enabled = d->ks_enabled;
    old.adopted = d->ks_adopted;
    old.arm_at_startup = d->arm_at_startup;
    old.block_on_stop = d->block_on_stop;
    old.auto_resume = d->auto_resume;
    (void)snprintf(old.expected_text, sizeof old.expected_text, "%s",
                   d->ks_expected_text);
    old.expected = d->ks_expected;
    old.cfg = d->fw_cfg;
    old.retry_at = d->ks_retry_at;
    (void)snprintf(expected_text, sizeof expected_text, "%s",
                   d->ks_expected_text);
    if (!mw_json_uint(req, MW_IPC_F_ENABLED, &enabled) || enabled > 1 ||
        !mw_json_uint(req, MW_IPC_F_AUTO_RESUME, &auto_resume) ||
        auto_resume > MW_KS_AUTO_RESUME_MAX) {
        reply_error(o, id, "invalid kill switch settings");
        return;
    }
    if (mw_json_str(req, MW_IPC_F_BLOCK_ON_STOP) != NULL ||
        (mw_json_uint(req, MW_IPC_F_BLOCK_ON_STOP, &block_on_stop) &&
         block_on_stop > 1)) {
        reply_error(o, id, "invalid stop setting");
        return;
    }
    if (mw_json_str(req, MW_IPC_F_ARM_AT_STARTUP) != NULL ||
        (mw_json_uint(req, MW_IPC_F_ARM_AT_STARTUP, &arm_at_startup) &&
         arm_at_startup > 1)) {
        reply_error(o, id, "invalid startup setting");
        return;
    }
    text = mw_json_str(req, MW_IPC_F_EXPECTED);
    if (text && text[0]) {
        if (mw_ip_parse(text, strlen(text), &expected) != MW_OK) {
            reply_error(o, id, "invalid expected IP");
            return;
        }
        (void)snprintf(expected_text, sizeof expected_text, "%s",
                       expected.address);
        have_expected = 1;
    } else if (enabled) {
        reply_error(o, id, "invalid expected IP");
        return;
    }
    if (!mw_json_uint(req, MW_IPC_F_ALLOW_LAN, &count) || count > 1) {
        reply_error(o, id, "invalid LAN setting");
        return;
    }
    cfg.allow_lan = (int)count;
    if (!mw_json_uint(req, MW_IPC_F_ALLOW_IPV6_TUNNEL, &count) || count > 1) {
        reply_error(o, id, "invalid IPv6 setting");
        return;
    }
    cfg.ipv6_allow_tunnel = (int)count;
    if (!mw_json_uint(req, MW_IPC_F_PIN_COUNT, &count) ||
        count > MW_FW_MAX_PINS) {
        reply_error(o, id, "bad pinned endpoint count");
        return;
    }
    cfg.pin_count = 0;
    for (i = 0; i < count; i++) {
        char key[48];

        (void)snprintf(key, sizeof key, MW_IPC_F_PIN_PREFIX "%u",
                       (unsigned)i);
        text = mw_json_str(req, key);
        if (!text ||
            mw_fw_pin_parse(text, &cfg.pins[cfg.pin_count]) != MW_OK) {
            reply_error(o, id, "invalid pinned endpoint");
            return;
        }
        cfg.pin_count++;
    }
    if (!mw_json_uint(req, MW_IPC_F_EXEMPT_COUNT, &count))
        count = 0;
    if (count > MW_FW_MAX_EXEMPT) {
        reply_error(o, id, "bad exempt interface count");
        return;
    }
    cfg.exempt_count = 0;
    for (i = 0; i < count; i++) {
        char key[48];

        (void)snprintf(key, sizeof key, MW_IPC_F_EXEMPT_PREFIX "%u",
                       (unsigned)i);
        text = mw_json_str(req, key);
        if (!exempt_name_valid(text)) {
            reply_error(o, id, "invalid exempt interface");
            return;
        }
        (void)snprintf(cfg.exempt[cfg.exempt_count],
                       sizeof cfg.exempt[cfg.exempt_count], "%s", text);
        cfg.exempt_count++;
    }

    /* Persist desired settings before touching the live controller/firewall. */
    d->fw_cfg = cfg;
    d->auto_resume = (unsigned)auto_resume;
    d->block_on_stop = (int)block_on_stop;
    d->arm_at_startup = (int)arm_at_startup;
    d->ks_enabled = (int)enabled;
    if (have_expected) {
        d->ks_expected = expected;
        (void)snprintf(d->ks_expected_text, sizeof d->ks_expected_text,
                       "%s", expected_text);
    }
    rc = daemon_persist(d);
    if (!mw_err_committed(rc)) {
        d->ks_enabled = old.enabled;
        d->ks_adopted = old.adopted;
        d->arm_at_startup = old.arm_at_startup;
        d->block_on_stop = old.block_on_stop;
        d->auto_resume = old.auto_resume;
        d->ks_expected = old.expected;
        (void)snprintf(d->ks_expected_text, sizeof d->ks_expected_text,
                       "%s", old.expected_text);
        d->fw_cfg = old.cfg;
        d->ks_retry_at = old.retry_at;
        reply_error(o, id, "cannot save settings");
        return;
    }

    if (enabled) {
        unsigned long long now =
            (unsigned long long)((d->ops->mono_ms
                                      ? d->ops->mono_ms(d->ctx)
                                      : 0) /
                                 1000);
        if (!old.enabled) {
            mw_ksctl old_ksctl = d->ksctl;

            rc = mw_ksctl_init(&d->ksctl, d->fw, &cfg, &expected,
                               (unsigned)auto_resume);
            if (rc != MW_OK) {
                daemon_log(d, MW_LOG_ERROR, "cannot arm kill switch: %s",
                           mw_strerror(rc));
                d->ksctl = old_ksctl;
                d->ks_enabled = old.enabled;
                d->ks_adopted = old.adopted;
                d->arm_at_startup = old.arm_at_startup;
                d->block_on_stop = old.block_on_stop;
                d->auto_resume = old.auto_resume;
                d->ks_expected = old.expected;
                (void)snprintf(d->ks_expected_text,
                               sizeof d->ks_expected_text, "%s",
                               old.expected_text);
                d->fw_cfg = old.cfg;
                d->ks_retry_at = old.retry_at;
                (void)daemon_persist(d);
                reply_error(o, id, "cannot arm kill switch");
                return;
            }
            d->ks_enabled = 1;
            d->ks_adopted = 0;
            daemon_apply_rules(d);
        } else {
            const mw_public_ip *observed =
                (d->state.flags & MW_IPSTATE_VALID) ? &d->state.ip : NULL;
            mw_ks_result ks;

            rc = mw_ksctl_reconfigure_observe(
                &d->ksctl, &cfg, &expected, (unsigned)auto_resume, observed,
                now, observed ? &ks : NULL);
            if (rc != MW_OK) {
                daemon_log(d, MW_LOG_ERROR,
                           "cannot update kill switch settings: %s",
                           mw_strerror(rc));
                d->ks_enabled = old.enabled;
                d->ks_adopted = old.adopted;
                d->arm_at_startup = old.arm_at_startup;
                d->block_on_stop = old.block_on_stop;
                d->auto_resume = old.auto_resume;
                d->ks_expected = old.expected;
                (void)snprintf(d->ks_expected_text,
                               sizeof d->ks_expected_text, "%s",
                               old.expected_text);
                d->fw_cfg = old.cfg;
                d->ks_retry_at = old.retry_at;
                (void)daemon_persist(d);
                reply_error(o, id, "cannot update kill switch");
                return;
            }
            if (observed && ks.changed)
                daemon_ks_log_transition(d, &ks, observed->address);
        }
    } else {
        if (d->fw) {
            rc = mw_fw_clear(d->fw);
            if (rc != MW_OK) {
                daemon_log(d, MW_LOG_ERROR,
                           "kill switch: cannot remove firewall rules: %s",
                           mw_strerror(rc));
                d->ks_enabled = old.enabled;
                d->ks_adopted = old.adopted;
                d->arm_at_startup = old.arm_at_startup;
                d->block_on_stop = old.block_on_stop;
                d->auto_resume = old.auto_resume;
                d->ks_expected = old.expected;
                (void)snprintf(d->ks_expected_text,
                               sizeof d->ks_expected_text, "%s",
                               old.expected_text);
                d->fw_cfg = old.cfg;
                d->ks_retry_at = old.retry_at;
                (void)daemon_persist(d);
                reply_error(o, id, "cannot disable kill switch");
                return;
            }
        }
        d->ks_enabled = 0;
        d->ks_adopted = 0;
        d->ksctl.applied = 0;
        d->ksctl.rules_applied = 0;
        d->ksctl.resync_pending = 0;
        d->ksctl.resync_target = MW_KS_RESYNC_NONE;
        d->ks_retry_at = 0;
    }
    if (daemon_honor_local_disarm(d)) {
        /* The local disarm cleared the firewall and disabled the controller;
         * roll the requested settings back so runtime and persisted config
         * agree (enabled stays 0) and report the race to the caller. */
        d->arm_at_startup = old.arm_at_startup;
        d->block_on_stop = old.block_on_stop;
        d->auto_resume = old.auto_resume;
        d->ks_expected = old.expected;
        (void)snprintf(d->ks_expected_text, sizeof d->ks_expected_text,
                       "%s", old.expected_text);
        d->fw_cfg = old.cfg;
        d->ks_retry_at = old.retry_at;
        d->ks_enabled = 0;
        d->ks_adopted = 0;
        (void)daemon_persist(d);
        daemon_log(d, MW_LOG_WARN,
                   "kill switch settings superseded by local disarm");
        reply_error(o, id, "local disarm in progress");
        return;
    }
    daemon_log(d, MW_LOG_INFO,
               "kill switch settings changed: enabled=%llu,"
               " arm_at_startup=%llu, pins=%llu, exempt=%llu,"
               " block_on_stop=%d",
               (unsigned long long)enabled,
               (unsigned long long)arm_at_startup,
               (unsigned long long)cfg.pin_count,
               (unsigned long long)cfg.exempt_count, d->block_on_stop);
    reply_ok(o, id);
}

static void handle_ks_command(mw_win_daemon *d, struct out *o,
                              const mw_json_obj *req, const char *cmd,
                              uint64_t id)
{
    mw_ks_result result;
    unsigned long long now = (unsigned long long)((d->ops->mono_ms
                                                       ? d->ops->mono_ms(d->ctx)
                                                       : 0) /
                                                  1000);
    uint64_t seconds;
    mw_err rc;

    if (!d->ks_enabled) {
        reply_error(o, id, "kill switch is not enabled");
        return;
    }
    if (strcmp(cmd, MW_IPC_CMD_PAUSE) == 0) {
        if (!mw_json_uint(req, MW_IPC_F_SECONDS, &seconds) || seconds == 0 ||
            seconds > MW_KS_PAUSE_MAX) {
            reply_error(o, id, "pause seconds must be 1..86400");
            return;
        }
        rc = mw_ksctl_pause(&d->ksctl, (unsigned)seconds, now, &result);
        if (rc == MW_OK)
            daemon_log(d, MW_LOG_WARN, "kill switch paused for %llu seconds",
                       (unsigned long long)seconds);
    } else if (strcmp(cmd, MW_IPC_CMD_RESUME) == 0) {
        rc = mw_ksctl_resume(&d->ksctl, now, &result);
        if (rc == MW_OK)
            daemon_log(d, MW_LOG_WARN,
                       "kill switch resume confirmed by user");
    } else {
        rc = mw_ksctl_panic(&d->ksctl, now, &result);
        if (rc == MW_OK)
            daemon_log(d, MW_LOG_WARN,
                       "panic: kill switch forced to blocked");
        (void)daemon_tz_restore_logged(d, "panic");
    }
    if (daemon_honor_local_disarm(d)) {
        daemon_log(d, MW_LOG_WARN,
                   "kill switch command %s superseded by local disarm", cmd);
        reply_error(o, id, "local disarm in progress");
        return;
    }
    if (rc != MW_OK) {
        daemon_log(d, MW_LOG_WARN, "kill switch command %s failed: %s", cmd,
                   mw_strerror(rc));
        reply_error(o, id, "kill switch action failed");
        return;
    }
    if (result.changed && cmd[0] != '\0' && strcmp(cmd, MW_IPC_CMD_PAUSE) != 0)
        daemon_log(d, MW_LOG_INFO, "kill switch: %s -> %s",
                   mw_ks_state_name(result.from), mw_ks_state_name(result.to));
    reply_ok(o, id);
}

static void handle_reconnect_settings(mw_win_daemon *d, struct out *o,
                                      const mw_json_obj *req, uint64_t id)
{
    const char *args[MW_RECONNECT_MAX_ARGS];
    mw_reconnect next = d->reconnect;
    mw_reconnect old = d->reconnect;
    int old_authorized = d->reconnect_authorized;
    uint64_t enabled, count, i;
    mw_err rc;

    if (!mw_json_uint(req, MW_IPC_F_ENABLED, &enabled) || enabled > 1 ||
        !mw_json_uint(req, MW_IPC_F_ARGC, &count) ||
        count > MW_RECONNECT_MAX_ARGS) {
        reply_error(o, id, "invalid reconnect settings");
        return;
    }
    for (i = 0; i < count; i++) {
        char key[48];

        (void)snprintf(key, sizeof key, MW_IPC_F_ARG_PREFIX "%u",
                       (unsigned)i);
        args[i] = mw_json_str(req, key);
        if (!args[i]) {
            reply_error(o, id, "missing reconnect argument");
            return;
        }
    }
    rc = mw_reconnect_set(&next, (int)enabled, args, (size_t)count);
    if (rc != MW_OK) {
        reply_error(o, id, "invalid reconnect command");
        return;
    }
    d->reconnect = next;
    d->reconnect_authorized = 1;
    rc = daemon_persist(d);
    if (!mw_err_committed(rc)) {
        d->reconnect = old;
        d->reconnect_authorized = old_authorized;
        reply_error(o, id, "cannot save settings");
        return;
    }
    daemon_log(d, MW_LOG_INFO,
               "reconnect command changed: enabled=%llu, %llu arg(s)",
               (unsigned long long)enabled, (unsigned long long)count);
    reply_ok(o, id);
}

static void handle_reconnect_run(mw_win_daemon *d, struct out *o, uint64_t id)
{
    unsigned long long now = (unsigned long long)((d->ops->mono_ms
                                                       ? d->ops->mono_ms(d->ctx)
                                                       : 0) /
                                                  1000);
    int ok;

    if (d->reconnect.argc == 0) {
        reply_error(o, id, "no reconnect command is set");
        return;
    }
    if (!d->reconnect.enabled) {
        reply_error(o, id, "reconnect command is disabled");
        return;
    }
    ok = mw_reconnect_run(&d->reconnect, now);
    daemon_log(d, ok ? MW_LOG_INFO : MW_LOG_WARN,
               "reconnect command run on request: %s", ok ? "ok" : "failed");
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
               "\":1,\"" MW_IPC_F_EXIT_OK "\":%d}",
               (unsigned long long)id, ok);
}

static void handle_tz_set(mw_win_daemon *d, struct out *o,
                          const mw_json_obj *req, uint64_t id)
{
    const char *zone = mw_json_str(req, MW_IPC_F_ZONE);
    char target[MW_TZ_ID_MAX];
    char old_orig[MW_TZ_ID_MAX], old_applied[MW_TZ_ID_MAX];
    mw_tz_state old_tz = d->tz;
    mw_err rc;

    if (!zone) {
        reply_error(o, id, "missing zone");
        return;
    }
    if (!daemon_tz_resolve(zone, target, sizeof target)) {
        reply_error(o, id, "invalid or unknown timezone");
        return;
    }
    if (d->tz_locked) {
        reply_error(o, id, "cannot restore previous timezone");
        return;
    }
    (void)snprintf(old_orig, sizeof old_orig, "%s", d->tz_saved_original);
    (void)snprintf(old_applied, sizeof old_applied, "%s",
                   d->tz_saved_applied);
    if (!d->tz.original[0] && mw_tz_capture(&d->tz) != MW_OK) {
        d->tz = old_tz;
        reply_error(o, id, "cannot set timezone");
        return;
    }
    (void)snprintf(d->tz_saved_original, sizeof d->tz_saved_original, "%s",
                   d->tz.original);
    (void)snprintf(d->tz_saved_applied, sizeof d->tz_saved_applied, "%s",
                   target);
    rc = daemon_persist(d);
    if (!mw_err_committed(rc)) {
        d->tz = old_tz;
        (void)snprintf(d->tz_saved_original, sizeof d->tz_saved_original,
                       "%s", old_orig);
        (void)snprintf(d->tz_saved_applied, sizeof d->tz_saved_applied,
                       "%s", old_applied);
        reply_error(o, id, "cannot save settings");
        return;
    }
    rc = mw_tz_apply(&d->tz, target);
    if (rc != MW_OK) {
        daemon_log(d, MW_LOG_WARN, "timezone: cannot set %s: %s", target,
                   mw_strerror(rc));
        d->tz = old_tz;
        (void)snprintf(d->tz_saved_original, sizeof d->tz_saved_original,
                       "%s", old_orig);
        (void)snprintf(d->tz_saved_applied, sizeof d->tz_saved_applied,
                       "%s", old_applied);
        (void)daemon_persist(d);
        reply_error(o, id, "cannot set timezone");
        return;
    }
    daemon_log(d, MW_LOG_INFO, "timezone: set to %s (original %s)",
               target, d->tz.original);
    reply_ok(o, id);
}

static void handle_tz_restore(mw_win_daemon *d, struct out *o, uint64_t id)
{
    char old_orig[MW_TZ_ID_MAX], old_applied[MW_TZ_ID_MAX];
    mw_tz_state old_tz = d->tz;
    int old_follow = d->tz_follow_profile;
    int had_zone = mw_tz_changed(&d->tz);
    int was_locked = d->tz_locked;
    mw_err rc;

    (void)snprintf(old_orig, sizeof old_orig, "%s", d->tz_saved_original);
    (void)snprintf(old_applied, sizeof old_applied, "%s",
                   d->tz_saved_applied);
    /* Restore the live zone before clearing the persisted retry marker. A
     * crash before the save leaves the marker on disk so the next start
     * restores again; a crash after restore is idempotent. */
    if (was_locked) {
        if (!old_orig[0] || mw_tz_validate(old_orig) != MW_OK)
            rc = MW_ERR_INVALID;
        else
            rc = d->ops->tz->set(old_orig);
    } else if (had_zone) {
        rc = mw_tz_restore(&d->tz);
    } else {
        rc = MW_OK;
    }
    if (rc != MW_OK) {
        d->tz = old_tz;
        d->tz_locked = was_locked;
        d->tz_follow_profile = old_follow;
        (void)snprintf(d->tz_saved_original, sizeof d->tz_saved_original,
                       "%s", old_orig);
        (void)snprintf(d->tz_saved_applied, sizeof d->tz_saved_applied,
                       "%s", old_applied);
        daemon_log(d, MW_LOG_ERROR, "timezone: restore failed: %s",
                   mw_strerror(rc));
        reply_error(o, id, "cannot restore timezone");
        return;
    }
    d->tz_follow_profile = 0;
    d->tz_saved_applied[0] = '\0';
    if (was_locked) {
        d->tz_locked = 0;
        mw_tz_state_init(&d->tz, d->ops->tz);
        if (mw_tz_capture(&d->tz) == MW_OK)
            (void)snprintf(d->tz_saved_original,
                           sizeof d->tz_saved_original, "%s",
                           d->tz.original);
        else
            (void)snprintf(d->tz_saved_original,
                           sizeof d->tz_saved_original, "%s", old_orig);
    } else if (d->tz.original[0]) {
        (void)snprintf(d->tz_saved_original, sizeof d->tz_saved_original,
                       "%s", d->tz.original);
    }
    rc = daemon_persist(d);
    if (!mw_err_committed(rc)) {
        /* The live zone is already restored; config_dirty retries the save
         * and the old marker on disk is safe (idempotent restore). */
        reply_error(o, id, "cannot save settings");
        return;
    }
    daemon_log(d, MW_LOG_INFO, "timezone: restored original zone");
    reply_ok(o, id);
}

static void handle_tz_settings(mw_win_daemon *d, struct out *o,
                               const mw_json_obj *req, uint64_t id)
{
    uint64_t revert = 0, follow = 0;
    int have_revert = mw_json_uint(req, MW_IPC_F_REVERT_ON_EXIT, &revert);
    int have_follow = mw_json_uint(req, MW_IPC_F_FOLLOW_PROFILE, &follow);
    int old_revert = d->tz_revert_on_exit;
    int old_follow = d->tz_follow_profile;
    mw_err rc;

    if ((have_revert && revert > 1) || (have_follow && follow > 1) ||
        (!have_revert && !have_follow)) {
        reply_error(o, id, "invalid timezone setting");
        return;
    }
    if (have_revert)
        d->tz_revert_on_exit = (int)revert;
    if (have_follow)
        d->tz_follow_profile = (int)follow;
    rc = daemon_persist(d);
    if (!mw_err_committed(rc)) {
        d->tz_revert_on_exit = old_revert;
        d->tz_follow_profile = old_follow;
        reply_error(o, id, "cannot save settings");
        return;
    }
    daemon_log(d, MW_LOG_INFO,
               "timezone settings changed: revert_on_exit %s,"
               " follow_profile %s",
               d->tz_revert_on_exit ? "on" : "off",
               d->tz_follow_profile ? "on" : "off");
    reply_ok(o, id);
}

static int profile_exists(const mw_profile_set *set, const char *name)
{
    size_t i;

    for (i = 0; i < set->count; i++) {
        if (strcmp(set->items[i].name, name) == 0)
            return 1;
    }
    return 0;
}

static void reply_profiles(mw_win_daemon *d, struct out *o, uint64_t id)
{
    char text[MW_PROFILE_TEXT_MAX];
    char esc[MW_PROFILE_TEXT_MAX * 2 + 8];
    size_t used = 0;

    if (mw_profiles_format(&d->profiles, text, sizeof text, &used) != MW_OK) {
        reply_error(o, id, "cannot format profiles");
        return;
    }
    daemon_json_escape(esc, sizeof esc, text, used);
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,"
               "\"" MW_IPC_F_COUNT "\":%llu,\"" MW_IPC_F_PROFILES
               "\":\"%s\"}",
               (unsigned long long)id,
               (unsigned long long)d->profiles.count, esc);
}

static void handle_profiles(mw_win_daemon *d, struct out *o,
                            const mw_json_obj *req, uint64_t id)
{
    const char *text = mw_json_str(req, MW_IPC_F_PROFILES);
    mw_profile_set set;
    size_t i;
    mw_err rc;

    if (!text) {
        reply_error(o, id, "missing profiles");
        return;
    }
    rc = mw_profiles_parse(&set, text, strlen(text));
    if (rc != MW_OK) {
        reply_error(o, id, "bad profile list");
        return;
    }
    for (i = 0; i < d->rules.count; i++) {
        if (d->rules.items[i].action == MW_RULE_REQUIRE_PROFILE &&
            !profile_exists(&set, d->rules.items[i].target)) {
            reply_error(o, id, "profile is still used by a rule or app");
            return;
        }
    }
    for (i = 0; i < d->apps.count; i++) {
        if (!profile_exists(&set, d->apps.items[i].profile)) {
            reply_error(o, id, "profile is still used by a rule or app");
            return;
        }
    }
    rc = mw_profiles_save(d->profiles_path, &set);
    if (!mw_err_committed(rc)) {
        daemon_log(d, MW_LOG_ERROR, "cannot save profiles to %s: %s",
                   d->profiles_path, mw_strerror(rc));
        reply_error(o, id, "cannot save profiles");
        return;
    }
    if (rc == MW_ERR_DURABILITY)
        daemon_log(d, MW_LOG_WARN,
                   "profiles saved but durability unconfirmed");
    d->profiles = set;
    daemon_apply_rules(d);
    daemon_log(d, MW_LOG_INFO, "profiles changed over ipc: %llu profile(s)",
               (unsigned long long)set.count);
    reply_ok(o, id);
}

static void reply_rules(mw_win_daemon *d, struct out *o, uint64_t id)
{
    char text[MW_RULE_TEXT_MAX];
    char esc[MW_RULE_TEXT_MAX * 2 + 8];
    size_t used = 0;

    if (mw_rules_format(&d->rules, text, sizeof text, &used) != MW_OK) {
        reply_error(o, id, "cannot format rules");
        return;
    }
    daemon_json_escape(esc, sizeof esc, text, used);
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,"
               "\"" MW_IPC_F_COUNT "\":%llu,\"" MW_IPC_F_RULES
               "\":\"%s\"}",
               (unsigned long long)id,
               (unsigned long long)d->rules.count, esc);
}

static void handle_rules(mw_win_daemon *d, struct out *o,
                         const mw_json_obj *req, uint64_t id)
{
    const char *text = mw_json_str(req, MW_IPC_F_RULES);
    mw_rule_set set;
    size_t i;
    mw_err rc;

    if (!text) {
        reply_error(o, id, "missing rules");
        return;
    }
    rc = mw_rules_parse(&set, text, strlen(text));
    if (rc == MW_ERR_UNSUPPORTED) {
        reply_error(o, id, "app match rules are not supported");
        return;
    }
    if (rc != MW_OK) {
        reply_error(o, id, "bad rule list");
        return;
    }
    for (i = 0; i < set.count; i++) {
        if (set.items[i].action == MW_RULE_REQUIRE_PROFILE &&
            !profile_exists(&d->profiles, set.items[i].target)) {
            reply_error(o, id, "rule names an unknown profile");
            return;
        }
    }
    rc = mw_rules_save(d->rules_path, &set);
    if (!mw_err_committed(rc)) {
        daemon_log(d, MW_LOG_ERROR, "cannot save rules to %s: %s",
                   d->rules_path, mw_strerror(rc));
        reply_error(o, id, "cannot save rules");
        return;
    }
    if (rc == MW_ERR_DURABILITY)
        daemon_log(d, MW_LOG_WARN,
                   "rules saved but durability unconfirmed");
    d->rules = set;
    daemon_apply_rules(d);
    daemon_log(d, MW_LOG_INFO, "rules changed over ipc: %llu rule(s)",
               (unsigned long long)set.count);
    reply_ok(o, id);
}

static void reply_apps(mw_win_daemon *d, struct out *o, uint64_t id)
{
    char text[MW_APP_TEXT_MAX];
    char esc[MW_APP_TEXT_MAX * 2 + 8];
    size_t used = 0;

    if (mw_apps_format(&d->apps, text, sizeof text, &used) != MW_OK) {
        reply_error(o, id, "cannot format apps");
        return;
    }
    daemon_json_escape(esc, sizeof esc, text, used);
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,"
               "\"" MW_IPC_F_COUNT "\":%llu,\"" MW_IPC_F_APPS
               "\":\"%s\"}",
               (unsigned long long)id,
               (unsigned long long)d->apps.count, esc);
}

static void handle_apps(mw_win_daemon *d, struct out *o,
                        const mw_json_obj *req, uint64_t id)
{
    const char *text = mw_json_str(req, MW_IPC_F_APPS);
    mw_app_set set;
    size_t i;
    mw_err rc;

    if (!text) {
        reply_error(o, id, "missing apps");
        return;
    }
    rc = mw_apps_parse(&set, text, strlen(text));
    if (rc != MW_OK) {
        reply_error(o, id, "bad app list");
        return;
    }
    for (i = 0; i < set.count; i++) {
        if (!profile_exists(&d->profiles, set.items[i].profile)) {
            reply_error(o, id, "app names an unknown profile");
            return;
        }
    }
    rc = mw_apps_save(d->apps_path, &set);
    if (!mw_err_committed(rc)) {
        daemon_log(d, MW_LOG_ERROR, "cannot save apps to %s: %s",
                   d->apps_path, mw_strerror(rc));
        reply_error(o, id, "cannot save apps");
        return;
    }
    if (rc == MW_ERR_DURABILITY)
        daemon_log(d, MW_LOG_WARN,
                   "apps saved but durability unconfirmed");
    d->apps = set;
    daemon_log(d, MW_LOG_INFO, "apps changed over ipc: %llu app(s)",
               (unsigned long long)set.count);
    reply_ok(o, id);
}

static void reply_events(mw_win_daemon *d, struct out *o, uint64_t id)
{
    char tail[MW_JSON_STR_MAX / 2];
    char esc[MW_JSON_STR_MAX];
    size_t used = 0;

    if (d->log && mw_eventlog_tail(d->log, tail, sizeof tail, &used) != MW_OK) {
        reply_error(o, id, "cannot read event log");
        return;
    }
    if (!d->log)
        tail[0] = '\0';
    daemon_json_escape(esc, sizeof esc, tail, used);
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,"
               "\"" MW_IPC_F_EVENTS "\":\"%s\"}",
               (unsigned long long)id, esc);
}

static void reply_events_export(mw_win_daemon *d, struct out *o,
                                const mw_json_obj *req, uint64_t id)
{
    char page[MW_JSON_STR_MAX / 4 + 1];
    char esc[MW_JSON_STR_MAX];
    uint64_t offset, next;
    size_t used = 0;

    if (!mw_json_uint(req, MW_IPC_F_OFFSET, &offset)) {
        reply_error(o, id, "missing export offset");
        return;
    }
    next = offset;
    if (d->log &&
        mw_eventlog_read(d->log, offset, page, MW_JSON_STR_MAX / 4, &used,
                         &next) != MW_OK) {
        reply_error(o, id, "cannot read event log");
        return;
    }
    if (!d->log)
        page[0] = '\0';
    daemon_json_escape(esc, sizeof esc, page, used);
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,"
               "\"" MW_IPC_F_CHUNK "\":\"%s\",\"" MW_IPC_F_NEXT
               "\":%llu}",
               (unsigned long long)id, esc, (unsigned long long)next);
}

static void reply_unsafe_periods(mw_win_daemon *d, struct out *o, uint64_t id)
{
    char text[4096];
    char esc[sizeof text * 2 + 8];
    size_t used = 0, i;

    for (i = 0; i < d->unsafe_count; i++) {
        const struct win_unsafe_period *p =
            &d->unsafe[(d->unsafe_oldest + i) % MW_WIN_D_UNSAFE_MAX];
        int w = snprintf(text + used, sizeof text - used, "%llu|%llu|%u\n",
                         p->start, p->end, p->cause);

        if (w < 0 || (size_t)w >= sizeof text - used)
            break;
        used += (size_t)w;
    }
    if (d->unsafe_cause != 0) {
        int k = snprintf(text + used, sizeof text - used, "%llu|0|%u\n",
                         d->unsafe_start, d->unsafe_cause);

        if (k > 0 && (size_t)k < sizeof text - used)
            used += (size_t)k;
    }
    daemon_json_escape(esc, sizeof esc, text, used);
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,"
               "\"" MW_IPC_F_PERIODS "\":\"%s\"}",
               (unsigned long long)id, esc);
}

static void reply_appearance_settings(mw_win_daemon *d, struct out *o,
                                      uint64_t id)
{
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
               "\":1,\"" MW_IPC_F_THEME "\":%d,\"" MW_IPC_F_ACCENT
               "\":%d,\"" MW_IPC_F_REDUCE_MOTION "\":%d}",
               (unsigned long long)id, d->ui_theme, d->ui_accent,
               d->ui_reduce_motion);
}

static void handle_appearance_settings(mw_win_daemon *d, struct out *o,
                                       const mw_json_obj *req, uint64_t id)
{
    uint64_t theme, accent, reduce_motion;
    int old_theme = d->ui_theme, old_accent = d->ui_accent,
        old_reduce = d->ui_reduce_motion;
    mw_err rc;

    if (!mw_json_uint(req, MW_IPC_F_THEME, &theme) ||
        theme > MW_IPC_THEME_MAX ||
        !mw_json_uint(req, MW_IPC_F_ACCENT, &accent) ||
        accent > MW_IPC_ACCENT_MAX ||
        !mw_json_uint(req, MW_IPC_F_REDUCE_MOTION, &reduce_motion) ||
        reduce_motion > 1) {
        reply_error(o, id, "invalid appearance settings");
        return;
    }
    d->ui_theme = (int)theme;
    d->ui_accent = (int)accent;
    d->ui_reduce_motion = (int)reduce_motion;
    rc = daemon_persist(d);
    if (!mw_err_committed(rc)) {
        d->ui_theme = old_theme;
        d->ui_accent = old_accent;
        d->ui_reduce_motion = old_reduce;
        reply_error(o, id, "cannot save settings");
        return;
    }
    daemon_log(d, MW_LOG_INFO,
               "appearance changed over ipc: theme=%d, accent=%d,"
               " reduce_motion=%d", d->ui_theme, d->ui_accent,
               d->ui_reduce_motion);
    reply_ok(o, id);
}

static int browser_host_ok(const char *in, char *out, size_t cap)
{
    size_t len = strlen(in);
    size_t i;
    int label_start = 1;

    if (len == 0 || len >= cap)
        return 0;
    if (in[len - 1] == '.')
        len--;
    if (len == 0 || len > 253)
        return 0;
    for (i = 0; i < len; i++) {
        char ch = in[i];

        if (ch >= 'A' && ch <= 'Z')
            ch = (char)(ch - 'A' + 'a');
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
              ch == '-' || ch == '.'))
            return 0;
        if (ch == '.') {
            if (label_start)
                return 0;
            label_start = 1;
        } else if (ch == '-') {
            if (label_start && i + 1 < len && in[i + 1] != '.')
                return 0;
            label_start = 0;
        } else {
            label_start = 0;
        }
        out[i] = ch;
    }
    if (label_start)
        return 0;
    out[len] = '\0';
    return 1;
}

static int allow_find(const mw_win_daemon *d, const char *site)
{
    size_t i;

    for (i = 0; i < d->allow_count; i++) {
        if (strcmp(d->allow_sites[i], site) == 0)
            return (int)i;
    }
    return -1;
}

static void allow_clear(mw_win_daemon *d)
{
    d->allow_count = 0;
    memset(d->allow_visits, 0, sizeof d->allow_visits);
}

static void allow_remove_at(mw_win_daemon *d, size_t index)
{
    size_t i;

    if (index >= d->allow_count)
        return;
    for (i = index; i + 1 < d->allow_count; i++) {
        memcpy(d->allow_sites[i], d->allow_sites[i + 1],
               sizeof d->allow_sites[i]);
        d->allow_visits[i] = d->allow_visits[i + 1];
    }
    d->allow_count--;
    d->allow_sites[d->allow_count][0] = '\0';
    d->allow_visits[d->allow_count] = 0;
}

static void reply_diagnostics(mw_win_daemon *d, struct out *o, uint64_t id)
{
    mw_diag_report report;
    char entries[8192];
    char esc[MW_JSON_STR_MAX];

    (void)d;
    mw_diag_run_for_state(&report, NULL, d->ks_enabled ? 1 : 0);
    if (!mw_diag_report_serialize(&report, entries, sizeof entries)) {
        reply_error(o, id, "reply too large");
        return;
    }
    daemon_json_escape(esc, sizeof esc, entries, strlen(entries));
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
               "\":1,\"" MW_IPC_F_COUNT "\":%llu,\"" MW_IPC_F_ENTRIES
               "\":\"%s\"}",
               (unsigned long long)id, (unsigned long long)report.count, esc);
}

static void reply_history(mw_win_daemon *d, struct out *o, uint64_t id)
{
    int locked = d->history.locked || d->history_locked;
    int checks_on = !d->history.locked;

    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
               "\":1,\"" MW_IPC_F_LOCKED "\":%d,\"" MW_IPC_F_EXISTS
               "\":%d,\"" MW_IPC_F_COUNT "\":%llu,\""
               MW_IPC_F_HAS_KEY "\":%d,\"" MW_IPC_F_CHECKS_ON "\":%d}",
               (unsigned long long)id, locked, d->history.exists,
               (unsigned long long)(locked ? 0
                                           : mw_history_count(&d->history)),
               mw_history_has_saved_key(&d->history) ? 1 : 0, checks_on);
}

static void reply_mismatch(mw_win_daemon *d, struct out *o, uint64_t id)
{
    char site[MW_HISTORY_HOST_MAX * 2 + 8];
    char sip[MW_HISTORY_IP_MAX * 2 + 8];
    char nip[MW_HISTORY_IP_MAX * 2 + 8];
    char sw[sizeof d->mismatch_seen_where * 2 + 8];
    char nw[sizeof d->mismatch_now_where * 2 + 8];
    char out[sizeof d->mismatch_outcome * 2 + 8];

    daemon_json_escape(site, sizeof site, d->mismatch_site,
                       strlen(d->mismatch_site));
    daemon_json_escape(sip, sizeof sip, d->mismatch_seen_ip,
                       strlen(d->mismatch_seen_ip));
    daemon_json_escape(nip, sizeof nip, d->mismatch_now_ip,
                       strlen(d->mismatch_now_ip));
    daemon_json_escape(sw, sizeof sw, d->mismatch_seen_where,
                       strlen(d->mismatch_seen_where));
    daemon_json_escape(nw, sizeof nw, d->mismatch_now_where,
                       strlen(d->mismatch_now_where));
    daemon_json_escape(out, sizeof out, d->mismatch_outcome,
                       strlen(d->mismatch_outcome));
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
               "\":1,\"" MW_IPC_F_SEQ "\":%llu,\"" MW_IPC_F_SITE
               "\":\"%s\",\"" MW_IPC_F_SEEN_IP "\":\"%s\",\""
               MW_IPC_F_SEEN_WHERE "\":\"%s\",\"" MW_IPC_F_NOW_IP
               "\":\"%s\",\"" MW_IPC_F_NOW_WHERE "\":\"%s\",\""
               MW_IPC_F_OUTCOME "\":\"%s\"}",
               (unsigned long long)id, d->mismatch_seq, site, sip, sw, nip,
               nw, out);
}

static void reply_sites(mw_win_daemon *d, struct out *o,
                        const mw_json_obj *req, uint64_t id)
{
    char chunk[(MW_JSON_STR_MAX - 2) / 2];
    char esc[2 * MW_JSON_STR_MAX];
    uint64_t offset = 0;
    size_t used = 0, i;

    if (d->history.locked || d->history_locked) {
        reply_error(o, id, "history locked");
        return;
    }
    (void)mw_json_uint(req, MW_IPC_F_OFFSET, &offset);
    if (offset > d->history.count)
        offset = d->history.count;
    for (i = (size_t)offset; i < d->history.count; i++) {
        char line[MW_HISTORY_HOST_MAX + MW_HISTORY_IP_MAX + 3];
        int len = snprintf(line, sizeof line, "%s\t%s\n",
                           d->history.sites[i].host,
                           d->history.sites[i].ip);

        if (len < 0 || used + (size_t)len + 1 > sizeof chunk)
            break;
        memcpy(chunk + used, line, (size_t)len);
        used += (size_t)len;
    }
    chunk[used] = '\0';
    daemon_json_escape(esc, sizeof esc, chunk, used);
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\""
               MW_IPC_F_TOTAL "\":%llu,\"" MW_IPC_F_NEXT "\":%llu,\""
               MW_IPC_F_CHUNK "\":\"%s\"}",
               (unsigned long long)id,
               (unsigned long long)d->history.count,
               (unsigned long long)i, esc);
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int decode_passphrase(const char *hex, char *out, size_t cap)
{
    size_t len, i;

    if (!out || cap == 0)
        return 0;
    mw_memzero(out, cap);
    if (!hex)
        return 0;
    len = strlen(hex);
    if (len == 0 || len % 2 != 0 || len / 2 >= cap)
        return 0;
    for (i = 0; i < len; i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        int value;

        if (hi < 0 || lo < 0) {
            mw_memzero(out, cap);
            return 0;
        }
        value = (hi << 4) | lo;
        if (value < 0x20 || value >= 0x7f) {
            mw_memzero(out, cap);
            return 0;
        }
        out[i / 2] = (char)value;
    }
    out[len / 2] = '\0';
    return 1;
}

static int persist_history_locked_win(mw_win_daemon *d, int value)
{
    int old = d->history_locked;
    mw_err rc;

    if (old == value)
        return 1;
    d->history_locked = value;
    rc = daemon_persist(d);
    if (!mw_err_committed(rc)) {
        d->history_locked = old;
        return 0;
    }
    return 1;
}

static void handle_history_pass(mw_win_daemon *d, struct out *o,
                                const mw_json_obj *req, uint64_t id,
                                int create)
{
    char pass[MW_HISTORY_PASS_MAX + 1];
    mw_err rc, key_rc = MW_OK;
    uint64_t use_key = 0;
    int keyed = !create &&
                mw_json_uint(req, MW_IPC_F_USE_KEY, &use_key) && use_key;
    int was_unlocked = mw_history_unlocked(&d->history);

    if (keyed) {
        if (was_unlocked) {
            rc = MW_OK;
        } else {
            rc = mw_history_auto_unlock(&d->history);
            if (!mw_err_committed(rc)) {
                daemon_log(d, MW_LOG_WARN,
                           "history: unlock with saved key failed: %s",
                           mw_strerror(rc));
                reply_error(o, id, "cannot unlock history");
                return;
            }
        }
    } else {
        if (!decode_passphrase(mw_json_str(req, MW_IPC_F_PASSPHRASE_HEX),
                               pass, sizeof pass)) {
            mw_memzero(pass, sizeof pass);
            reply_error(o, id, "bad passphrase encoding");
            return;
        }
        if (!create && was_unlocked) {
            if (!mw_history_passphrase_matches(&d->history, pass)) {
                mw_memzero(pass, sizeof pass);
                daemon_log(d, MW_LOG_WARN,
                           "history: unlock failed: wrong passphrase");
                reply_error(o, id, "wrong passphrase");
                return;
            }
            rc = MW_OK;
            key_rc = mw_history_save_key(&d->history, pass);
        } else {
            rc = create ? mw_history_create(&d->history, pass)
                        : mw_history_unlock(&d->history, pass);
            if (mw_err_committed(rc))
                key_rc = mw_history_save_key(&d->history, pass);
        }
        mw_memzero(pass, sizeof pass);
        if (!mw_err_committed(rc)) {
            daemon_log(d, MW_LOG_WARN, "history: %s failed: %s",
                       create ? "create" : "unlock", mw_strerror(rc));
            reply_error(o, id, create ? "cannot create history"
                                      : "wrong passphrase");
            return;
        }
        if (mw_err_committed(key_rc)) {
            if (key_rc == MW_ERR_DURABILITY)
                daemon_log(d, MW_LOG_WARN,
                           "site history key saved but durability unconfirmed");
            else
                daemon_log(d, MW_LOG_INFO, "history: auto-unlock key saved");
        } else {
            daemon_log(d, MW_LOG_WARN,
                       "history: cannot save auto-unlock key: %s",
                       mw_strerror(key_rc));
        }
    }
    if (rc == MW_ERR_DURABILITY)
        daemon_log(d, MW_LOG_WARN,
                   "site history saved but durability unconfirmed");
    d->store_warned = 0;
    allow_clear(d);
    daemon_apply_rules(d);
    if (!persist_history_locked_win(d, 0)) {
        daemon_log(d, MW_LOG_ERROR,
                   "history: cannot save unlocked list state");
        reply_error(o, id, "cannot save settings");
        return;
    }
    daemon_log(d, MW_LOG_INFO, "site history %s over ipc: %llu site(s)",
               create ? "created"
                      : was_unlocked ? "list unlocked"
                                     : keyed ? "unlocked with saved key"
                                             : "unlocked",
               (unsigned long long)mw_history_count(&d->history));
    reply_ok(o, id);
}

static void handle_history_lock(mw_win_daemon *d, struct out *o, uint64_t id)
{
    if (!persist_history_locked_win(d, 1)) {
        daemon_log(d, MW_LOG_ERROR, "history: cannot save locked list state");
        reply_error(o, id, "cannot save settings");
        return;
    }
    if (d->history.locked) {
        d->mismatch_site[0] = '\0';
        (void)snprintf(d->mismatch_outcome, sizeof d->mismatch_outcome, "%s",
                       "cleared");
        allow_clear(d);
        daemon_apply_rules(d);
        daemon_log(d, MW_LOG_INFO,
                   "site history locked; site checks off (key unavailable)");
    } else {
        daemon_log(d, MW_LOG_INFO,
                   "site history list locked; site checks stay on");
    }
    reply_ok(o, id);
}

static void handle_forget(mw_win_daemon *d, struct out *o,
                          const mw_json_obj *req, uint64_t id)
{
    const char *host = mw_json_str(req, MW_IPC_F_HOST);
    mw_err rc;

    if (d->history.locked || d->history_locked) {
        reply_error(o, id, "history locked");
        return;
    }
    if (!host) {
        reply_error(o, id, "cannot forget site");
        return;
    }
    rc = mw_history_forget_save(&d->history, host);
    if (!mw_err_committed(rc)) {
        reply_error(o, id, "cannot forget site");
        return;
    }
    if (rc == MW_ERR_DURABILITY)
        daemon_log(d, MW_LOG_WARN,
                   "site history saved but durability unconfirmed");
    if (d->mismatch_site[0] != '\0' &&
        strcmp(host, d->mismatch_site) == 0) {
        d->mismatch_site[0] = '\0';
        (void)snprintf(d->mismatch_outcome, sizeof d->mismatch_outcome, "%s",
                       "cleared");
    }
    daemon_log(d, MW_LOG_INFO, "site history: forgot %s", host);
    reply_ok(o, id);
}

static void handle_history_wipe(mw_win_daemon *d, struct out *o, uint64_t id)
{
    mw_err rc;

    if (d->history.locked || d->history_locked) {
        reply_error(o, id, "history locked");
        return;
    }
    rc = mw_history_wipe_save(&d->history);
    if (!mw_err_committed(rc)) {
        reply_error(o, id, "cannot wipe history");
        return;
    }
    if (rc == MW_ERR_DURABILITY)
        daemon_log(d, MW_LOG_WARN,
                   "site history saved but durability unconfirmed");
    d->mismatch_site[0] = '\0';
    (void)snprintf(d->mismatch_outcome, sizeof d->mismatch_outcome, "%s",
                   "cleared");
    allow_clear(d);
    daemon_apply_rules(d);
    daemon_log(d, MW_LOG_WARN, "site history wiped over ipc");
    reply_ok(o, id);
}

static int site_key_valid(const char *site)
{
    char canonical[MW_HISTORY_HOST_MAX];

    if (!site || site[0] == '\0' || strlen(site) >= sizeof canonical)
        return 0;
    return mw_psl_registrable(site, canonical, sizeof canonical) == MW_PSL_OK &&
           strcmp(canonical, site) == 0;
}

static int mismatch_is_current(const mw_win_daemon *d)
{
    const mw_history_site *seen;

    if (d->mismatch_site[0] == '\0' || d->mismatch_now_ip[0] == '\0' ||
        (d->state.flags & MW_IPSTATE_VALID) == 0 ||
        strcmp(d->state.ip.address, d->mismatch_now_ip) != 0)
        return 0;
    seen = mw_history_find(&d->history, d->mismatch_site);
    return seen != NULL && seen->ip[0] != '\0' &&
           strcmp(seen->ip, d->mismatch_now_ip) != 0;
}

static uint32_t fnv1a32(const char *text)
{
    uint32_t h = 2166136261u;
    const unsigned char *p = (const unsigned char *)text;

    while (*p) {
        h ^= *p++;
        h *= 16777619u;
    }
    return h;
}

static const mw_profile *profile_by_name(const mw_profile_set *set,
                                         const char *name)
{
    size_t i;

    for (i = 0; i < set->count; i++) {
        if (strcmp(set->items[i].name, name) == 0)
            return &set->items[i];
    }
    return NULL;
}

static void browser_tz_out(const char *zone, char *out, size_t cap)
{
    char mapped[MW_TZ_ID_MAX];

    out[0] = '\0';
    if (!zone || !zone[0])
        return;
    if (mw_tz_validate(zone) == MW_OK) {
        if (mw_tz_windows_to_iana(zone, mapped, sizeof mapped) == MW_OK) {
            (void)snprintf(out, cap, "%s", mapped);
            return;
        }
        return;
    }
    if (mw_tz_iana_to_windows(zone, mapped, sizeof mapped) == MW_OK)
        (void)snprintf(out, cap, "%s", zone);
}

static void geo_jitter(const char *seed, double *lat_off, double *lon_off)
{
    uint32_t h = fnv1a32(seed);

    *lat_off = (double)((int)(h % 61u) - 30) / 1000.0;
    *lon_off = (double)((int)((h >> 8) % 61u) - 30) / 1000.0;
}

static void handle_browser_context(mw_win_daemon *d, struct out *o,
                                   const mw_json_obj *req, uint64_t id)
{
    const char *host_in = mw_json_str(req, MW_IPC_F_HOST);
    char host[254];
    const mw_profile *profile = NULL;
    const mw_rule *rule;
    char profile_name[MW_PROFILE_NAME_MAX] = "";
    char tz[MW_TZ_ID_MAX] = "";
    char locale[MW_PROFILE_LOCALE_MAX] = "";
    char lat[24] = "", lon[24] = "";
    char e_profile[MW_PROFILE_NAME_MAX * 2 + 8];
    char e_tz[MW_TZ_ID_MAX * 2 + 8];
    char e_locale[MW_PROFILE_LOCALE_MAX * 2 + 8];
    char e_country[MW_GEO_COUNTRY_MAX * 2 + 8];
    char e_lat[32], e_lon[32];
    const char *ip;
    const char *country;
    uint32_t fp_seed;

    if (!host_in || !browser_host_ok(host_in, host, sizeof host)) {
        reply_error(o, id, "bad host");
        return;
    }
    d->ext_contexts++;
    d->ext_last_seen = d->ops->wall_s ? d->ops->wall_s(d->ctx) : 0;
    ip = (d->state.flags & MW_IPSTATE_VALID) ? d->state.ip.address : "";
    country = d->geo_valid ? d->geo.country : "";
    rule = mw_rules_site_match(&d->rules, host);
    if (rule && rule->action == MW_RULE_REQUIRE_PROFILE)
        profile = profile_by_name(&d->profiles, rule->target);
    else
        profile = mw_profile_match(&d->profiles, ip, country);
    if (profile) {
        (void)snprintf(profile_name, sizeof profile_name, "%s",
                       profile->name);
        (void)snprintf(locale, sizeof locale, "%s", profile->locale);
        if (profile->tz_mode == MW_TZ_CUSTOM)
            browser_tz_out(profile->tz, tz, sizeof tz);
        else if (profile->tz_mode == MW_TZ_FOLLOW_IP && d->geo_valid)
            browser_tz_out(d->geo.timezone, tz, sizeof tz);
    } else if (d->geo_valid) {
        browser_tz_out(d->geo.timezone, tz, sizeof tz);
    }
    if (d->geo_valid && d->geo.has_coords) {
        double lat_off, lon_off, la, lo;
        const char *seed = profile ? profile->name : d->geo.city;

        geo_jitter(seed, &lat_off, &lon_off);
        la = d->geo.lat + lat_off;
        lo = d->geo.lon + lon_off;
        if (la > 85.0)
            la = 85.0;
        if (la < -85.0)
            la = -85.0;
        if (lo > 180.0)
            lo = 180.0;
        if (lo < -180.0)
            lo = -180.0;
        (void)snprintf(lat, sizeof lat, "%.4f", la);
        (void)snprintf(lon, sizeof lon, "%.4f", lo);
    }
    if (profile)
        fp_seed = fnv1a32(profile->name);
    else if (d->geo_valid && (d->geo.city[0] || d->geo.country[0])) {
        char seed_text[MW_GEO_TEXT_MAX * 2 + 4];

        (void)snprintf(seed_text, sizeof seed_text, "%s,%s", d->geo.city,
                       d->geo.country);
        fp_seed = fnv1a32(seed_text);
    } else {
        char seed_text[80];

        (void)snprintf(seed_text, sizeof seed_text, "ip:%s", ip);
        fp_seed = fnv1a32(seed_text);
    }
    daemon_json_escape(e_profile, sizeof e_profile, profile_name,
                       strlen(profile_name));
    daemon_json_escape(e_tz, sizeof e_tz, tz, strlen(tz));
    daemon_json_escape(e_locale, sizeof e_locale, locale, strlen(locale));
    daemon_json_escape(e_country, sizeof e_country, country, strlen(country));
    daemon_json_escape(e_lat, sizeof e_lat, lat, strlen(lat));
    daemon_json_escape(e_lon, sizeof e_lon, lon, strlen(lon));
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
               "\":1,\"" MW_IPC_F_PROFILE "\":\"%s\",\"" MW_IPC_F_TZ
               "\":\"%s\",\"" MW_IPC_F_LOCALE "\":\"%s\",\"" MW_IPC_F_LAT
               "\":\"%s\",\"" MW_IPC_F_LON "\":\"%s\",\"" MW_IPC_F_COUNTRY
               "\":\"%s\",\"" MW_IPC_F_SEED "\":%llu,\"" MW_IPC_F_MODE
               "\":%d}",
               (unsigned long long)id, e_profile, e_tz, e_locale, e_lat,
               e_lon, e_country, (unsigned long long)fp_seed,
               d->browser_mode);
}

static void reply_browser_status(mw_win_daemon *d, struct out *o, uint64_t id)
{
    char profile_name[MW_PROFILE_NAME_MAX] = "";
    char tz[MW_TZ_ID_MAX] = "";
    char tz_mode[16] = "";
    char locale[MW_PROFILE_LOCALE_MAX] = "";
    char geo_tz[MW_GEO_TEXT_MAX] = "";
    char lat[24] = "", lon[24] = "";
    char e_profile[MW_PROFILE_NAME_MAX * 2 + 8];
    char e_tz[MW_TZ_ID_MAX * 2 + 8];
    char e_mode[32];
    char e_locale[MW_PROFILE_LOCALE_MAX * 2 + 8];
    char e_country[MW_GEO_COUNTRY_MAX * 2 + 8];
    char e_region[MW_GEO_TEXT_MAX * 2 + 8];
    char e_city[MW_GEO_TEXT_MAX * 2 + 8];
    char e_geotz[MW_GEO_TEXT_MAX * 2 + 8];
    const char *ip = (d->state.flags & MW_IPSTATE_VALID)
                         ? d->state.ip.address
                         : "";
    int has_geo = d->geo_valid && mw_geo_has_data(&d->geo);
    const char *country = has_geo ? d->geo.country : "";
    const mw_profile *profile = mw_profile_match(&d->profiles, ip, country);

    if (profile) {
        (void)snprintf(profile_name, sizeof profile_name, "%s",
                       profile->name);
        (void)snprintf(locale, sizeof locale, "%s", profile->locale);
        (void)snprintf(tz_mode, sizeof tz_mode, "%s",
                       mw_tz_mode_name(profile->tz_mode));
        if (profile->tz_mode == MW_TZ_CUSTOM)
            browser_tz_out(profile->tz, tz, sizeof tz);
        else if (profile->tz_mode == MW_TZ_FOLLOW_IP && d->geo_valid)
            browser_tz_out(d->geo.timezone, tz, sizeof tz);
    } else if (has_geo && d->geo.timezone[0]) {
        browser_tz_out(d->geo.timezone, tz, sizeof tz);
        (void)snprintf(tz_mode, sizeof tz_mode, "%s", "follow-ip");
    }
    if (has_geo) {
        (void)snprintf(geo_tz, sizeof geo_tz, "%s", d->geo.timezone);
        if (d->geo.has_coords) {
            (void)snprintf(lat, sizeof lat, "%.4f", d->geo.lat);
            (void)snprintf(lon, sizeof lon, "%.4f", d->geo.lon);
        }
    }
    daemon_json_escape(e_profile, sizeof e_profile, profile_name,
                       strlen(profile_name));
    daemon_json_escape(e_tz, sizeof e_tz, tz, strlen(tz));
    daemon_json_escape(e_mode, sizeof e_mode, tz_mode, strlen(tz_mode));
    daemon_json_escape(e_locale, sizeof e_locale, locale, strlen(locale));
    daemon_json_escape(e_country, sizeof e_country, country, strlen(country));
    daemon_json_escape(e_region, sizeof e_region,
                       has_geo ? d->geo.region : "",
                       strlen(has_geo ? d->geo.region : ""));
    daemon_json_escape(e_city, sizeof e_city, has_geo ? d->geo.city : "",
                       strlen(has_geo ? d->geo.city : ""));
    daemon_json_escape(e_geotz, sizeof e_geotz, geo_tz, strlen(geo_tz));
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
               "\":1,\"" MW_IPC_F_MODE "\":%d,\"" MW_IPC_F_LAST_SEEN
               "\":%llu,\"" MW_IPC_F_CONTEXTS "\":%llu,\""
               MW_IPC_F_VISITS "\":%llu,\"" MW_IPC_F_VERSION "\":\"%s\",\""
               MW_IPC_F_IP "\":\"%s\",\"" MW_IPC_F_FAMILY "\":%d,\""
               MW_IPC_F_TUNNEL "\":%d,\"" MW_IPC_F_COUNTRY "\":\"%s\",\""
               MW_IPC_F_REGION "\":\"%s\",\"" MW_IPC_F_CITY "\":\"%s\",\""
               MW_IPC_F_TIMEZONE "\":\"%s\",\"" MW_IPC_F_LAT "\":\"%s\",\""
               MW_IPC_F_LON "\":\"%s\",\"" MW_IPC_F_PROFILE "\":\"%s\",\""
               MW_IPC_F_TZ "\":\"%s\",\"" MW_IPC_F_TZ_MODE "\":\"%s\",\""
               MW_IPC_F_LOCALE "\":\"%s\"}",
               (unsigned long long)id, d->browser_mode, d->ext_last_seen,
               d->ext_contexts, d->ext_visits, mw_version(), ip,
               (d->state.flags & MW_IPSTATE_VALID) ? (int)d->state.ip.family
                                                   : 0,
               d->state.tunnel ? 1 : 0, e_country, e_region, e_city,
               e_geotz, lat, lon, e_profile, e_tz, e_mode, e_locale);
}

static void handle_site_visit(mw_win_daemon *d, struct out *o,
                              const mw_json_obj *req, uint64_t id)
{
    const char *host_in = mw_json_str(req, MW_IPC_F_HOST);
    char host[254];
    char site[MW_HISTORY_HOST_MAX];
    const char *now_ip;
    const mw_history_site *seen;
    int blocked = 0, checked = 0;

    if (!host_in || !browser_host_ok(host_in, host, sizeof host)) {
        reply_error(o, id, "bad host");
        return;
    }
    d->ext_visits++;
    d->ext_last_seen = d->ops->wall_s ? d->ops->wall_s(d->ctx) : 0;
    now_ip = (d->state.flags & MW_IPSTATE_VALID) ? d->state.ip.address : "";
    site[0] = '\0';
    if (d->browser_mode != 0 && !d->history.locked && now_ip[0] &&
        mw_psl_registrable(host, site, sizeof site) == MW_PSL_OK &&
        strlen(site) < MW_HISTORY_HOST_MAX &&
        !daemon_host_exempt(d, host)) {
        int allow = allow_find(d, site);
        int allowed_once = 0;

        checked = 1;
        if (allow >= 0) {
            if (d->allow_visits[allow] == 0) {
                d->allow_visits[allow] = 1;
                allowed_once = 1;
            } else {
                allow_remove_at(d, (size_t)allow);
                daemon_sync_dns_rules(d);
            }
        }
        if (!allowed_once) {
            seen = mw_history_find(&d->history, site);
            if (seen && seen->ip[0] && strcmp(seen->ip, now_ip) != 0) {
                daemon_on_site(d, site, seen->ip, now_ip);
                blocked = 1;
            } else if (!seen) {
                daemon_on_site(d, site, NULL, now_ip);
            } else if (strcmp(site, d->mismatch_site) == 0) {
                d->mismatch_site[0] = '\0';
                (void)snprintf(d->mismatch_outcome,
                               sizeof d->mismatch_outcome, "%s", "resolved");
            }
        }
    }
    {
        char esite[MW_HISTORY_HOST_MAX * 2 + 8];
        char esip[MW_HISTORY_IP_MAX * 2 + 8];
        char enip[MW_HISTORY_IP_MAX * 2 + 8];
        char esw[sizeof d->mismatch_seen_where * 2 + 8];
        char enw[sizeof d->mismatch_now_where * 2 + 8];

        daemon_json_escape(esite, sizeof esite,
                           blocked ? d->mismatch_site : "",
                           strlen(blocked ? d->mismatch_site : ""));
        daemon_json_escape(esip, sizeof esip,
                           blocked ? d->mismatch_seen_ip : "",
                           strlen(blocked ? d->mismatch_seen_ip : ""));
        daemon_json_escape(enip, sizeof enip,
                           blocked ? d->mismatch_now_ip : "",
                           strlen(blocked ? d->mismatch_now_ip : ""));
        daemon_json_escape(esw, sizeof esw,
                           blocked ? d->mismatch_seen_where : "",
                           strlen(blocked ? d->mismatch_seen_where : ""));
        daemon_json_escape(enw, sizeof enw,
                           blocked ? d->mismatch_now_where : "",
                           strlen(blocked ? d->mismatch_now_where : ""));
        out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
                   "\":1,\"" MW_IPC_F_BLOCKED "\":%d,\"" MW_IPC_F_CHECKED
                   "\":%d,\"" MW_IPC_F_SEQ "\":%llu,\"" MW_IPC_F_SITE
                   "\":\"%s\",\"" MW_IPC_F_SEEN_IP "\":\"%s\",\""
                   MW_IPC_F_NOW_IP "\":\"%s\",\"" MW_IPC_F_SEEN_WHERE
                   "\":\"%s\",\"" MW_IPC_F_NOW_WHERE "\":\"%s\"}",
                   (unsigned long long)id, blocked, checked,
                   (unsigned long long)d->mismatch_seq, esite, esip, enip,
                   esw, enw);
    }
}

static void handle_site_action(mw_win_daemon *d, struct out *o,
                               const mw_json_obj *req, uint64_t id)
{
    const char *site = mw_json_str(req, MW_IPC_F_SITE);
    uint64_t mode;

    if (!mw_json_uint(req, MW_IPC_F_MODE, &mode) || mode > 2 ||
        !site_key_valid(site)) {
        reply_error(o, id, "invalid site action");
        return;
    }
    if (d->history.locked) {
        reply_error(o, id, "history locked");
        return;
    }
    if (!mismatch_is_current(d) || strcmp(site, d->mismatch_site) != 0) {
        const mw_history_site *seen =
            mode < 2 ? mw_history_find(&d->history, site) : NULL;
        const char *now_ip =
            (d->state.flags & MW_IPSTATE_VALID) ? d->state.ip.address : "";

        if (seen && seen->ip[0] && now_ip[0] &&
            strcmp(seen->ip, now_ip) == 0) {
            if (d->mismatch_site[0] != '\0' &&
                strcmp(site, d->mismatch_site) == 0) {
                d->mismatch_site[0] = '\0';
                (void)snprintf(d->mismatch_outcome,
                               sizeof d->mismatch_outcome, "%s", "resolved");
            }
            daemon_log(d, MW_LOG_INFO,
                       "site check: %s already matches current IP"
                       " (late action ignored)", site);
            reply_ok(o, id);
            return;
        }
        reply_error(o, id, "no such mismatch");
        return;
    }
    if (mode == 0) {
        int existing = allow_find(d, site);

        if (existing >= 0) {
            d->allow_visits[existing] = 0;
        } else {
            if (d->allow_count == MW_DNS_ALLOW_MAX) {
                reply_error(o, id, "too many allowed sites");
                return;
            }
            (void)snprintf(d->allow_sites[d->allow_count],
                           sizeof d->allow_sites[0], "%s", site);
            d->allow_visits[d->allow_count] = 0;
            d->allow_count++;
        }
        daemon_log(d, MW_LOG_INFO, "site check: %s allowed once", site);
    } else if (mode == 1) {
        mw_err rc;

        if (d->mismatch_now_ip[0] == '\0') {
            reply_error(o, id, "cannot remember site");
            return;
        }
        rc = mw_history_put_save(&d->history, site, d->mismatch_now_ip);
        if (!mw_err_committed(rc)) {
            reply_error(o, id, "cannot remember site");
            return;
        }
        if (rc == MW_ERR_DURABILITY)
            daemon_log(d, MW_LOG_WARN,
                       "site history saved but durability unconfirmed");
        daemon_log(d, MW_LOG_INFO, "site check: %s remembered with %s", site,
                   d->mismatch_now_ip);
    } else {
        mw_rule rule;
        size_t i;

        memset(&rule, 0, sizeof rule);
        rule.match = MW_RULE_SITE;
        (void)snprintf(rule.pattern, sizeof rule.pattern, "%s", site);
        rule.action = MW_RULE_BLOCK;
        for (i = 0; i < d->rules.count; i++) {
            if (d->rules.items[i].match == MW_RULE_SITE &&
                d->rules.items[i].action == MW_RULE_BLOCK &&
                strcmp(d->rules.items[i].pattern, site) == 0)
                break;
        }
        if (i == d->rules.count) {
            mw_err rc;

            if (d->rules.count == MW_RULE_MAX) {
                reply_error(o, id, "rule list is full");
                return;
            }
            d->rules.items[d->rules.count++] = rule;
            rc = mw_rules_save(d->rules_path, &d->rules);
            if (!mw_err_committed(rc)) {
                d->rules.count--;
                reply_error(o, id, "cannot save the block rule");
                return;
            }
            if (rc == MW_ERR_DURABILITY)
                daemon_log(d, MW_LOG_WARN,
                           "rules saved but durability unconfirmed");
        }
        daemon_log(d, MW_LOG_WARN, "site check: %s blocked by a new rule",
                   site);
    }
    (void)snprintf(d->mismatch_outcome, sizeof d->mismatch_outcome, "%s",
                   mode == 0 ? "allow-once" : mode == 1 ? "remember"
                                                            : "block");
    d->mismatch_site[0] = '\0';
    daemon_apply_rules(d);
    reply_ok(o, id);
}

static void handle_set_browser_mode(mw_win_daemon *d, struct out *o,
                                    const mw_json_obj *req, uint64_t id)
{
    uint64_t mode;
    int old = d->browser_mode;
    mw_err rc;

    if (!mw_json_uint(req, MW_IPC_F_MODE, &mode) || mode > 3) {
        reply_error(o, id, "invalid browser mode");
        return;
    }
    d->browser_mode = (int)mode;
    rc = daemon_persist(d);
    if (!mw_err_committed(rc)) {
        d->browser_mode = old;
        reply_error(o, id, "cannot save settings");
        return;
    }
    daemon_log(d, MW_LOG_INFO, "browser mode changed over ipc: %llu",
               (unsigned long long)mode);
    reply_ok(o, id);
}

static void reply_geo_settings(mw_win_daemon *d, struct out *o, uint64_t id)
{
    char eu[MW_GEO_URL_MAX * 2 + 8];
    char ep[MW_GEO_PATH_MAX * 2 + 8];

    daemon_json_escape(eu, sizeof eu, d->geo_url_text,
                       strlen(d->geo_url_text));
    daemon_json_escape(ep, sizeof ep, d->geodb_path_text,
                       strlen(d->geodb_path_text));
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
               "\":1,\"" MW_IPC_F_MODE "\":%d,\"" MW_IPC_F_URL
               "\":\"%s\",\"" MW_IPC_F_PATH "\":\"%s\"}",
               (unsigned long long)id, d->geo_mode, eu, ep);
}

static void handle_geo_settings(mw_win_daemon *d, struct out *o,
                                const mw_json_obj *req, uint64_t id)
{
    uint64_t mode;
    const char *url, *path;
    void *newdb = NULL, *olddb;
    int old_mode, old_valid, old_pending;
    char old_url[MW_GEO_URL_MAX], old_path[MW_GEO_PATH_MAX];
    mw_geo old_geo;
    unsigned old_gen;
    mw_err rc;

    if (!mw_json_uint(req, MW_IPC_F_MODE, &mode) || mode > 2 ||
        (url = mw_json_str(req, MW_IPC_F_URL)) == NULL ||
        (path = mw_json_str(req, MW_IPC_F_PATH)) == NULL) {
        reply_error(o, id, "invalid geo settings");
        return;
    }
    if (strlen(url) >= sizeof d->geo_url_text ||
        strlen(path) >= sizeof d->geodb_path_text ||
        daemon_has_control_chars(url) || daemon_has_control_chars(path)) {
        reply_error(o, id, "invalid geo settings");
        return;
    }
    if (mode == 1 && (strncmp(url, "https://", 8) != 0 ||
                      !strstr(url, "{ip}"))) {
        reply_error(o, id, "cannot change geo source");
        return;
    }
    if (mode == 2) {
        if (!path[0] || !d->ops->geo_db_open) {
            reply_error(o, id, "cannot change geo source");
            return;
        }
        if (d->ops->geo_db_open(d->ctx, path, &newdb) != MW_OK) {
            reply_error(o, id, "cannot change geo source");
            return;
        }
    }
    old_mode = d->geo_mode;
    old_valid = d->geo_valid;
    old_pending = d->geo_pending;
    old_gen = d->geo_gen;
    old_geo = d->geo;
    olddb = d->geodb;
    (void)snprintf(old_url, sizeof old_url, "%s", d->geo_url_text);
    (void)snprintf(old_path, sizeof old_path, "%s", d->geodb_path_text);

    d->geo_mode = (int)mode;
    d->geodb = newdb;
    (void)snprintf(d->geo_url_text, sizeof d->geo_url_text, "%s", url);
    (void)snprintf(d->geodb_path_text, sizeof d->geodb_path_text, "%s",
                   path);
    rc = daemon_persist(d);
    if (!mw_err_committed(rc)) {
        d->geo_mode = old_mode;
        d->geo_valid = old_valid;
        d->geo_pending = old_pending;
        d->geo_gen = old_gen;
        d->geo = old_geo;
        d->geodb = olddb;
        (void)snprintf(d->geo_url_text, sizeof d->geo_url_text, "%s",
                       old_url);
        (void)snprintf(d->geodb_path_text, sizeof d->geodb_path_text, "%s",
                       old_path);
        if (newdb && d->ops->geo_db_close)
            d->ops->geo_db_close(d->ctx, newdb);
        reply_error(o, id, "cannot save settings");
        return;
    }
    if (olddb && olddb != newdb && d->ops->geo_db_close)
        d->ops->geo_db_close(d->ctx, olddb);
    d->geo_gen++;
    d->geo_pending = 0;
    d->geo_valid = 0;
    memset(&d->geo, 0, sizeof d->geo);
    daemon_cancel_geo_job(d);
    daemon_sync_dns_rules(d);
    daemon_log(d, MW_LOG_INFO, "geo source changed over ipc: %s",
               mode == 2 ? "offline database" :
               mode == 1 ? "online endpoint" : "off");
    reply_ok(o, id);
    if (mode != 0)
        daemon_fetch_geo(d);
}

static void reply_reputation_settings(mw_win_daemon *d, struct out *o,
                                      uint64_t id)
{
    unsigned long long now =
        (unsigned long long)(d->ops->mono_ms ? d->ops->mono_ms(d->ctx) / 1000
                                             : 0);
    unsigned long long age = 0;
    int current = daemon_reputation_current(d);
    int running = daemon_reputation_running(d);
    size_t i;

    if (current && now > d->reputation.at)
        age = now - d->reputation.at;
    out_printf(o,
               "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\""
               MW_IPC_F_ENABLED "\":%d,\"" MW_IPC_F_COUNT "\":%llu",
               (unsigned long long)id, d->reputation_enabled,
               (unsigned long long)d->reputation_count);
    for (i = 0; i < d->reputation_count; i++) {
        char eu[MW_REPUTATION_URL_MAX * 2 + 8];

        daemon_json_escape(eu, sizeof eu, d->reputation_urls[i],
                           strlen(d->reputation_urls[i]));
        out_printf(o, ",\"" MW_IPC_F_URL_PREFIX "%llu\":\"%s\"",
                   (unsigned long long)i, eu);
    }
    {
        char ed[MW_REPUTATION_DETAIL_MAX * 2 + 8];
        char eip[MW_IP_TEXT_MAX * 2 + 8];

        daemon_json_escape(ed, sizeof ed, current ? d->reputation.detail : "",
                           strlen(current ? d->reputation.detail : ""));
        daemon_json_escape(eip, sizeof eip, current ? d->reputation.ip : "",
                           strlen(current ? d->reputation.ip : ""));
        out_printf(o,
                   ",\"" MW_IPC_F_RESULT "\":\"%s\",\"" MW_IPC_F_DETAIL
                   "\":\"%s\",\"" MW_IPC_F_IP "\":\"%s\",\""
                   MW_IPC_F_CHECKED "\":%d,\"" MW_IPC_F_AGE "\":%llu,\""
                   MW_IPC_F_AT "\":%llu,\"" MW_IPC_F_RUNNING "\":%d}",
                   daemon_reputation_name(d), ed, eip, current ? 1 : 0,
                   current ? age : 0, current ? d->reputation.at : 0,
                   running ? 1 : 0);
    }
}

static void handle_set_reputation(mw_win_daemon *d, struct out *o,
                                  const mw_json_obj *req, uint64_t id)
{
    char urls[MW_REPUTATION_SOURCES_MAX][MW_REPUTATION_URL_MAX];
    char old_urls[MW_REPUTATION_SOURCES_MAX][MW_REPUTATION_URL_MAX];
    uint64_t enabled, count, i;
    int old_enabled = d->reputation_enabled;
    size_t old_count = d->reputation_count;
    mw_err rc;

    if (!mw_json_uint(req, MW_IPC_F_ENABLED, &enabled) || enabled > 1 ||
        !mw_json_uint(req, MW_IPC_F_COUNT, &count) ||
        count > MW_REPUTATION_SOURCES_MAX || (enabled && count == 0)) {
        reply_error(o, id, "invalid reputation settings");
        return;
    }
    for (i = 0; i < count; i++) {
        char key[48];
        const char *url;

        (void)snprintf(key, sizeof key, MW_IPC_F_URL_PREFIX "%llu",
                       (unsigned long long)i);
        url = mw_json_str(req, key);
        if (!url || !mw_reputation_url_valid(url)) {
            reply_error(o, id, "invalid reputation source");
            return;
        }
        (void)snprintf(urls[i], sizeof urls[i], "%s", url);
    }
    for (i = 0; i < old_count; i++)
        (void)snprintf(old_urls[i], sizeof old_urls[i], "%s",
                       d->reputation_urls[i]);
    for (i = 0; i < count; i++)
        (void)snprintf(d->reputation_urls[i], sizeof d->reputation_urls[i],
                       "%s", urls[i]);
    for (i = count; i < MW_REPUTATION_SOURCES_MAX; i++)
        d->reputation_urls[i][0] = '\0';
    d->reputation_count = (size_t)count;
    d->reputation_enabled = (int)enabled;
    rc = daemon_persist(d);
    if (!mw_err_committed(rc)) {
        d->reputation_enabled = old_enabled;
        d->reputation_count = old_count;
        for (i = 0; i < old_count; i++)
            (void)snprintf(d->reputation_urls[i],
                           sizeof d->reputation_urls[i], "%s", old_urls[i]);
        for (i = old_count; i < MW_REPUTATION_SOURCES_MAX; i++)
            d->reputation_urls[i][0] = '\0';
        reply_error(o, id, "cannot save settings");
        return;
    }
    d->rep_gen++;
    d->rep_pending = 0;
    memset(&d->reputation, 0, sizeof d->reputation);
    daemon_cancel_reputation_job(d);
    daemon_sync_dns_rules(d);
    daemon_log(d, MW_LOG_INFO,
               "reputation check changed over ipc: enabled=%llu,"
               " %llu source(s)",
               (unsigned long long)enabled, (unsigned long long)count);
    reply_ok(o, id);
    if (d->reputation_enabled)
        daemon_fetch_reputation(d);
}

static void reply_selftest(mw_win_daemon *d, struct out *o,
                           const mw_json_obj *req, uint64_t id)
{
    char buf[4096];
    size_t len = 0;
    mw_err rc = mw_win_daemon_selftest_json(d, req, id, buf, sizeof buf,
                                            &len);

    if (rc != MW_OK || len == 0) {
        reply_error(o, id, "self-test reply too large");
        return;
    }
    out_printf(o, "%s", buf);
}

static void handle_ip_check(mw_win_daemon *d, struct out *o, uint64_t id)
{
    if (d->endpoint_count == 0) {
        reply_error(o, id, "no IP check endpoints");
        return;
    }
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
               "\":1,\"" MW_IPC_F_RESULT "\":\"started\"}",
               (unsigned long long)id);
    if (!o->err && !d->ip_job)
        d->next_check_ms = 0;
}

static void handle_reputation_run(mw_win_daemon *d, struct out *o,
                                  uint64_t id)
{
    if (!d->reputation_enabled || d->reputation_count == 0) {
        reply_error(o, id, "reputation check is off");
        return;
    }
    if ((d->state.flags & MW_IPSTATE_VALID) == 0) {
        reply_error(o, id, "no public IP known yet");
        return;
    }
    out_printf(o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
               "\":1,\"" MW_IPC_F_RESULT "\":\"started\"}",
               (unsigned long long)id);
    if (!o->err)
        daemon_fetch_reputation(d);
}

static void handle_set_dns(mw_win_daemon *d, struct out *o,
                           const mw_json_obj *req, uint64_t id)
{
    uint64_t enabled, mode, takeover;
    const char *listen, *upstream, *doh, *dot;
    mw_err rc;

    if (!mw_json_uint(req, MW_IPC_F_ENABLED, &enabled) || enabled > 1 ||
        !mw_json_uint(req, MW_IPC_F_MODE, &mode) || mode > 2 ||
        !mw_json_uint(req, MW_IPC_F_TAKEOVER, &takeover) || takeover > 1 ||
        (listen = mw_json_str(req, MW_IPC_F_LISTEN)) == NULL ||
        (upstream = mw_json_str(req, MW_IPC_F_UPSTREAM)) == NULL ||
        (doh = mw_json_str(req, MW_IPC_F_DOH)) == NULL ||
        (dot = mw_json_str(req, MW_IPC_F_DOT)) == NULL) {
        reply_error(o, id, "invalid dns settings");
        return;
    }
    rc = daemon_set_dns(d, (int)enabled, (int)mode, listen, upstream, doh,
                        dot, (int)takeover);
    if (rc != MW_OK && !mw_err_committed(rc)) {
        reply_error(o, id, "cannot change dns settings");
        return;
    }
    if (daemon_honor_local_disarm(d)) {
        reply_error(o, id, "local disarm in progress");
        return;
    }
    reply_ok(o, id);
}

static void handle_service_stop(mw_win_daemon *d, struct out *o,
                                uint64_t id, unsigned *flags)
{
    unsigned long long now = (unsigned long long)((d->ops->mono_ms
                                                       ? d->ops->mono_ms(d->ctx)
                                                       : 0));

    if (mw_daemon_core_service_stop_requested(&d->core)) {
        reply_error(o, id, "service stop already requested");
        return;
    }
    mw_daemon_core_request_service_stop(&d->core, (int64_t)now);
    daemon_log(d, MW_LOG_WARN, "background service stop requested over ipc");
    if (flags)
        *flags |= MW_WIN_DAEMON_FLAG_SERVICE_STOP;
    reply_ok(o, id);
}

/* --- Request entry point ---------------------------------------------- */

/* These commands cross a privilege boundary or run/config a privileged helper
 * from the LocalSystem service. An allowlisted medium-integrity user token
 * must not be sufficient even when its SID appears in users.conf. */
static int command_requires_admin(const char *cmd)
{
    return strcmp(cmd, MW_IPC_CMD_SET_RECONNECT) == 0 ||
           strcmp(cmd, MW_IPC_CMD_RECONNECT_RUN) == 0 ||
           strcmp(cmd, MW_IPC_CMD_SERVICE_STOP) == 0 ||
           strcmp(cmd, MW_IPC_CMD_TZ_SET) == 0 ||
           strcmp(cmd, MW_IPC_CMD_TZ_RESTORE) == 0 ||
           strcmp(cmd, MW_IPC_CMD_TZ_SETTINGS) == 0 ||
           strcmp(cmd, MW_IPC_CMD_SET_DNS) == 0 ||
           strcmp(cmd, MW_IPC_CMD_SET_GEO) == 0;
}

static int authorize_request(mw_win_daemon *d, const char *sid, int admin,
                             const char *cmd)
{
    if (command_requires_admin(cmd) && !admin)
        return 0;
    if (mw_ipc_auth_command_allowed(&d->auth, sid, cmd))
        return 1;
    if (!d->users_present && admin && daemon_cmd_restricted(cmd))
        return 1;
    return 0;
}

mw_err mw_win_daemon_request(mw_win_daemon *d, const char *peer_sid,
                             int peer_trusted, int peer_admin,
                             const void *body, size_t len, char *reply,
                             size_t cap, size_t *reply_len, unsigned *flags)
{
    mw_json_obj req;
    struct out o;
    const char *cmd;
    uint64_t id = 0;
    mw_err rc;

    if (!d || !reply || !reply_len)
        return MW_ERR_INVALID;
    *reply_len = 0;
    if (flags)
        *flags = 0;
    if (cap == 0)
        return MW_ERR_RANGE;
    if (!body && len > 0)
        return MW_ERR_INVALID;
    out_init(&o, reply, cap);
    if (!peer_trusted || !peer_sid || !peer_sid[0])
        return MW_ERR_PERM;
    (void)daemon_honor_local_disarm(d);
    rc = mw_json_parse(body, len, &req);
    if (rc != MW_OK) {
        reply_error_code(&o, 0, MW_IPC_CODE_BAD_REQUEST,
                         MW_IPC_ERR_BAD_REQUEST);
        goto done;
    }
    (void)mw_json_uint(&req, MW_IPC_F_ID, &id);
    cmd = mw_json_str(&req, MW_IPC_F_CMD);
    if (!cmd) {
        reply_error_code(&o, id, MW_IPC_CODE_MISSING_CMD,
                         MW_IPC_ERR_MISSING_CMD);
        goto done;
    }
    if (!cmd_known(cmd)) {
        reply_error_code(&o, id, MW_IPC_CODE_UNKNOWN_COMMAND,
                         MW_IPC_ERR_UNKNOWN_COMMAND);
        goto done;
    }
    if (!authorize_request(d, peer_sid, peer_admin, cmd)) {
        reply_error_code(&o, id, MW_IPC_CODE_COMMAND_NOT_ALLOWED,
                         MW_IPC_ERR_COMMAND_NOT_ALLOWED);
        goto done;
    }
    if (strcmp(cmd, MW_IPC_CMD_HELLO) == 0)
        reply_hello(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_STATUS) == 0)
        reply_status(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_EVENTS) == 0)
        reply_events(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_EVENTS_EXPORT) == 0)
        reply_events_export(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_UNSAFE_PERIODS) == 0)
        reply_unsafe_periods(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SELFTEST) == 0)
        reply_selftest(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_DIAGNOSTICS) == 0)
        reply_diagnostics(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SETTINGS) == 0)
        reply_settings(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SET_SETTINGS) == 0)
        handle_settings(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_IP_CHECK) == 0)
        handle_ip_check(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_KILL_SWITCH_SETTINGS) == 0)
        reply_kill_switch_settings(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SET_KILL_SWITCH) == 0)
        handle_kill_switch_settings(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_RECONNECT_SETTINGS) == 0)
        reply_reconnect_settings(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SET_RECONNECT) == 0)
        handle_reconnect_settings(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_RECONNECT_RUN) == 0)
        handle_reconnect_run(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_PROFILES) == 0)
        reply_profiles(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SET_PROFILES) == 0)
        handle_profiles(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_RULES) == 0)
        reply_rules(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SET_RULES) == 0)
        handle_rules(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_APPS) == 0)
        reply_apps(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SET_APPS) == 0)
        handle_apps(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_LAUNCH_PREP) == 0)
        reply_error(&o, id, "launch preparation is not supported on Windows");
    else if (strcmp(cmd, MW_IPC_CMD_APPEARANCE_SETTINGS) == 0)
        reply_appearance_settings(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SET_APPEARANCE) == 0)
        handle_appearance_settings(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_HISTORY_STATUS) == 0)
        reply_history(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_HISTORY_SITES) == 0)
        reply_sites(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_UNLOCK_HISTORY) == 0)
        handle_history_pass(d, &o, &req, id, 0);
    else if (strcmp(cmd, MW_IPC_CMD_CREATE_HISTORY) == 0)
        handle_history_pass(d, &o, &req, id, 1);
    else if (strcmp(cmd, MW_IPC_CMD_LOCK_HISTORY) == 0)
        handle_history_lock(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_FORGET_SITE) == 0)
        handle_forget(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_WIPE_HISTORY) == 0)
        handle_history_wipe(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SITE_MISMATCHES) == 0)
        reply_mismatch(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SITE_VISIT) == 0)
        handle_site_visit(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_SITE_ACTION) == 0)
        handle_site_action(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_BROWSER_CONTEXT) == 0)
        handle_browser_context(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_BROWSER_STATUS) == 0)
        reply_browser_status(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SET_BROWSER_MODE) == 0)
        handle_set_browser_mode(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_TZ_STATUS) == 0)
        reply_tz_status(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_TZ_SET) == 0)
        handle_tz_set(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_TZ_RESTORE) == 0)
        handle_tz_restore(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_TZ_SETTINGS) == 0)
        handle_tz_settings(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_DNS_SETTINGS) == 0)
        reply_dns_settings(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SET_DNS) == 0)
        handle_set_dns(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_GEO_SETTINGS) == 0)
        reply_geo_settings(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SET_GEO) == 0)
        handle_geo_settings(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_REPUTATION_SETTINGS) == 0)
        reply_reputation_settings(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SET_REPUTATION) == 0)
        handle_set_reputation(d, &o, &req, id);
    else if (strcmp(cmd, MW_IPC_CMD_REPUTATION_RUN) == 0)
        handle_reputation_run(d, &o, id);
    else if (strcmp(cmd, MW_IPC_CMD_SUBSCRIBE) == 0) {
        if (!flags || !mw_win_daemon_subscribers_reserve(d, peer_sid)) {
            reply_error_code(&o, id, MW_IPC_CODE_TOO_MANY_SUBSCRIBERS,
                             MW_IPC_ERR_TOO_MANY_SUBSCRIBERS);
        } else {
            out_printf(&o, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
                       "\":1,\"" MW_IPC_F_SUBSCRIBED "\":1}",
                       (unsigned long long)id);
            if (o.err)
                mw_win_daemon_subscribers_release(d, peer_sid);
            else
                *flags |= MW_WIN_DAEMON_FLAG_SUBSCRIBED;
        }
    } else if (strcmp(cmd, MW_IPC_CMD_PAUSE) == 0 ||
               strcmp(cmd, MW_IPC_CMD_RESUME) == 0 ||
               strcmp(cmd, MW_IPC_CMD_PANIC) == 0)
        handle_ks_command(d, &o, &req, cmd, id);
    else if (strcmp(cmd, MW_IPC_CMD_SERVICE_STOP) == 0)
        handle_service_stop(d, &o, id, flags);

done:
    if (o.err)
        return MW_ERR_RANGE;
    *reply_len = o.len;
    return MW_OK;
}
