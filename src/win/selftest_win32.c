/* Windows leak self-test (F13 / WP11b-6): gathers the daemon's observed
 * state into mw_leak_input and formats one paged selftest reply. */
#include "win_daemon_state.h"
#include <mw/branding.h>
#include <mw/leakcheck.h>
#include <mw/mem.h>
#include <mw/netmon.h>
#include <stdio.h>
#include <string.h>

static int selftest_iface_is_tunnel(const char *name)
{
    mw_iface *list = NULL;
    size_t count = 0, i;
    int found = 0, tunnel = 0;

    if (!name || !name[0])
        return 0;
    if (mw_iface_list(&list, &count) == MW_OK) {
        for (i = 0; i < count; i++) {
            if (strcmp(list[i].name, name) == 0) {
                found = 1;
                tunnel = list[i].kind == MW_IFACE_TUNNEL;
                break;
            }
        }
        mw_iface_list_free(list);
    }
    if (!found)
        tunnel = mw_iface_classify(name) == MW_IFACE_TUNNEL;
    return tunnel;
}

static const mw_profile *selftest_expected_tz(const mw_win_daemon *d,
                                              char *out, size_t cap)
{
    const char *ip = (d->state.flags & MW_IPSTATE_VALID)
                         ? d->state.ip.address
                         : "";
    const char *country = d->geo_valid ? d->geo.country : "";
    const mw_profile *p = mw_profile_match(&d->profiles, ip, country);

    out[0] = '\0';
    if (!p || !d->tz_follow_profile)
        return p;
    if (p->tz_mode == MW_TZ_SYSTEM) {
        const char *orig = d->tz.original[0] ? d->tz.original
                                             : d->tz_saved_original;

        if (orig[0])
            (void)snprintf(out, cap, "%s", orig);
    } else if (p->tz_mode == MW_TZ_CUSTOM) {
        if (!daemon_tz_resolve(p->tz, out, cap))
            out[0] = '\0';
    } else if (p->tz_mode == MW_TZ_FOLLOW_IP && d->geo_valid &&
               d->geo.timezone[0]) {
        if (!daemon_tz_resolve(d->geo.timezone, out, cap))
            out[0] = '\0';
    }
    return p;
}

mw_err mw_win_daemon_selftest_json(mw_win_daemon *d, const mw_json_obj *req,
                                   uint64_t id, char *out, size_t cap,
                                   size_t *out_len)
{
    mw_leak_input in;
    mw_leak_check checks[MW_LEAK_MAX];
    mw_leak_check one;
    mw_public_ip none;
    const mw_profile *profile;
    char esc[MW_LEAK_FIX_MAX * 2 + 8];
    char buf[4096];
    size_t base = 0, i, used = 0;
    unsigned passed = 0, failed = 0, warned = 0, skipped = 0;
    uint64_t drill = 0, index = 0, total;
    int n;

    if (!d || !req || !out || cap == 0 || !out_len)
        return MW_ERR_INVALID;
    *out_len = 0;
    memset(&in, 0, sizeof in);
    memset(&none, 0, sizeof none);
    in.ip_known = (d->state.flags & MW_IPSTATE_VALID) != 0;
    if (in.ip_known) {
        (void)snprintf(in.ip, sizeof in.ip, "%s", d->state.ip.address);
        in.ip_family = d->state.ip.family == MW_IP_V6 ? 6 : 4;
    }
    in.via_tunnel = d->state.tunnel;
    if (d->ks_enabled)
        (void)snprintf(in.expected, sizeof in.expected, "%s",
                       mw_ksctl_expected(&d->ksctl)->address);
    in.ipv6_found = mw_iface_public_ipv6(in.ipv6_iface,
                                        sizeof in.ipv6_iface, in.ipv6_addr,
                                        sizeof in.ipv6_addr);
    if (in.ipv6_found)
        in.ipv6_tunnel = selftest_iface_is_tunnel(in.ipv6_iface);
    in.ks_enabled = d->ks_enabled;
    in.ks_state = d->ks_enabled
                      ? mw_ks_state_name(mw_ksctl_state(&d->ksctl))
                      : "unknown";
    if (d->fw) {
        int armed = 0;
        mw_err frc = mw_fw_is_armed(d->fw, &armed);

        if (frc == MW_OK)
            in.fw_armed = armed;
        else {
            in.fw_probe_error = 1;
            daemon_log(d, MW_LOG_WARN,
                       "self-test: cannot read firewall state: %s",
                       mw_strerror(frc));
        }
    }
    in.dns_up = d->dns != NULL;
    in.dns_takeover_requested = d->dns_takeover;
    in.dns_takeover_active = d->dns_takeover_active;
    in.dns_degraded = d->dns_rollback_failed || d->dns_last_error[0] != '\0' ||
                      (d->dns_takeover && !d->dns_takeover_active);
    (void)snprintf(in.dns_state, sizeof in.dns_state,
                   "Windows interface DNS: requested=%d active=%d"
                   " rollback_failed=%d%s%.100s",
                   d->dns_takeover, d->dns_takeover_active,
                   d->dns_rollback_failed,
                   d->dns_last_error[0] ? "; " : "", d->dns_last_error);
    {
        const char *upstream = d->dns_mode == 1 ? d->dns_doh_text
                               : d->dns_mode == 2 ? d->dns_dot_text
                                                  : d->dns_upstream_text;

        (void)snprintf(in.dns_upstream, sizeof in.dns_upstream, "%s",
                       upstream);
    }
    if (d->ops->tz && d->ops->tz->get)
        (void)d->ops->tz->get(in.tz_current, sizeof in.tz_current);
    profile = selftest_expected_tz(d, in.tz_expected, sizeof in.tz_expected);
    if (profile) {
        (void)snprintf(in.profile_name, sizeof in.profile_name, "%s",
                       profile->name);
        (void)snprintf(in.profile_locale, sizeof in.profile_locale, "%s",
                       profile->locale);
    }
    in.browser_mode = d->browser_mode;
    in.ext_last_seen = d->ext_last_seen;
    in.now = d->ops->wall_s ? d->ops->wall_s(d->ctx) : 0;

    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &base);
    (void)mw_json_uint(req, MW_IPC_F_DRILL, &drill);
    total = base + (drill != 0 ? 1 : 0);
    (void)mw_json_uint(req, MW_IPC_F_INDEX, &index);
    if (index >= total) {
        const char *msg = "no such check";
        char esc_msg[64];

        daemon_json_escape(esc_msg, sizeof esc_msg, msg, strlen(msg));
        n = snprintf(out, cap,
                     "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK
                     "\":0,\"" MW_IPC_F_CODE "\":\"" MW_IPC_CODE_FAILED
                     "\",\"" MW_IPC_F_ERROR "\":\"%s\"}",
                     (unsigned long long)id, esc_msg);
        if (n <= 0 || (size_t)n >= cap)
            return MW_ERR_RANGE;
        *out_len = (size_t)n;
        return MW_OK;
    }
    if (index < base) {
        one = checks[index];
    } else {
        const mw_public_ip *expected =
            d->ks_enabled ? mw_ksctl_expected(&d->ksctl) : &none;

        mw_leakcheck_drill(&d->fw_cfg, expected, &one);
    }
    if (index == 0) {
        for (i = 0; i < base; i++) {
            switch (checks[i].status) {
            case MW_LEAK_PASS:
                passed++;
                break;
            case MW_LEAK_FAIL:
                failed++;
                break;
            case MW_LEAK_WARN:
                warned++;
                break;
            case MW_LEAK_SKIP:
                skipped++;
                break;
            }
        }
        daemon_log(d, failed ? MW_LOG_WARN : MW_LOG_INFO,
                   "self-test: %llu checks, %u passed, %u failed, %u warnings,"
                   " %u skipped%s", (unsigned long long)base, passed, failed,
                   warned, skipped, drill ? " (drill requested)" : "");
    }
    daemon_json_escape(esc, sizeof esc, one.name, strlen(one.name));
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\""
                 MW_IPC_F_COUNT "\":%llu,\"" MW_IPC_F_INDEX "\":%llu,\""
                 MW_IPC_F_NAME "\":\"%s\",\"" MW_IPC_F_STATUS "\":\"%s\"",
                 (unsigned long long)id, (unsigned long long)total,
                 (unsigned long long)index, esc,
                 mw_leak_status_name(one.status));
    if (n <= 0 || (size_t)n >= sizeof buf)
        return MW_ERR_RANGE;
    used = (size_t)n;
    daemon_json_escape(esc, sizeof esc, one.title, strlen(one.title));
    n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_TITLE
                 "\":\"%s\"", esc);
    if (n <= 0 || (size_t)n >= sizeof buf - used)
        return MW_ERR_RANGE;
    used += (size_t)n;
    daemon_json_escape(esc, sizeof esc, one.detail, strlen(one.detail));
    n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_DETAIL
                 "\":\"%s\"", esc);
    if (n <= 0 || (size_t)n >= sizeof buf - used)
        return MW_ERR_RANGE;
    used += (size_t)n;
    daemon_json_escape(esc, sizeof esc, one.fix, strlen(one.fix));
    n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_FIX
                 "\":\"%s\"}", esc);
    if (n <= 0 || (size_t)n >= sizeof buf - used)
        return MW_ERR_RANGE;
    used += (size_t)n;
    if (used >= cap)
        return MW_ERR_RANGE;
    memcpy(out, buf, used + 1);
    *out_len = used;
    return MW_OK;
}
