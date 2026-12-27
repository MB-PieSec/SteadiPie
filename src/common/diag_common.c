/* Portable diagnostics formatting and IP redaction (D9). */
#include <mw/branding.h>
#include <mw/diagnostics.h>
#include <mw/ipcheck.h>
#include <mw/version.h>
#include <stdio.h>
#include <string.h>

const char *mw_diag_status_name(mw_diag_status status)
{
    return status == MW_DIAG_PASS ? "PASS"
           : status == MW_DIAG_WARN ? "WARN" : "FAIL";
}


static int match_v4(const char *s, size_t *len)
{
    size_t i = 0, groups = 0;
    mw_public_ip ip;

    while (groups < 4) {
        size_t digits = 0;

        while (s[i] >= '0' && s[i] <= '9' && digits < 3) {
            i++;
            digits++;
        }
        if (digits == 0)
            return 0;
        if (s[i] >= '0' && s[i] <= '9')
            return 0;
        groups++;
        if (groups < 4) {
            if (s[i] != '.')
                return 0;
            i++;
        }
    }
    if (mw_ip_parse(s, i, &ip) != MW_OK || ip.family != MW_IP_V4)
        return 0;
    *len = i;
    return 1;
}

static int hexish(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static int match_v6(const char *s, size_t *len)
{
    size_t max = 0, n;
    mw_public_ip ip;

    while (max < 45 &&
           (hexish(s[max]) || s[max] == ':' || s[max] == '.'))
        max++;
    for (n = max; n >= 2; n--) {
        char tmp[64];

        memcpy(tmp, s, n);
        tmp[n] = '\0';
        while (n > 2 && tmp[n - 1] == '.')
            tmp[--n] = '\0';
        if (strchr(tmp, ':') != NULL &&
            mw_ip_parse(tmp, strlen(tmp), &ip) == MW_OK &&
            ip.family == MW_IP_V6) {
            *len = strlen(tmp);
            return *len > 0;
        }
    }
    return 0;
}

void mw_diag_redact_ips(const char *in, char *out, size_t cap)
{
    size_t oi = 0;
    const char *p = in ? in : "";

    if (!out || cap == 0)
        return;
    while (*p && oi + 1 < cap) {
        size_t len = 0;

        if (*p >= '0' && *p <= '9' && match_v4(p, &len)) {
            const char *rep = "<redacted-ip>";

            while (*rep && oi + 1 < cap)
                out[oi++] = *rep++;
            p += len;
            continue;
        }
        if ((hexish(*p) || *p == ':') && match_v6(p, &len)) {
            const char *rep = "<redacted-ip>";

            while (*rep && oi + 1 < cap)
                out[oi++] = *rep++;
            p += len;
            continue;
        }
        out[oi++] = *p++;
    }
    out[oi] = '\0';
}

static void filter_log_tail(const char *in, char *out, size_t cap)
{
    size_t oi = 0;
    const char *p = in ? in : "";

    if (!out || cap == 0)
        return;
    while (*p) {
        const char *end = strchr(p, '\n');
        size_t len = end ? (size_t)(end - p + 1) : strlen(p);
        char line[2048];
        size_t cp = len < sizeof line - 1 ? len : sizeof line - 1;

        memcpy(line, p, cp);
        line[cp] = '\0';
        if (len < sizeof line && strstr(line, "site check:") == NULL &&
            strstr(line, "site history") == NULL && oi + len + 1 < cap) {
            memcpy(out + oi, line, len);
            oi += len;
        }
        if (!end)
            break;
        p = end + 1;
    }
    out[oi] = '\0';
}

int mw_diag_bundle_format(const mw_diag_bundle_input *in, char *out,
                          size_t cap)
{
    char state[2048], ifaces[2048], rules[1024], logs[MW_DIAG_BUNDLE_MAX];
    char filtered[MW_DIAG_BUNDLE_MAX];
    int n;

    if (!in || !out || cap == 0)
        return 0;
    filter_log_tail(in->log_tail ? in->log_tail : "", filtered,
                    sizeof filtered);
    if (in->include_ips) {
        (void)snprintf(state, sizeof state, "%s",
                       in->state_summary ? in->state_summary : "");
        (void)snprintf(ifaces, sizeof ifaces, "%s",
                       in->interfaces ? in->interfaces : "");
        (void)snprintf(rules, sizeof rules, "%s",
                       in->ruleset_summary ? in->ruleset_summary : "");
        (void)snprintf(logs, sizeof logs, "%s", filtered);
    } else {
        mw_diag_redact_ips(in->state_summary ? in->state_summary : "", state,
                           sizeof state);
        mw_diag_redact_ips(in->interfaces ? in->interfaces : "", ifaces,
                           sizeof ifaces);
        mw_diag_redact_ips(in->ruleset_summary ? in->ruleset_summary : "",
                           rules, sizeof rules);
        mw_diag_redact_ips(filtered, logs, sizeof logs);
    }
    n = snprintf(out, cap,
        "%s diagnostics (redacted%s)\n"
        "ui_version=%s\ndaemon_version=%s\n"
        "--- state ---\n%s\n"
        "--- interfaces ---\n%s\n"
        "--- ruleset summary ---\n%s\n"
        "--- last log lines ---\n%s\n",
        MW_PRODUCT_NAME, in->include_ips ? ", IPs included by user choice" :
        ", IPs removed", in->ui_version ? in->ui_version : mw_version(),
        in->daemon_version && in->daemon_version[0] ? in->daemon_version :
        "unknown", state,
        ifaces[0] ? ifaces : "(none)",
        rules[0] ? rules : "(unknown)", logs);
    if (n < 0)
        return 0;
    if ((size_t)n >= cap) {
        if (cap > 4)
            memcpy(out + cap - 4, "...", 4);
        return 0;
    }
    return 1;
}
