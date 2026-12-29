/* Portable diagnostics formatting and IP redaction (D9). */
#include <mw/branding.h>
#include <mw/diagnostics.h>
#include <mw/ipc.h>
#include <mw/ipcheck.h>
#include <mw/json.h>
#include <mw/version.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MW_DIAG_IPC_ID 53u
#define MW_DIAG_IPC_TIMEOUT_MS 15000

const char *mw_diag_status_name(mw_diag_status status)
{
    return status == MW_DIAG_PASS ? "PASS"
           : status == MW_DIAG_WARN ? "WARN" : "FAIL";
}

static void diag_field_sanitize(const char *in, char *out, size_t cap)
{
    const char *p = in ? in : "";
    size_t i = 0;

    if (!out || cap == 0)
        return;
    while (*p && i + 1 < cap) {
        unsigned char ch = (unsigned char)*p++;

        out[i++] = (ch < 0x20 || ch == 0x7f) ? ' ' : (char)ch;
    }
    out[i] = '\0';
}

int mw_diag_report_serialize(const mw_diag_report *r, char *out, size_t cap)
{
    char name[MW_DIAG_NAME_MAX], detail[MW_DIAG_TEXT_MAX];
    char fix[MW_DIAG_TEXT_MAX];
    size_t used = 0, i;

    if (!r || !out || cap == 0)
        return 0;
    out[0] = '\0';
    for (i = 0; i < r->count; i++) {
        const mw_diag_check *c = &r->checks[i];
        int n;

        diag_field_sanitize(c->name, name, sizeof name);
        diag_field_sanitize(c->detail, detail, sizeof detail);
        diag_field_sanitize(c->fix, fix, sizeof fix);
        n = snprintf(out + used, cap - used, "%s\t%s\t%s\t%s\n",
                     mw_diag_status_name(c->status), name, detail, fix);
        if (n < 0 || (size_t)n >= cap - used)
            return 0;
        used += (size_t)n;
    }
    return 1;
}

static int diag_status_parse(const char *s, mw_diag_status *out)
{
    if (strcmp(s, "PASS") == 0)
        *out = MW_DIAG_PASS;
    else if (strcmp(s, "WARN") == 0)
        *out = MW_DIAG_WARN;
    else if (strcmp(s, "FAIL") == 0)
        *out = MW_DIAG_FAIL;
    else
        return 0;
    return 1;
}

int mw_diag_report_parse(const char *text, mw_diag_report *r)
{
    const char *p = text;

    if (!text || !r)
        return 0;
    memset(r, 0, sizeof *r);
    while (*p) {
        const char *nl = strchr(p, '\n');
        char line[MW_DIAG_NAME_MAX + 2 * MW_DIAG_TEXT_MAX + 32];
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char *t1, *t2, *t3;
        mw_diag_check *c;
        mw_diag_status st;

        if (len > 0 && p[len - 1] == '\r')
            len--;
        if (len == 0) {
            p = nl ? nl + 1 : p + len;
            continue;
        }
        if (len >= sizeof line || r->count >= MW_DIAG_MAX_CHECKS)
            goto bad;
        memcpy(line, p, len);
        line[len] = '\0';
        t1 = strchr(line, '\t');
        t2 = t1 ? strchr(t1 + 1, '\t') : NULL;
        t3 = t2 ? strchr(t2 + 1, '\t') : NULL;
        if (!t3 || strchr(t3 + 1, '\t') != NULL)
            goto bad;
        *t1++ = '\0';
        *t2++ = '\0';
        *t3++ = '\0';
        if (!diag_status_parse(line, &st) ||
            strchr(t1, '\n') || strlen(t1) >= MW_DIAG_NAME_MAX ||
            strlen(t2) >= MW_DIAG_TEXT_MAX ||
            strlen(t3) >= MW_DIAG_TEXT_MAX)
            goto bad;
        c = &r->checks[r->count++];
        c->status = st;
        (void)snprintf(c->name, sizeof c->name, "%s", t1);
        (void)snprintf(c->detail, sizeof c->detail, "%s", t2);
        (void)snprintf(c->fix, sizeof c->fix, "%s", t3);
        if (st == MW_DIAG_PASS)
            r->passed++;
        else if (st == MW_DIAG_WARN)
            r->warned++;
        else
            r->failed++;
        p = nl ? nl + 1 : p + len;
    }
    return 1;
bad:
    memset(r, 0, sizeof *r);
    return 0;
}

int mw_diag_fetch_ipc(const char *socket_path, mw_diag_report *report)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":53,\""
                                  MW_IPC_F_CMD "\":\"" MW_IPC_CMD_DIAGNOSTICS "\"}";
    char sock[512];
    const char *env;
    mw_ipc_conn *conn = NULL;
    const void *body = NULL;
    size_t len = 0;
    mw_json_obj reply;
    const char *entries;
    uint64_t id = 0, ok = 0, count = 0;
    int done = 0;
    mw_err rc;

    if (!report)
        return 0;
    if (socket_path && socket_path[0])
        (void)snprintf(sock, sizeof sock, "%s", socket_path);
    else if ((env = getenv("MW_DIAG_SOCKET")) != NULL && env[0])
        (void)snprintf(sock, sizeof sock, "%s", env);
    else if (mw_ipc_default_path(sock, sizeof sock) != MW_OK)
        return 0;
    rc = mw_ipc_client_connect_timeout(sock, 1500, &conn);
    if (rc != MW_OK)
        return 0;
    (void)mw_ipc_conn_set_timeout_ms(conn, MW_DIAG_IPC_TIMEOUT_MS);
    rc = mw_ipc_conn_send(conn, request, strlen(request));
    if (rc == MW_OK)
        rc = mw_ipc_conn_recv(conn, &body, &len);
    if (rc == MW_OK && mw_json_parse(body, len, &reply) != MW_OK)
        rc = MW_ERR_PARSE;
    mw_ipc_conn_close(conn);
    if (rc != MW_OK ||
        !mw_json_uint(&reply, MW_IPC_F_ID, &id) || id != MW_DIAG_IPC_ID ||
        !mw_json_uint(&reply, MW_IPC_F_OK, &ok) || ok != 1 ||
        !mw_json_uint(&reply, MW_IPC_F_COUNT, &count))
        return 0;
    entries = mw_json_str(&reply, MW_IPC_F_ENTRIES);
    if (entries && mw_diag_report_parse(entries, report) &&
        (uint64_t)report->count == count)
        done = 1;
    return done;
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
