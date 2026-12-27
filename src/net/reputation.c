#include <mw/reputation.h>
#include <mw/http.h>
#include <stdio.h>
#include <string.h>

/* Lookup pages are tens of kilobytes; fetched bodies larger than this fail
 * the transfer and simply count as "that source did not answer". */
#define MW_REPUTATION_BODY_MAX 65536

int mw_reputation_url_valid(const char *url)
{
    size_t len, i;

    if (!url)
        return 0;
    len = strlen(url);
    if (len == 0 || len >= MW_REPUTATION_URL_MAX ||
        strncmp(url, "https://", 8) != 0 || !strstr(url, "{ip}"))
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)url[i];

        if (ch < 0x21 || ch >= 0x7f || ch == '"' || ch == '\\')
            return 0;
    }
    return 1;
}

const char *mw_reputation_state_name(mw_reputation_state state)
{
    switch (state) {
    case MW_REPUTATION_OFF:
        return "off";
    case MW_REPUTATION_CLEAN:
        return "clean";
    case MW_REPUTATION_FLAGGED:
        return "flagged";
    case MW_REPUTATION_UNKNOWN:
        return "unknown";
    }
    return "unknown";
}

static unsigned char ascii_lower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
}

static int ci_prefix(const char *s, const char *lower_prefix, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (ascii_lower((unsigned char)s[i]) !=
            (unsigned char)lower_prefix[i])
            return 0;
    }
    return 1;
}

/* Bounded case-insensitive substring search; (size_t)-1 when absent. */
static size_t find_ci(const char *body, size_t len, const char *needle)
{
    size_t nlen = strlen(needle), i;
    size_t j;

    if (nlen == 0 || nlen > len)
        return (size_t)-1;
    for (i = 0; i + nlen <= len; i++) {
        for (j = 0; j < nlen; j++) {
            if (ascii_lower((unsigned char)body[i + j]) !=
                ascii_lower((unsigned char)needle[j]))
                break;
        }
        if (j == nlen)
            return i;
    }
    return (size_t)-1;
}

/* Parses the unsigned integer at or after pos' (skipping spaces and '>'). */
static int parse_uint_at(const char *body, size_t len, size_t pos,
                         unsigned *out)
{
    unsigned value = 0;
    int any = 0;

    while (pos < len && (body[pos] == ' ' || body[pos] == '\t' ||
                         body[pos] == '>' || body[pos] == '\r' ||
                         body[pos] == '\n'))
        pos++;
    while (pos < len && body[pos] >= '0' && body[pos] <= '9') {
        value = value * 10u + (unsigned)(body[pos] - '0');
        if (value > 100000u)
            return 0;
        any = 1;
        pos++;
    }
    if (!any)
        return 0;
    *out = value;
    return 1;
}

/* IPFighter's lookup page carries <div class="ipl-score-num good">90%</div>
 * and a "Threat blacklist" table row whose badge reads Clean or worse. Its
 * own bands: 80-100 behaves clean, below 80 may be challenged or blocked, so
 * below 80 (or a non-Clean blacklist badge) counts as flagged here. */
static int parse_ipfighter(const char *body, size_t len,
                           mw_reputation_result *out)
{
    size_t at, off = 0;
    unsigned score = 0;
    int blacklisted = 0, found = 0;

    /* The class name also appears in the page's CSS, so scan occurrences
     * until one is followed (past its '>') by a number and a '%'. */
    while (!found && off < len) {
        size_t rel = find_ci(body + off, len - off, "ipl-score-num");
        size_t p;

        if (rel == (size_t)-1)
            break;
        at = off + rel;
        p = at + 13;
        while (p < len && body[p] != '>')
            p++;
        if (p >= len)
            break;
        p++;
        while (p < len && (body[p] == ' ' || body[p] == '\t'))
            p++;
        {
            unsigned value = 0;
            int any = 0, overflow = 0;

            while (p < len && body[p] >= '0' && body[p] <= '9') {
                value = value * 10u + (unsigned)(body[p] - '0');
                if (value > 100u) {
                    overflow = 1;
                    break;
                }
                any = 1;
                p++;
            }
            if (!overflow && any && value <= 100 && p < len &&
                body[p] == '%') {
                score = value;
                found = 1;
            }
        }
        off = at + 13;
    }
    if (!found)
        return 0;
    at = find_ci(body, len, "<th>Threat blacklist</th>");
    if (at != (size_t)-1) {
        size_t window = len - at < 200 ? len - at : 200;

        /* The badge next to the label reads Clean when the address is not
         * listed; anything else in that cell means it is. */
        if (find_ci(body + at, window, "ipl-badge") != (size_t)-1 &&
            find_ci(body + at, window, ">Clean<") == (size_t)-1)
            blacklisted = 1;
    }
    out->state = score < 80 || blacklisted ? MW_REPUTATION_FLAGGED
                                           : MW_REPUTATION_CLEAN;
    (void)snprintf(out->detail, sizeof out->detail, "IPFighter %u%%%s",
                   score, blacklisted ? " (blacklisted)" : "");
    return 1;
}

/* The risk word in Scamalytics' heading block: "... Risk</div>". Returns its
 * length (3 Low, 6 Medium, 4 High, 8 Very High) or 0. */
static size_t risk_label(const char *body, size_t len, char *label,
                         size_t cap)
{
    static const char *const words[] = { "Very High", "Medium", "High",
                                         "Low" };
    size_t i;

    /* Only the heading block ends a risk word with " Risk</div>" (the scale
     * legend reads "Lowest"/"Highest", which never matches these needles),
     * so the earliest match on the page decides. */
    {
        size_t best = (size_t)-1;
        const char *found = NULL;

        for (i = 0; i < sizeof words / sizeof words[0]; i++) {
            char needle[24];
            size_t pos;

            (void)snprintf(needle, sizeof needle, "%s Risk</div>", words[i]);
            pos = find_ci(body, len, needle);
            if (pos != (size_t)-1 && pos < best) {
                best = pos;
                found = words[i];
            }
        }
        if (found) {
            (void)snprintf(label, cap, "%s", found);
            return strlen(found);
        }
    }
    return 0;
}

static int parse_scamalytics(const char *body, size_t len,
                             mw_reputation_result *out)
{
    size_t at = find_ci(body, len, "fraud score:");
    unsigned score;
    char label[16];
    size_t llen;

    if (at == (size_t)-1 || !parse_uint_at(body, len, at + 12, &score) ||
        score > 100)
        return 0;
    llen = risk_label(body, len, label, sizeof label);
    if (llen == 0)
        (void)snprintf(label, sizeof label, "%s",
                       score >= 50 ? "High" : "Low");
    out->state = score >= 50 || strcmp(label, "Low") != 0
                     ? MW_REPUTATION_FLAGGED
                     : MW_REPUTATION_CLEAN;
    (void)snprintf(out->detail, sizeof out->detail,
                   "Scamalytics fraud %u (%s Risk)", score, label);
    return 1;
}

/* Plain-text convention for the owner's own endpoint: the first line decides
 * by a case-insensitive "flagged"/"clean" prefix after leading spaces, and
 * the sanitized line becomes the detail. */
static void parse_plain(const char *body, size_t len,
                        mw_reputation_result *out)
{
    size_t line_len = 0, start = 0, n = 0, i;

    while (line_len < len && body[line_len] != '\n')
        line_len++;
    while (start < line_len && (body[start] == ' ' || body[start] == '\t' ||
                                body[start] == '\r'))
        start++;
    if (line_len - start >= 7 &&
        ci_prefix(body + start, "flagged", 7))
        out->state = MW_REPUTATION_FLAGGED;
    else if (line_len - start >= 5 &&
             ci_prefix(body + start, "clean", 5))
        out->state = MW_REPUTATION_CLEAN;
    for (i = start; i < line_len && n + 1 < sizeof out->detail; i++) {
        unsigned char ch = (unsigned char)body[i];

        if (ch < 0x20 || ch >= 0x7f || ch == '"' || ch == '\\')
            continue;
        out->detail[n++] = (char)ch;
    }
    while (n > 0 && out->detail[n - 1] == ' ')
        n--;
    out->detail[n] = '\0';
    if (out->state == MW_REPUTATION_UNKNOWN && n > 0) {
        /* A text reply we cannot read as a verdict is not an answer. */
        out->detail[0] = '\0';
    }
}

mw_err mw_reputation_parse(const char *body, size_t len,
                           mw_reputation_result *out)
{
    if (!body || !out)
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);
    out->state = MW_REPUTATION_UNKNOWN;
    if (parse_ipfighter(body, len, out) ||
        parse_scamalytics(body, len, out))
        return MW_OK;
    parse_plain(body, len, out);
    return MW_OK;
}

/* Same address alphabet the geo fetch accepts: hex, dot and colon only, so
 * the value can never smuggle extra URL parts into a template. */
static int ip_text_ok(const char *ip)
{
    const char *p;

    if (!ip || *ip == '\0')
        return 0;
    for (p = ip; *p != '\0'; p++) {
        unsigned char ch = (unsigned char)*p;

        if (ch == '.' || ch == ':' || (ch >= '0' && ch <= '9') ||
            (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))
            continue;
        return 0;
    }
    return 1;
}

static mw_err fetch_one(const char *url_template, const char *ip,
                        mw_reputation_result *out, mw_cancel_fn cancelled,
                        void *cancel_ctx)
{
    char url[MW_REPUTATION_URL_MAX];
    char body[MW_REPUTATION_BODY_MAX];
    const char *at;
    size_t prefix, suffix, ip_len, len = 0;
    mw_err rc;

    memset(out, 0, sizeof *out);
    out->state = MW_REPUTATION_UNKNOWN;
    if (!mw_reputation_url_valid(url_template) || !ip_text_ok(ip))
        return MW_ERR_INVALID;
    at = strstr(url_template, "{ip}");
    prefix = (size_t)(at - url_template);
    suffix = strlen(at + 4);
    ip_len = strlen(ip);
    if (prefix + ip_len + suffix + 1 > sizeof url)
        return MW_ERR_RANGE;
    memcpy(url, url_template, prefix);
    memcpy(url + prefix, ip, ip_len);
    memcpy(url + prefix + ip_len, at + 4, suffix + 1);

    rc = mw_http_get_cancel(url, body, sizeof body, &len, cancelled,
                            cancel_ctx);
    if (rc != MW_OK)
        return rc;
    rc = mw_reputation_parse(body, len, out);
    if (rc == MW_OK && strlen(ip) < sizeof out->ip)
        (void)memcpy(out->ip, ip, strlen(ip) + 1);
    return rc;
}

static mw_err reputation_check_impl(const char *const *templates,
                                    size_t count, const char *ip,
                                    mw_reputation_result *out,
                                    mw_cancel_fn cancelled, void *cancel_ctx)
{
    mw_reputation_result one;
    mw_err rc = MW_ERR_INVALID, last = MW_ERR_IO;
    size_t i, used = 0;
    int answered = 0, any_flagged = 0;

    if (!out)
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);
    out->state = MW_REPUTATION_UNKNOWN;
    if (!templates || count == 0 || count > MW_REPUTATION_SOURCES_MAX ||
        !ip_text_ok(ip))
        return MW_ERR_INVALID;
    if (strlen(ip) < sizeof out->ip)
        (void)memcpy(out->ip, ip, strlen(ip) + 1);

    for (i = 0; i < count; i++) {
        int n;

        if (cancelled && cancelled(cancel_ctx))
            return MW_ERR_IO;
        rc = fetch_one(templates[i], ip, &one, cancelled, cancel_ctx);
        if (rc != MW_OK) {
            last = rc;
            continue;
        }
        if (one.state != MW_REPUTATION_CLEAN &&
            one.state != MW_REPUTATION_FLAGGED)
            continue; /* answered, but in a shape we cannot read */
        answered++;
        if (one.state == MW_REPUTATION_FLAGGED)
            any_flagged = 1;
        n = snprintf(out->detail + used, sizeof out->detail - used, "%s%s",
                     used ? "; " : "", one.detail[0] ? one.detail : "answered");
        if (n > 0 && (size_t)n < sizeof out->detail - used)
            used += (size_t)n;
        else if (n >= 0)
            used = sizeof out->detail - 1;
    }
    if (!answered)
        return last;
    out->state = any_flagged ? MW_REPUTATION_FLAGGED : MW_REPUTATION_CLEAN;
    return MW_OK;
}

mw_err mw_reputation_check(const char *const *templates, size_t count,
                           const char *ip, mw_reputation_result *out)
{
    return reputation_check_impl(templates, count, ip, out, NULL, NULL);
}

mw_err mw_reputation_check_cancel(const char *const *templates, size_t count,
                                  const char *ip, mw_reputation_result *out,
                                  mw_cancel_fn cancelled, void *cancel_ctx)
{
    return reputation_check_impl(templates, count, ip, out, cancelled,
                                 cancel_ctx);
}
