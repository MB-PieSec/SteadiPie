#include "geo_internal.h"
#include <mw/geo.h>
#include <mw/http.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#define MW_GEO_BODY_MAX 4096

/* Third-party display strings are copied into our own replies, so drop the
 * characters that would need JSON escaping. */
void mw_geo_text_copy_n(char *dst, size_t cap, const char *src, size_t len)
{
    size_t n = 0;

    if (!dst || cap == 0)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    for (; len > 0 && n + 1 < cap; src++, len--) {
        unsigned char ch = (unsigned char)*src;

        if (ch < 0x20 || ch == 0x7f || ch == '"' || ch == '\\')
            continue;
        dst[n++] = (char)ch;
    }
    dst[n] = '\0';
}

/* Copies a JSON string value (raw bytes with escapes) into a geo field,
 * decoding the escapes JSON defines. The decoded text then goes through the
 * same sanitiser, so quotes, backslashes and control characters (including a
 * decoded \n) are still dropped. */
static void copy_json_string(char *dst, size_t cap, const char *src,
                             size_t len)
{
    char decoded[MW_GEO_TEXT_MAX * 2];
    size_t i, n = 0;

    for (i = 0; i < len && n + 1 < sizeof decoded; i++) {
        char c = src[i];

        if (c == '\\' && i + 1 < len) {
            char e = src[++i];

            if (e == 'n')
                c = '\n';
            else if (e == 't')
                c = '\t';
            else if (e == 'r')
                c = '\r';
            else if (e == 'b')
                c = '\b';
            else if (e == 'f')
                c = '\f';
            else if (e == 'u' && i + 4 < len) {
                i += 4; /* names are ASCII; a \u escape contributes nothing */
                continue;
            } else
                c = e; /* \" \\ \/ and anything else stand for themselves */
        }
        decoded[n++] = c;
    }
    decoded[n] = '\0';
    mw_geo_text_copy_n(dst, cap, decoded, n);
}

int mw_geo_has_data(const mw_geo *geo)
{
    if (!geo)
        return 0;
    return geo->country[0] != '\0' || geo->region[0] != '\0' ||
           geo->city[0] != '\0' || geo->timezone[0] != '\0' ||
           geo->has_coords;
}

static void parse_loc(const char *loc, mw_geo *out)
{
    char *end_lat = NULL;
    char *end_lon = NULL;
    double lat;
    double lon;

    if (!loc || *loc == '\0')
        return;
    lat = strtod(loc, &end_lat);
    if (end_lat == loc || *end_lat != ',')
        return;
    lon = strtod(end_lat + 1, &end_lon);
    if (end_lon == end_lat + 1 || *end_lon != '\0')
        return;
    if (!isfinite(lat) || !isfinite(lon))
        return;
    if (lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0)
        return;
    out->lat = lat;
    out->lon = lon;
    out->has_coords = 1;
}

/* Providers do not agree on a shape: ipinfo sends strings and a "loc" pair,
 * ipwho.is sends numbers and nests {"timezone":{"id":...}}, ipapi.co mixes in
 * booleans and more members than the IPC parser allows. So geo responses get
 * their own small tolerant reader: it keeps the fields it knows and skips
 * anything else (nested objects, arrays, booleans, null). It never reads past
 * the buffer and never allocates. */
typedef struct geo_scan {
    const char *p;
    const char *end;
} geo_scan;

static void scan_ws(geo_scan *s)
{
    while (s->p < s->end &&
           (*s->p == ' ' || *s->p == '\t' || *s->p == '\n' || *s->p == '\r'))
        s->p++;
}

/* Points *out at the bytes of a string value (escapes left in place; callers
 * sanitise) and moves past the closing quote. 0 on malformed input. */
static int scan_string_span(geo_scan *s, const char **out, size_t *out_len)
{
    const char *start;

    if (s->p >= s->end || *s->p != '"')
        return 0;
    s->p++;
    start = s->p;
    while (s->p < s->end && *s->p != '"') {
        if (*s->p == '\\') {
            s->p++;
            if (s->p >= s->end)
                return 0;
        }
        s->p++;
    }
    if (s->p >= s->end)
        return 0;
    *out = start;
    *out_len = (size_t)(s->p - start);
    s->p++;
    return 1;
}

static int key_is(const char *key, size_t len, const char *want)
{
    return strlen(want) == len && memcmp(key, want, len) == 0;
}

static int scan_number(geo_scan *s, double *out)
{
    int neg = 0, exp = 0, exp_neg = 0;
    double v = 0.0, scale = 0.1;
    size_t digits = 0;

    if (s->p < s->end && (*s->p == '-' || *s->p == '+')) {
        neg = *s->p == '-';
        s->p++;
    }
    while (s->p < s->end && *s->p >= '0' && *s->p <= '9') {
        v = v * 10.0 + (*s->p - '0');
        s->p++;
        digits++;
    }
    if (s->p < s->end && *s->p == '.') {
        s->p++;
        while (s->p < s->end && *s->p >= '0' && *s->p <= '9') {
            v += (*s->p - '0') * scale;
            scale *= 0.1;
            s->p++;
            digits++;
        }
    }
    if (!digits)
        return 0;
    if (s->p < s->end && (*s->p == 'e' || *s->p == 'E')) {
        s->p++;
        if (s->p < s->end && (*s->p == '-' || *s->p == '+')) {
            exp_neg = *s->p == '-';
            s->p++;
        }
        while (s->p < s->end && *s->p >= '0' && *s->p <= '9') {
            if (exp < 1000)
                exp = exp * 10 + (*s->p - '0');
            s->p++;
        }
        while (exp-- > 0)
            v = exp_neg ? v / 10.0 : v * 10.0;
    }
    *out = neg ? -v : v;
    return 1;
}

/* Steps over any JSON value, including nested containers. */
static void skip_value(geo_scan *s)
{
    int depth = 0;

    scan_ws(s);
    if (s->p < s->end && (*s->p == '{' || *s->p == '[')) {
        for (; s->p < s->end; ) {
            char c = *s->p;

            if (c == '"') {
                const char *span;
                size_t n;

                if (!scan_string_span(s, &span, &n)) {
                    s->p = s->end;
                    return;
                }
                continue;
            }
            s->p++;
            if (c == '{' || c == '[')
                depth++;
            else if (c == '}' || c == ']') {
                if (--depth == 0)
                    return;
            }
        }
        return;
    }
    if (s->p < s->end && *s->p == '"') {
        const char *span;
        size_t n;

        (void)scan_string_span(s, &span, &n);
        return;
    }
    while (s->p < s->end && *s->p != ',' && *s->p != '}' && *s->p != ']')
        s->p++;
}

/* Reads a nested timezone object ({"id":"Europe/Berlin",...}) and keeps its
 * "id", which is the IANA name. The whole object is consumed either way, so
 * the outer scan never resumes inside it. */
static void timezone_id(geo_scan *s, mw_geo *out)
{
    const char *start = s->p;
    geo_scan inner;

    skip_value(s);
    if (start >= s->end || *start != '{' || s->p <= start + 1)
        return;
    inner.p = start + 1;
    inner.end = s->p - 1; /* the closing '}' */
    while (inner.p < inner.end) {
        const char *key, *val;
        size_t key_len, val_len;

        scan_ws(&inner);
        if (inner.p >= inner.end || *inner.p != '"')
            return;
        if (!scan_string_span(&inner, &key, &key_len))
            return;
        scan_ws(&inner);
        if (inner.p >= inner.end || *inner.p != ':')
            return;
        inner.p++;
        scan_ws(&inner);
        if (inner.p < inner.end && *inner.p == '"') {
            if (!scan_string_span(&inner, &val, &val_len))
                return;
            if (key_is(key, key_len, "id"))
                copy_json_string(out->timezone, sizeof out->timezone, val,
                                 val_len);
        } else {
            skip_value(&inner);
        }
        scan_ws(&inner);
        if (inner.p < inner.end && *inner.p == ',')
            inner.p++;
    }
}

mw_err mw_geo_parse(const char *body, size_t len, mw_geo *out)
{
    geo_scan s;
    char loc[64];
    double lat = 0.0, lon = 0.0;
    int have_lat = 0, have_lon = 0;

    if (!body || !out)
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);
    s.p = body;
    s.end = body + len;
    scan_ws(&s);
    if (s.p >= s.end || *s.p != '{')
        return MW_ERR_PARSE;
    s.p++;

    for (;;) {
        const char *key, *val;
        size_t key_len, val_len;

        scan_ws(&s);
        if (s.p >= s.end)
            return MW_ERR_PARSE;
        if (*s.p == '}') {
            s.p++;
            break;
        }
        if (!scan_string_span(&s, &key, &key_len))
            return MW_ERR_PARSE;
        scan_ws(&s);
        if (s.p >= s.end || *s.p != ':')
            return MW_ERR_PARSE;
        s.p++;
        scan_ws(&s);
        if (s.p >= s.end)
            return MW_ERR_PARSE;

        if (*s.p == '"') {
            if (!scan_string_span(&s, &val, &val_len))
                return MW_ERR_PARSE;
            if (key_is(key, key_len, "country") ||
                key_is(key, key_len, "country_code"))
                copy_json_string(out->country, sizeof out->country, val,
                                 val_len);
            else if (key_is(key, key_len, "region") ||
                     key_is(key, key_len, "region_name"))
                copy_json_string(out->region, sizeof out->region, val,
                                 val_len);
            else if (key_is(key, key_len, "city") ||
                     key_is(key, key_len, "city_name"))
                copy_json_string(out->city, sizeof out->city, val, val_len);
            else if (key_is(key, key_len, "timezone"))
                copy_json_string(out->timezone, sizeof out->timezone, val,
                                 val_len);
            else if (key_is(key, key_len, "loc")) {
                copy_json_string(loc, sizeof loc, val, val_len);
                parse_loc(loc, out);
            }
        } else if (key_is(key, key_len, "timezone") && *s.p == '{') {
            timezone_id(&s, out);
        } else if (key_is(key, key_len, "latitude")) {
            if (!scan_number(&s, &lat))
                return MW_ERR_PARSE;
            have_lat = 1;
        } else if (key_is(key, key_len, "longitude")) {
            if (!scan_number(&s, &lon))
                return MW_ERR_PARSE;
            have_lon = 1;
        } else {
            skip_value(&s);
        }

        scan_ws(&s);
        if (s.p < s.end && *s.p == ',') {
            s.p++;
            continue;
        }
        if (s.p < s.end && *s.p == '}') {
            s.p++;
            break;
        }
        return MW_ERR_PARSE;
    }

    if (have_lat && have_lon && isfinite(lat) && isfinite(lon) &&
        lat >= -90.0 && lat <= 90.0 && lon >= -180.0 && lon <= 180.0) {
        out->lat = lat;
        out->lon = lon;
        out->has_coords = 1;
    }
    if (!mw_geo_has_data(out))
        return MW_ERR_NOTFOUND;
    return MW_OK;
}

static int ip_text_ok(const char *ip)
{
    const char *p;

    if (!ip || *ip == '\0')
        return 0;
    for (p = ip; *p != '\0'; p++) {
        unsigned char ch = (unsigned char)*p;

        if (ch == '.' || ch == ':')
            continue;
        if (ch >= '0' && ch <= '9')
            continue;
        if ((ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))
            continue;
        return 0;
    }
    return 1;
}

static mw_err geo_fetch_impl(const char *url_template, const char *ip,
                             mw_geo *out, mw_cancel_fn cancelled,
                             void *cancel_ctx)
{
    char url[MW_GEO_URL_MAX];
    char body[MW_GEO_BODY_MAX];
    const char *at;
    size_t prefix;
    size_t suffix;
    size_t ip_len;
    size_t len = 0;
    mw_err rc;

    if (!url_template || !ip || !out)
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);
    if (strncmp(url_template, "https://", 8) != 0)
        return MW_ERR_INVALID;
    if (!ip_text_ok(ip))
        return MW_ERR_INVALID;
    at = strstr(url_template, "{ip}");
    if (!at)
        return MW_ERR_INVALID;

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
    return mw_geo_parse(body, len, out);
}

mw_err mw_geo_fetch(const char *url_template, const char *ip, mw_geo *out)
{
    return geo_fetch_impl(url_template, ip, out, NULL, NULL);
}

mw_err mw_geo_fetch_cancel(const char *url_template, const char *ip,
                           mw_geo *out, mw_cancel_fn cancelled,
                           void *cancel_ctx)
{
    return geo_fetch_impl(url_template, ip, out, cancelled, cancel_ctx);
}
