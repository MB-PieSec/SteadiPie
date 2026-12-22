#define _POSIX_C_SOURCE 200809L

#include <mw/ipcheck.h>
#include <mw/atomic_file.h>
#include <mw/text.h>
#include <mw/profile.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MW_PROFILE_FIELDS    6
#define MW_PROFILE_LINE_MAX  192

static const char *const tz_modes[] = { "follow-ip", "system", "custom" };

const char *mw_tz_mode_name(mw_tz_mode mode)
{
    switch (mode) {
    case MW_TZ_FOLLOW_IP: return tz_modes[0];
    case MW_TZ_SYSTEM:    return tz_modes[1];
    case MW_TZ_CUSTOM:    return tz_modes[2];
    }
    return tz_modes[0];
}

const mw_profile *mw_profile_match(const mw_profile_set *set, const char *ip,
                                   const char *country)
{
    size_t i;

    if (!set)
        return NULL;
    ip = ip ? ip : "";
    country = country ? country : "";
    for (i = 0; i < set->count; i++) {
        const mw_profile *p = &set->items[i];

        if (p->expect_ip[0] && strcmp(p->expect_ip, ip) != 0)
            continue;
        if (p->country[0] && strcmp(p->country, country) != 0)
            continue;
        return p;
    }
    return NULL;
}

static int charset_ok(const char *s, const char *extra)
{
    size_t i;

    for (i = 0; s[i]; i++) {
        char ch = s[i];

        if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
            (ch >= '0' && ch <= '9') || strchr(extra, ch) != NULL)
            continue;
        return 0;
    }
    return 1;
}

static mw_err copy_field(char *dst, size_t cap, const char *src, size_t len)
{
    if (len >= cap)
        return MW_ERR_RANGE;
    if (!mw_text_field_ok(src, len))
        return MW_ERR_INVALID;
    memcpy(dst, src, len);
    dst[len] = '\0';
    return MW_OK;
}

static mw_err profile_check(const mw_profile *p)
{
    mw_public_ip ip;

    if (!p->name[0] || !mw_text_field_ok(p->name, strlen(p->name)))
        return MW_ERR_INVALID;
    if (p->expect_ip[0] &&
        mw_ip_parse(p->expect_ip, strlen(p->expect_ip), &ip) != MW_OK)
        return MW_ERR_INVALID;
    if (p->country[0]) {
        if (strlen(p->country) != 2 || p->country[0] < 'A' ||
            p->country[0] > 'Z' || p->country[1] < 'A' || p->country[1] > 'Z')
            return MW_ERR_INVALID;
    }
    if (!mw_text_field_ok(p->tz, strlen(p->tz)) || !mw_text_field_ok(p->locale,
                                                  strlen(p->locale)))
        return MW_ERR_INVALID;
    if (p->tz_mode == MW_TZ_CUSTOM) {
#ifdef _WIN32
        /* Windows zone key names contain spaces and parentheses. */
        if (!p->tz[0] || !charset_ok(p->tz, "_+-/ ()"))
#else
        if (!p->tz[0] || !charset_ok(p->tz, "_+-/"))
#endif
            return MW_ERR_INVALID;
    } else if (p->tz_mode != MW_TZ_FOLLOW_IP &&
               p->tz_mode != MW_TZ_SYSTEM) {
        return MW_ERR_INVALID;
    } else if (p->tz[0]) {
        return MW_ERR_INVALID; /* only custom carries a timezone id */
    }
    return p->locale[0] && !charset_ok(p->locale, "_.@-") ? MW_ERR_INVALID :
                                                            MW_OK;
}

/* One line of exactly six fields; each is validated and canonicalized here. */
static mw_err parse_line(const char *line, size_t len, mw_profile *p)
{
    const char *field[MW_PROFILE_FIELDS];
    size_t flen[MW_PROFILE_FIELDS];
    size_t fields = 0;
    size_t start = 0;
    size_t i;
    mw_err rc;

    if (len == 0 || len >= MW_PROFILE_LINE_MAX)
        return MW_ERR_RANGE;
    memset(p, 0, sizeof *p);

    for (i = 0; i <= len; i++) {
        if (i == len || line[i] == '|') {
            if (fields == MW_PROFILE_FIELDS)
                return MW_ERR_PARSE; /* too many separators */
            field[fields] = line + start;
            flen[fields] = i - start;
            fields++;
            start = i + 1;
        }
    }
    if (fields != MW_PROFILE_FIELDS)
        return MW_ERR_PARSE;

    rc = copy_field(p->name, sizeof p->name, field[0], flen[0]);
    if (rc == MW_OK)
        rc = copy_field(p->expect_ip, sizeof p->expect_ip, field[1], flen[1]);
    if (rc == MW_OK)
        rc = copy_field(p->country, sizeof p->country, field[2], flen[2]);
    if (rc == MW_OK)
        rc = copy_field(p->tz, sizeof p->tz, field[4], flen[4]);
    if (rc == MW_OK)
        rc = copy_field(p->locale, sizeof p->locale, field[5], flen[5]);
    if (rc != MW_OK)
        return rc;

    p->tz_mode = MW_TZ_FOLLOW_IP;
    if (flen[3] == strlen(tz_modes[1]) &&
        memcmp(field[3], tz_modes[1], flen[3]) == 0)
        p->tz_mode = MW_TZ_SYSTEM;
    else if (flen[3] == strlen(tz_modes[2]) &&
             memcmp(field[3], tz_modes[2], flen[3]) == 0)
        p->tz_mode = MW_TZ_CUSTOM;
    else if (flen[3] != strlen(tz_modes[0]) ||
             memcmp(field[3], tz_modes[0], flen[3]) != 0)
        return MW_ERR_PARSE;

    if (p->expect_ip[0]) {
        mw_public_ip ip;

        if (mw_ip_parse(p->expect_ip, strlen(p->expect_ip), &ip) != MW_OK)
            return MW_ERR_INVALID;
        (void)snprintf(p->expect_ip, sizeof p->expect_ip, "%s", ip.address);
    }
    return profile_check(p);
}

mw_err mw_profiles_parse(mw_profile_set *out, const char *text, size_t len)
{
    mw_profile_set parsed;
    size_t pos = 0;

    if (!out || (!text && len > 0))
        return MW_ERR_INVALID;
    parsed.count = 0;

    while (pos < len) {
        const char *line = text + pos;
        const char *nl = memchr(line, '\n', len - pos);
        size_t llen = nl ? (size_t)(nl - line) : len - pos;
        size_t i;
        mw_err rc;

        pos += llen + (nl ? 1 : 0);
        if (llen > 0 && line[llen - 1] == '\r')
            llen--;
        if (llen == 0 || line[0] == '#')
            continue;
        if (parsed.count == MW_PROFILE_MAX)
            return MW_ERR_RANGE;
        rc = parse_line(line, llen, &parsed.items[parsed.count]);
        if (rc != MW_OK)
            return rc;
        for (i = 0; i < parsed.count; i++) {
            if (strcmp(parsed.items[i].name,
                       parsed.items[parsed.count].name) == 0)
                return MW_ERR_PARSE; /* names label profiles in rules */
        }
        parsed.count++;
    }
    *out = parsed;
    return MW_OK;
}

mw_err mw_profiles_format(const mw_profile_set *set, char *out, size_t cap,
                          size_t *used)
{
    size_t i;
    size_t off = 0;

    if (!set || !out || cap == 0)
        return MW_ERR_INVALID;
    if (set->count > MW_PROFILE_MAX)
        return MW_ERR_RANGE;

    for (i = 0; i < set->count; i++) {
        const mw_profile *p = &set->items[i];
        int n;

        if (profile_check(p) != MW_OK)
            return MW_ERR_INVALID;
        n = snprintf(out + off, cap - off, "%s|%s|%s|%s|%s|%s\n", p->name,
                     p->expect_ip, p->country,
                     mw_tz_mode_name(p->tz_mode), p->tz, p->locale);
        if (n < 0 || (size_t)n >= cap - off)
            return MW_ERR_RANGE;
        off += (size_t)n;
    }
    out[off] = '\0'; /* off < cap: every append checked the room */
    if (used)
        *used = off;
    return MW_OK;
}

mw_err mw_profiles_load(const char *path, mw_profile_set *out)
{
    char text[MW_PROFILE_TEXT_MAX + 1];
    size_t len = 0;
    int fd;

    if (!path || !out)
        return MW_ERR_INVALID;
    out->count = 0;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? MW_OK : MW_ERR_IO;
    while (len < sizeof text) {
        ssize_t n = read(fd, text + len, sizeof text - len);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            (void)close(fd);
            return MW_ERR_IO;
        }
        if (n == 0)
            break;
        len += (size_t)n;
    }
    (void)close(fd);
    if (len > MW_PROFILE_TEXT_MAX)
        return MW_ERR_RANGE;
    return mw_profiles_parse(out, text, len);
}

mw_err mw_profiles_save(const char *path, const mw_profile_set *set)
{
    char text[MW_PROFILE_TEXT_MAX];
    size_t len = 0;
    mw_err rc;

    if (!path || !set)
        return MW_ERR_INVALID;
    rc = mw_profiles_format(set, text, sizeof text, &len);
    if (rc != MW_OK)
        return rc;

    return mw_atomic_write(path, text, len);
}
