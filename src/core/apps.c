#define _POSIX_C_SOURCE 200809L

#include <mw/apps.h>
#include <mw/atomic_file.h>
#include <mw/text.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MW_APP_FIELDS   5
#define MW_APP_LINE_MAX 384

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

static mw_err app_check(const mw_app *a)
{
    if (!a->name[0] || !mw_text_field_ok(a->name, strlen(a->name)))
        return MW_ERR_INVALID;
    if (!a->command[0] || !mw_text_field_ok(a->command, strlen(a->command)))
        return MW_ERR_INVALID;
    if (!mw_text_field_ok(a->args, strlen(a->args)))
        return MW_ERR_INVALID;
    if (!a->profile[0] || !mw_text_field_ok(a->profile, strlen(a->profile)))
        return MW_ERR_INVALID;
    return a->netns == 0 || a->netns == 1 ? MW_OK : MW_ERR_INVALID;
}

/* One line of exactly five fields; each is validated here. */
static mw_err parse_line(const char *line, size_t len, mw_app *a)
{
    const char *field[MW_APP_FIELDS];
    size_t flen[MW_APP_FIELDS];
    size_t fields = 0;
    size_t start = 0;
    size_t i;
    mw_err rc;

    if (len == 0 || len >= MW_APP_LINE_MAX)
        return MW_ERR_RANGE;
    memset(a, 0, sizeof *a);

    for (i = 0; i <= len; i++) {
        if (i == len || line[i] == '|') {
            if (fields == MW_APP_FIELDS)
                return MW_ERR_PARSE; /* too many separators */
            field[fields] = line + start;
            flen[fields] = i - start;
            fields++;
            start = i + 1;
        }
    }
    if (fields != MW_APP_FIELDS)
        return MW_ERR_PARSE;

    rc = copy_field(a->name, sizeof a->name, field[0], flen[0]);
    if (rc == MW_OK)
        rc = copy_field(a->command, sizeof a->command, field[1], flen[1]);
    if (rc == MW_OK)
        rc = copy_field(a->args, sizeof a->args, field[2], flen[2]);
    if (rc == MW_OK)
        rc = copy_field(a->profile, sizeof a->profile, field[3], flen[3]);
    if (rc != MW_OK)
        return rc;

    if (flen[4] == 1 && (field[4][0] == '0' || field[4][0] == '1'))
        a->netns = field[4][0] == '1';
    else
        return MW_ERR_PARSE;
    return app_check(a);
}

mw_err mw_apps_parse(mw_app_set *out, const char *text, size_t len)
{
    mw_app_set parsed;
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
        if (parsed.count == MW_APP_MAX)
            return MW_ERR_RANGE;
        rc = parse_line(line, llen, &parsed.items[parsed.count]);
        if (rc != MW_OK)
            return rc;
        for (i = 0; i < parsed.count; i++) {
            if (strcmp(parsed.items[i].name,
                       parsed.items[parsed.count].name) == 0)
                return MW_ERR_PARSE; /* names label apps in the UI */
        }
        parsed.count++;
    }
    *out = parsed;
    return MW_OK;
}

mw_err mw_apps_format(const mw_app_set *set, char *out, size_t cap,
                      size_t *used)
{
    size_t i;
    size_t off = 0;

    if (!set || !out || cap == 0)
        return MW_ERR_INVALID;
    if (set->count > MW_APP_MAX)
        return MW_ERR_RANGE;

    for (i = 0; i < set->count; i++) {
        const mw_app *a = &set->items[i];
        int n;

        if (app_check(a) != MW_OK)
            return MW_ERR_INVALID;
        n = snprintf(out + off, cap - off, "%s|%s|%s|%s|%d\n", a->name,
                     a->command, a->args, a->profile, a->netns ? 1 : 0);
        if (n < 0 || (size_t)n >= cap - off)
            return MW_ERR_RANGE;
        off += (size_t)n;
    }
    out[off] = '\0';
    if (used)
        *used = off;
    return MW_OK;
}

mw_err mw_apps_load(const char *path, mw_app_set *out)
{
    char text[MW_APP_TEXT_MAX + 1];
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
    if (len > MW_APP_TEXT_MAX)
        return MW_ERR_RANGE;
    return mw_apps_parse(out, text, len);
}

mw_err mw_apps_save(const char *path, const mw_app_set *set)
{
    char text[MW_APP_TEXT_MAX];
    size_t len = 0;
    mw_err rc;

    if (!path || !set)
        return MW_ERR_INVALID;
    rc = mw_apps_format(set, text, sizeof text, &len);
    if (rc != MW_OK)
        return rc;

    return mw_atomic_write(path, text, len);
}

size_t mw_app_split_args(char *args, char **argv, size_t max_argv)
{
    size_t count = 0;
    char *p;

    if (!args || !argv)
        return (size_t)-1;
    p = args;
    while (*p) {
        while (*p == ' ')
            p++;
        if (!*p)
            break;
        if (count >= max_argv)
            return (size_t)-1;
        argv[count++] = p;
        while (*p && *p != ' ')
            p++;
        if (*p)
            *p++ = '\0';
    }
    return count;
}
