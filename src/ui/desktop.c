#define _POSIX_C_SOURCE 200809L

#include <mw/atomic_file.h>
#include <mw/branding.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "desktop.h"

static mw_err config_home(char *out, size_t cap)
{
    const char *xdg = getenv("XDG_CONFIG_HOME");
    const char *home = getenv("HOME");
    int n;

    if (!out || cap == 0)
        return MW_ERR_INVALID;
    if (xdg && xdg[0] == '/') {
        if (strlen(xdg) >= cap)
            return MW_ERR_RANGE;
        (void)snprintf(out, cap, "%s", xdg);
        return MW_OK;
    }
    if (!home || home[0] != '/')
        return MW_ERR_NOTFOUND;
    n = snprintf(out, cap, "%s/.config", home);
    if (n < 0 || (size_t)n >= cap)
        return MW_ERR_RANGE;
    return MW_OK;
}

static mw_err autostart_path(char *out, size_t cap)
{
    char base[PATH_MAX];
    mw_err rc = config_home(base, sizeof base);
    int n;

    if (rc != MW_OK)
        return rc;
    n = snprintf(out, cap, "%s/autostart/%s.desktop", base, MW_PRODUCT_SLUG);
    if (n < 0 || (size_t)n >= cap)
        return MW_ERR_RANGE;
    return MW_OK;
}

static mw_err mkdir_p(const char *path)
{
    char buf[PATH_MAX];
    size_t len;
    char *p;

    if (!path || path[0] != '/')
        return MW_ERR_INVALID;
    len = strlen(path);
    if (len == 0 || len >= sizeof buf)
        return MW_ERR_RANGE;
    memcpy(buf, path, len + 1);
    for (p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0700) != 0 && errno != EEXIST)
            return MW_ERR_IO;
        *p = '/';
    }
    if (mkdir(buf, 0700) != 0 && errno != EEXIST)
        return MW_ERR_IO;
    return MW_OK;
}

int ui_autostart_available(void)
{
    char path[PATH_MAX];

    return autostart_path(path, sizeof path) == MW_OK;
}

/* Treat an existing entry with Hidden=true or X-GNOME-Autostart-enabled=false
 * as disabled, matching what desktop session settings write. */
static int autostart_file_enabled(const char *path)
{
    char buf[4096];
    size_t used = 0;
    ssize_t got;
    int fd;
    int enabled = 1;
    char *line;

    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return 0;
    while (used + 1 < sizeof buf) {
        got = read(fd, buf + used, sizeof buf - 1 - used);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            break;
        used += (size_t)got;
    }
    (void)close(fd);
    buf[used] = '\0';
    line = buf;
    while (line && *line) {
        char *end = strchr(line, '\n');
        char *start = line;
        char *tail;

        if (end)
            *end = '\0';
        while (*start == ' ' || *start == '\t')
            start++;
        tail = start + strlen(start);
        while (tail > start &&
               (tail[-1] == ' ' || tail[-1] == '\t' || tail[-1] == '\r'))
            tail--;
        *tail = '\0';
        if (strcmp(start, "Hidden=true") == 0 ||
            strcmp(start, "X-GNOME-Autostart-enabled=false") == 0)
            enabled = 0;
        if (!end)
            break;
        line = end + 1;
    }
    return enabled;
}

int ui_autostart_enabled(void)
{
    char path[PATH_MAX];

    if (autostart_path(path, sizeof path) != MW_OK)
        return 0;
    return autostart_file_enabled(path);
}

/* Desktop Entry Exec quoting: keep the executable path as one argument even
 * when it contains spaces, quotes, dollars or backticks. */
static mw_err quote_exec(const char *in, char *out, size_t cap)
{
    size_t o = 0;

    if (!in || !out || cap < 3)
        return MW_ERR_INVALID;
    out[o++] = '"';
    for (; *in; in++) {
        unsigned char c = (unsigned char)*in;

        if (c == '\n' || c == '\r')
            return MW_ERR_INVALID;
        if (c == '%') {
            /* Desktop Entry field codes: a literal percent is doubled. */
            if (o + 2 >= cap)
                return MW_ERR_RANGE;
            out[o++] = '%';
            out[o++] = '%';
            continue;
        }
        if (c == '"' || c == '\\' || c == '$' || c == '`') {
            if (o + 2 >= cap)
                return MW_ERR_RANGE;
            out[o++] = '\\';
        } else if (o + 1 >= cap) {
            return MW_ERR_RANGE;
        }
        out[o++] = (char)c;
    }
    if (o + 2 > cap)
        return MW_ERR_RANGE;
    out[o++] = '"';
    out[o] = '\0';
    return MW_OK;
}

mw_err ui_autostart_set(int enabled)
{
    char path[PATH_MAX];
    char dir[PATH_MAX];
    char exe[PATH_MAX];
    char quoted[PATH_MAX * 2];
    char content[PATH_MAX * 2 + 512];
    mw_err rc;
    ssize_t n;
    char *slash;
    int len;

    rc = autostart_path(path, sizeof path);
    if (rc != MW_OK)
        return rc;
    if (!enabled) {
        if (unlink(path) != 0 && errno != ENOENT)
            return MW_ERR_IO;
        return MW_OK;
    }
    n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n <= 0 || (size_t)n >= sizeof exe - 1)
        return MW_ERR_IO;
    exe[n] = '\0';
    rc = quote_exec(exe, quoted, sizeof quoted);
    if (rc != MW_OK)
        return rc;
    slash = strrchr(path, '/');
    if (!slash)
        return MW_ERR_INVALID;
    if ((size_t)(slash - path) >= sizeof dir)
        return MW_ERR_RANGE;
    memcpy(dir, path, (size_t)(slash - path));
    dir[slash - path] = '\0';
    rc = mkdir_p(dir);
    if (rc != MW_OK)
        return rc;
    len = snprintf(content, sizeof content,
                   "[Desktop Entry]\n"
                   "Type=Application\n"
                   "Version=1.0\n"
                   "Name=" MW_PRODUCT_NAME "\n"
                   "Comment=Keep your network identity consistent and "
                   "leak-free around your current public IP\n"
                   "Exec=%s --minimized\n"
                   "Icon=" MW_PRODUCT_SLUG "\n"
                   "Terminal=false\n"
                   "StartupNotify=false\n"
                   "X-GNOME-Autostart-enabled=true\n",
                   quoted);
    if (len < 0 || (size_t)len >= sizeof content)
        return MW_ERR_RANGE;
    return mw_atomic_write(path, content, (size_t)len);
}
