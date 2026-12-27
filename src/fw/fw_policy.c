#include <mw/fw_policy.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

mw_err mw_fw_pin_parse(const char *s, mw_fw_pin *out)
{
    const char *host = s;
    const char *colon;
    char hostbuf[MW_FW_ADDR_MAX];
    struct in_addr a4;
    struct in6_addr a6;
    unsigned long port;
    char *end;
    size_t host_len;

    if (!s || !out)
        return MW_ERR_INVALID;
    if (s[0] == '[') {
        const char *close = strchr(s, ']');

        if (!close || close[1] != ':')
            return MW_ERR_INVALID;
        host = s + 1;
        host_len = (size_t)(close - host);
        colon = close + 1;
    } else {
        colon = strrchr(s, ':');
        if (!colon)
            return MW_ERR_INVALID;
        host_len = (size_t)(colon - s);
    }
    if (host_len == 0 || host_len >= sizeof hostbuf)
        return MW_ERR_INVALID;
    memcpy(hostbuf, host, host_len);
    hostbuf[host_len] = '\0';

    if (inet_pton(AF_INET, hostbuf, &a4) != 1 &&
        inet_pton(AF_INET6, hostbuf, &a6) != 1)
        return MW_ERR_INVALID;

    errno = 0;
    port = strtoul(colon + 1, &end, 10);
    if (errno != 0 || *end != '\0' || port < 1 || port > 65535)
        return MW_ERR_INVALID;

    memcpy(out->addr, hostbuf, host_len + 1);
    out->port = (unsigned)port;
    return MW_OK;
}

mw_err mw_fw_pin_format(const mw_fw_pin *pin, char *out, size_t cap)
{
    size_t len = 0;
    int n;

    if (!pin || !out || pin->port == 0)
        return MW_ERR_INVALID;
    while (len < MW_FW_ADDR_MAX && pin->addr[len] != '\0')
        len++;
    if (len == 0 || len >= MW_FW_ADDR_MAX)
        return MW_ERR_INVALID;
    if (memchr(pin->addr, ':', len))
        n = snprintf(out, cap, "[%s]:%u", pin->addr, pin->port);
    else
        n = snprintf(out, cap, "%s:%u", pin->addr, pin->port);
    if (n < 0 || (size_t)n >= cap)
        return MW_ERR_RANGE;
    return MW_OK;
}

int mw_fw_cgroup_path_valid(const char *s)
{
    size_t i = 0;
    size_t total = 0;

    if (!s || s[0] == '/' || s[0] == '\0')
        return 0;
    while (total < MW_FW_CGROUP_MAX && s[total] != '\0')
        total++;
    if (total == 0 || total >= MW_FW_CGROUP_MAX)
        return 0;
    while (i < total) {
        size_t start = i;
        size_t len;

        while (s[i] != '\0' && s[i] != '/') {
            char c = s[i];

            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-' ||
                  c == '.' || c == ':'))
                return 0;
            i++;
        }
        len = i - start;
        if (len == 0 || (len == 1 && s[start] == '.') ||
            (len == 2 && s[start] == '.' && s[start + 1] == '.'))
            return 0;
        if (s[i] == '/') {
            i++;
            if (s[i] == '\0')
                return 0;
        }
    }
    return 1;
}

int mw_fw_win_exec_path_valid(const char *path)
{
    size_t len = 0, i;
    int is_drive, is_unc;

    if (!path)
        return 0;
    while (len < MW_FW_CGROUP_MAX && path[len] != '\0')
        len++;
    if (len < 4 || len >= MW_FW_CGROUP_MAX)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)path[i];

        if (c < 0x20 || c >= 0x7f || c == '<' || c == '>' || c == '"' ||
            c == '|' || c == '?' || c == '*')
            return 0;
    }
    is_drive = ((path[0] >= 'A' && path[0] <= 'Z') ||
                (path[0] >= 'a' && path[0] <= 'z')) &&
               path[1] == ':' && (path[2] == '\\' || path[2] == '/');
    is_unc = (path[0] == '\\' && path[1] == '\\') ||
             (path[0] == '/' && path[1] == '/');
    if (!is_drive && !is_unc)
        return 0;
    i = 2;
    while (i < len) {
        size_t start;

        while (i < len && (path[i] == '\\' || path[i] == '/'))
            i++;
        if (i >= len)
            return 0; /* trailing separator or bare root */
        start = i;
        while (i < len && path[i] != '\\' && path[i] != '/')
            i++;
        if ((i - start == 1 && path[start] == '.') ||
            (i - start == 2 && path[start] == '.' &&
             path[start + 1] == '.'))
            return 0;
    }
    return 1;
}

size_t mw_fw_cgroup_level(const char *path)
{
    size_t level = 1;
    size_t i;

    for (i = 0; path && i < MW_FW_CGROUP_MAX && path[i] != '\0'; i++) {
        if (path[i] == '/')
            level++;
    }
    return level;
}

int mw_fw_user_rules_valid(const mw_fw_user_rules *rules)
{
    size_t i;

    if (!rules || rules->count > MW_FW_MAX_USER_RULES)
        return 0;
    for (i = 0; i < rules->count; i++) {
        const mw_fw_user_rule *r = &rules->items[i];

        if (r->direct != 0 && r->direct != 1)
            return 0;
#ifdef _WIN32
        if (!mw_fw_win_exec_path_valid(r->cgroup))
            return 0;
#else
        if (!mw_fw_cgroup_path_valid(r->cgroup))
            return 0;
#endif
    }
    return 1;
}

int mw_fw_user_rules_equal(const mw_fw_user_rules *a,
                           const mw_fw_user_rules *b)
{
    size_t i;

    if (!a || !b)
        return a == b;
    if (!mw_fw_user_rules_valid(a) || !mw_fw_user_rules_valid(b) ||
        a->count != b->count)
        return 0;
    for (i = 0; i < a->count; i++) {
        if (a->items[i].direct != b->items[i].direct ||
            strcmp(a->items[i].cgroup, b->items[i].cgroup) != 0)
            return 0;
    }
    return 1;
}
