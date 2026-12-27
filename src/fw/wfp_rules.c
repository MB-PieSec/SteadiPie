#include <mw/wfp_rules.h>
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

mw_err mw_wfp_pin_parse(const char *s, mw_wfp_pin *out)
{
    const char *host = s;
    const char *colon;
    char hostbuf[MW_WFP_ADDR_MAX];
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

mw_err mw_wfp_pin_format(const mw_wfp_pin *pin, char *out, size_t cap)
{
    size_t len = 0;
    int n;

    if (!pin || !out || pin->port == 0)
        return MW_ERR_INVALID;
    while (len < MW_WFP_ADDR_MAX && pin->addr[len] != '\0')
        len++;
    if (len == 0 || len >= MW_WFP_ADDR_MAX)
        return MW_ERR_INVALID;
    if (memchr(pin->addr, ':', len))
        n = snprintf(out, cap, "[%s]:%u", pin->addr, pin->port);
    else
        n = snprintf(out, cap, "%s:%u", pin->addr, pin->port);
    if (n < 0 || (size_t)n >= cap)
        return MW_ERR_RANGE;
    return MW_OK;
}

int mw_wfp_ifname_valid(const char *name)
{
    size_t i, len = 0;

    if (!name)
        return 0;
    while (len < MW_WFP_IFNAME_MAX && name[len] != '\0')
        len++;
    if (len == 0 || len >= MW_WFP_IFNAME_MAX)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];

        if (c < 0x20 || c == 0x7f)
            return 0;
    }
    return 1;
}

int mw_wfp_app_path_valid(const char *path)
{
    size_t i, len = 0;

    if (!path)
        return 0;
    while (len < MW_WFP_APP_MAX && path[len] != '\0')
        len++;
    if (len < 4 || len >= MW_WFP_APP_MAX)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)path[i];

        if (c < 0x20 || c == 0x7f)
            return 0;
    }
    if (path[0] == '\\' && path[1] == '\\')
        return 1; /* UNC */
    return ((path[0] >= 'A' && path[0] <= 'Z') ||
            (path[0] >= 'a' && path[0] <= 'z')) &&
           path[1] == ':' && (path[2] == '\\' || path[2] == '/');
}

struct out {
    char *p;
    size_t left;
    int full;
};

static void put(struct out *o, const char *s)
{
    size_t n = strlen(s);

    if (o->full || n >= o->left) {
        o->full = 1;
        return;
    }
    memcpy(o->p, s, n);
    o->p += n;
    o->left -= n;
    *o->p = '\0';
}

mw_err mw_wfp_ruleset(const mw_wfp_config *cfg, char *out, size_t cap)
{
    struct out o;
    size_t i;

    if (!cfg || !out || cap == 0)
        return MW_ERR_INVALID;
    if (cfg->pin_count > MW_WFP_MAX_PINS ||
        cfg->exempt_count > MW_WFP_MAX_EXEMPT ||
        cfg->app_count > MW_WFP_MAX_APPS)
        return MW_ERR_INVALID;
    /* App-only form must not carry kill-switch options; kill-switch form may
     * carry layered app rules after its exceptions. */
    if (cfg->no_block &&
        (cfg->app_count == 0 || cfg->allow_lan || cfg->armed ||
         cfg->dns_takeover || cfg->ipv6_allow_tunnel ||
         cfg->pin_count != 0 || cfg->exempt_count != 0))
        return MW_ERR_INVALID;
    o.p = out;
    o.left = cap;
    o.full = 0;
    out[0] = '\0';

    if (!cfg->no_block) {
        put(&o, "block\n");
        put(&o, "allow loopback\n");
        if (cfg->armed)
            put(&o, "armed\n");
        if (cfg->dns_takeover)
            put(&o, "dns-takeover\n");
        if (cfg->ipv6_allow_tunnel)
            put(&o, "allow-ipv6-tunnel\n");
        if (cfg->allow_lan)
            put(&o, "allow lan\n");
        for (i = 0; i < cfg->pin_count; i++) {
            char text[MW_WFP_ADDR_MAX + 16];
            char line[MW_WFP_ADDR_MAX + 24];
            mw_wfp_pin parsed;

            if (mw_wfp_pin_format(&cfg->pins[i], text, sizeof text) != MW_OK)
                return MW_ERR_INVALID;
            /* Re-parse so a hand-built config cannot smuggle a bad address. */
            if (mw_wfp_pin_parse(text, &parsed) != MW_OK)
                return MW_ERR_INVALID;
            {
                int n = snprintf(line, sizeof line, "allow %s\n", text);

                if (n < 0 || (size_t)n >= sizeof line)
                    return MW_ERR_INVALID;
            }
            put(&o, line);
        }
        for (i = 0; i < cfg->exempt_count; i++) {
            char line[MW_WFP_IFNAME_MAX + 16];

            if (!mw_wfp_ifname_valid(cfg->exempt[i]))
                return MW_ERR_INVALID;
            {
                int n = snprintf(line, sizeof line, "allow-if %s\n",
                                 cfg->exempt[i]);

                if (n < 0 || (size_t)n >= sizeof line)
                    return MW_ERR_INVALID;
            }
            put(&o, line);
        }
    }
    for (i = 0; i < cfg->app_count; i++) {
        const mw_wfp_app *a = &cfg->apps[i];
        char line[MW_WFP_APP_MAX + 16];
        int n;

        if (!mw_wfp_app_path_valid(a->path))
            return MW_ERR_INVALID;
        n = snprintf(line, sizeof line, "%s %s\n",
                     a->allow ? "allow-app" : "block-app", a->path);
        if (n < 0 || (size_t)n >= sizeof line)
            return MW_ERR_INVALID;
        put(&o, line);
    }
    return o.full ? MW_ERR_RANGE : MW_OK;
}

static char *trim(char *s)
{
    char *end;

    while (*s == ' ' || *s == '\t')
        s++;
    end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t' ||
                       end[-1] == '\r' || end[-1] == '\n'))
        *--end = '\0';
    return s;
}

mw_err mw_wfp_rules_parse(const char *text, mw_wfp_rules *out)
{
    const char *p;
    int saw_block = 0;
    int saw_app = 0;
    int saw_armed = 0, saw_dns = 0, saw_v6tun = 0;
    size_t app_count = 0;

    if (!text || !out)
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);
    p = text;
    while (*p != '\0') {
        char line[MW_WFP_IFNAME_MAX + 32];
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char *s;
        mw_wfp_rule *r;

        if (len >= sizeof line)
            return MW_ERR_INVALID;
        memcpy(line, p, len);
        line[len] = '\0';
        p = nl ? nl + 1 : p + len;
        s = trim(line);
        if (*s == '\0' || *s == '#')
            continue;
        if (out->count >= MW_WFP_MAX_RULES)
            return MW_ERR_INVALID;
        r = &out->rules[out->count];
        memset(r, 0, sizeof *r);
        if (strcmp(s, "block") == 0) {
            if (saw_block || saw_app)
                return MW_ERR_INVALID;
            saw_block = 1;
            r->type = MW_WFP_RULE_BLOCK;
        } else if (strncmp(s, "block-app ", 10) == 0 ||
                   strncmp(s, "allow-app ", 10) == 0) {
            const char *path = s + 10;

            if ((!saw_block && !saw_app && out->count != 0) ||
                (!saw_block && saw_app && out->count != app_count) ||
                !mw_wfp_app_path_valid(path) ||
                app_count >= MW_WFP_MAX_APPS)
                return MW_ERR_INVALID;
            saw_app = 1;
            app_count++;
            r->type = s[0] == 'a' ? MW_WFP_RULE_APP_ALLOW
                                 : MW_WFP_RULE_APP_BLOCK;
            memcpy(r->app, path, strlen(path) + 1);
        } else if (saw_app) {
            return MW_ERR_INVALID; /* no kill-switch lines after app rules */
        } else if (strcmp(s, "armed") == 0) {
            if (!saw_block || saw_armed)
                return MW_ERR_INVALID;
            saw_armed = 1;
            r->type = MW_WFP_RULE_ARMED;
        } else if (strcmp(s, "dns-takeover") == 0) {
            if (!saw_block || saw_dns)
                return MW_ERR_INVALID;
            saw_dns = 1;
            r->type = MW_WFP_RULE_DNS_TAKEOVER;
        } else if (strcmp(s, "allow-ipv6-tunnel") == 0) {
            if (!saw_block || saw_v6tun)
                return MW_ERR_INVALID;
            saw_v6tun = 1;
            r->type = MW_WFP_RULE_IPV6_ALLOW_TUNNEL;
        } else if (strcmp(s, "allow loopback") == 0) {
            r->type = MW_WFP_RULE_LOOPBACK;
        } else if (strcmp(s, "allow lan") == 0) {
            r->type = MW_WFP_RULE_LAN;
        } else if (strncmp(s, "allow ", 6) == 0) {
            mw_wfp_pin pin;

            if (mw_wfp_pin_parse(s + 6, &pin) != MW_OK)
                return MW_ERR_INVALID;
            r->type = MW_WFP_RULE_PIN;
            memcpy(r->addr, pin.addr, sizeof r->addr);
            r->port = pin.port;
            r->ipv6 = strchr(r->addr, ':') != NULL;
        } else if (strncmp(s, "allow-if ", 9) == 0) {
            const char *name = s + 9;

            if (!mw_wfp_ifname_valid(name))
                return MW_ERR_INVALID;
            r->type = MW_WFP_RULE_IF;
            memcpy(r->ifname, name, strlen(name) + 1);
        } else {
            return MW_ERR_INVALID;
        }
        out->count++;
    }
    return (saw_block || saw_app) ? MW_OK : MW_ERR_INVALID;
}
