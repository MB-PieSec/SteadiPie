#include <mw/atomic_file.h>
#include <mw/file_io.h>
#include <mw/ipcheck.h>
#include <mw/rules.h>
#include <mw/text.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MW_RULE_FIELDS   4
#define MW_RULE_LINE_MAX 256

static const char *const match_names[] = { "site", "domain", "cgroup" };
static const char *const action_names[] = { "profile", "ip", "block",
                                           "direct" };

/* Dot-separated labels of [a-z0-9-]: no empty label, none starting or ending
 * with '-'. allow_wild permits exactly one leading "*." (domain patterns). */
static int hostname_ok(const char *s, int allow_wild)
{
    size_t label = 0;
    size_t i;

    if (allow_wild && s[0] == '*' && s[1] == '.') {
        s += 2;
    } else if (s[0] == '*') {
        return 0;
    }
    for (i = 0;; i++) {
        char c = s[i];

        if (c == '.' || c == '\0') {
            if (label == 0 || label > 63)
                return 0;
            if (s[i - label] == '-' || s[i - 1] == '-')
                return 0;
            if (c == '\0')
                return 1;
            label = 0;
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
            return 0;
        label++;
    }
}

static int match_index(mw_rule_match match)
{
    return match >= MW_RULE_SITE && match <= MW_RULE_CGROUP;
}

static int action_index(mw_rule_action action)
{
    return action >= MW_RULE_REQUIRE_PROFILE && action <= MW_RULE_DIRECT;
}

static mw_err parse_match(const char *s, size_t len, mw_rule_match *out)
{
    size_t i;

    for (i = 0; i < 3; i++) {
        if (strlen(match_names[i]) == len &&
            memcmp(match_names[i], s, len) == 0) {
            *out = (mw_rule_match)i;
            return MW_OK;
        }
    }
    if (len == 3 && memcmp("app", s, 3) == 0)
        return MW_ERR_UNSUPPORTED;
    return MW_ERR_PARSE;
}

static mw_err parse_action(const char *s, size_t len, mw_rule_action *out)
{
    size_t i;

    for (i = 0; i < 4; i++) {
        if (strlen(action_names[i]) == len &&
            memcmp(action_names[i], s, len) == 0) {
            *out = (mw_rule_action)i;
            return MW_OK;
        }
    }
    return MW_ERR_PARSE;
}

/* Copies and validates the pattern. Hostnames are lower-cased, the only
 * normalization they need. */
static mw_err set_pattern(mw_rule *r, const char *src, size_t len)
{
    size_t i;

    if (len == 0 || len >= sizeof r->pattern)
        return MW_ERR_INVALID;
#ifdef _WIN32
    if (r->match == MW_RULE_CGROUP) {
        for (i = 0; i < len; i++) {
            unsigned char c = (unsigned char)src[i];

            if (c == '\\') {
                r->pattern[i] = '/';
                continue;
            }
            if (c < 0x20 || c >= 0x7f || c == '|' || c == '"')
                return MW_ERR_INVALID;
            r->pattern[i] = (char)c;
        }
    } else
#endif
    {
        if (!mw_text_field_ok(src, len))
            return MW_ERR_INVALID;
        memcpy(r->pattern, src, len);
    }
    r->pattern[len] = '\0';

    if (r->match == MW_RULE_SITE || r->match == MW_RULE_DOMAIN) {
        for (i = 0; i < len; i++) {
            char c = r->pattern[i];

            if (c >= 'A' && c <= 'Z')
                r->pattern[i] = (char)(c - 'A' + 'a');
        }
        if (!hostname_ok(r->pattern, r->match == MW_RULE_DOMAIN))
            return MW_ERR_INVALID;
    } else if (r->match == MW_RULE_CGROUP) {
#ifdef _WIN32
        if (!mw_fw_win_exec_path_valid(r->pattern))
            return MW_ERR_INVALID;
#else
        if (!mw_fw_cgroup_path_valid(r->pattern))
            return MW_ERR_INVALID;
#endif
    }
    return MW_OK;
}

static mw_err set_target(mw_rule *r, const char *src, size_t len)
{
    mw_public_ip ip;

    if (len >= sizeof r->target || !mw_text_field_ok(src, len))
        return MW_ERR_INVALID;

    if (r->action == MW_RULE_BLOCK || r->action == MW_RULE_DIRECT)
        return len == 0 ? MW_OK : MW_ERR_INVALID;
    if (len == 0)
        return MW_ERR_INVALID;

    if (r->action == MW_RULE_REQUIRE_PROFILE) {
        memcpy(r->target, src, len);
        r->target[len] = '\0';
        return MW_OK;
    }

    /* require-ip: a literal address (canonicalized) or an ISO country code. */
    if (len == 2 && ((src[0] >= 'A' && src[0] <= 'Z') ||
                     (src[0] >= 'a' && src[0] <= 'z')) &&
        ((src[1] >= 'A' && src[1] <= 'Z') ||
         (src[1] >= 'a' && src[1] <= 'z'))) {
        char c0 = src[0], c1 = src[1];

        if (c0 >= 'a')
            c0 = (char)(c0 - 'a' + 'A');
        if (c1 >= 'a')
            c1 = (char)(c1 - 'a' + 'A');
        r->target[0] = c0;
        r->target[1] = c1;
        r->target[2] = '\0';
        return MW_OK;
    }
    if (mw_ip_parse(src, len, &ip) != MW_OK)
        return MW_ERR_INVALID;
    (void)snprintf(r->target, sizeof r->target, "%s", ip.address);
    return MW_OK;
}

/* Canonical stored form: Windows executable paths use '/' separators. The
 * Rules screen edits pattern fields directly, so formatting/compiling must
 * canonicalize a typed backslash path instead of rejecting it. */
static void rule_canonical(const mw_rule *in, mw_rule *out)
{
    *out = *in;
#ifdef _WIN32
    size_t i;

    if (out->match == MW_RULE_CGROUP) {
        for (i = 0; out->pattern[i]; i++)
            if (out->pattern[i] == '\\')
                out->pattern[i] = '/';
    }
#endif
}

/* Re-validates a stored rule; format and compile never emit unvalidated text. */
static mw_err rule_check(const mw_rule *r)
{
    mw_rule copy, canon;

    if (!match_index(r->match) || !action_index(r->action))
        return MW_ERR_INVALID;
    rule_canonical(r, &canon);
    memset(&copy, 0, sizeof copy);
    copy.match = canon.match;
    copy.action = canon.action;
    if (set_pattern(&copy, canon.pattern, strlen(canon.pattern)) != MW_OK)
        return MW_ERR_INVALID;
    if (strcmp(copy.pattern, canon.pattern) != 0)
        return MW_ERR_INVALID; /* not in canonical form */
    if (set_target(&copy, canon.target, strlen(canon.target)) != MW_OK)
        return MW_ERR_INVALID;
    return strcmp(copy.target, canon.target) == 0 ? MW_OK : MW_ERR_INVALID;
}

static mw_err parse_line(const char *line, size_t len, mw_rule *r)
{
    const char *field[MW_RULE_FIELDS];
    size_t flen[MW_RULE_FIELDS];
    size_t fields = 0;
    size_t start = 0;
    size_t i;
    mw_err rc;

    if (len == 0 || len >= MW_RULE_LINE_MAX)
        return MW_ERR_RANGE;
    memset(r, 0, sizeof *r);

    for (i = 0; i <= len; i++) {
        if (i == len || line[i] == '|') {
            if (fields == MW_RULE_FIELDS)
                return MW_ERR_PARSE; /* too many separators */
            field[fields] = line + start;
            flen[fields] = i - start;
            fields++;
            start = i + 1;
        }
    }
    if (fields != MW_RULE_FIELDS)
        return MW_ERR_PARSE;

    rc = parse_match(field[0], flen[0], &r->match);
    if (rc == MW_OK)
        rc = set_pattern(r, field[1], flen[1]);
    if (rc == MW_OK)
        rc = parse_action(field[2], flen[2], &r->action);
    if (rc == MW_OK)
        rc = set_target(r, field[3], flen[3]);
    return rc;
}

static mw_err parse_text(mw_rule_set *out, const char *text, size_t len,
                         int skip_unsupported)
{
    mw_rule_set parsed;
    size_t pos = 0;

    if (!out || (!text && len > 0))
        return MW_ERR_INVALID;
    memset(&parsed, 0, sizeof parsed);

    while (pos < len) {
        const char *line = text + pos;
        const char *nl = memchr(line, '\n', len - pos);
        size_t llen = nl ? (size_t)(nl - line) : len - pos;
        mw_rule one;
        mw_err rc;

        pos += llen + (nl ? 1 : 0);
        if (llen > 0 && line[llen - 1] == '\r')
            llen--;
        if (llen == 0 || line[0] == '#')
            continue;
        rc = parse_line(line, llen, &one);
        if (rc == MW_ERR_UNSUPPORTED && skip_unsupported)
            continue;
        if (rc != MW_OK)
            return rc;
        if (parsed.count == MW_RULE_MAX)
            return MW_ERR_RANGE;
        parsed.items[parsed.count++] = one;
    }
    *out = parsed;
    return MW_OK;
}

mw_err mw_rules_parse(mw_rule_set *out, const char *text, size_t len)
{
    return parse_text(out, text, len, 0);
}

mw_err mw_rules_format(const mw_rule_set *set, char *out, size_t cap,
                       size_t *used)
{
    size_t i;
    size_t off = 0;

    if (!set || !out || cap == 0)
        return MW_ERR_INVALID;
    if (set->count > MW_RULE_MAX)
        return MW_ERR_RANGE;

    for (i = 0; i < set->count; i++) {
        mw_rule canon;
        int n;

        rule_canonical(&set->items[i], &canon);
        if (rule_check(&canon) != MW_OK)
            return MW_ERR_INVALID;
        n = snprintf(out + off, cap - off, "%s|%s|%s|%s\n",
                     match_names[canon.match], canon.pattern,
                     action_names[canon.action], canon.target);
        if (n < 0 || (size_t)n >= cap - off)
            return MW_ERR_RANGE;
        off += (size_t)n;
    }
    out[off] = '\0'; /* off < cap: every append checked the room */
    if (used)
        *used = off;
    return MW_OK;
}

mw_err mw_rules_load(const char *path, mw_rule_set *out)
{
    unsigned char *text = NULL;
    size_t len = 0;
    mw_err rc;

    if (!path || !out)
        return MW_ERR_INVALID;
    out->count = 0;
    rc = mw_file_read_all(path, &text, &len, MW_RULE_TEXT_MAX);
    if (rc == MW_ERR_NOTFOUND)
        return MW_OK;
    if (rc != MW_OK)
        return rc;
    /* Legacy files may still contain unsupported app-match lines from before
     * they were rejected. Drop those lines so valid rules still load. */
    rc = parse_text(out, (const char *)text, len, 1);
    free(text);
    return rc;
}

mw_err mw_rules_save(const char *path, const mw_rule_set *set)
{
    char text[MW_RULE_TEXT_MAX];
    size_t len = 0;
    mw_err rc;

    if (!path || !set)
        return MW_ERR_INVALID;
    rc = mw_rules_format(set, text, sizeof text, &len);
    if (rc != MW_OK)
        return rc;

    return mw_atomic_write(path, text, len);
}

mw_err mw_rules_compile_fw(const mw_rule_set *set, mw_fw_user_rules *out)
{
    size_t i;

    if (!set || !out)
        return MW_ERR_INVALID;
    if (set->count > MW_RULE_MAX)
        return MW_ERR_RANGE;
    memset(out, 0, sizeof *out);
    for (i = 0; i < set->count; i++) {
        mw_rule canon;
        mw_fw_user_rule *dst;

        rule_canonical(&set->items[i], &canon);
        if (rule_check(&canon) != MW_OK)
            return MW_ERR_INVALID;
        if (canon.match != MW_RULE_CGROUP ||
            (canon.action != MW_RULE_BLOCK &&
             canon.action != MW_RULE_DIRECT))
            continue; /* profile/ip need the launcher or the resolver */
        if (out->count >= MW_FW_MAX_USER_RULES)
            return MW_ERR_RANGE;
        dst = &out->items[out->count++];
        dst->direct = canon.action == MW_RULE_DIRECT;
        (void)snprintf(dst->cgroup, sizeof dst->cgroup, "%s", canon.pattern);
    }
    return mw_fw_user_rules_valid(out) ? MW_OK : MW_ERR_INVALID;
}

mw_err mw_rules_compile_nft(const mw_rule_set *set, char *out, size_t cap,
                            size_t *used)
{
    mw_fw_user_rules rules;
    mw_err rc;
    size_t i;
    size_t off = 0;

    if (!set || !out || cap == 0)
        return MW_ERR_INVALID;
    rc = mw_rules_compile_fw(set, &rules);
    if (rc != MW_OK)
        return rc;
    out[0] = '\0';

    for (i = 0; i < rules.count; i++) {
        const mw_fw_user_rule *r = &rules.items[i];
        int n;

        if (r->direct) {
            /* Direct cgroup rules bypass the tunnel restriction for IPv4;
             * IPv6 must stay dropped outside the tunnel (F15). */
            n = snprintf(out + off, cap - off,
                         "        meta nfproto ipv4 socket cgroupv2 level %llu "
                         "\"%s\" accept\n",
                         (unsigned long long)mw_fw_cgroup_level(r->cgroup),
                         r->cgroup);
        } else {
            n = snprintf(out + off, cap - off,
                         "        socket cgroupv2 level %llu \"%s\" drop\n",
                         (unsigned long long)mw_fw_cgroup_level(r->cgroup),
                         r->cgroup);
        }
        if (n < 0 || (size_t)n >= cap - off)
            return MW_ERR_RANGE;
        off += (size_t)n;
    }
    if (used)
        *used = off;
    return MW_OK;
}

static int dns_name_match(const mw_rule *r, const char *qname)
{
    if (r->match == MW_RULE_SITE)
        return strcmp(r->pattern, qname) == 0;
    if (r->match == MW_RULE_DOMAIN) {
        size_t plen = strlen(r->pattern);
        size_t qlen = strlen(qname);

        if (r->pattern[0] == '*') { /* "*.suffix": <label>.suffix, label non-empty */
            const char *suffix = r->pattern + 1; /* ".suffix" */
            size_t slen = plen - 1;

            return qlen > slen &&
                   strcmp(qname + qlen - slen, suffix) == 0 &&
                   qname[qlen - slen - 1] != '.';
        }
        return strcmp(r->pattern, qname) == 0;
    }
    return 0;
}

static const mw_profile *find_profile(const mw_profile_set *profiles,
                                      const char *name)
{
    size_t i;

    if (!profiles)
        return NULL;
    for (i = 0; i < profiles->count; i++) {
        if (strcmp(profiles->items[i].name, name) == 0)
            return &profiles->items[i];
    }
    return NULL;
}

/* Current-identity check for one require rule. An empty expectation is
 * satisfied by anything known; an unknown current value satisfies nothing
 * pinned. A missing profile fails closed. */
static int identity_satisfied(const mw_rule *r,
                              const mw_profile_set *profiles,
                              const char *current_ip,
                              const char *country)
{
    const mw_profile *p;
    int two_letter;

    if (r->action == MW_RULE_REQUIRE_PROFILE) {
        p = find_profile(profiles, r->target);
        if (!p)
            return 0; /* dangling reference: refuse */
        if (p->expect_ip[0] && strcmp(p->expect_ip, current_ip) != 0)
            return 0;
        if (p->country[0] && strcmp(p->country, country) != 0)
            return 0;
        return 1;
    }
    /* require-ip: target is an IP literal or a two-letter country. */
    two_letter = r->target[0] && r->target[1] && !r->target[2] &&
                 r->target[0] >= 'A' && r->target[0] <= 'Z' &&
                 r->target[1] >= 'A' && r->target[1] <= 'Z';
    if (two_letter)
        return country[0] && strcmp(r->target, country) == 0;
    return current_ip[0] && strcmp(r->target, current_ip) == 0;
}

const mw_rule *mw_rules_site_match(const mw_rule_set *set, const char *qname)
{
    size_t i;

    if (!set || !qname)
        return NULL;
    for (i = 0; i < set->count; i++) {
        if (dns_name_match(&set->items[i], qname))
            return &set->items[i];
    }
    return NULL;
}

mw_rules_dns_decision mw_rules_dns_decide(const mw_rule_set *set,
                                          const mw_profile_set *profiles,
                                          const char *qname,
                                          const char *current_ip,
                                          const char *country)
{
    const mw_rule *r;

    if (!set || !profiles || !qname || !current_ip || !country)
        return MW_RULES_DNS_REFUSE; /* NULL arguments fail closed */
    r = mw_rules_site_match(set, qname);
    if (!r)
        return MW_RULES_DNS_ALLOW;
    if (r->action == MW_RULE_BLOCK)
        return MW_RULES_DNS_REFUSE;
    if (r->action == MW_RULE_DIRECT)
        return MW_RULES_DNS_ALLOW;
    return identity_satisfied(r, profiles, current_ip, country)
               ? MW_RULES_DNS_ALLOW
               : MW_RULES_DNS_REFUSE;
}
