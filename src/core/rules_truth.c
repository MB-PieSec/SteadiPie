#define _POSIX_C_SOURCE 200809L

#include <mw/rules_truth.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

/* D5e-1: distinct cgroup patterns referenced by a block/direct rule, in
 * first-seen order. A duplicate pattern across two rules is one directory
 * to check, not two. */
static size_t collect_cgroup_patterns(const mw_rule_set *rules,
                                      char patterns[MW_RULE_MAX][MW_RULE_PATTERN_MAX])
{
    size_t count = 0;
    size_t i, j;

    for (i = 0; i < rules->count; i++) {
        const mw_rule *r = &rules->items[i];
        int dup = 0;

        if (r->match != MW_RULE_CGROUP)
            continue; /* site/domain: not firewall-enforceable */
        if (r->action != MW_RULE_BLOCK && r->action != MW_RULE_DIRECT)
            continue; /* require-profile/require-ip: ditto */
        for (j = 0; j < count; j++) {
            if (strcmp(patterns[j], r->pattern) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup)
            continue;
        if (count >= MW_RULE_MAX)
            break; /* unreachable: rules->count is already <= MW_RULE_MAX */
        (void)snprintf(patterns[count], MW_RULE_PATTERN_MAX, "%s",
                       r->pattern);
        count++;
    }
    return count;
}

const char *mw_rules_cgroup_dirs_truth(const mw_rule_set *rules,
                                       const char *cgroup_root)
{
    char patterns[MW_RULE_MAX][MW_RULE_PATTERN_MAX];
    size_t count, i;
    struct stat st;
    int saw_unknown = 0;
    int saw_missing = 0;

    if (!rules || !cgroup_root || !cgroup_root[0])
        return NULL;
    count = collect_cgroup_patterns(rules, patterns);
    if (count == 0)
        return NULL;

    if (stat(cgroup_root, &st) != 0) {
        /* The root itself being absent means every child is too -- a
         * confident mismatch, not a guess. Any other failure (EACCES,
         * ELOOP, ...) cannot be reasoned about and must say so. */
        if (errno == ENOENT || errno == ENOTDIR)
            return "mismatch";
        return "unknown";
    }
    if (!S_ISDIR(st.st_mode))
        return "mismatch"; /* root exists but is not even a directory */

    for (i = 0; i < count; i++) {
        char path[PATH_MAX];
        int n;

        n = snprintf(path, sizeof path, "%s/%s", cgroup_root, patterns[i]);
        if (n < 0 || (size_t)n >= sizeof path) {
            saw_unknown = 1;
            continue;
        }
        if (stat(path, &st) == 0) {
            if (!S_ISDIR(st.st_mode))
                saw_missing = 1; /* exists but is not a cgroup directory */
            continue;
        }
        if (errno == ENOENT || errno == ENOTDIR)
            saw_missing = 1; /* legitimate mismatch, not unknown */
        else
            saw_unknown = 1; /* e.g. EACCES, ELOOP, ENAMETOOLONG */
    }

    if (saw_unknown)
        return "unknown";
    return saw_missing ? "mismatch" : "match";
}
