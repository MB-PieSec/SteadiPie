#define _POSIX_C_SOURCE 200809L

#include "mw_test.h"
#include <mw/rules_truth.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef MW_TEST_TMP_DIR
#error MW_TEST_TMP_DIR must name a writable test directory
#endif

static mw_rule_set one_cgroup_rule(mw_rule_action action, const char *pattern)
{
    mw_rule_set set;

    memset(&set, 0, sizeof set);
    set.items[0].match = MW_RULE_CGROUP;
    set.items[0].action = action;
    (void)snprintf(set.items[0].pattern, sizeof set.items[0].pattern, "%s",
                   pattern);
    set.count = 1;
    return set;
}

/* Fault injection (BUG-133-style precedent, e.g. test_config's --wrap=fsync):
 * stat() on this exact path fails with EACCES, simulating the one OS-error
 * class chmod cannot safely reproduce here -- stat() only needs search
 * permission on a path's parent, not on the path itself, so making
 * cgroup_root's own stat() fail for real would require chmod'ing its parent
 * in the shared build tree. Empty path means "inject nothing". */
static char fail_stat_path[PATH_MAX];

int __real_stat(const char *path, struct stat *st);

int __wrap_stat(const char *path, struct stat *st)
{
    if (fail_stat_path[0] && path && strcmp(path, fail_stat_path) == 0) {
        errno = EACCES;
        return -1;
    }
    return __real_stat(path, st);
}

int main(void)
{
    char root_template[] = MW_TEST_TMP_DIR "/rules_truth_XXXXXX";
    char *root;
    char child[PATH_MAX];
    mw_rule_set set;

    root = mkdtemp(root_template);
    MW_CHECK(root != NULL);

    /* No cgroup block/direct rules at all: nothing to check. */
    memset(&set, 0, sizeof set);
    MW_CHECK(mw_rules_cgroup_dirs_truth(&set, root) == NULL);
    MW_CHECK(mw_rules_cgroup_dirs_truth(NULL, root) == NULL);
    MW_CHECK(mw_rules_cgroup_dirs_truth(&set, NULL) == NULL);
    MW_CHECK(mw_rules_cgroup_dirs_truth(&set, "") == NULL);

    /* A site rule is not firewall-enforceable at all and must not be
     * treated as a cgroup rule to check. */
    memset(&set, 0, sizeof set);
    set.items[0].match = MW_RULE_SITE;
    set.items[0].action = MW_RULE_BLOCK;
    (void)snprintf(set.items[0].pattern, sizeof set.items[0].pattern, "%s",
                   "example.test");
    set.count = 1;
    MW_CHECK(mw_rules_cgroup_dirs_truth(&set, root) == NULL);

    /* A require-profile cgroup rule is also not firewall-enforceable
     * (mw_rules_compile_nft skips it too) and must not be checked here. */
    set = one_cgroup_rule(MW_RULE_REQUIRE_PROFILE, "test.slice/p.scope");
    MW_CHECK(mw_rules_cgroup_dirs_truth(&set, root) == NULL);

    /* Match: the block rule's cgroup directory exists under the root. */
    (void)snprintf(child, sizeof child, "%s/test.slice", root);
    MW_CHECK(mkdir(child, 0755) == 0);
    (void)snprintf(child, sizeof child, "%s/test.slice/a.scope", root);
    MW_CHECK(mkdir(child, 0755) == 0);
    set = one_cgroup_rule(MW_RULE_BLOCK, "test.slice/a.scope");
    MW_CHECK(strcmp(mw_rules_cgroup_dirs_truth(&set, root), "match") == 0);

    /* Mismatch: a direct rule's cgroup directory is missing. */
    set = one_cgroup_rule(MW_RULE_DIRECT, "test.slice/missing.scope");
    MW_CHECK(strcmp(mw_rules_cgroup_dirs_truth(&set, root), "mismatch") == 0);

    /* Mismatch: the path exists but is not a directory. */
    {
        char filepath[PATH_MAX];
        FILE *fp;

        (void)snprintf(filepath, sizeof filepath, "%s/test.slice/notadir",
                       root);
        fp = fopen(filepath, "w");
        MW_CHECK(fp != NULL);
        (void)fclose(fp);
        set = one_cgroup_rule(MW_RULE_BLOCK, "test.slice/notadir");
        MW_CHECK(strcmp(mw_rules_cgroup_dirs_truth(&set, root), "mismatch")
                 == 0);
    }

    /* Two distinct patterns across rules: match only once both exist. */
    {
        mw_rule_set two;

        memset(&two, 0, sizeof two);
        two.items[0].match = MW_RULE_CGROUP;
        two.items[0].action = MW_RULE_BLOCK;
        (void)snprintf(two.items[0].pattern, sizeof two.items[0].pattern,
                       "%s", "test.slice/a.scope");
        two.items[1].match = MW_RULE_CGROUP;
        two.items[1].action = MW_RULE_DIRECT;
        (void)snprintf(two.items[1].pattern, sizeof two.items[1].pattern,
                       "%s", "test.slice/missing.scope");
        two.count = 2;
        MW_CHECK(strcmp(mw_rules_cgroup_dirs_truth(&two, root), "mismatch")
                 == 0);

        (void)snprintf(two.items[1].pattern, sizeof two.items[1].pattern,
                       "%s", "test.slice/a.scope");
        MW_CHECK(strcmp(mw_rules_cgroup_dirs_truth(&two, root), "match")
                 == 0);
    }

    /* Mismatch (not unknown): cgroup_root itself does not exist at all --
     * every referenced directory is confidently absent too. */
    set = one_cgroup_rule(MW_RULE_BLOCK, "test.slice/a.scope");
    MW_CHECK(strcmp(mw_rules_cgroup_dirs_truth(&set,
                    "/nonexistent/mw-test-root-does-not-exist"),
                    "mismatch") == 0);

    /* Unknown: an unexpected OS error examining cgroup_root itself
     * (EACCES-class), injected since chmod cannot safely reproduce it here. */
    (void)snprintf(fail_stat_path, sizeof fail_stat_path, "%s", root);
    MW_CHECK(strcmp(mw_rules_cgroup_dirs_truth(&set, root), "unknown") == 0);
    fail_stat_path[0] = '\0';

    /* Unknown: an unexpected OS error on a child (not a plain ENOENT). */
    (void)snprintf(child, sizeof child, "%s/test.slice/a.scope", root);
    (void)snprintf(fail_stat_path, sizeof fail_stat_path, "%s", child);
    MW_CHECK(strcmp(mw_rules_cgroup_dirs_truth(&set, root), "unknown") == 0);
    fail_stat_path[0] = '\0';

    /* Confirms the fixture itself still behaves once injection is off. */
    MW_CHECK(strcmp(mw_rules_cgroup_dirs_truth(&set, root), "match") == 0);

    return mw_test_failures ? 1 : 0;
}
