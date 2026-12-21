#ifndef MW_RULES_TRUTH_H
#define MW_RULES_TRUTH_H

#include <mw/err.h>
#include <mw/rules.h>

/* D5e-1: independent existence check for the cgroup directories a rule
 * set's block/direct cgroup rules reference (F9 precedent: nftables only
 * enforces a cgroup match if the daemon's own launcher actually created
 * that cgroup, see ensure_cgroup_path() in src/daemon/main.c). Pure
 * function: a plain stat() probe under cgroup_root (never /sys/fs/cgroup
 * directly -- callers pass the real root in production and a temp
 * directory in tests), no cgroupfs-specific syscalls, no privilege needed.
 *
 * Checks each distinct MW_RULE_CGROUP pattern used by a block or direct
 * rule (site/domain rules and require-profile/require-ip cgroup rules are
 * not enforceable by the firewall at all and are ignored here, matching
 * what mw_rules_compile_nft itself renders). Returns "match" when every
 * referenced directory exists, "mismatch" when at least one does not
 * (including a path that exists but is not a directory), "unknown" only on
 * an unexpected OS error while examining cgroup_root itself (e.g. EACCES)
 * or an unexpected error on a child other than it simply being absent (a
 * plain ENOENT/ENOTDIR on a child -- or on cgroup_root itself -- is a
 * legitimate "mismatch", not "unknown": it never guesses past a confirmed
 * absence). Returns NULL when rules has no cgroup block/direct rules at
 * all, so its mere presence means "this applies to you"; also NULL for
 * NULL/empty arguments (nothing to check). */
const char *mw_rules_cgroup_dirs_truth(const mw_rule_set *rules,
                                       const char *cgroup_root);

#endif /* MW_RULES_TRUTH_H */
