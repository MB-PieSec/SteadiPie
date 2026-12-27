#ifndef MW_FW_H
#define MW_FW_H

#include <mw/err.h>
#include <mw/fw_policy.h>
#include <stddef.h>

/* Runtime-dir marker written by steadipiectl disarm before it clears the
 * product table (BUG-161). A live daemon observes it through its validated
 * /run/<slug> directory fd, clears any concurrently-applied rules, and
 * disables the kill switch instead of reapplying on the next state change.
 * A stale marker is discarded on daemon startup. */
#define MW_LOCAL_DISARM_MARKER "local-disarm"

/* Firewall backends apply a complete ruleset atomically: callers generate the
 * text, and a backend replaces its own state in one step. Nothing is ever
 * edited incrementally, so a crash cannot leave a half-applied ruleset.
 *
 * Backends: mock (tests, no system access), nftables (Linux), WFP (Windows).
 * A backend only ever touches its own table, never rules it did not create. */
typedef struct mw_fw_backend mw_fw_backend;

/* Opens the named backend. Unknown names are MW_ERR_INVALID. */
mw_err mw_fw_open(const char *name, mw_fw_backend **out);

/* Safe on NULL. */
void mw_fw_close(mw_fw_backend *fw);

/* Backend name ("mock", "nft", ...); NULL when fw is NULL. */
const char *mw_fw_name(const mw_fw_backend *fw);

/* Applies the full ruleset, replacing the previously applied one. An empty or
 * NULL ruleset is rejected so a caller cannot silently unblock everything. */
mw_err mw_fw_apply(mw_fw_backend *fw, const char *ruleset);

/* Removes this product's rules. Safe when nothing is applied. */
mw_err mw_fw_clear(mw_fw_backend *fw);

/* Sets *armed to 1 when a ruleset is applied, 0 when the backend confirms no
 * product ruleset is installed. Probe/tool errors (nft missing, permission or
 * execution failure) are returned as errors and must not be treated as 0. */
mw_err mw_fw_is_armed(const mw_fw_backend *fw, int *armed);

/* D5d-2: captures the backend's actual installed ruleset text, independent
 * of what apply()/is_armed() believe -- the same "never trust our own belief
 * blindly" precedent as mw_fw_is_armed() (BUG-133) and the fw_truth/
 * dns_truth/tz_truth checks. Read-only: never applies, clears, or otherwise
 * changes anything. Probe/tool errors (nft missing, permission or execution
 * failure, output too large for cap) are returned as errors and must not be
 * treated as an empty/absent ruleset. */
mw_err mw_fw_read_live(const mw_fw_backend *fw, char *out, size_t cap);

/* Applies a backend-neutral policy atomically. armed == 0 installs the
 * fail-closed blocked form; armed == 1 installs the persistent armed baseline
 * with user_rules embedded in order (NULL means no user rules). The backend
 * validates and compiles the policy into its native ruleset; invalid policy
 * arguments fail without touching installed rules. */
mw_err mw_fw_apply_policy(mw_fw_backend *fw, const mw_fw_policy *policy,
                          int armed, const mw_fw_user_rules *user_rules);

/* Reads and parses the backend's live ruleset into backend-neutral facts.
 * Returns MW_ERR_UNSUPPORTED when the backend has no live-fact reader (a
 * text capture alone is not enough). Read-only. */
mw_err mw_fw_read_live_facts(const mw_fw_backend *fw, mw_fw_live *out);

#endif /* MW_FW_H */
