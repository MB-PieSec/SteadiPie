#ifndef MW_FW_H
#define MW_FW_H

#include <mw/err.h>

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

#endif /* MW_FW_H */
