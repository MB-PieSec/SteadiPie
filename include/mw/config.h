#ifndef MW_CONFIG_H
#define MW_CONFIG_H

#include <mw/err.h>

/* A loaded "key = value" text file. Lines starting with '#' are comments.
 * Values are strings; callers parse typed values themselves. */
typedef struct mw_config mw_config;

/* Loads path into a new config. A missing file returns MW_ERR_NOTFOUND.
 * The file is untrusted input: every line and value is length-checked. */
mw_err mw_config_load(const char *path, mw_config **out);

/* Creates an empty config, for building one to save. */
mw_err mw_config_new(mw_config **out);

/* Adds or replaces key. Both strings are copied and length-checked. */
mw_err mw_config_set(mw_config *config, const char *key, const char *value);

/* True when value can be stored as a config value and loaded back unchanged
 * (no control bytes and no leading/trailing spaces or tabs). */
int mw_config_value_valid(const char *value);

void mw_config_free(mw_config *config);

/* Returns the value for key, or NULL. Later duplicates win. */
const char *mw_config_get(const mw_config *config, const char *key);

/* Copies every entry in src whose key starts with prefix into dst (replacing
 * matching keys). Used to preserve kill-switch keys across a save from a
 * daemon started without the --kill-switch gate. */
mw_err mw_config_copy_prefix(mw_config *dst, const mw_config *src,
                             const char *prefix);

/* Writes config to path as "key = value" lines, atomically (temp file +
 * fsync + rename + parent fsync), mode 0600. An existing file is replaced.
 * Returns MW_ERR_DURABILITY if the target was replaced but the parent
 * directory fsync failed; callers must treat that as committed-with-warning. */
mw_err mw_config_save(const char *path, const mw_config *config);

#endif /* MW_CONFIG_H */
