#ifndef MW_JSON_H
#define MW_JSON_H

#include <mw/err.h>
#include <stddef.h>
#include <stdint.h>

/* Minimal parser for the IPC body: exactly one flat object whose values are
 * strings or non-negative integers. Nested objects/arrays, booleans, null,
 * floats and \u escapes are rejected, as are duplicate keys. Nothing is
 * allocated; the caller owns all buffers.
 *
 * On any error the contents of *out are unspecified. */
/* Largest daemon request/reply shape: set-kill-switch and
 * kill-switch-settings carry 10 base members plus up to 4 pins and 16 exempt
 * interfaces; status carries up to 20. */
#define MW_JSON_MAX_MEMBERS 30
#define MW_JSON_KEY_MAX     32
/* Buffer capacity (includes the trailing NUL) covering the largest IPC text
 * string, rules text (MW_RULE_TEXT_MAX = 16384 decoded bytes), as well as
 * event-log/paging strings. */
#define MW_JSON_STR_MAX     16385

typedef enum mw_json_type {
    MW_JSON_NUM = 0,
    MW_JSON_STR
} mw_json_type;

typedef struct mw_json_member {
    char key[MW_JSON_KEY_MAX]; /* NUL-terminated */
    mw_json_type type;
    char str[MW_JSON_STR_MAX]; /* valid when type == MW_JSON_STR */
    uint64_t num;              /* valid when type == MW_JSON_NUM */
} mw_json_member;

typedef struct mw_json_obj {
    mw_json_member items[MW_JSON_MAX_MEMBERS];
    size_t count;
} mw_json_obj;

/* Parses buf[0..len). The whole input must be consumed. */
mw_err mw_json_parse(const char *buf, size_t len, mw_json_obj *out);

/* Lookups. Return NULL / 0 when the key is absent or has another type. */
const char *mw_json_str(const mw_json_obj *obj, const char *key);
int mw_json_uint(const mw_json_obj *obj, const char *key, uint64_t *out);

#endif /* MW_JSON_H */
