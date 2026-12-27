#ifndef MW_ERR_H
#define MW_ERR_H

/* Explicit result codes. Functions return these, never fail silently. */
typedef enum mw_err {
    MW_OK = 0,
    MW_ERR_INVALID,
    MW_ERR_NOMEM,
    MW_ERR_IO,
    MW_ERR_PARSE,
    MW_ERR_RANGE,
    MW_ERR_NOTFOUND,
    MW_ERR_TIMEOUT,
    MW_ERR_HTTP,
    MW_ERR_BUSY,
    MW_ERR_UNSUPPORTED,
    MW_ERR_DURABILITY,
    MW_ERR_PERM,
    MW_ERR_INUSE
} mw_err;

/* True when a save operation half-succeeded: the target was replaced but its
 * durability sync failed (MW_ERR_DURABILITY). Treat as committed-with-warning
 * by callers; pre-commit failures remain hard errors. */
static inline int mw_err_committed(mw_err err)
{
    return err == MW_OK || err == MW_ERR_DURABILITY;
}

/* Human-readable text for a code. Never NULL. */
const char *mw_strerror(mw_err err);

#endif /* MW_ERR_H */
