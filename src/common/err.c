#include <mw/err.h>

const char *mw_strerror(mw_err err)
{
    switch (err) {
    case MW_OK:          return "ok";
    case MW_ERR_INVALID: return "invalid argument";
    case MW_ERR_NOMEM:   return "out of memory";
    case MW_ERR_IO:      return "i/o error";
    case MW_ERR_PARSE:   return "parse error";
    case MW_ERR_RANGE:   return "value out of range";
    case MW_ERR_NOTFOUND: return "not found";
    case MW_ERR_TIMEOUT: return "timed out";
    case MW_ERR_HTTP:    return "the endpoint answered with HTTP, but not 200";
    case MW_ERR_BUSY:    return "busy";
    case MW_ERR_UNSUPPORTED: return "unsupported option";
    case MW_ERR_DURABILITY: return "saved, but durability not confirmed";
    case MW_ERR_PERM:    return "permission denied";
    case MW_ERR_INUSE:   return "address or port already in use";
    }
    return "unknown error";
}
