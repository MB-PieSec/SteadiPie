#ifndef MW_RANDOM_H
#define MW_RANDOM_H

#include <mw/err.h>
#include <stddef.h>

/* Cryptographically secure random bytes (BCryptGenRandom on Windows). */
mw_err mw_random_bytes(void *buf, size_t len);

#endif /* MW_RANDOM_H */
