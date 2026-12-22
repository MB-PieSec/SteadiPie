#ifndef MW_MONO_H
#define MW_MONO_H

#include <stdint.h>

/* Monotonic clock in milliseconds for deadlines and timeouts (0 on failure). */
uint64_t mw_mono_ms(void);

#endif /* MW_MONO_H */
