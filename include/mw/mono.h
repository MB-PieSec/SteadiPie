#ifndef MW_MONO_H
#define MW_MONO_H

#include <stdint.h>

/* Monotonic clock in milliseconds for deadlines and timeouts (0 on failure). */
uint64_t mw_mono_ms(void);

/* Remaining milliseconds before deadline (clamped to INT_MAX); 0 when the
 * deadline has passed or on clock failure. */
int mw_mono_remaining_ms(uint64_t deadline, int *out);

#endif /* MW_MONO_H */
