#define _POSIX_C_SOURCE 200809L

#include <mw/mono.h>
#include <limits.h>
#include <time.h>

uint64_t mw_mono_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

int mw_mono_remaining_ms(uint64_t deadline, int *out)
{
    uint64_t now = mw_mono_ms();
    uint64_t rem;

    if (!out || now == 0 || now >= deadline)
        return 0;
    rem = deadline - now;
    if (rem > (uint64_t)INT_MAX)
        rem = (uint64_t)INT_MAX;
    *out = (int)rem;
    return 1;
}
