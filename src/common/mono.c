#define _POSIX_C_SOURCE 200809L

#include <mw/mono.h>
#include <time.h>

uint64_t mw_mono_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
