#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#else
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#endif

#include <mw/mono.h>
#include <limits.h>

uint64_t mw_mono_ms(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
#endif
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
