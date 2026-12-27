#define _POSIX_C_SOURCE 200809L

#include <mw/heartbeat.h>
#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
static SRWLOCK g_hb_lock = SRWLOCK_INIT;
#else
#include <pthread.h>
#include <time.h>
static pthread_mutex_t g_hb_lock = PTHREAD_MUTEX_INITIALIZER;
#endif
static int64_t g_hb_last_ms;
static int g_hb_valid;

static int64_t hb_now_ms(void)
{
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

void mw_hb_tick(void)
{
    int64_t now = hb_now_ms();

#ifdef _WIN32
    AcquireSRWLockExclusive(&g_hb_lock);
#else
    pthread_mutex_lock(&g_hb_lock);
#endif
    g_hb_last_ms = now;
    g_hb_valid = 1;
#ifdef _WIN32
    ReleaseSRWLockExclusive(&g_hb_lock);
#else
    pthread_mutex_unlock(&g_hb_lock);
#endif
}

int64_t mw_hb_age_ms(void)
{
    int64_t now = hb_now_ms();
    int64_t age;

#ifdef _WIN32
    AcquireSRWLockExclusive(&g_hb_lock);
#else
    pthread_mutex_lock(&g_hb_lock);
#endif
    if (!g_hb_valid) {
#ifdef _WIN32
        ReleaseSRWLockExclusive(&g_hb_lock);
#else
        pthread_mutex_unlock(&g_hb_lock);
#endif
        return -1;
    }
    age = now - g_hb_last_ms;
#ifdef _WIN32
    ReleaseSRWLockExclusive(&g_hb_lock);
#else
    pthread_mutex_unlock(&g_hb_lock);
#endif
    if (age < 0)
        age = 0;
    return age;
}
