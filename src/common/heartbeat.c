/* Process-wide monotonic heartbeat, mutex-protected for the daemon's
 * watchdog keepalive thread and the main thread/network helpers. */
#define _POSIX_C_SOURCE 200809L

#include <mw/heartbeat.h>
#include <pthread.h>
#include <time.h>

static pthread_mutex_t g_hb_lock = PTHREAD_MUTEX_INITIALIZER;
static int64_t g_hb_last_ms;
static int g_hb_valid;

static int64_t hb_now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void mw_hb_tick(void)
{
    int64_t now = hb_now_ms();

    pthread_mutex_lock(&g_hb_lock);
    g_hb_last_ms = now;
    g_hb_valid = 1;
    pthread_mutex_unlock(&g_hb_lock);
}

int64_t mw_hb_age_ms(void)
{
    int64_t now = hb_now_ms();
    int64_t age;

    pthread_mutex_lock(&g_hb_lock);
    if (!g_hb_valid) {
        pthread_mutex_unlock(&g_hb_lock);
        return -1;
    }
    age = now - g_hb_last_ms;
    pthread_mutex_unlock(&g_hb_lock);
    if (age < 0)
        age = 0;
    return age;
}
