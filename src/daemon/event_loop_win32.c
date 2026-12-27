#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <mw/event_loop.h>
#include <windows.h>
#include <string.h>

static int events_valid(unsigned events)
{
    return events != 0 &&
           (events & ~(MW_LOOP_READ | MW_LOOP_WRITE)) == 0;
}

void mw_event_loop_init(mw_event_loop *loop)
{
    if (!loop)
        return;
    memset(loop, 0, sizeof *loop);
}

mw_err mw_event_loop_add_fd(mw_event_loop *loop, int fd, unsigned events,
                            int *index)
{
    (void)loop;
    (void)fd;
    (void)events;
    (void)index;
    return MW_ERR_UNSUPPORTED;
}

mw_err mw_event_loop_add_handle(mw_event_loop *loop, void *handle,
                                unsigned events, int *index)
{
    if (!loop || !handle || !events_valid(events) || !index ||
        loop->count >= MW_LOOP_MAX_SOURCES)
        return MW_ERR_INVALID;
    *index = (int)loop->count;
    loop->sources[loop->count].fd = -1;
    loop->sources[loop->count].handle = handle;
    loop->sources[loop->count].events = events;
    loop->sources[loop->count].ready = 0;
    loop->count++;
    return MW_OK;
}

mw_err mw_event_loop_wait(mw_event_loop *loop, int timeout_ms,
                          unsigned *ready_count)
{
    HANDLE handles[MW_LOOP_MAX_SOURCES];
    DWORD count = 0;
    DWORD wait;
    size_t i;

    if (!loop || !ready_count || loop->count > MW_LOOP_MAX_SOURCES)
        return MW_ERR_INVALID;
    for (i = 0; i < loop->count; i++) {
        loop->sources[i].ready = 0;
        if (!loop->sources[i].handle)
            return MW_ERR_UNSUPPORTED;
        handles[i] = (HANDLE)loop->sources[i].handle;
    }
    count = (DWORD)loop->count;
    if (count == 0) {
        if (timeout_ms < 0)
            Sleep(INFINITE);
        else
            Sleep((DWORD)timeout_ms);
        *ready_count = 0;
        return MW_OK;
    }
    wait = WaitForMultipleObjects(count, handles, FALSE,
                                  timeout_ms < 0 ? INFINITE
                                                 : (DWORD)timeout_ms);
    if (wait == WAIT_TIMEOUT) {
        *ready_count = 0;
        return MW_OK;
    }
    if (wait == WAIT_FAILED || wait >= WAIT_OBJECT_0 + count)
        return MW_ERR_IO;
    i = (size_t)(wait - WAIT_OBJECT_0);
    loop->sources[i].ready = loop->sources[i].events &
                             (MW_LOOP_READ | MW_LOOP_WRITE);
    *ready_count = 1;
    return MW_OK;
}

unsigned mw_event_loop_revents(const mw_event_loop *loop, int index)
{
    if (!loop || index < 0 || (size_t)index >= loop->count)
        return 0;
    return loop->sources[index].ready;
}
