#include <mw/event_loop.h>
#include <errno.h>
#include <poll.h>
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
    if (!loop || fd < 0 || !events_valid(events) || !index ||
        loop->count >= MW_LOOP_MAX_SOURCES)
        return MW_ERR_INVALID;
    *index = (int)loop->count;
    loop->sources[loop->count].fd = fd;
    loop->sources[loop->count].handle = NULL;
    loop->sources[loop->count].events = events;
    loop->sources[loop->count].ready = 0;
    loop->count++;
    return MW_OK;
}

mw_err mw_event_loop_add_handle(mw_event_loop *loop, void *handle,
                                unsigned events, int *index)
{
    (void)loop;
    (void)handle;
    (void)events;
    (void)index;
    return MW_ERR_UNSUPPORTED;
}

mw_err mw_event_loop_wait(mw_event_loop *loop, int timeout_ms,
                          unsigned *ready_count)
{
    struct pollfd pfds[MW_LOOP_MAX_SOURCES];
    size_t i;
    int rc;
    unsigned count = 0;

    if (!loop || !ready_count || loop->count > MW_LOOP_MAX_SOURCES)
        return MW_ERR_INVALID;
    for (i = 0; i < loop->count; i++) {
        const mw_loop_source *src = &loop->sources[i];

        loop->sources[i].ready = 0;
        if (src->fd < 0)
            return MW_ERR_UNSUPPORTED;
        pfds[i].fd = src->fd;
        pfds[i].events = 0;
        if (src->events & MW_LOOP_READ)
            pfds[i].events |= POLLIN;
        if (src->events & MW_LOOP_WRITE)
            pfds[i].events |= POLLOUT;
        pfds[i].revents = 0;
    }
    rc = poll(pfds, (nfds_t)loop->count, timeout_ms);
    if (rc < 0) {
        if (errno == EINTR)
            return MW_ERR_BUSY;
        return MW_ERR_IO;
    }
    for (i = 0; i < loop->count; i++) {
        unsigned ready = 0;

        if (pfds[i].revents & POLLIN)
            ready |= MW_LOOP_READ;
        if (pfds[i].revents & POLLOUT)
            ready |= MW_LOOP_WRITE;
        if (pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL))
            ready |= MW_LOOP_ERROR;
        loop->sources[i].ready = ready;
        if (ready)
            count++;
    }
    *ready_count = count;
    return MW_OK;
}

unsigned mw_event_loop_revents(const mw_event_loop *loop, int index)
{
    if (!loop || index < 0 || (size_t)index >= loop->count)
        return 0;
    return loop->sources[index].ready;
}
