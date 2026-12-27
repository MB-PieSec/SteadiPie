#ifndef MW_EVENT_LOOP_H
#define MW_EVENT_LOOP_H

#include <mw/err.h>
#include <stddef.h>

/* Platform-neutral event-loop interface. Linux implements descriptors with
 * poll(); a future Windows adapter implements wait handles with
 * WaitForMultipleObjects. Callers add sources and inspect readiness bits. */
#define MW_LOOP_READ  1u
#define MW_LOOP_WRITE 2u
#define MW_LOOP_ERROR 4u
#define MW_LOOP_MAX_SOURCES 64

typedef struct mw_loop_source {
    int fd;             /* Linux descriptor, -1 for a handle source */
    void *handle;       /* Windows HANDLE, NULL for a descriptor source */
    unsigned events;    /* requested MW_LOOP_READ/WRITE bits */
    unsigned ready;     /* MW_LOOP_* bits after wait */
} mw_loop_source;

typedef struct mw_event_loop {
    mw_loop_source sources[MW_LOOP_MAX_SOURCES];
    size_t count;
} mw_event_loop;

void mw_event_loop_init(mw_event_loop *loop);
mw_err mw_event_loop_add_fd(mw_event_loop *loop, int fd, unsigned events,
                            int *index);
mw_err mw_event_loop_add_handle(mw_event_loop *loop, void *handle,
                                unsigned events, int *index);
/* Waits up to timeout_ms (-1 = forever). Returns MW_OK with *ready_count == 0
 * on timeout or > 0 when sources are ready; MW_ERR_BUSY when interrupted by a
 * signal; MW_ERR_IO on an OS wait failure. */
mw_err mw_event_loop_wait(mw_event_loop *loop, int timeout_ms,
                          unsigned *ready_count);
unsigned mw_event_loop_revents(const mw_event_loop *loop, int index);

#endif /* MW_EVENT_LOOP_H */
