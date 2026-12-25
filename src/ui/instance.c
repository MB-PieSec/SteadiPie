#define _POSIX_C_SOURCE 200809L

#include <mw/branding.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "instance.h"

struct ui_instance {
    int listen_fd;
    int lock_fd;
    char path[PATH_MAX];
};

static int runtime_socket_path(char *path, size_t cap, char *lock,
                               size_t lock_cap)
{
    const char *dir = getenv("XDG_RUNTIME_DIR");
    char fallback[64];
    struct stat st;
    int n;

    if (!dir || dir[0] != '/') {
        (void)snprintf(fallback, sizeof fallback, "/run/user/%lu",
                       (unsigned long)getuid());
        dir = fallback;
    }
    if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode) ||
        (st.st_uid != getuid() && st.st_uid != 0))
        return 0;
    n = snprintf(path, cap, "%s/%s-ui.sock", dir, MW_PRODUCT_SLUG);
    if (n < 0 || (size_t)n >= cap)
        return 0;
    n = snprintf(lock, lock_cap, "%s/%s-ui.lock", dir, MW_PRODUCT_SLUG);
    if (n < 0 || (size_t)n >= lock_cap)
        return 0;
    return 1;
}

static void wait_ms(long ms)
{
    struct timespec ts;

    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static int signal_running(const char *path)
{
    int fd;
    struct sockaddr_un addr;
    char marker = 'o';
    ssize_t n;

    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return 0;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof addr.sun_path) {
        (void)close(fd);
        return 0;
    }
    memcpy(addr.sun_path, path, strlen(path) + 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        (void)close(fd);
        return 0;
    }
    n = write(fd, &marker, 1);
    (void)close(fd);
    return n == 1;
}

int ui_instance_acquire(ui_instance **out)
{
    char path[PATH_MAX];
    char lock[PATH_MAX];
    struct sockaddr_un addr;
    ui_instance *inst;
    int lock_fd;
    int fd;
    int i;

    if (!out)
        return -1;
    *out = NULL;
    if (!runtime_socket_path(path, sizeof path, lock, sizeof lock))
        return -1;
    lock_fd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock_fd < 0)
        return -1;
    if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        int busy = errno == EWOULDBLOCK || errno == EAGAIN;

        (void)close(lock_fd);
        if (!busy)
            return -1;
        for (i = 0; i < 20; i++) {
            if (signal_running(path))
                return 0;
            wait_ms(25);
        }
        return -1;
    }
    (void)unlink(path);
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        (void)close(lock_fd);
        return -1;
    }
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof addr.sun_path) {
        (void)close(fd);
        (void)close(lock_fd);
        return -1;
    }
    memcpy(addr.sun_path, path, strlen(path) + 1);
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0 ||
        chmod(path, 0600) != 0 || listen(fd, 8) != 0) {
        (void)unlink(path);
        (void)close(fd);
        (void)close(lock_fd);
        return -1;
    }
    if (fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK) < 0) {
        (void)unlink(path);
        (void)close(fd);
        (void)close(lock_fd);
        return -1;
    }
    inst = calloc(1, sizeof *inst);
    if (!inst) {
        (void)unlink(path);
        (void)close(fd);
        (void)close(lock_fd);
        return -1;
    }
    inst->listen_fd = fd;
    inst->lock_fd = lock_fd;
    (void)snprintf(inst->path, sizeof inst->path, "%s", path);
    *out = inst;
    return 1;
}

int ui_instance_poll(ui_instance *inst)
{
    int accepted = 0;

    if (!inst || inst->listen_fd < 0)
        return 0;
    for (;;) {
        int conn = accept(inst->listen_fd, NULL, NULL);

        if (conn < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (fcntl(conn, F_SETFL, fcntl(conn, F_GETFL, 0) | O_NONBLOCK) >= 0) {
            char buf[16];
            ssize_t got = read(conn, buf, sizeof buf);

            (void)got;
        }
        (void)close(conn);
        accepted = 1;
    }
    return accepted;
}

void ui_instance_close(ui_instance *inst)
{
    if (!inst)
        return;
    if (inst->path[0])
        (void)unlink(inst->path);
    if (inst->listen_fd >= 0)
        (void)close(inst->listen_fd);
    if (inst->lock_fd >= 0)
        (void)close(inst->lock_fd);
    free(inst);
}
