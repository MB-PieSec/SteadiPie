/* Test-only LD_PRELOAD shim for C10 durability daemon tests:
 * - MW_TEST_ENOSPC_TMP=1: writes to atomic temp files (.tmp.<nonce>) write a
 *   partial prefix then fail with ENOSPC, simulating a full disk.
 * - MW_TEST_TIME_OFFSET_FILE=PATH: time() and CLOCK_REALTIME add the signed
 *   integer offset read from PATH, simulating wall-clock jumps without
 *   touching the host clock (CLOCK_MONOTONIC is unchanged). */
#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

typedef ssize_t (*write_fn)(int, const void *, size_t);
typedef time_t (*time_fn)(time_t *);
typedef int (*clock_gettime_fn)(clockid_t, struct timespec *);

static write_fn get_write(void)
{
    union {
        void *sym;
        write_fn fn;
    } u;

    u.sym = dlsym(RTLD_NEXT, "write");
    return u.fn;
}

static time_fn get_time(void)
{
    union {
        void *sym;
        time_fn fn;
    } u;

    u.sym = dlsym(RTLD_NEXT, "time");
    return u.fn;
}

#ifndef SYS_clock_gettime
static clock_gettime_fn get_clock_gettime(void)
{
    union {
        void *sym;
        clock_gettime_fn fn;
    } u;

    u.sym = dlsym(RTLD_NEXT, "clock_gettime");
    return u.fn;
}
#endif

static long long time_offset(void)
{
    const char *path = getenv("MW_TEST_TIME_OFFSET_FILE");
    char buf[64];
    long long value = 0;
    int sign = 1;
    size_t i = 0;
    int fd;

    if (!path || !path[0])
        return 0;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    while (i + 1 < sizeof buf) {
        ssize_t n = read(fd, buf + i, sizeof buf - 1 - i);

        if (n <= 0)
            break;
        i += (size_t)n;
    }
    (void)close(fd);
    buf[i] = '\0';
    i = 0;
    while (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\n')
        i++;
    if (buf[i] == '-' || buf[i] == '+') {
        if (buf[i] == '-')
            sign = -1;
        i++;
    }
    for (; buf[i] >= '0' && buf[i] <= '9'; i++)
        value = value * 10 + (buf[i] - '0');
    return sign * value;
}

ssize_t write(int fd, const void *buf, size_t count)
{
    write_fn real = get_write();
    const char *flag = getenv("MW_TEST_ENOSPC_TMP");

    if (!real) {
        errno = ENOSYS;
        return -1;
    }
    if (flag && strcmp(flag, "1") == 0) {
        char linkpath[64];
        char path[512];
        ssize_t n;
        int len;

        len = snprintf(linkpath, sizeof linkpath, "/proc/self/fd/%d", fd);
        if (len > 0 && (size_t)len < sizeof linkpath) {
            n = readlink(linkpath, path, sizeof path - 1);
            if (n > 0) {
                path[n] = '\0';
                if (strstr(path, ".tmp.") != NULL) {
                    if (count > 8)
                        (void)real(fd, buf, 8);
                    errno = ENOSPC;
                    return -1;
                }
            }
        }
    }
    return real(fd, buf, count);
}

time_t time(time_t *out)
{
    time_fn real = get_time();
    time_t value;

    if (!real)
        return (time_t)-1;
    value = real(NULL) + (time_t)time_offset();
    if (out)
        *out = value;
    return value;
}

int clock_gettime(clockid_t clk, struct timespec *ts)
{
#ifdef SYS_clock_gettime
    if (syscall(SYS_clock_gettime, clk, ts) != 0)
        return -1;
#else
    clock_gettime_fn real = get_clock_gettime();

    if (!real) {
        errno = ENOSYS;
        return -1;
    }
    if (real(clk, ts) != 0)
        return -1;
#endif
    if (clk == CLOCK_REALTIME)
        ts->tv_sec += (time_t)time_offset();
    return 0;
}
