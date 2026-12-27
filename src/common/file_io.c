#define _POSIX_C_SOURCE 200809L

#include <mw/file_io.h>
#include <mw/mem.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

mw_err mw_file_open_read(const char *path, FILE **out)
{
    FILE *f;

    if (!path || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    f = fopen(path, "rb");
    if (!f)
        return errno == ENOENT ? MW_ERR_NOTFOUND : MW_ERR_IO;
    *out = f;
    return MW_OK;
}

mw_err mw_file_read_all(const char *path, unsigned char **out, size_t *out_len,
                        size_t max_len)
{
    int fd;
    size_t cap;
    size_t len = 0;
    unsigned char *buf;

    if (!path || !out || !out_len)
        return MW_ERR_INVALID;
    *out = NULL;
    *out_len = 0;
    if (max_len == SIZE_MAX)
        return MW_ERR_RANGE;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? MW_ERR_NOTFOUND : MW_ERR_IO;
    cap = max_len + 1;
    buf = mw_calloc(cap, 1);
    if (!buf) {
        (void)close(fd);
        return MW_ERR_NOMEM;
    }
    while (len < cap) {
        ssize_t n = read(fd, buf + len, cap - len);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            (void)close(fd);
            mw_memzero(buf, cap);
            free(buf);
            return MW_ERR_IO;
        }
        if (n == 0)
            break;
        len += (size_t)n;
    }
    (void)close(fd);
    if (len > max_len) {
        mw_memzero(buf, cap);
        free(buf);
        return MW_ERR_RANGE;
    }
    buf[len] = '\0';
    *out = buf;
    *out_len = len;
    return MW_OK;
}

int mw_file_exists(const char *path)
{
    return path && access(path, F_OK) == 0;
}
