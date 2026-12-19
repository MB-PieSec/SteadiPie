#define _POSIX_C_SOURCE 200809L

#include <mw/eventlog.h>
#include <mw/mem.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MW_EVENTLOG_LINE_MAX 512

struct mw_eventlog {
    int fd;
};

static const char *level_name(mw_log_level level)
{
    switch (level) {
    case MW_LOG_ERROR: return "ERROR";
    case MW_LOG_WARN:  return "WARN";
    case MW_LOG_INFO:  return "INFO";
    case MW_LOG_DEBUG: return "DEBUG";
    }
    return "INFO";
}

static mw_err write_all(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, buf, len);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return MW_ERR_IO;
        }
        if (n == 0)
            return MW_ERR_IO;
        buf += (size_t)n;
        len -= (size_t)n;
    }
    return MW_OK;
}

/* Reads up to len bytes at off, retrying EINTR and continuing after a short
 * non-EOF read (BUG-128). Returns bytes read (0 at true EOF) or -1 on error. */
static ssize_t pread_full(int fd, void *buf, size_t len, off_t off)
{
    size_t done = 0;

    while (done < len) {
        ssize_t n = pread(fd, (char *)buf + done, len - done,
                          off + (off_t)done);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            break;
        done += (size_t)n;
    }
    return (ssize_t)done;
}

mw_err mw_eventlog_open(const char *path, mw_eventlog **out)
{
    mw_eventlog *log;
    int fd;

    if (!path || !out)
        return MW_ERR_INVALID;
    *out = NULL;

    fd = open(path, O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0)
        return MW_ERR_IO;
    /* The log may contain network history: keep it private even if the file
     * already existed with broader permissions. */
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        return MW_ERR_IO;
    }

    log = mw_calloc(1, sizeof *log);
    if (!log) {
        close(fd);
        return MW_ERR_NOMEM;
    }
    log->fd = fd;
    *out = log;
    return MW_OK;
}

mw_err mw_eventlog_write(mw_eventlog *log, mw_log_level level,
                         const char *fmt, ...)
{
    char msg[MW_EVENTLOG_LINE_MAX];
    /* Sized for stamp + level + the longest accepted message (BUG-012),
     * so the 483..511-char range is not refused by the prefix. */
    char line[MW_EVENTLOG_LINE_MAX + 64];
    char stamp[32];
    struct tm tm;
    time_t now;
    va_list ap, ap2;
    int n;

    if (!log || !fmt)
        return MW_ERR_INVALID;

    va_start(ap, fmt);
    va_copy(ap2, ap);
    n = vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return MW_ERR_RANGE;
    }
    {
        size_t written = (size_t)n >= sizeof msg ? sizeof msg - 1 : (size_t)n;
        int overlong = (size_t)n >= sizeof msg;
        const char *check = msg;
        char *full = NULL;
        size_t check_len = written;
        mw_err rc;

        /* Check record-boundary bytes before the length refusal (BUG-124):
         * a newline/CR (even in an overlong message) is MW_ERR_INVALID, and
         * an embedded NUL must not silently shorten the record. Format the
         * full overlong output once more so a newline past the stack buffer
         * still wins over MW_ERR_RANGE. */
        if (overlong) {
            full = malloc((size_t)n + 1);
            if (full) {
                (void)vsnprintf(full, (size_t)n + 1, fmt, ap2);
                check = full;
                check_len = (size_t)n;
            }
        }
        va_end(ap2);
        if (memchr(check, '\0', check_len) != NULL ||
            memchr(check, '\n', check_len) != NULL ||
            memchr(check, '\r', check_len) != NULL)
            rc = MW_ERR_INVALID; /* one API write must be one record */
        else if (overlong)
            rc = MW_ERR_RANGE; /* refuse to log a silently truncated entry */
        else
            rc = MW_OK;
        free(full);
        if (rc != MW_OK)
            return rc;
    }

    now = time(NULL);
    if (!gmtime_r(&now, &tm))
        return MW_ERR_IO;
    if (strftime(stamp, sizeof stamp, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0)
        return MW_ERR_IO;

    n = snprintf(line, sizeof line, "%s %-5s %s\n", stamp, level_name(level),
                 msg);
    if (n < 0 || (size_t)n >= sizeof line)
        return MW_ERR_RANGE;
    /* A short write followed by an error must not leave half a record at
     * EOF for the next append to merge into (BUG-125). Single-writer log:
     * remember the pre-append end and truncate back to it on failure. */
    {
        off_t start = lseek(log->fd, 0, SEEK_END);
        mw_err rc;

        if (start < 0)
            return MW_ERR_IO;
        rc = write_all(log->fd, line, (size_t)n);
        if (rc != MW_OK) {
            if (ftruncate(log->fd, start) != 0)
                return MW_ERR_IO;
        }
        return rc;
    }
}

/* Returns the offset just past the file's last newline (0 when none), read
 * backwards in chunks so an unterminated newest line longer than the tail
 * buffer cannot hide earlier complete lines (BUG-126). */
static mw_err find_last_line_end(int fd, off_t end, off_t *line_end)
{
    char scan[512];
    off_t pos = end;

    *line_end = 0;
    while (pos > 0) {
        size_t chunk = pos < (off_t)sizeof scan ? (size_t)pos : sizeof scan;
        off_t off = pos - (off_t)chunk;
        ssize_t got = pread_full(fd, scan, chunk, off);
        ssize_t i;

        if (got < 0)
            return MW_ERR_IO;
        if (got == 0)
            break;
        for (i = got; i > 0; i--) {
            if (scan[i - 1] == '\n') {
                *line_end = off + (off_t)i;
                return MW_OK;
            }
        }
        pos = off;
    }
    return MW_OK;
}

mw_err mw_eventlog_tail(mw_eventlog *log, char *buf, size_t buf_size,
                        size_t *used)
{
    off_t end;
    off_t lines_end;
    off_t start_off;
    size_t take;
    ssize_t got;

    if (!log || !buf || !used)
        return MW_ERR_INVALID;
    if (buf_size == 0)
        return MW_ERR_RANGE;
    *used = 0;
    buf[0] = '\0';

    end = lseek(log->fd, 0, SEEK_END);
    if (end < 0)
        return MW_ERR_IO;
    if (find_last_line_end(log->fd, end, &lines_end) != MW_OK)
        return MW_ERR_IO;
    if (lines_end <= 0)
        return MW_OK; /* no complete line yet */
    take = lines_end > (off_t)(buf_size - 1) ? buf_size - 1 : (size_t)lines_end;
    if (take == 0)
        return MW_OK;
    start_off = lines_end - (off_t)take;

    got = pread_full(log->fd, buf, take, start_off);
    if (got < 0)
        return MW_ERR_IO;
    if (got == 0) {
        buf[0] = '\0';
        return MW_OK;
    }
    /* Drop an incomplete newest line first: tail returns complete lines only. */
    if (buf[got - 1] != '\n') {
        ssize_t i = got;

        while (i > 0 && buf[i - 1] != '\n')
            i--;
        if (i == 0) {
            buf[0] = '\0';
            return MW_OK; /* no complete line */
        }
        got = i;
    }

    /* Keep complete lines: discard a partial oldest line only when the byte
     * immediately before this window is not a newline. The check uses the
     * file byte, not buf[0], so a window ending exactly on a line boundary
     * stays intact and a cut newline cannot become a bogus empty line. */
    if (start_off > 0 && got > 0) {
        char prev = '\0';
        ssize_t pn = pread_full(log->fd, &prev, 1, start_off - 1);

        if (pn != 1)
            return MW_ERR_IO;
        if (prev != '\n') {
            char *first = memchr(buf, '\n', (size_t)got);

            if (first) {
                size_t remaining = (size_t)got - (size_t)(first - buf) - 1;

                memmove(buf, first + 1, remaining);
                got = (ssize_t)remaining;
            } else {
                got = 0;
            }
        }
    }
    buf[(size_t)got] = '\0';
    *used = (size_t)got;
    return MW_OK;
}

mw_err mw_eventlog_read(mw_eventlog *log, uint64_t start, char *buf,
                        size_t buf_size, size_t *used, uint64_t *next)
{
    off_t end;
    size_t take;
    ssize_t got;
    size_t left;
    size_t i;

    if (!log || !buf || !used || !next || buf_size == 0)
        return MW_ERR_INVALID;
    *used = 0;
    buf[0] = '\0';
    *next = start;

    end = lseek(log->fd, 0, SEEK_END);
    if (end < 0)
        return MW_ERR_IO;
    if ((uint64_t)end <= start)
        return MW_OK; /* at or past EOF: empty page, never an error */

    left = (size_t)end - (size_t)start;
    take = left > buf_size ? buf_size : left;
    got = pread_full(log->fd, buf, take, (off_t)start);
    if (got < 0)
        return MW_ERR_IO;
    if (got == 0)
        return MW_OK;
    /* Shorten to the last complete line in the window. A partial final
     * line (its writer is still appending) stays unread for the next page. */
    if (buf[got - 1] != '\n') {
        i = (size_t)got;
        while (i > 0 && buf[i - 1] != '\n')
            i--;
        if (i == 0)
            return MW_OK; /* no complete line in this window yet */
        got = (ssize_t)i;
    }
    buf[got] = '\0';
    *used = (size_t)got;
    *next = start + (uint64_t)got;
    return MW_OK;
}

void mw_eventlog_close(mw_eventlog *log)
{
    if (!log)
        return;
    if (log->fd >= 0)
        close(log->fd);
    free(log);
}
