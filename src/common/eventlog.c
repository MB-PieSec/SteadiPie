#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <mw/win_path.h>
#include "win32_internal.h"
#else
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#endif

#include <mw/eventlog.h>
#include <mw/mem.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MW_EVENTLOG_LINE_MAX 512

struct mw_eventlog {
#ifdef _WIN32
    HANDLE handle;
    SRWLOCK lock;
#else
    int fd;
#endif
};

#ifdef _WIN32
static void mark_delete_handle(HANDLE h)
{
    FILE_DISPOSITION_INFO di;

    di.DeleteFile = TRUE;
    (void)SetFileInformationByHandle(h, FileDispositionInfo, &di,
                                     (DWORD)sizeof di);
}
#endif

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

#ifdef _WIN32
static mw_err append_line(mw_eventlog *log, const char *line, size_t len)
{
    OVERLAPPED ov;
    LARGE_INTEGER start;
    LARGE_INTEGER zero;
    size_t done = 0;
    int failed = 0;
    int locked = 0;
    mw_err err = MW_OK;

    if (!log || !log->handle || log->handle == INVALID_HANDLE_VALUE)
        return MW_ERR_INVALID;
    AcquireSRWLockExclusive(&log->lock);
    memset(&ov, 0, sizeof ov);
    if (!LockFileEx(log->handle, LOCKFILE_EXCLUSIVE_LOCK, 0, MAXDWORD,
                    MAXDWORD, &ov)) {
        err = MW_ERR_IO;
        goto unlock;
    }
    locked = 1;
    if (!GetFileSizeEx(log->handle, &start)) {
        err = MW_ERR_IO;
        goto unlock;
    }
    if (!SetFilePointerEx(log->handle, start, NULL, FILE_BEGIN)) {
        err = MW_ERR_IO;
        goto unlock;
    }
    while (done < len) {
        DWORD chunk = len - done > 0x40000000u ? 0x40000000u
                                               : (DWORD)(len - done);
        DWORD wrote = 0;

        if (!WriteFile(log->handle, line + done, chunk, &wrote, NULL) ||
            wrote == 0) {
            failed = 1;
            break;
        }
        done += wrote;
    }
    if (failed) {
        zero.QuadPart = start.QuadPart;
        (void)SetFilePointerEx(log->handle, zero, NULL, FILE_BEGIN);
        (void)SetEndOfFile(log->handle);
        err = MW_ERR_IO;
    }

unlock:
    if (locked)
        (void)UnlockFileEx(log->handle, 0, MAXDWORD, MAXDWORD, &ov);
    ReleaseSRWLockExclusive(&log->lock);
    return err;
}
#else
static mw_err write_all(mw_eventlog *log, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(log->fd, buf, len);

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

static mw_err append_line(mw_eventlog *log, const char *line, size_t len)
{
    off_t start = lseek(log->fd, 0, SEEK_END);
    mw_err rc;

    if (start < 0)
        return MW_ERR_IO;
    rc = write_all(log, line, len);
    if (rc != MW_OK) {
        if (ftruncate(log->fd, start) != 0)
            return MW_ERR_IO;
    }
    return rc;
}
#endif

/* Reads up to len bytes at off, retrying EINTR and continuing after a short
 * non-EOF read (BUG-128). Returns bytes read (0 at true EOF) or -1 on error. */
static long long read_at(mw_eventlog *log, void *buf, size_t len,
                         uint64_t off)
{
#ifdef _WIN32
    {
        size_t done = 0;
        int failed = 0;
        int locked = 0;
        OVERLAPPED ov;

        memset(&ov, 0, sizeof ov);
        AcquireSRWLockExclusive(&log->lock);
        if (len > 0 &&
            !LockFileEx(log->handle, 0, 0, MAXDWORD, MAXDWORD, &ov)) {
            ReleaseSRWLockExclusive(&log->lock);
            return -1;
        }
        locked = len > 0;
        while (done < len) {
            LARGE_INTEGER pos;
            DWORD chunk = len - done > 0x40000000u ? 0x40000000u
                                                   : (DWORD)(len - done);
            DWORD got = 0;

            pos.QuadPart = (LONGLONG)(off + done);
            if (!SetFilePointerEx(log->handle, pos, NULL, FILE_BEGIN)) {
                failed = 1;
                break;
            }
            if (!ReadFile(log->handle, (char *)buf + done, chunk, &got,
                          NULL)) {
                if (GetLastError() != ERROR_HANDLE_EOF)
                    failed = 1;
                break;
            }
            if (got == 0)
                break;
            done += got;
        }
        if (locked)
            (void)UnlockFileEx(log->handle, 0, MAXDWORD, MAXDWORD, &ov);
        ReleaseSRWLockExclusive(&log->lock);
        return failed ? -1 : (long long)done;
    }
#else
    size_t done = 0;

    while (done < len) {
        ssize_t n = pread(log->fd, (char *)buf + done, len - done,
                          (off_t)(off + done));

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            break;
        done += (size_t)n;
    }
    return (long long)done;
#endif
}

static long long log_size(mw_eventlog *log)
{
#ifdef _WIN32
    LARGE_INTEGER sz;

    if (!GetFileSizeEx(log->handle, &sz))
        return -1;
    return (long long)sz.QuadPart;
#else
    return (long long)lseek(log->fd, 0, SEEK_END);
#endif
}

mw_err mw_eventlog_open(const char *path, mw_eventlog **out)
{
    mw_eventlog *log;

    if (!path || !out)
        return MW_ERR_INVALID;
    *out = NULL;

#ifdef _WIN32
    {
        mw_err rc;
        wchar_t *wide = NULL;
        SECURITY_DESCRIPTOR *sd = NULL;
        SECURITY_ATTRIBUTES sa;
        HANDLE h;
        int created;

        rc = mw_win_wide_alloc(path, &wide);
        if (rc != MW_OK)
            return rc;
        rc = mw_win_make_private_sd(&sd, 0);
        if (rc != MW_OK) {
            free(wide);
            return rc;
        }
        sa.nLength = (DWORD)sizeof sa;
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;
        SetLastError(0);
        h = CreateFileW(wide, GENERIC_READ | GENERIC_WRITE | READ_CONTROL |
                                  WRITE_DAC | DELETE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE |
                            FILE_SHARE_DELETE,
                        &sa, OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        created = GetLastError() != ERROR_ALREADY_EXISTS;
        free(sd);
        free(wide);
        if (h == INVALID_HANDLE_VALUE)
            return MW_ERR_IO;
        rc = mw_win_handle_not_reparse(h);
        if (rc == MW_OK)
            rc = mw_win_handle_owner_trusted(h);
        if (rc == MW_OK)
            rc = mw_win_set_private_dacl(h, 0);
        if (rc != MW_OK) {
            if (created)
                mark_delete_handle(h);
            CloseHandle(h);
            return MW_ERR_IO;
        }
        log = mw_calloc(1, sizeof *log);
        if (!log) {
            if (created)
                mark_delete_handle(h);
            CloseHandle(h);
            return MW_ERR_NOMEM;
        }
        InitializeSRWLock(&log->lock);
        log->handle = h;
    }
#else
    {
        int fd = open(path, O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0600);

        if (fd < 0)
            return MW_ERR_IO;
        /* The log may contain network history: keep it private even if the
         * file already existed with broader permissions. */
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
    }
#endif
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
#ifndef _WIN32
    struct tm tm;
    time_t now;
#endif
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

#ifdef _WIN32
    {
        SYSTEMTIME st;

        GetSystemTime(&st);
        n = snprintf(stamp, sizeof stamp,
                     "%04u-%02u-%02uT%02u:%02u:%02uZ",
                     (unsigned)st.wYear, (unsigned)st.wMonth,
                     (unsigned)st.wDay, (unsigned)st.wHour,
                     (unsigned)st.wMinute, (unsigned)st.wSecond);
        if (n < 0 || (size_t)n >= sizeof stamp)
            return MW_ERR_IO;
    }
#else
    now = time(NULL);
    if (!gmtime_r(&now, &tm))
        return MW_ERR_IO;
    if (strftime(stamp, sizeof stamp, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0)
        return MW_ERR_IO;
#endif

    n = snprintf(line, sizeof line, "%s %-5s %s\n", stamp, level_name(level),
                 msg);
    if (n < 0 || (size_t)n >= sizeof line)
        return MW_ERR_RANGE;
    /* A short write followed by an error must not leave half a record at
     * EOF for the next append to merge into (BUG-125). */
    return append_line(log, line, (size_t)n);
}

/* Returns the offset just past the file's last newline (0 when none), read
 * backwards in chunks so an unterminated newest line longer than the tail
 * buffer cannot hide earlier complete lines (BUG-126). */
static mw_err find_last_line_end(mw_eventlog *log, long long end,
                                 long long *line_end)
{
    char scan[512];
    long long pos = end;

    *line_end = 0;
    while (pos > 0) {
        size_t chunk = pos < (long long)sizeof scan ? (size_t)pos
                                                    : sizeof scan;
        long long off = pos - (long long)chunk;
        long long got = read_at(log, scan, chunk, (uint64_t)off);
        long long i;

        if (got < 0)
            return MW_ERR_IO;
        if (got == 0)
            break;
        for (i = got; i > 0; i--) {
            if (scan[i - 1] == '\n') {
                *line_end = off + i;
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
    long long end;
    long long lines_end;
    long long start_off;
    size_t take;
    long long got;

    if (!log || !buf || !used)
        return MW_ERR_INVALID;
    if (buf_size == 0)
        return MW_ERR_RANGE;
    *used = 0;
    buf[0] = '\0';

    end = log_size(log);
    if (end < 0)
        return MW_ERR_IO;
    if (find_last_line_end(log, end, &lines_end) != MW_OK)
        return MW_ERR_IO;
    if (lines_end <= 0)
        return MW_OK; /* no complete line yet */
    take = lines_end > (long long)(buf_size - 1) ? buf_size - 1
                                                 : (size_t)lines_end;
    if (take == 0)
        return MW_OK;
    start_off = lines_end - (long long)take;

    got = read_at(log, buf, take, (uint64_t)start_off);
    if (got < 0)
        return MW_ERR_IO;
    if (got == 0) {
        buf[0] = '\0';
        return MW_OK;
    }
    /* Drop an incomplete newest line first: tail returns complete lines only. */
    if (buf[got - 1] != '\n') {
        long long i = got;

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
        long long pn = read_at(log, &prev, 1, (uint64_t)(start_off - 1));

        if (pn != 1)
            return MW_ERR_IO;
        if (prev != '\n') {
            char *first = memchr(buf, '\n', (size_t)got);

            if (first) {
                size_t remaining = (size_t)got - (size_t)(first - buf) - 1;

                memmove(buf, first + 1, remaining);
                got = (long long)remaining;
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
    long long end;
    size_t take;
    long long got;
    size_t left;
    size_t i;

    if (!log || !buf || !used || !next || buf_size == 0)
        return MW_ERR_INVALID;
    *used = 0;
    buf[0] = '\0';
    *next = start;

    end = log_size(log);
    if (end < 0)
        return MW_ERR_IO;
    if ((uint64_t)end <= start)
        return MW_OK; /* at or past EOF: empty page, never an error */

    left = (size_t)end - (size_t)start;
    take = left > buf_size ? buf_size : left;
    got = read_at(log, buf, take, start);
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
        got = (long long)i;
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
#ifdef _WIN32
    if (log->handle && log->handle != INVALID_HANDLE_VALUE)
        CloseHandle(log->handle);
#else
    if (log->fd >= 0)
        close(log->fd);
#endif
    free(log);
}
