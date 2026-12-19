#ifndef MW_EVENTLOG_H
#define MW_EVENTLOG_H

#include <mw/err.h>
#include <mw/log.h>
#include <stddef.h>
#include <stdint.h>

/* Append-only local event log, one timestamped line per entry. The file is
 * created 0600 and appended to. Messages containing \n, \r or an embedded
 * NUL are rejected with MW_ERR_INVALID (checked before the overlong-message
 * MW_ERR_RANGE refusal) and nothing is written. A failed append truncates any
 * partial bytes back to the pre-append end, so an error never leaves half a
 * record for the next append to merge into. */
typedef struct mw_eventlog mw_eventlog;

mw_err mw_eventlog_open(const char *path, mw_eventlog **out);
mw_err mw_eventlog_write(mw_eventlog *log, mw_log_level level,
                         const char *fmt, ...) MW_PRINTF(3, 4);
/* Copy the newest complete lines into a newline-separated buffer. An
 * unterminated newest line is ignored; if it is longer than the buffer,
 * earlier complete lines still fill the result. Reads retry EINTR and short
 * non-EOF pread results until the requested window or true EOF. */
mw_err mw_eventlog_tail(mw_eventlog *log, char *buf, size_t buf_size,
                        size_t *used);
/* Copy complete lines starting at byte offset `start` into buf. At most
 * buf_size bytes are read from the file; the result is shortened to end at
 * the last complete line inside the window, and *next is set to start plus
 * the bytes returned (after the same bump as the last line, i.e. past its
 * newline). When *next runs past the end of file, the partial tail line is
 * left unread. A start past EOF yields an empty result with *next == start,
 * never an error. Reads retry EINTR and short non-EOF pread results. buf
 * must hold at least buf_size + 1 bytes; on entry buf_size is the window cap.
 * Used by the paging export. */
mw_err mw_eventlog_read(mw_eventlog *log, uint64_t start, char *buf,
                        size_t buf_size, size_t *used, uint64_t *next);
void mw_eventlog_close(mw_eventlog *log);

#endif /* MW_EVENTLOG_H */
