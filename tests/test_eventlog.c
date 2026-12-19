#define _POSIX_C_SOURCE 200809L

#include "mw_test.h"
#include <mw/eventlog.h>
#include <mw/log.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

/* Fault injection for pread calls from mw_eventlog_tail/read: first call
 * reports EINTR, later calls return short reads (BUG-128). */
ssize_t __real_pread(int fd, void *buf, size_t count, off_t offset);
static int pread_fault;
static int pread_injected;

ssize_t __wrap_pread(int fd, void *buf, size_t count, off_t offset)
{
    if (pread_fault) {
        if (!pread_injected) {
            pread_injected = 1;
            errno = EINTR;
            return -1;
        }
        if (count > 1)
            count = count > 2 ? count / 2 : 1;
    }
    return __real_pread(fd, buf, count, offset);
}

static char test_log[512];
static char test_partial[512];
#define TEST_LOG test_log
#define TEST_PARTIAL test_partial

int main(void)
{
    mw_eventlog *log = NULL;
    struct stat st;
    char line[1024];
    char big[600];
    int lines = 0;
    int found_info = 0;
    int found_error = 0;
    int found_third = 0;
    FILE *fp;

    if (snprintf(test_log, sizeof test_log,
                 "%s/eventlog_test-%ld.log", MW_TEST_TMP_DIR,
                 (long)getpid()) >= (int)sizeof test_log ||
        snprintf(test_partial, sizeof test_partial,
                 "%s/eventlog_partial_test-%ld.log", MW_TEST_TMP_DIR,
                 (long)getpid()) >= (int)sizeof test_partial)
        return 1;
    unlink(TEST_LOG);

    /* Argument checks and a missing directory. */
    MW_CHECK(mw_eventlog_open(NULL, &log) == MW_ERR_INVALID);
    MW_CHECK(mw_eventlog_open(TEST_LOG, NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_eventlog_open(MW_TEST_TMP_DIR "/no-such-dir/x.log", &log) ==
             MW_ERR_IO);
    MW_CHECK(mw_eventlog_write(NULL, MW_LOG_INFO, "x") == MW_ERR_INVALID);

    MW_CHECK(mw_eventlog_open(TEST_LOG, &log) == MW_OK);
    MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "hello %s", "world") == MW_OK);
    MW_CHECK(mw_eventlog_write(log, MW_LOG_ERROR, "bad %d", 7) == MW_OK);

    /* Embedded newlines are rejected centrally: one write is one record. */
    {
        struct stat before, after;

        MW_CHECK(stat(TEST_LOG, &before) == 0);
        MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "line1\nline2") ==
                 MW_ERR_INVALID);
        MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "line1\rline2") ==
                 MW_ERR_INVALID);
        /* BUG-124: embedded NUL is invalid (never a silent truncation), and
         * an overlong message containing a newline reports INVALID before
         * the RANGE check. */
        MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "a%cb", 0) ==
                 MW_ERR_INVALID);
        {
            char over[600];

            memset(over, 'x', sizeof over - 1);
            over[550] = '\n'; /* past MW_EVENTLOG_LINE_MAX: still INVALID */
            over[sizeof over - 1] = '\0';
            MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "%s", over) ==
                     MW_ERR_INVALID);
        }
        MW_CHECK(stat(TEST_LOG, &after) == 0);
        MW_CHECK(before.st_size == after.st_size);
    }

    /* Overlong entries are refused instead of silently truncated. */
    memset(big, 'x', sizeof big - 1);
    big[sizeof big - 1] = '\0';
    MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "%s", big) == MW_ERR_RANGE);
    mw_eventlog_close(log);

    MW_CHECK(stat(TEST_LOG, &st) == 0);
    MW_CHECK((st.st_mode & 0777) == 0600);

    fp = fopen(TEST_LOG, "r");
    MW_CHECK(fp != NULL);
    if (fp) {
        while (fgets(line, sizeof line, fp)) {
            lines++;
            /* YYYY-MM-DDTHH:MM:SSZ LEVEL message */
            MW_CHECK(strlen(line) > 21 && line[10] == 'T' && line[19] == 'Z' &&
                     line[20] == ' ');
            MW_CHECK(strstr(line, "line1") == NULL);
            if (strstr(line, " INFO  hello world\n"))
                found_info = 1;
            if (strstr(line, " ERROR bad 7\n"))
                found_error = 1;
        }
        fclose(fp);
    }
    MW_CHECK(lines == 2);
    MW_CHECK(found_info);
    MW_CHECK(found_error);

    /* Reopening appends rather than truncates. */
    MW_CHECK(mw_eventlog_open(TEST_LOG, &log) == MW_OK);
    MW_CHECK(mw_eventlog_write(log, MW_LOG_WARN, "third") == MW_OK);
    mw_eventlog_close(log);

    fp = fopen(TEST_LOG, "r");
    MW_CHECK(fp != NULL);
    lines = 0;
    if (fp) {
        while (fgets(line, sizeof line, fp)) {
            lines++;
            if (strstr(line, " WARN  third\n"))
                found_third = 1;
        }
        fclose(fp);
    }
    MW_CHECK(lines == 3);
    MW_CHECK(found_third);

    /* Tail returns complete newest lines only. */
    MW_CHECK(mw_eventlog_open(TEST_LOG, &log) == MW_OK);
    {
        static char tail[256];
        static char full[256];
        size_t used = 0;
        size_t full_len;

        MW_CHECK(mw_eventlog_tail(NULL, tail, sizeof tail, &used) ==
                 MW_ERR_INVALID);
        MW_CHECK(mw_eventlog_tail(log, NULL, sizeof tail, &used) ==
                 MW_ERR_INVALID);
        MW_CHECK(mw_eventlog_tail(log, tail, 0, &used) == MW_ERR_RANGE);

        MW_CHECK(mw_eventlog_tail(log, full, sizeof full, &full_len) == MW_OK);
        MW_CHECK(full_len > 0 && full_len == strlen(full));
        MW_CHECK(strstr(full, "hello world") != NULL);
        MW_CHECK(strstr(full, "bad 7") != NULL);
        MW_CHECK(strstr(full, "third") != NULL);

        /* Start inside the oldest line: that partial line is dropped. */
        MW_CHECK(mw_eventlog_tail(log, tail, full_len - 20, &used) == MW_OK);
        MW_CHECK(used > 0 && tail[used - 1] == '\n');
        MW_CHECK(strstr(tail, "hello world") == NULL);
        MW_CHECK(strstr(tail, "bad 7") != NULL);
        MW_CHECK(strstr(tail, "third") != NULL);

        /* Paged read (export): complete lines only, cursor advances
         * honestly. */
        static char page[256];
        uint64_t next = 0;

        MW_CHECK(mw_eventlog_read(NULL, 0, page, sizeof page, &used,
                                  &next) == MW_ERR_INVALID);
        MW_CHECK(mw_eventlog_read(log, 0, NULL, sizeof page, &used,
                                  &next) == MW_ERR_INVALID);
        MW_CHECK(mw_eventlog_read(log, 0, page, 0, &used, &next) ==
                 MW_ERR_INVALID);
        MW_CHECK(mw_eventlog_read(log, 0, page, sizeof page, NULL,
                                  &next) == MW_ERR_INVALID);
        MW_CHECK(mw_eventlog_read(log, 0, page, sizeof page, &used,
                                  NULL) == MW_ERR_INVALID);

        /* Whole file in one page. */
        MW_CHECK(mw_eventlog_read(log, 0, page, sizeof page, &used,
                                  &next) == MW_OK);
        MW_CHECK(used == full_len && next == full_len);
        MW_CHECK(strstr(page, "hello world") != NULL);
        MW_CHECK(strstr(page, "bad 7") != NULL);
        MW_CHECK(strstr(page, "third") != NULL);

        /* A window cut mid-line returns only complete lines, and the
         * cursor stops at the last newline so nothing is lost: walking
         * 64-byte pages (a line is ~40 bytes) must rebuild the file
         * exactly. */
        {
            static char joined[256];
            uint64_t cur = 0;
            size_t total = 0;
            int guard = 0;

            while (cur < full_len && guard++ < 100) {
                MW_CHECK(mw_eventlog_read(log, cur, joined + total, 64,
                                          &used, &next) == MW_OK);
                MW_CHECK(next > cur); /* always makes progress here */
                total += used;
                cur = next;
            }
            MW_CHECK(cur == full_len);
            MW_CHECK(total == full_len);
            MW_CHECK(memcmp(joined, full, full_len) == 0);
        }

        /* At and past EOF: empty page, cursor unchanged, no error. */
        MW_CHECK(mw_eventlog_read(log, full_len, page, sizeof page,
                                  &used, &next) == MW_OK);
        MW_CHECK(used == 0 && next == full_len);
        MW_CHECK(mw_eventlog_read(log, full_len + 5000, page, sizeof page,
                                  &used, &next) == MW_OK);
        MW_CHECK(used == 0 && next == full_len + 5000);

        /* A window with no complete line returns empty, cursor unmoved. */
        MW_CHECK(mw_eventlog_read(log, 1, page, 5, &used, &next) ==
                 MW_OK);
        MW_CHECK(used == 0 && next == 1);
    }

    /* Boundary messages must not be refused by the line buffer (BUG-012):
     * a 500-char message fits the stamp+level+message line once sized
     * for the prefix. */
    {
        char msg500[512];

        memset(msg500, 'y', 500);
        msg500[500] = '\0';
        MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "%s", msg500) ==
                 MW_OK);
    }
    mw_eventlog_close(log);

    /* Tail drops an unterminated newest line, keeping complete lines only. */
    {
        FILE *f = fopen(TEST_PARTIAL, "w");
        char tbuf[128];
        size_t used = 0;

        MW_CHECK(f != NULL);
        if (f) {
            fputs("complete line\npartial", f);
            fclose(f);
        }
        MW_CHECK(mw_eventlog_open(TEST_PARTIAL, &log) == MW_OK);
        MW_CHECK(mw_eventlog_tail(log, tbuf, sizeof tbuf, &used) == MW_OK);
        MW_CHECK(used == strlen("complete line\n"));
        MW_CHECK(strcmp(tbuf, "complete line\n") == 0);
        mw_eventlog_close(log);

        f = fopen(TEST_PARTIAL, "w");
        MW_CHECK(f != NULL);
        if (f) {
            fputs("partial only", f);
            fclose(f);
        }
        MW_CHECK(mw_eventlog_open(TEST_PARTIAL, &log) == MW_OK);
        MW_CHECK(mw_eventlog_tail(log, tbuf, sizeof tbuf, &used) == MW_OK);
        MW_CHECK(used == 0 && tbuf[0] == '\0');
        mw_eventlog_close(log);

        /* Window starts exactly at a complete-line boundary: the preceding
         * byte in the file is a newline, so the first line stays complete. */
        f = fopen(TEST_PARTIAL, "w");
        MW_CHECK(f != NULL);
        if (f) {
            fputs("line1\nline2\n", f);
            fclose(f);
        }
        MW_CHECK(mw_eventlog_open(TEST_PARTIAL, &log) == MW_OK);
        MW_CHECK(mw_eventlog_tail(log, tbuf, 7, &used) == MW_OK);
        MW_CHECK(used == strlen("line2\n"));
        MW_CHECK(strcmp(tbuf, "line2\n") == 0);
        mw_eventlog_close(log);

        /* The newest unterminated "bbb" is ignored; the earlier complete
         * line still fits and is returned (BUG-126). */
        f = fopen(TEST_PARTIAL, "w");
        MW_CHECK(f != NULL);
        if (f) {
            fputs("aaa\nbbb", f);
            fclose(f);
        }
        MW_CHECK(mw_eventlog_open(TEST_PARTIAL, &log) == MW_OK);
        MW_CHECK(mw_eventlog_tail(log, tbuf, 5, &used) == MW_OK);
        MW_CHECK(used == strlen("aaa\n"));
        MW_CHECK(strcmp(tbuf, "aaa\n") == 0);
        mw_eventlog_close(log);

        /* More cut-newline boundaries: a 5-byte window ending at the final
         * newline keeps the whole last line, while a 4-byte window starts
         * inside that line and has no complete line to return. */
        f = fopen(TEST_PARTIAL, "w");
        MW_CHECK(f != NULL);
        if (f) {
            fputs("aaa\nbbb\n", f);
            fclose(f);
        }
        MW_CHECK(mw_eventlog_open(TEST_PARTIAL, &log) == MW_OK);
        MW_CHECK(mw_eventlog_tail(log, tbuf, 5, &used) == MW_OK);
        MW_CHECK(used == strlen("bbb\n"));
        MW_CHECK(strcmp(tbuf, "bbb\n") == 0);
        MW_CHECK(mw_eventlog_tail(log, tbuf, 4, &used) == MW_OK);
        MW_CHECK(used == 0 && tbuf[0] == '\0');
        mw_eventlog_close(log);

        /* BUG-126: an unterminated newest line larger than the window must
         * not hide earlier complete lines. */
        f = fopen(TEST_PARTIAL, "w");
        MW_CHECK(f != NULL);
        if (f) {
            int i;

            fputs("first\nsecond\n", f);
            for (i = 0; i < 1000; i++)
                fputs("z", f);
            fclose(f);
        }
        MW_CHECK(mw_eventlog_open(TEST_PARTIAL, &log) == MW_OK);
        MW_CHECK(mw_eventlog_tail(log, tbuf, 32, &used) == MW_OK);
        MW_CHECK(used == strlen("first\nsecond\n"));
        MW_CHECK(strcmp(tbuf, "first\nsecond\n") == 0);
        mw_eventlog_close(log);

        /* BUG-128: EINTR and short pread reads are retried until the full
         * window is read. */
        f = fopen(TEST_PARTIAL, "w");
        MW_CHECK(f != NULL);
        if (f) {
            fputs("alpha\nbeta\n", f);
            fclose(f);
        }
        MW_CHECK(mw_eventlog_open(TEST_PARTIAL, &log) == MW_OK);
        pread_fault = 1;
        pread_injected = 0;
        MW_CHECK(mw_eventlog_tail(log, tbuf, sizeof tbuf, &used) == MW_OK);
        MW_CHECK(used == strlen("alpha\nbeta\n"));
        MW_CHECK(strcmp(tbuf, "alpha\nbeta\n") == 0);
        MW_CHECK(pread_injected == 1);
        {
            char rbuf[128];
            uint64_t next = 0;

            MW_CHECK(mw_eventlog_read(log, 0, rbuf, sizeof rbuf, &used,
                                      &next) == MW_OK);
            MW_CHECK(used == strlen("alpha\nbeta\n") && next == 11);
            MW_CHECK(strcmp(rbuf, "alpha\nbeta\n") == 0);
        }
        pread_fault = 0;
        mw_eventlog_close(log);

        /* BUG-125: a short write followed by a write error must truncate the
         * partial record back off EOF so the next append stays its own line. */
        {
            struct rlimit old_lim, lim;
            struct sigaction sa, old_sa;
            char chk[1024];
            size_t got;
            FILE *rf;

            f = fopen(TEST_PARTIAL, "w");
            MW_CHECK(f != NULL);
            if (f) {
                fputs("one\n", f);
                fclose(f);
            }
            MW_CHECK(mw_eventlog_open(TEST_PARTIAL, &log) == MW_OK);
            MW_CHECK(getrlimit(RLIMIT_FSIZE, &old_lim) == 0);
            lim = old_lim;
            lim.rlim_cur = 5; /* existing 4 bytes: only a 1-byte partial fits */
            memset(&sa, 0, sizeof sa);
            sa.sa_handler = SIG_IGN;
            sigemptyset(&sa.sa_mask);
            MW_CHECK(sigaction(SIGXFSZ, &sa, &old_sa) == 0);
            MW_CHECK(setrlimit(RLIMIT_FSIZE, &lim) == 0);
            MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO,
                                       "second entry that cannot fit") ==
                     MW_ERR_IO);
            MW_CHECK(setrlimit(RLIMIT_FSIZE, &old_lim) == 0);
            MW_CHECK(sigaction(SIGXFSZ, &old_sa, NULL) == 0);
            MW_CHECK(stat(TEST_PARTIAL, &st) == 0 && st.st_size == 4);
            MW_CHECK(mw_eventlog_write(log, MW_LOG_INFO, "after") == MW_OK);
            mw_eventlog_close(log);
            rf = fopen(TEST_PARTIAL, "r");
            MW_CHECK(rf != NULL);
            if (rf) {
                got = fread(chk, 1, sizeof chk - 1, rf);
                chk[got] = '\0';
                fclose(rf);
                MW_CHECK(strstr(chk, "second") == NULL);
                MW_CHECK(strstr(chk, " INFO  after\n") != NULL);
                MW_CHECK(chk[0] != '\0' && chk[got - 1] == '\n');
            }
        }
        unlink(TEST_PARTIAL);
    }

    /* mw_log truncation is marked, not silent (BUG-012). */
    {
        FILE *cap = tmpfile();
        int saved = dup(STDERR_FILENO);
        char bigmsg[2000];
        char tail[16];
        long tlen;

        MW_CHECK(cap != NULL && saved >= 0);
        if (cap && saved >= 0) {
            MW_CHECK(dup2(fileno(cap), STDERR_FILENO) == STDERR_FILENO);
            memset(bigmsg, 'x', sizeof bigmsg - 1);
            bigmsg[sizeof bigmsg - 1] = '\0';
            mw_log(MW_LOG_INFO, "%s", bigmsg);
            (void)fflush(stderr);
            MW_CHECK(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
            (void)close(saved);
            MW_CHECK(fseek(cap, 0, SEEK_END) == 0);
            tlen = ftello(cap);
            MW_CHECK(tlen > 0 && tlen < 1100);
            MW_CHECK(fseek(cap, tlen - 8, SEEK_SET) == 0);
            MW_CHECK(fread(tail, 1, 7, cap) == 7);
            tail[7] = '\0';
            MW_CHECK(strstr(tail, "...") != NULL);
            (void)fclose(cap);
        } else if (saved >= 0) {
            (void)close(saved);
        }
    }

    unlink(TEST_LOG);
    return mw_test_failures ? 1 : 0;
}
