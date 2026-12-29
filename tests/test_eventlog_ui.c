#define _DEFAULT_SOURCE
/* The event log page splits each daemon line into stamp, level and message
 * (DESIGN 6.3). A parse failure must never hide an event: unmatched lines
 * fall back to verbatim INFO. Also drives the real page drawing so the
 * unreachable and empty states cannot crash. */
#define main ui_main_unused
#include "../src/ui/strings.c"
#include "../src/ui/daemon_client.c"
#include "../src/ui/page_eventlog.c"
#undef main

#include <cui/cui_render.h>
#include "ui_fake_daemon.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int failed;

#define CHECK(cond) do { \
    if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        failed++; } \
} while (0)

static void frames(cui_ctx *ui, dashboard_state *d, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        cui_begin_frame(ui, 1.0f / 60.0f);
        draw_event_log(ui, "/tmp/no-such-socket", d);
        cui_end_frame(ui);
    }
}

int main(void)
{
    const char *stamp, *level, *message;
    cui_sw_renderer *sw;
    cui_ctx *ui;
    dashboard_state d;

    /* Daemon shape: "%s %-5s %s" -> ERROR has one space, INFO has two. */
    CHECK(parse_line("2026-03-14T09:12:04Z INFO  daemon started",
                     &stamp, &level, &message) == 1);
    CHECK(stamp && stamp[0] == '2' && stamp[20] == ' ');
    CHECK(level && strcmp(level, "INFO") == 0);
    CHECK(message && strcmp(message, "daemon started") == 0);
    CHECK(parse_line("2026-03-14T09:18:31Z WARN  public IP changed",
                     &stamp, &level, &message) == 1);
    CHECK(level && strcmp(level, "WARN") == 0);
    CHECK(parse_line("2026-03-14T09:18:31Z ERROR all traffic blocked",
                     &stamp, &level, &message) == 1);
    CHECK(level && strcmp(level, "ERROR") == 0);
    CHECK(level_of(level) == CUI_LOG_ERROR);
    CHECK(parse_line("2026-03-14T09:18:31Z DEBUG dialled resolver",
                     &stamp, &level, &message) == 1);
    CHECK(level_of(level) == CUI_LOG_DEBUG);
    CHECK(level_of("WARN") == CUI_LOG_WARN);
    CHECK(level_of(NULL) == CUI_LOG_INFO);
    CHECK(level_of("TRACE") == CUI_LOG_INFO);

    /* Anything else is shown verbatim, never dropped. */
    CHECK(parse_line("2026-03-14 09:12:04 INFO  old space format",
                     &stamp, &level, &message) == 0);
    CHECK(message && strcmp(message,
                            "2026-03-14 09:12:04 INFO  old space format") == 0);
    CHECK(parse_line("plain line with no stamp", &stamp, &level,
                     &message) == 0);
    CHECK(parse_line("2026-03-14T09:12:04Z INFORMATION not a level",
                     &stamp, &level, &message) == 0);
    CHECK(parse_line("2026-03-14T09:12:04Z INFO", &stamp, &level,
                     &message) == 0);
    CHECK(parse_line("", &stamp, &level, &message) == 0);
    CHECK(parse_line(NULL, &stamp, &level, &message) == 0);

    /* Time of day only, as the console shows HH:MM:SS.mmm. */
    CHECK(stamp_seconds("2026-03-14T09:12:04Z") == 33124.0);
    CHECK(stamp_seconds("2026-03-14T00:00:00Z") == 0.0);
    CHECK(stamp_seconds("2026-03-14T23:59:59Z") == 86399.0);
    CHECK(stamp_seconds("short") == 0.0);
    CHECK(stamp_seconds(NULL) == 0.0);

    /* Unsafe-moments lines: only "<start>|<end>|<cause>" with a known cause
     * and end >= start is accepted; anything else is skipped so the
     * timeline never claims something the daemon did not send (M5.11). */
    {
        unsigned long long start = 0, end = 0;
        unsigned cause = 0;

        CHECK(parse_period("1765700000|1765700300|2\n", &start, &end, &cause));
        CHECK(start == 1765700000ULL && end == 1765700300ULL && cause == 2);
        CHECK(parse_period("1765704000|0|1", &start, &end, &cause));
        CHECK(start == 1765704000ULL && end == 0 && cause == 1);
        CHECK(!parse_period("garbage", &start, &end, &cause));
        CHECK(!parse_period("1|2", &start, &end, &cause));
        CHECK(!parse_period("1|2|3", &start, &end, &cause)); /* unknown cause */
        CHECK(!parse_period("2|1|1", &start, &end, &cause)); /* end < start */
        CHECK(!parse_period("|1|1", &start, &end, &cause));
        CHECK(!parse_period("", &start, &end, &cause));
    }

    /* Durations in plain words. */
    {
        char buf[32];

        format_duration(buf, sizeof buf, 5);
        CHECK(strcmp(buf, "5s") == 0);
        format_duration(buf, sizeof buf, 300);
        CHECK(strcmp(buf, "5m") == 0);
        format_duration(buf, sizeof buf, 3 * 3600 + 25 * 60);
        CHECK(strcmp(buf, "3h 25m") == 0);
    }

    /* Render the page: normal tail, empty tail, unreachable. */
    sw = cui_sw_create();
    ui = cui_create(&(cui_ctx_desc){ .renderer = cui_sw_iface(sw) });
    memset(&d, 0, sizeof d);
    d.events_ok = 1;
    (void)snprintf(d.events, sizeof d.events, "%s",
                   "2026-03-14T09:12:04Z INFO  daemon started\n"
                   "2026-03-14T09:18:31Z WARN  public IP changed\n"
                   "one unmatched line\n");
    cui_set_viewport(ui, 900, 700, 1);
    cui_set_reduced_motion(ui, true);
    frames(ui, &d, 3); /* first read: the loading placeholders */
    CHECK(ui_draw_nonempty(ui));
    CHECK(cui_get_rect(ui, cui_make_id(ui, "eventlog-loading")).h > 0);
    d.events_checked = 1;
    frames(ui, &d, 3);
    CHECK(ui_draw_nonempty(ui));
    d.events[0] = '\0';
    frames(ui, &d, 3);
    CHECK(ui_draw_nonempty(ui));
    CHECK(cui_get_rect(ui, cui_make_id(ui, "eventlog-empty")).h > 0);
    d.events_ok = 0;
    frames(ui, &d, 3);
    CHECK(ui_draw_nonempty(ui));

    /* Unsafe moments: timeline and empty states sit in their own cards. */
    {
        memset(&d, 0, sizeof d);
        d.events_ok = 1;
        d.events_checked = 1;
        d.eventlog_section = 1;
        d.unsafe_checked = 1;
        d.unsafe_ok = 1;
        (void)snprintf(d.unsafe_periods, sizeof d.unsafe_periods,
                       "1765700000|1765700300|2\n"
                       "1765704000|0|1\n");
        frames(ui, &d, 3);
        CHECK(cui_get_rect(ui, cui_make_id(ui, "unsafe-timeline")).h > 0);
        d.unsafe_periods[0] = '\0';
        frames(ui, &d, 3);
        CHECK(cui_get_rect(ui, cui_make_id(ui, "unsafe-empty")).h > 0);
    }

    /* BUG-060: a tail with more than the 24-line console budget keeps the
     * newest lines, not the oldest ones. */
    {
        char tail[4096];
        size_t used = 0;
        int i;

        memset(&d, 0, sizeof d);
        d.events_ok = 1;
        d.events_checked = 1;
        for (i = 1; i <= 30; i++) {
            int n = snprintf(tail + used, sizeof tail - used,
                             "2026-03-14T09:12:%02dZ INFO  event %02d\n",
                             i % 60, i);
            CHECK(n > 0 && (size_t)n < sizeof tail - used);
            used += (size_t)n;
        }
        (void)snprintf(d.events, sizeof d.events, "%s", tail);
        frames(ui, &d, 3);
        {
            cui_log_buffer *log = cui_state(
                ui, cui_make_id(ui, "events-log"), sizeof(cui_log_buffer));
            const char *first = NULL, *last = NULL;

            CHECK(log != NULL && log->count == MW_UI_MAX_EVENT_LINES);
            if (log && log->count == MW_UI_MAX_EVENT_LINES) {
                cui_log_get(log, 0, &first);
                cui_log_get(log, log->count - 1, &last);
                CHECK(first && strcmp(first, "event 07") == 0);
                CHECK(last && strcmp(last, "event 30") == 0);
            }
        }
    }

    /* Export against an unreachable daemon fails cleanly: no file, no
     * leftover temp (M5.10 must never leave a silent partial export). */
    CHECK(export_events("/tmp/no-such-socket",
                        "/tmp/mw-export-test-out.log") == 0);
    CHECK(access("/tmp/mw-export-test-out.log", F_OK) != 0);

    /* BUG-090: load the event tail and unsafe periods from the fake daemon. */
    {
        ui_fake_daemon fd;
        dashboard_state loaded;
        int fi;

        memset(&loaded, 0, sizeof loaded);
        CHECK(ui_fake_start(&fd, "eventlog"));
        if (fd.pid > 0) {
            CHECK(ui_fake_load_all(&loaded, fd.path));
            CHECK(loaded.events_ok && loaded.unsafe_ok);
            CHECK(strstr(loaded.events, "daemon started") != NULL);
            for (fi = 0; fi < 2; fi++) {
                cui_begin_frame(ui, 1.0f / 60.0f);
                draw_event_log(ui, fd.path, &loaded);
                cui_end_frame(ui);
            }
            CHECK(ui_draw_nonempty(ui));
            ui_fake_stop(&fd);
        }
    }

    cui_destroy(ui);
    cui_sw_destroy(sw);
    if (failed) {
        printf("eventlog UI: %d check(s) failed\n", failed);
        return 1;
    }
    printf("eventlog UI: all checks passed\n");
    return 0;
}
