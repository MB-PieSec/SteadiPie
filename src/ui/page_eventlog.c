#include <mw/branding.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "daemon_client.h"
#include "palette.h"
#include "ui.h"

/* The daemon returns a plain-text tail (DESIGN 6.3): one line per event,
 * "<ISO8601 stamp> <LEVEL>  <message>". Each matched line is split into its
 * stamp (parsed to seconds and fed to the log console, which shows it as
 * HH:MM:SS.mmm), its level word (the console's filter/color), and the
 * message. Anything that does not match that shape is shown verbatim as an
 * INFO line, so a format change in the daemon can never hide an event. */
static double stamp_seconds(const char *line)
{
    /* Positional parse of "09:12:04" at offset 11 of "2026-03-14T09:12:04Z".
     * Only the time of day is kept: the console shows HH:MM:SS.mmm, and the
     * full date stays readable in the daemon's log file. */
    double h = 0, m = 0, sec = 0;

    if (!line || strlen(line) < 19)
        return 0.0;
    if (line[11] >= '0' && line[11] <= '9' && line[12] >= '0' &&
        line[12] <= '9' && line[13] == ':' && line[14] >= '0' &&
        line[14] <= '9' && line[15] >= '0' && line[15] <= '9' &&
        line[16] == ':' && line[17] >= '0' && line[17] <= '9' &&
        line[18] >= '0' && line[18] <= '9') {
        h = (line[11] - '0') * 10 + (line[12] - '0');
        m = (line[14] - '0') * 10 + (line[15] - '0');
        sec = (line[17] - '0') * 10 + (line[18] - '0');
    }
    return h * 3600.0 + m * 60.0 + sec;
}

static int parse_line(const char *line, const char **stamp, const char **level,
                      const char **message)
{
    static const char *const levels[] = { "ERROR", "WARN", "INFO", "DEBUG" };
    const char *p = line;
    size_t i;

    *stamp = NULL;
    *level = NULL;
    *message = line;
    if (!line || !line[0])
        return 0;
    /* Stamp: 10 date chars, 'T', 8 time chars, 'Z' -- the daemon's format. */
    if (strlen(line) < 21 || line[10] != 'T' || line[13] != ':' ||
        line[16] != ':' || line[19] != 'Z' || line[20] != ' ')
        return 0;
    p = line + 21;
    while (*p == ' ')
        p++;
    for (i = 0; i < sizeof levels / sizeof levels[0]; i++) {
        size_t n = strlen(levels[i]);

        if (strncmp(p, levels[i], n) == 0 && p[n] == ' ') {
            const char *m = p + n;

            while (*m == ' ')
                m++;
            *stamp = line;
            *level = levels[i];
            *message = m;
            return 1;
        }
    }
    return 0;
}

static cui_log_level level_of(const char *level)
{
    if (!level)
        return CUI_LOG_INFO;
    if (strcmp(level, "ERROR") == 0)
        return CUI_LOG_ERROR;
    if (strcmp(level, "WARN") == 0)
        return CUI_LOG_WARN;
    if (strcmp(level, "DEBUG") == 0)
        return CUI_LOG_DEBUG;
    return CUI_LOG_INFO;
}

/* Rebuilds the log console buffer from the daemon's current tail text.
 * The text is up to MW_JSON_STR_MAX/2 raw bytes; when it holds more than the
 * 24-line console budget the oldest lines are skipped so the newest events
 * stay visible. The buffer is rebuilt from scratch on every refresh instead
 * of diffed; the console owns the view state across rebuilds. */
/* The console's Clear button empties the buffer CUI owns, but the daemon's
 * tail is re-fetched here every frame, so cleared lines would reappear on
 * the next frame. fill_log keeps a copy of the last tail it showed; when
 * the buffer comes back empty while that copy is unchanged, the user
 * cleared it, and the page stays empty until the tail changes (a new event
 * or a Refresh), matching what the button promised. */
static char cleared_tail[MW_JSON_STR_MAX];
static int cleared_set;

static void fill_log(cui_ctx *ui, dashboard_state *dashboard)
{
    static cui_log_line lines[MW_UI_MAX_EVENT_LINES + 8];
    static char text[MW_JSON_STR_MAX];
    cui_log_buffer *log = cui_state(ui, cui_make_id(ui, "events-log"),
                                    sizeof(cui_log_buffer));
    char work[MW_JSON_STR_MAX];
    char *line;
    size_t count = 0, total = 0, skip = 0;
    const char *scan;

    if (!log) {
        /* cui_state allocates; on the (never expected) failure the page
         * falls through showing an empty console rather than crashing. */
        return;
    }
    if (cleared_set && strcmp(cleared_tail, dashboard->events) == 0 &&
        log->count == 0) {
        /* User cleared this exact tail: stay empty. cui_log_clear already
         * emptied the buffer, so nothing to rebuild. */
        return;
    }
    cui_log_init(log, lines, (int)(sizeof lines / sizeof lines[0]), text,
                 sizeof text);
    (void)snprintf(work, sizeof work, "%s", dashboard->events);
    /* Count non-empty lines first, then skip the oldest overflow so the
     * newest MW_UI_MAX_EVENT_LINES remain. */
    scan = work;
    while (*scan) {
        const char *nl = strchr(scan, '\n');
        size_t len = nl ? (size_t)(nl - scan) : strlen(scan);

        if (len > 0)
            total++;
        if (!nl)
            break;
        scan = nl + 1;
    }
    if (total > MW_UI_MAX_EVENT_LINES)
        skip = total - MW_UI_MAX_EVENT_LINES;
    line = work;
    while (line && *line && count < MW_UI_MAX_EVENT_LINES) {
        char *nl = strchr(line, '\n');
        const char *stamp, *level, *message;
        if (nl)
            *nl = '\0';
        if (line[0]) {
            if (skip > 0) {
                skip--;
            } else {
                if (parse_line(line, &stamp, &level, &message)) {
                    cui_log_append_text(log, level_of(level),
                                        stamp_seconds(stamp), message, -1);
                } else {
                    cui_log_append_text(log, CUI_LOG_INFO, 0.0, line, -1);
                }
                count++;
            }
        }
        if (!nl)
            break;
        line = nl + 1;
    }
}

/* Export state: the save picker is open and the chosen path waits in
 * export_dest. The failure notice stays until the next export attempt. */
static bool export_open;
static char export_dest[1024];
static int export_failed;

/* Formats a duration in plain words: seconds are only shown under a minute,
 * then minutes, then hours and minutes. */
static void format_duration(char *buf, size_t cap, unsigned long long secs)
{
    if (secs < 60)
        (void)snprintf(buf, cap, "%llus", secs);
    else if (secs < 3600)
        (void)snprintf(buf, cap, "%llum", secs / 60);
    else
        (void)snprintf(buf, cap, "%lluh %llum", secs / 3600,
                       (secs % 3600) / 60);
}

/* One possible line "<start>|<end>|<cause>"; anything else is skipped, so a
 * format change can never make the timeline claim things it did not get. */
static int parse_period(const char *line, unsigned long long *start,
                        unsigned long long *end, unsigned *cause)
{
    char *p;
    unsigned long long s, e;
    unsigned long c;

    s = strtoull(line, &p, 10);
    if (p == line || *p != '|')
        return 0;
    e = strtoull(p + 1, &p, 10);
    if (*p != '|')
        return 0;
    c = (unsigned)strtoul(p + 1, &p, 10);
    /* end 0 means ongoing, so only a closed period must be ordered. */
    if ((*p != '\0' && *p != '\n') || (c != 1 && c != 2) ||
        (e != 0 && e < s))
        return 0;
    *start = s;
    *end = e;
    *cause = c;
    return 1;
}

/* DESIGN 6.3: each period shows start, duration and cause in plain words,
 * with the BLOCKED palette and an icon (never color alone). CUI's Timeline is
 * the fit: periods are discrete events, not day buckets, so Uptime bars would
 * force them into a shape the data does not have. */
static void draw_unsafe_timeline(cui_ctx *ui, dashboard_state *dashboard,
                                unsigned long long now)
{
    const char *line;
    size_t total = 0;
    size_t drawn = 0;

    if (!dashboard->unsafe_checked) {
        cui_card(ui, .id = "unsafe-loading", .pad = MW_UI_SPACE_4,
                 .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
            cui_skeleton_group(ui, .dither = true, .gap = MW_UI_SPACE_2) {
                cui_skeleton(ui, CUI_FILL, 18);
                cui_skeleton(ui, CUI_FILL, 18);
            }
            cui_row(ui, .gap = MW_UI_SPACE_2, .align = CUI_ALIGN_CENTER) {
                cui_spinner(ui, 16, .style = CUI_SPINNER_COMET);
                cui_secondary(ui, text.loading);
            }
        }
        return;
    }
    if (!dashboard->unsafe_ok) {
        cui_alert(ui, text.unsafe_unavailable, .tone = CUI_TONE_DANGER);
        return;
    }
    line = dashboard->unsafe_periods;
    while (line && *line) {
        const char *nl = strchr(line, '\n');
        unsigned long long start = 0, end = 0;
        unsigned cause = 0;

        if (parse_period(line, &start, &end, &cause))
            total++;
        if (!nl)
            break;
        line = nl + 1;
    }
    if (total == 0) {
        cui_card(ui, .id = "unsafe-empty", .pad = MW_UI_SPACE_4,
                 .width = CUI_FILL) {
            (void)cui_empty_state(
                ui, text.no_unsafe_moments, .icon = CUI_ICON_SHIELD,
                .description = text.no_unsafe_moments_description);
        }
        return;
    }

    line = dashboard->unsafe_periods;
    cui_card(ui, .id = "unsafe-timeline", .pad = MW_UI_SPACE_4,
             .gap = MW_UI_SPACE_4, .width = CUI_FILL) {
        while (line && *line) {
            const char *nl = strchr(line, '\n');
            unsigned long long start = 0, end = 0;
            unsigned cause = 0;

            if (parse_period(line, &start, &end, &cause)) {
                char when[64];
                char dur[32];
                char desc[192];
                struct tm *gt;
                struct tm tm;
                time_t t = (time_t)start;
                unsigned long long until = end ? end : now;
                const char *cause_text =
                    cause == 1 ? text.unsafe_cause_paused
                               : text.unsafe_cause_unarmed;

                /* gmtime is the C99 portable one (gmtime_r needs POSIX);
                 * the UI is single-threaded so the static result is safe
                 * to copy. */
                gt = gmtime(&t);
                if (gt) {
                    tm = *gt;
                    (void)strftime(when, sizeof when, "%Y-%m-%d %H:%M",
                                   &tm);
                } else {
                    (void)snprintf(when, sizeof when, "%llu", start);
                }
                format_duration(dur, sizeof dur,
                                until > start ? until - start : 0);
                if (end)
                    (void)snprintf(desc, sizeof desc, "%s", dur);
                else
                    (void)snprintf(desc, sizeof desc, "%s · %s",
                                   text.unsafe_ongoing, dur);
                drawn++;
                cui_timeline_item(
                    ui, cause_text, .time = when, .description = desc,
                    .icon = cause == 1 ? CUI_ICON_PAUSE
                                       : CUI_ICON_TRIANGLE_ALERT,
                    .tone = CUI_TONE_DANGER, .last = drawn == total);
            }
            if (!nl)
                break;
            line = nl + 1;
        }
    }
}

/* D2: event export pages through the daemon off the frame loop. */
static int export_worker(const char *socket_path, void *arg)
{
    return export_events(socket_path, (const char *)arg);
}

static void export_done(cui_ctx *ui, dashboard_state *dashboard, int rc,
                        void *arg, const char *socket_path)
{
    (void)arg;
    (void)dashboard;
    (void)socket_path;
    if (rc) {
        cui_toast(ui, text.export_saved, .tone = CUI_TONE_SUCCESS);
        export_failed = 0;
    } else {
        export_failed = 1;
    }
}

void draw_event_log(cui_ctx *ui, const char *socket_path,
                    dashboard_state *dashboard)
{
    int *section = &dashboard->eventlog_section;
    const char *sections[2];
    unsigned long long now;

    cui_column(ui, .pad = MW_UI_SPACE_5, .gap = MW_UI_SPACE_3,
               .width = CUI_FILL) {
        char default_name[128];

        cui_row(ui, .width = CUI_FILL, .gap = MW_UI_SPACE_3,
                .align = CUI_ALIGN_CENTER, .wrap = true) {
            cui_heading(ui, text.event_log, 2);
            cui_spacer(ui);
            if (cui_button(ui, text.refresh,
                           .variant = CUI_BUTTON_SECONDARY)) {
                /* An explicit Refresh re-shows a cleared view of the same
                 * tail. */
                cleared_set = 0;
                dashboard->refresh_now = 1;
            }
            if (cui_button(ui, text.export_button,
                           .variant = CUI_BUTTON_SECONDARY,
                           .icon = CUI_ICON_DOWNLOAD)) {
                export_failed = 0;
                export_open = 1;
            }
        }
        cui_secondary(ui, text.event_log_description);
        if (export_failed)
            cui_alert(ui, text.export_failed, .tone = CUI_TONE_DANGER);
        (void)snprintf(default_name, sizeof default_name,
                       text.export_name_format, MW_PRODUCT_SLUG);
        if (cui_file_picker(ui, "eventlog-export", &export_open, export_dest,
                            sizeof export_dest, .save = true,
                            .title = text.export_title,
                            .name = default_name, .filter = "*.log",
                            .filter_label = text.event_log)) {
            char dest[sizeof export_dest];

            (void)snprintf(dest, sizeof dest, "%s", export_dest);
            if (!ui_action_submit(ui, dashboard, socket_path, export_worker,
                                  dest, strlen(dest) + 1, export_done))
                export_failed = 1;
        }

        /* DESIGN 6.3: the unsafe-moments section is clearly separated from
         * the log; a segmented control is the accepted shape. */
        sections[0] = text.log_tab;
        sections[1] = text.unsafe_tab;
        (void)cui_segmented(ui, "eventlog-section", sections, 2, section,
                            .size = CUI_SIZE_MD);
        now = (unsigned long long)time(NULL);
        if (*section == 1) {
            draw_unsafe_timeline(ui, dashboard, now);
        } else if (!dashboard->events_checked) {
            cui_card(ui, .id = "eventlog-loading", .pad = MW_UI_SPACE_4,
                     .gap = MW_UI_SPACE_3, .width = CUI_FILL) {
                cui_skeleton_group(ui, .dither = true,
                                   .gap = MW_UI_SPACE_2) {
                    cui_skeleton(ui, CUI_FILL, 18);
                    cui_skeleton(ui, CUI_FILL, 18);
                    cui_skeleton(ui, CUI_FILL, 18);
                }
                cui_row(ui, .gap = MW_UI_SPACE_2,
                        .align = CUI_ALIGN_CENTER) {
                    cui_spinner(ui, 16, .style = CUI_SPINNER_COMET);
                    cui_secondary(ui, text.loading);
                }
            }
        } else if (!dashboard->events_ok) {
            /* DESIGN 6.3: never show "no events" when the problem is that
             * the daemon cannot be reached. */
            cui_alert(ui, text.events_unavailable, .tone = CUI_TONE_DANGER);
        } else if (dashboard->events[0] == '\0') {
            cui_card(ui, .id = "eventlog-empty", .pad = MW_UI_SPACE_4,
                     .width = CUI_FILL) {
                (void)cui_empty_state(
                    ui, text.no_events, .icon = CUI_ICON_LIST,
                    .description = text.no_events_description);
            }
        } else {
            cui_log_buffer *log =
                cui_state(ui, cui_make_id(ui, "events-log"),
                          sizeof(cui_log_buffer));

            fill_log(ui, dashboard);
            cui_log_view(ui, "events", log, .height = 420, .timestamps = true);
            /* If the user just pressed Clear, the buffer is empty now;
             * remember this tail so fill_log does not resurrect it. */
            if (log->count == 0) {
                (void)snprintf(cleared_tail, sizeof cleared_tail, "%s",
                               dashboard->events);
                cleared_set = 1;
            } else {
                cleared_set = 0;
            }
        }
    }
}
