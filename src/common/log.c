#include <mw/log.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/* singleton: process-wide log level */
static mw_log_level g_level = MW_LOG_INFO;

static const char *level_name(mw_log_level level)
{
    switch (level) {
    case MW_LOG_ERROR: return "ERROR";
    case MW_LOG_WARN:  return "WARN";
    case MW_LOG_INFO:  return "INFO";
    case MW_LOG_DEBUG: return "DEBUG";
    }
    return "?";
}

void mw_log(mw_log_level level, const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    int n;

    if ((int)level > (int)g_level)
        return;

    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n >= sizeof buf)
        memcpy(buf + sizeof buf - 4, "...", 4); /* visible truncation */
    fprintf(stderr, "%s: %s\n", level_name(level), buf);
}
