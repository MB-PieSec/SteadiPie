#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <mw/reconnect.h>
#include <mw/win_path.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#else
#define _POSIX_C_SOURCE 200809L

#include <mw/reconnect.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#endif

static int arg_ok(const char *s)
{
    size_t i, len;

    if (!s)
        return 0;
    len = strlen(s);
    if (len == 0 || len >= MW_RECONNECT_ARG_MAX)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];

#if defined(_WIN32)
        /* Windows executable paths normally contain backslashes; the
         * CreateProcessW command-line builder quotes them safely. A quote
         * still breaks both the JSON transport and Windows argv parsing. */
        if (ch < 0x20 || ch >= 0x7f || ch == '"')
            return 0;
#else
        /* Quote and backslash break the JSON and config text this command is
         * carried in, so they are not allowed in an argument. */
        if (ch < 0x20 || ch >= 0x7f || ch == '"' || ch == '\\')
            return 0;
#endif
    }
    return 1;
}

mw_err mw_reconnect_set(mw_reconnect *r, int enabled, const char *const *argv,
                        size_t argc)
{
    char copy[MW_RECONNECT_MAX_ARGS][MW_RECONNECT_ARG_MAX];
    size_t i;

    if (!r || (enabled != 0 && enabled != 1) || argc > MW_RECONNECT_MAX_ARGS)
        return MW_ERR_INVALID;
    if (argc > 0 && !argv)
        return MW_ERR_INVALID;
    if (enabled && argc == 0)
        return MW_ERR_INVALID; /* nothing to run: refuse a false promise */
    for (i = 0; i < argc; i++) {
        int n;

        if (!arg_ok(argv[i]))
            return MW_ERR_INVALID;
        n = snprintf(copy[i], sizeof copy[i], "%s", argv[i]);
        if (n < 0 || (size_t)n >= sizeof copy[i])
            return MW_ERR_INVALID;
    }
    memset(r->args, 0, sizeof r->args);
    for (i = 0; i < argc; i++)
        memcpy(r->args[i], copy[i], strlen(copy[i]) + 1);
    r->argc = argc;
    r->enabled = enabled;
    /* A new command starts with a clean cooldown, so editing it and saving
     * can be tried immediately. */
    r->last_at = 0;
    r->last_ok = 0;
    r->attempts = 0; /* the counter counts runs of this command */
    return MW_OK;
}

int mw_reconnect_due(const mw_reconnect *r, unsigned long long now)
{
    if (!r || !r->enabled || r->argc == 0)
        return 0;
    return r->last_at == 0 || now >= r->last_at + MW_RECONNECT_COOLDOWN_S;
}

#ifdef _WIN32
#define MW_RECONNECT_CMDLINE_CAP \
    (MW_RECONNECT_MAX_ARGS * (2 * MW_RECONNECT_ARG_MAX + 3) + 1)

static int append_bytes(char *out, size_t cap, size_t *len,
                        const char *bytes, size_t n)
{
    if (!out || !len || *len >= cap || n >= cap - *len)
        return 0;
    memcpy(out + *len, bytes, n);
    *len += n;
    out[*len] = '\0';
    return 1;
}

static int append_char(char *out, size_t cap, size_t *len, char ch)
{
    return append_bytes(out, cap, len, &ch, 1);
}

/* Quotes one argument using the Microsoft C runtime / CommandLineToArgvW
 * rules: wraps in quotes when needed and doubles backslashes before a quote
 * or the closing quote. */
static int append_arg(char *out, size_t cap, size_t *len, const char *arg)
{
    size_t i;
    int quote = 0;

    for (i = 0; arg[i]; i++) {
        if (arg[i] == ' ' || arg[i] == '\t' || arg[i] == '"') {
            quote = 1;
            break;
        }
    }
    if (!quote)
        return append_bytes(out, cap, len, arg, strlen(arg));
    if (!append_char(out, cap, len, '"'))
        return 0;
    for (i = 0; arg[i];) {
        size_t slashes = 0;
        size_t j;

        while (arg[i] == '\\') {
            slashes++;
            i++;
        }
        if (arg[i] == '\0') {
            for (j = 0; j < slashes * 2; j++) {
                if (!append_char(out, cap, len, '\\'))
                    return 0;
            }
            break;
        }
        if (arg[i] == '"') {
            for (j = 0; j < slashes * 2 + 1; j++) {
                if (!append_char(out, cap, len, '\\'))
                    return 0;
            }
            if (!append_char(out, cap, len, '"'))
                return 0;
            i++;
        } else {
            for (j = 0; j < slashes; j++) {
                if (!append_char(out, cap, len, '\\'))
                    return 0;
            }
            if (!append_char(out, cap, len, arg[i]))
                return 0;
            i++;
        }
    }
    return append_char(out, cap, len, '"');
}

static int build_cmdline(const mw_reconnect *r, wchar_t *wide, size_t wide_cap)
{
    char line[MW_RECONNECT_CMDLINE_CAP];
    size_t len = 0;
    size_t i;

    line[0] = '\0';
    for (i = 0; i < r->argc; i++) {
        if (i > 0 && !append_char(line, sizeof line, &len, ' '))
            return 0;
        if (!append_arg(line, sizeof line, &len, r->args[i]))
            return 0;
    }
    return mw_win_utf8_to_wide(line, wide, wide_cap) == MW_OK;
}

static int record_run(mw_reconnect *r, unsigned long long now, int ok)
{
    r->last_at = now;
    r->attempts++;
    r->last_ok = ok;
    return ok;
}

int mw_reconnect_run(mw_reconnect *r, unsigned long long now)
{
    wchar_t wcmd[MW_RECONNECT_CMDLINE_CAP];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    HANDLE job;
    DWORD wait_rc;
    int ok = 0;

    if (!r || !r->enabled || r->argc == 0 ||
        r->argc > MW_RECONNECT_MAX_ARGS)
        return 0;
    if (!build_cmdline(r, wcmd, sizeof wcmd / sizeof wcmd[0]))
        return record_run(r, now, 0);

    job = CreateJobObjectW(NULL, NULL);
    if (!job)
        return record_run(r, now, 0);
    memset(&limits, 0, sizeof limits);
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                 &limits, (DWORD)sizeof limits)) {
        CloseHandle(job);
        return record_run(r, now, 0);
    }

    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = (DWORD)sizeof si;
    if (!CreateProcessW(NULL, wcmd, NULL, NULL, FALSE,
                        CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si,
                        &pi)) {
        CloseHandle(job);
        return record_run(r, now, 0);
    }
    if (!AssignProcessToJobObject(job, pi.hProcess)) {
        (void)TerminateProcess(pi.hProcess, 1);
        (void)WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(job);
        return record_run(r, now, 0);
    }
    if (ResumeThread(pi.hThread) == (DWORD)-1) {
        (void)TerminateJobObject(job, 1);
        (void)WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(job);
        return record_run(r, now, 0);
    }

    wait_rc = WaitForSingleObject(pi.hProcess, (DWORD)MW_RECONNECT_TIMEOUT_MS);
    if (wait_rc == WAIT_OBJECT_0) {
        DWORD exit_code = 1;

        if (GetExitCodeProcess(pi.hProcess, &exit_code) && exit_code == 0)
            ok = 1;
    } else {
        (void)TerminateJobObject(job, 1);
        if (WaitForSingleObject(pi.hProcess, 5000) != WAIT_OBJECT_0)
            (void)TerminateProcess(pi.hProcess, 1);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(job);
    return record_run(r, now, ok);
}

#else

int mw_reconnect_run(mw_reconnect *r, unsigned long long now)
{
    char *argv[MW_RECONNECT_MAX_ARGS + 1];
    const struct timespec nap = { 0, 100 * 1000 * 1000 };
    unsigned waited = 0;
    pid_t pid;
    int status = 0;
    size_t i;

    if (!r || !r->enabled || r->argc == 0 ||
        r->argc > MW_RECONNECT_MAX_ARGS)
        return 0;
    for (i = 0; i < r->argc; i++)
        argv[i] = r->args[i];
    argv[r->argc] = NULL;

    pid = fork();
    if (pid < 0) {
        r->last_at = now;
        r->last_ok = 0;
        r->attempts++;
        return 0;
    }
    if (pid == 0) {
        execvp(argv[0], argv);
        _exit(127); /* argv[0] missing or not executable */
    }
    for (;;) {
        pid_t got = waitpid(pid, &status, WNOHANG);

        if (got == pid)
            break;
        if (got < 0 && errno != EINTR) {
            status = -1;
            break;
        }
        if (waited >= MW_RECONNECT_TIMEOUT_MS) {
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
                ;
            status = -1;
            break;
        }
        (void)nanosleep(&nap, NULL);
        waited += 100;
    }

    r->last_at = now;
    r->attempts++;
    r->last_ok = status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    return r->last_ok;
}

#endif
