#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <mw/win_proc.h>
#include <windows.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static mw_err wide_arg(const char *s, wchar_t **out, size_t *len)
{
    int n;
    wchar_t *w;

    *out = NULL;
    *len = 0;
    if (!s)
        return MW_ERR_INVALID;
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (n <= 0)
        return MW_ERR_INVALID;
    w = malloc((size_t)n * sizeof *w);
    if (!w)
        return MW_ERR_NOMEM;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n) !=
        n) {
        free(w);
        return MW_ERR_INVALID;
    }
    *out = w;
    *len = (size_t)(n - 1);
    return MW_OK;
}

static int needs_quotes(const wchar_t *s, size_t len)
{
    size_t i;

    if (len == 0)
        return 1;
    for (i = 0; i < len; i++) {
        if (s[i] == L' ' || s[i] == L'\t' || s[i] == L'"')
            return 1;
    }
    return 0;
}

/* Upper bound on quoted UTF-16 length, excluding the terminating NUL. */
static mw_err quoted_len(const wchar_t *s, size_t len, size_t *out)
{
    size_t i;
    size_t n = 0;

    if (!needs_quotes(s, len)) {
        *out = len;
        return MW_OK;
    }
    if (len > (SIZE_MAX - 3) / 2)
        return MW_ERR_RANGE;
    n = 2;
    for (i = 0; i < len;) {
        size_t slashes = 0;

        while (i < len && s[i] == L'\\') {
            slashes++;
            i++;
        }
        if (slashes > SIZE_MAX / 2)
            return MW_ERR_RANGE;
        if (i == len) {
            if (n > SIZE_MAX - slashes * 2)
                return MW_ERR_RANGE;
            n += slashes * 2;
            break;
        }
        if (s[i] == L'"') {
            if (n > SIZE_MAX - (slashes * 2 + 2))
                return MW_ERR_RANGE;
            n += slashes * 2 + 2;
            i++;
        } else {
            if (n > SIZE_MAX - (slashes + 1))
                return MW_ERR_RANGE;
            n += slashes + 1;
            i++;
        }
    }
    *out = n;
    return MW_OK;
}

static size_t append_quoted(wchar_t *dst, const wchar_t *s, size_t len)
{
    size_t i;
    size_t pos = 0;

    if (!needs_quotes(s, len)) {
        memcpy(dst, s, len * sizeof *dst);
        return len;
    }
    dst[pos++] = L'"';
    for (i = 0; i < len;) {
        size_t slashes = 0;
        size_t j;

        while (i < len && s[i] == L'\\') {
            slashes++;
            i++;
        }
        if (i == len) {
            for (j = 0; j < slashes * 2; j++)
                dst[pos++] = L'\\';
            break;
        }
        if (s[i] == L'"') {
            for (j = 0; j < slashes * 2 + 1; j++)
                dst[pos++] = L'\\';
            dst[pos++] = L'"';
            i++;
        } else {
            for (j = 0; j < slashes; j++)
                dst[pos++] = L'\\';
            dst[pos++] = s[i++];
        }
    }
    dst[pos++] = L'"';
    return pos;
}

mw_err mw_win_proc_run(const char *const *argv, size_t argc,
                       unsigned timeout_ms, int *exit_code)
{
    wchar_t **wargs = NULL;
    size_t *wlens = NULL;
    wchar_t *cmd = NULL;
    size_t total = 0;
    size_t pos = 0;
    size_t i;
    mw_err err = MW_OK;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    HANDLE job = NULL;
    DWORD wait_rc;
    DWORD code = 1;

    if (!argv || argc == 0 || !exit_code || timeout_ms == 0 || !argv[0] ||
        argv[0][0] == '\0')
        return MW_ERR_INVALID;
    *exit_code = -1;
    wargs = calloc(argc, sizeof *wargs);
    wlens = calloc(argc, sizeof *wlens);
    if (!wargs || !wlens) {
        err = MW_ERR_NOMEM;
        goto done;
    }
    for (i = 0; i < argc; i++) {
        size_t qlen;

        err = wide_arg(argv[i], &wargs[i], &wlens[i]);
        if (err != MW_OK)
            goto done;
        err = quoted_len(wargs[i], wlens[i], &qlen);
        if (err != MW_OK)
            goto done;
        if (total > SIZE_MAX - qlen - (i > 0 ? 1 : 0)) {
            err = MW_ERR_RANGE;
            goto done;
        }
        total += qlen + (i > 0 ? 1 : 0);
    }
    if (total >= 32767) {
        err = MW_ERR_RANGE;
        goto done;
    }
    cmd = malloc((total + 1) * sizeof *cmd);
    if (!cmd) {
        err = MW_ERR_NOMEM;
        goto done;
    }
    for (i = 0; i < argc; i++) {
        if (i > 0)
            cmd[pos++] = L' ';
        pos += append_quoted(cmd + pos, wargs[i], wlens[i]);
    }
    cmd[pos] = L'\0';

    job = CreateJobObjectW(NULL, NULL);
    if (!job) {
        err = MW_ERR_IO;
        goto done;
    }
    memset(&limits, 0, sizeof limits);
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                 &limits, (DWORD)sizeof limits)) {
        err = MW_ERR_IO;
        goto done;
    }
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = (DWORD)sizeof si;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE,
                        CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si,
                        &pi)) {
        err = MW_ERR_IO;
        goto done;
    }
    if (!AssignProcessToJobObject(job, pi.hProcess)) {
        (void)TerminateProcess(pi.hProcess, 1);
        (void)WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        err = MW_ERR_IO;
        goto done;
    }
    if (ResumeThread(pi.hThread) == (DWORD)-1) {
        (void)TerminateJobObject(job, 1);
        (void)WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        err = MW_ERR_IO;
        goto done;
    }
    wait_rc = WaitForSingleObject(pi.hProcess, (DWORD)timeout_ms);
    if (wait_rc == WAIT_TIMEOUT) {
        (void)TerminateJobObject(job, 1);
        if (WaitForSingleObject(pi.hProcess, 5000) != WAIT_OBJECT_0)
            (void)TerminateProcess(pi.hProcess, 1);
        err = MW_ERR_TIMEOUT;
    } else if (wait_rc == WAIT_OBJECT_0) {
        if (GetExitCodeProcess(pi.hProcess, &code))
            *exit_code = (int)code;
        else
            err = MW_ERR_IO;
    } else {
        (void)TerminateJobObject(job, 1);
        err = MW_ERR_IO;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

done:
    if (job)
        CloseHandle(job);
    if (wargs) {
        for (i = 0; i < argc; i++)
            free(wargs[i]);
    }
    free(wargs);
    free(wlens);
    free(cmd);
    return err;
}
