#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <mw/reconnect.h>
#include <mw/win_proc.h>
#include <stdio.h>
#include <string.h>
#else
#define _POSIX_C_SOURCE 200809L

#include <mw/reconnect.h>
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
#endif

static int arg_ok(const char *s)
{
    size_t i, len;

    if (!s)
        return 0;
    len = strlen(s);
    if (len == 0 || len >= MW_RECONNECT_ARG_MAX ||
        s[0] == ' ' || s[0] == '\t' ||
        s[len - 1] == ' ' || s[len - 1] == '\t')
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
static int record_run(mw_reconnect *r, unsigned long long now, int ok)
{
    r->last_at = now;
    r->attempts++;
    r->last_ok = ok;
    return ok;
}

int mw_reconnect_run(mw_reconnect *r, unsigned long long now)
{
    const char *argv[MW_RECONNECT_MAX_ARGS];
    unsigned int i;
    int exit_code = -1;
    mw_err rc;
    int ok = 0;

    if (!r || !r->enabled || r->argc == 0 ||
        r->argc > MW_RECONNECT_MAX_ARGS)
        return 0;
    for (i = 0; i < r->argc; i++)
        argv[i] = r->args[i];
    rc = mw_win_proc_run(argv, r->argc, MW_RECONNECT_TIMEOUT_MS,
                         &exit_code);
    if (rc == MW_OK && exit_code == 0)
        ok = 1;
    return record_run(r, now, ok);
}

#else

int mw_reconnect_run(mw_reconnect *r, unsigned long long now)
{
    char *argv[MW_RECONNECT_MAX_ARGS + 1];
    const struct timespec nap = { 0, 100 * 1000 * 1000 };
    posix_spawnattr_t attr;
    sigset_t empty_mask;
    unsigned waited = 0;
    pid_t pid;
    int status = 0;
    int spawned;
    size_t i;

    if (!r || !r->enabled || r->argc == 0 ||
        r->argc > MW_RECONNECT_MAX_ARGS)
        return 0;
    for (i = 0; i < r->argc; i++)
        argv[i] = r->args[i];
    argv[r->argc] = NULL;

    /* posix_spawnp avoids unsafe libc work after fork in this multithreaded
     * daemon; the attributes give the command its own process group and an
     * unblocked signal mask (the daemon blocks SIGINT/SIGTERM for signalfd). */
    sigemptyset(&empty_mask);
    spawned = posix_spawnattr_init(&attr);
    if (spawned == 0) {
        spawned = posix_spawnattr_setflags(
            &attr, POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK);
        if (spawned == 0)
            spawned = posix_spawnattr_setpgroup(&attr, 0);
        if (spawned == 0)
            spawned = posix_spawnattr_setsigmask(&attr, &empty_mask);
    }
    if (spawned == 0) {
        spawned = posix_spawnp(&pid, argv[0], NULL, &attr, argv, environ);
        (void)posix_spawnattr_destroy(&attr);
    }
    if (spawned != 0) {
        r->last_at = now;
        r->last_ok = 0;
        r->attempts++;
        return 0;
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
            (void)kill(-pid, SIGKILL);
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
