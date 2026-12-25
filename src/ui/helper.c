#define _POSIX_C_SOURCE 200809L
/* Release UI helpers live beside the main binary; resolve them at runtime so
 * no build-tree path is embedded in the binary (E5). */
#include <errno.h>
#include <mw/branding.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ui.h"

#ifndef MW_UI_PKEXEC_PATH
#define MW_UI_PKEXEC_PATH "/usr/bin/pkexec"
#endif
#ifndef MW_UI_SYSTEMCTL_PATH
#define MW_UI_SYSTEMCTL_PATH "/usr/bin/systemctl"
#endif

/* Starts the system service through the desktop admin prompt (pkexec). The
 * UI stays unprivileged: no shell, fixed argv, and the helper/systemctl
 * executables must exist before forking. Returns 1 only on exit status 0. */
int ui_service_start_exec(const char *pkexec, const char *systemctl,
                          const char *unit)
{
    pid_t pid;
    int status;

    if (!pkexec || !systemctl || !unit || pkexec[0] != '/' ||
        systemctl[0] != '/' || unit[0] == '\0' ||
        access(pkexec, X_OK) != 0 || access(systemctl, X_OK) != 0)
        return 0;
    pid = fork();
    if (pid < 0)
        return 0;
    if (pid == 0) {
        char *argv[6];

        argv[0] = (char *)pkexec;
        argv[1] = (char *)"--disable-internal-agent";
        argv[2] = (char *)systemctl;
        argv[3] = (char *)"start";
        argv[4] = (char *)unit;
        argv[5] = NULL;
        execv(pkexec, argv);
        _exit(127);
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return 0;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int ui_service_start(void)
{
    return ui_service_start_exec(MW_UI_PKEXEC_PATH, MW_UI_SYSTEMCTL_PATH,
                                 MW_PRODUCT_SLUG ".service");
}

const char *ui_sibling_binary(const char *name, char *out, size_t cap)
{
    ssize_t n;
    char *slash;
    size_t dirlen;
    size_t nlen;

    if (!out || cap == 0)
        return "";
    out[0] = '\0';
    n = readlink("/proc/self/exe", out, cap - 1);
    if (n <= 0 || (size_t)n >= cap - 1) {
        out[0] = '\0';
        return out;
    }
    out[n] = '\0';
    slash = strrchr(out, '/');
    if (!slash) {
        out[0] = '\0';
        return out;
    }
    dirlen = (size_t)(slash - out) + 1;
    nlen = strlen(name);
    if (dirlen + nlen >= cap) {
        out[0] = '\0';
        return out;
    }
    memcpy(out + dirlen, name, nlen + 1);
    return out;
}
