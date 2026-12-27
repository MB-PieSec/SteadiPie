#ifndef MW_RECONNECT_H
#define MW_RECONNECT_H

#include <mw/err.h>
#include <mw/ipc_proto.h>
#include <stddef.h>

/* VPN reconnect command (AGENTS.md F18, M11.3). The app never runs the VPN
 * itself: the owner supplies an argument array (never a shell string) and the
 * daemon runs it when the kill switch blocks, at most once per cooldown.
 * Endpoint pinning in the firewall (M3.4) is what lets the reconnect reach
 * only the pinned server while everything else is dropped. */

#define MW_RECONNECT_MAX_ARGS MW_IPC_RECONNECT_MAX_ARGS
#define MW_RECONNECT_ARG_MAX MW_IPC_RECONNECT_ARG_MAX
#define MW_RECONNECT_COOLDOWN_S 60u
#define MW_RECONNECT_TIMEOUT_MS 15000u

typedef struct mw_reconnect {
    int enabled;
    size_t argc;
    char args[MW_RECONNECT_MAX_ARGS][MW_RECONNECT_ARG_MAX];
    unsigned long long last_at; /* monotonic seconds, 0 = never attempted */
    int last_ok;                /* result of the last attempt */
    unsigned attempts;
} mw_reconnect;

/* Replaces the command. Every argument is validated into locals first (not
 * empty, printable ASCII only, no quote, shorter than MW_RECONNECT_ARG_MAX;
 * backslash is also refused on Linux but allowed on Windows for normal
 * filesystem paths), so a bad array leaves this object unchanged. Enabling
 * with no arguments is invalid; argc == 0 with enabled == 0 clears the
 * command. A successful set also clears the attempt history. */
mw_err mw_reconnect_set(mw_reconnect *r, int enabled, const char *const *argv,
                        size_t argc);

/* 1 when enabled, a command is set, and the cooldown since the last attempt
 * has passed (or nothing was attempted yet). */
int mw_reconnect_due(const mw_reconnect *r, unsigned long long now);

/* Runs the command without a shell: fork + execvp on Linux, CreateProcessW
 * with Windows argv quoting and a kill-on-close Job Object on Windows. Kills
 * the process (and on Windows its job) after MW_RECONNECT_TIMEOUT_MS, and
 * records time, count and result so a slow VPN command cannot stall the
 * daemon forever. Disabled or invalid state returns 0 without starting a
 * process or changing the attempt history. 1 when it exited 0. */
int mw_reconnect_run(mw_reconnect *r, unsigned long long now);

#endif /* MW_RECONNECT_H */
