#ifndef MW_APPS_H
#define MW_APPS_H

#include <mw/err.h>
#include <mw/ipc_proto.h>
#include <stddef.h>

/* Launchable apps (M9.4): the Apps screen stores a short list of commands,
 * each assigned to a profile, so steadipie-run can start them with that
 * profile's environment, cgroup group and optional loopback-only network
 * namespace. The daemon owns the list and persists it; the UI edits it over
 * IPC. Launching is always exec of the launcher with an argument array, never
 * a shell, and the stored args are only split on ASCII spaces (no quoting).
 *
 * File and IPC format, one app per line:
 *
 *     name|command|args|profile|netns
 *
 * '#' starts a comment line and blank lines are skipped. Fields are printable
 * ASCII without '|', '"' or '\\', so the same bytes are the file and the IPC
 * string.
 *
 *   name     required, unique, at most MW_APP_NAME_MAX-1 bytes
 *   command  required executable, at most MW_APP_CMD_MAX-1 bytes
 *   args     optional, space-separated arguments, no quoting
 *   profile  required profile name (the daemon checks it exists)
 *   netns    0 | 1: run in the launcher's loopback-only network namespace
 */
#define MW_APP_MAX MW_IPC_APP_MAX
#define MW_APP_NAME_MAX MW_IPC_APP_NAME_MAX
#define MW_APP_CMD_MAX MW_IPC_APP_CMD_MAX
#define MW_APP_ARGS_MAX MW_IPC_APP_ARGS_MAX
#define MW_APP_PROFILE_MAX MW_IPC_APP_PROFILE_MAX
/* Bounds one formatted set (8 lines of at most ~322 bytes); the IPC layer
 * sizes its reply buffers from it. */
#define MW_APP_TEXT_MAX MW_IPC_APP_TEXT_MAX
/* MAX args (127 bytes of single-char tokens) plus slack. */
#define MW_APP_MAX_ARGS MW_IPC_APP_MAX_ARGS

typedef struct mw_app {
    char name[MW_APP_NAME_MAX];
    char command[MW_APP_CMD_MAX];
    char args[MW_APP_ARGS_MAX];
    char profile[MW_APP_PROFILE_MAX];
    int netns;
} mw_app;

typedef struct mw_app_set {
    mw_app items[MW_APP_MAX];
    size_t count;
} mw_app_set;

/* Parses text into out. Everything is validated before out is touched, so a
 * rejected text leaves the previous set intact. */
mw_err mw_apps_parse(mw_app_set *out, const char *text, size_t len);

/* Writes set as text (the config file format) and stores the length in used.
 * MW_ERR_RANGE when cap is too small. */
mw_err mw_apps_format(const mw_app_set *set, char *out, size_t cap,
                      size_t *used);

/* Loads path into out. A missing file is an empty set, not an error. */
mw_err mw_apps_load(const char *path, mw_app_set *out);

/* Writes set to path atomically (temp file + fsync + rename + parent fsync),
 * mode 0600. MW_ERR_DURABILITY means committed but durability unconfirmed. */
mw_err mw_apps_save(const char *path, const mw_app_set *set);

/* Splits args in place on runs of ASCII spaces (no quoting). Stores pointers
 * to each token in argv (at most max_argv entries) and returns the count, or
 * (size_t)-1 when there are more tokens than max_argv. */
size_t mw_app_split_args(char *args, char **argv, size_t max_argv);

#endif /* MW_APPS_H */
