#ifndef MW_DIAGNOSTICS_H
#define MW_DIAGNOSTICS_H

#include <stddef.h>

/* Diagnostics (D9): local installation health checks + redacted bundle. */
#define MW_DIAG_MAX_CHECKS 12
#define MW_DIAG_NAME_MAX 64
#define MW_DIAG_TEXT_MAX 192
#define MW_DIAG_BUNDLE_MAX 16384

typedef enum mw_diag_status {
    MW_DIAG_PASS = 0,
    MW_DIAG_WARN,
    MW_DIAG_FAIL
} mw_diag_status;

typedef struct mw_diag_check {
    char name[MW_DIAG_NAME_MAX];
    mw_diag_status status;
    char detail[MW_DIAG_TEXT_MAX];
    char fix[MW_DIAG_TEXT_MAX];
} mw_diag_check;

typedef struct mw_diag_report {
    mw_diag_check checks[MW_DIAG_MAX_CHECKS];
    size_t count;
    unsigned passed, warned, failed;
} mw_diag_report;

typedef struct mw_diag_bundle_input {
    const char *ui_version;
    const char *daemon_version;
    const char *state_summary;
    const char *interfaces;
    const char *ruleset_summary;
    const char *log_tail;
    int include_ips;
} mw_diag_bundle_input;

void mw_diag_run(mw_diag_report *report);
void mw_diag_run_for(mw_diag_report *report, const char *socket_path);
/* Daemon-side variant: kill_switch_enabled tells the nft check whether an
 * absent product table is normal (kill switch disabled) or a warning. */
void mw_diag_run_for_state(mw_diag_report *report, const char *socket_path,
                           int kill_switch_enabled);
/* Text representation used by the diagnostics IPC: one
 * "STATUS<TAB>name<TAB>detail<TAB>fix\n" line per check. */
int mw_diag_report_serialize(const mw_diag_report *report, char *out,
                             size_t cap);
int mw_diag_report_parse(const char *text, mw_diag_report *report);
/* Fetches the daemon-run report over the authenticated diagnostics command.
 * Returns 1 on success, 0 when the daemon is unreachable/refuses/it is
 * malformed; callers fall back to mw_diag_run_for() in that case. */
int mw_diag_fetch_ipc(const char *socket_path, mw_diag_report *report);
const char *mw_diag_status_name(mw_diag_status status);
/* Formats the redacted bundle; returns 1 when it fit completely. */
int mw_diag_bundle_format(const mw_diag_bundle_input *in, char *out,
                          size_t cap);
/* Redacts IPv4/IPv6 tokens in text into out. */
void mw_diag_redact_ips(const char *in, char *out, size_t cap);

#endif /* MW_DIAGNOSTICS_H */
