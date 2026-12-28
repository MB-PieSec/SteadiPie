#ifndef MW_WIN_SERVICE_H
#define MW_WIN_SERVICE_H

#include <mw/err.h>
#include <stddef.h>

#define MW_SVC_STOP_WFP_FAILED 1u
#define MW_SVC_STOP_DNS_FAILED 2u
#define MW_SVC_STOP_TZ_FAILED  4u

/* Clean service-stop policy callbacks. They run in order DNS restore,
 * timezone restore, firewall disarm (fail-closed firewall last), and every
 * non-NULL step runs even if an earlier one failed. A NULL callback is a
 * no-op for a component not active yet. */
typedef struct mw_svc_stop_ops {
    mw_err (*restore_dns)(void *ctx);
    mw_err (*restore_timezone)(void *ctx);
    mw_err (*disarm_firewall)(void *ctx);
} mw_svc_stop_ops;

/* Returns MW_OK when all active steps succeed; otherwise MW_ERR_IO with
 * *failed_mask (when non-NULL) recording failed components. */
mw_err mw_win_service_clean_stop(const mw_svc_stop_ops *ops, void *ctx,
                                 unsigned *failed_mask);

/* True for service commands that mutate state before clean-stop/firewall
 * actions (currently service-stop, tz-set, tz-restore, tz-settings); those
 * require a SYSTEM/Administrators peer in the minimal service. */
int mw_win_service_cmd_requires_admin(const char *cmd);

/* Ensures %ProgramData%\<slug> and its logs directory exist with private
 * DACLs. Both output buffers receive NUL-terminated UTF-8 paths. */
mw_err mw_win_service_prepare_paths(char *data, size_t data_cap,
                                    char *logs, size_t logs_cap);
/* Explicit-path variant used by tests and by the default wrapper above. */
mw_err mw_win_service_prepare_paths_at(const char *data,
                                       const char *logs);

/* Uninstall cleanup: verifies both directories as private non-reparse
 * directories owned by a trusted SID, removes the service event log file if
 * present without following reparse points, and removes the directories only
 * if empty. Unknown/extra files are left in place. Refuses cleanup with
 * MW_ERR_IO if a path/owner/DACL/reparse check fails. */
mw_err mw_win_service_cleanup_paths(void);
/* Explicit-path variant used by tests and by the default wrapper above. */
mw_err mw_win_service_cleanup_paths_at(const char *data, const char *logs);

/* Writes the local-disarm marker atomically (empty private file) in the
 * ProgramData product directory (default) or an explicit data directory.
 * Used by steadipie-win-fw.exe disarm before clearing WFP rules. */
mw_err mw_win_local_disarm_mark(void);
mw_err mw_win_local_disarm_mark_at(const char *data_dir);

/* Queries the installed service state (SCM). Returns MW_OK with *running=0
 * for stopped, not-installed or absent-service cases, *running=1 for any
 * non-stopped service state, or MW_ERR_IO when the SCM cannot be queried. */
mw_err mw_win_service_query_running(int *running);

#endif /* MW_WIN_SERVICE_H */
