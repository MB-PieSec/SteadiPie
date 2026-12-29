#ifndef MW_UI_DAEMON_CLIENT_H
#define MW_UI_DAEMON_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#include "state.h"

#define MW_UI_STALE_AFTER_SEC 3.0

/* D2: pure UI link-state helpers (also used by the shell/dashboard tests). */
ui_link_state ui_link_state_of(const dashboard_state *d);
int ui_link_is_due(const dashboard_state *d, double now);
double ui_updated_age(const dashboard_state *d, double now);
int ui_data_stale(const dashboard_state *d, double now);

/* D2 connection lifecycle controls for the UI. Outside a cycle every call
 * uses the normal 6 s timeout (reconnect run 16 s) (longer for passphrase KDF actions) so slow
 * valid daemon work is not falsely failed. A cycle (the one-second refresh,
 * or initial startup read) uses the given per-stage timeout and whole-cycle
 * budget, stops after the first transport error, and records that error
 * (MW_OK when the daemon answered). */
void daemon_client_begin_cycle(int timeout_ms, unsigned budget_ms);
void daemon_client_end_cycle(void);
mw_err daemon_client_last_error(void);

/* D2: UI actions run outside the frame loop in a forked worker process so a
 * slow or hung daemon cannot freeze the window. The main build enables async
 * mode; tests keep the default synchronous mode so click assertions stay
 * immediate. At most one action is in flight; submit returns 0 when busy. */
typedef int (*ui_action_worker_fn)(const char *socket_path, void *arg);
typedef void (*ui_action_done_fn)(cui_ctx *ui, dashboard_state *d, int rc,
                                  void *arg, const char *socket_path);
void ui_action_set_async(int enabled);
int ui_action_async_enabled(void);
int ui_action_busy(void);
int ui_action_submit(cui_ctx *ui, dashboard_state *d,
                     const char *socket_path, ui_action_worker_fn worker,
                     const void *arg, size_t arg_size,
                     ui_action_done_fn done);
void ui_action_poll(cui_ctx *ui, dashboard_state *d);

/* D6: daemon error replies are preserved as code/detail and explained in
 * plain language with a suggested fix for UI notices. */
const char *daemon_client_explain_error(const char *code, const char *message);
const char *daemon_client_error_notice(void);
/* Formats into caller-owned storage so notices do not alias a shared
 * buffer; returns fallback when there is no daemon error to explain. */
const char *daemon_client_error_into(char *buf, size_t cap,
                                     const char *fallback);
const char *daemon_client_format_error(const char *code, const char *message,
                                       char *buf, size_t cap,
                                       const char *fallback);
const char *daemon_client_last_reply_code(void);
const char *daemon_client_last_reply_message(void);
void daemon_client_clear_error_reply(void);

int read_status(const char *socket_path, mw_json_obj *status);
int read_hello(const char *socket_path, char *daemon_version, size_t cap);
/* D4: 1 when status.flag_overrides names exactly this CLI flag. */
int flag_overridden(const mw_json_obj *status, const char *flag);
int read_events(const char *socket_path, char *events, size_t capacity);
/* Unsafe-moments list (M5.11): "<start>|<end>|<cause>" lines, epoch seconds,
 * oldest first, end 0 while the period is ongoing. Returns 1 on success. */
int read_unsafe_periods(const char *socket_path, char *periods,
                        size_t capacity);
/* Exports the daemon's whole event log (not just the visible tail) to
 * out_path: pages through "events-export" replies and writes each chunk,
 * atomically (temp + rename, mode 0600). Returns 1 on success, 0 on any
 * failure (the partial temp file is removed; nothing is left half-written
 * and there is never a silent truncation). */
int export_events(const char *socket_path, const char *out_path);
int send_control(const char *socket_path, const char *request,
                  uint64_t expected_id);
/* Asks the daemon to stop cleanly after replying (Dashboard service switch). */
int stop_background_service(const char *socket_path);
int read_settings(const char *socket_path, settings_state *settings, int load_form);
int save_settings(const char *socket_path, const settings_state *settings);
int exempted(const kill_switch_settings_state *settings, const char *name);
void set_exempt(kill_switch_settings_state *settings, const char *name,
                int exempt);
int read_kill_switch_settings(const char *socket_path,
                              kill_switch_settings_state *settings,
                              int load_form);
int write_kill_switch_settings(const char *socket_path,
                               const kill_switch_settings_state *settings);
/* First-run screen: true while the connected daemon has no IP-check endpoint
 * configured. Other tabs stay reachable. */
int first_run_needed(const dashboard_state *d);
/* Reconnect command (M11.3). read loads the form once per visit; write
 * returns 1 saved, -1 rejected, 0 unreachable. run returns 1 when the command
 * exited 0, 0 when it ran and failed, -1 when the daemon refused or was not
 * there. */
int read_reconnect_settings(const char *socket_path,
                            reconnect_settings_state *settings, int load_form);
int write_reconnect_settings(const char *socket_path,
                             const reconnect_settings_state *settings);
int run_reconnect(const char *socket_path);
int read_dns_settings(const char *socket_path, dns_settings_state *s, int load_form);
int write_dns_settings(const char *socket_path, const dns_settings_state *s);
int read_geo_settings(const char *socket_path, geo_settings_state *s, int load_form);
int write_geo_settings(const char *socket_path, const geo_settings_state *s);
/* IP reputation (M11.4). read loads the form once per visit; write returns
 * 1 saved, -1 rejected, 0 unreachable. run starts a check and returns 1 when
 * the daemon accepted it, -1 otherwise; the verdict arrives through read. */
int read_reputation_settings(const char *socket_path,
                             reputation_settings_state *s, int load_form);
int write_reputation_settings(const char *socket_path,
                              const reputation_settings_state *s);
int run_reputation_check(const char *socket_path);
int run_ip_check(const char *socket_path);
int read_appearance_settings(const char *socket_path,
                             appearance_settings_state *s, int load_form);
int write_appearance_settings(const char *socket_path,
                              const appearance_settings_state *s);
int read_profiles(const char *socket_path, profiles_state *profiles);
int write_profiles(const char *socket_path, const mw_profile_set *set);
int read_apps(const char *socket_path, apps_state *apps);
int write_apps(const char *socket_path, const mw_app_set *set);
int read_browser_status(const char *socket_path, browser_state *browser);
int write_browser_mode(const char *socket_path, int mode);
/* One check from the daemon's self-test (M11.2). The daemon answers one check
 * per request because the IPC JSON is flat with a member cap; index counts
 * from 0 and count is the total for this run (7, or 8 with the drill).
 * Returns 1 on success, 0 when the daemon is unreachable or refused. */
int read_selftest_check(const char *socket_path, uint64_t index, int drill,
                        mw_leak_check *check, uint64_t *count);
int read_rules(const char *socket_path, rules_state *rules);
int write_rules(const char *socket_path, const mw_rule_set *set);
/* Site history (M7.1). read_history returns 1 on success. The three actions
 * return 1 when the daemon accepted, -1 when it refused (wrong passphrase on
 * unlock, existing file on create), 0 when it could not be reached. */
int read_history(const char *socket_path, history_state *history);
int history_unlock(const char *socket_path, const char *passphrase);
int history_unlock_key(const char *socket_path);
int history_create(const char *socket_path, const char *passphrase);
int history_lock(const char *socket_path);
/* The newest site mismatch (M7.3). 1 on success; mismatch->seq stays 0 and
 * site empty when none was reported since the daemon started. */
int read_mismatch(const char *socket_path, site_mismatch *mismatch);
/* Timezone status and actions (M8.4). read_tz_status fills the form fields
 * only when load_form is set. The writers return 1 ok, 0 unreachable, -1
 * refused. */
int read_tz_status(const char *socket_path, tz_state *s, int load_form);
int tz_set_zone(const char *socket_path, const char *zone);
int tz_restore_zone(const char *socket_path);
int tz_write_settings(const char *socket_path, int revert_on_exit,
                      int follow_profile);
/* The remembered sites (M7.4), paged into history->sites. Returns 1 when the
 * whole list arrived and its length matches the daemon's count. */
int read_sites(const char *socket_path, history_state *history);
int forget_site(const char *socket_path, const char *host);
int wipe_history(const char *socket_path);
/* The mismatch action: mode 0 allow once, 1 remember the current IP, 2 block.
 * Returns 1 on success, 0 unreachable, -1 refused. */
int site_action(const char *socket_path, const char *site, int mode);
/* Writes the loaded site list as "host<TAB>ip" lines, atomically and mode
 * 0600. Returns 1 on success. */
int export_sites(const history_state *history, const char *out_path);

#endif /* MW_UI_DAEMON_CLIENT_H */
