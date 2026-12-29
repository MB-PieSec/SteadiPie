#ifndef MW_UI_H
#define MW_UI_H

#include <cui/cui.h>

#include <stddef.h>

#include "state.h"

#define MW_UI_MAX_EVENT_LINES 24
#define MW_UI_SETTINGS_REQUEST_MAX 2048

typedef struct ui_strings {
    const char *dashboard;
    const char *daemon_unreachable;
    const char *daemon_unreachable_description;
    const char *version_mismatch;
    const char *version_mismatch_description;
    const char *current_ip;
    const char *ip_unknown;
    const char *location;
    const char *tunnel;
    const char *tunnel_no;
    const char *kill_switch;
    const char *kill_switch_not_armed;
    const char *pause_button;
    const char *panic_button;
    const char *resume_button;
    const char *pause_title;
    const char *pause_description;
    const char *pause_confirm;
    const char *resume_title;
    const char *resume_description;
    const char *resume_confirm;
    const char *cancel;
    const char *paused_description;
    const char *pause_remaining_format;
    const char *action_failed;
    const char *panic_alert;
    const char *panic_description;
    const char *resume_notice;
    const char *event_log;
    const char *event_log_description;
    const char *refresh;
    const char *no_events;
    const char *events_unavailable;
    const char *settings;
    const char *settings_description;
    const char *settings_interval;
    const char *settings_interval_hint;
    const char *settings_endpoints;
    const char *settings_endpoint_format;
    const char *settings_endpoints_hint;
    const char *settings_endpoint_defaults;
    const char *settings_endpoint_filled;
    const char *settings_check_ip;
    const char *settings_check_ip_hint;
    const char *settings_check_ip_started;
    const char *settings_check_ip_failed;
    const char *settings_current_ip_format;
    const char *settings_current_ip_unknown;
    const char *settings_save;
    const char *settings_saved;
    const char *settings_invalid;
    const char *settings_unavailable;
    const char *settings_interfaces;
    const char *settings_interfaces_hint;
    const char *settings_no_interfaces;
    const char *iface_tunnel;
    const char *iface_physical;
    const char *iface_other;
    const char *ks_settings;
    const char *ks_settings_description;
    const char *ks_arm;
    const char *ks_block_on_stop;
    const char *ks_expected;
    const char *ks_allow_lan;
    const char *ks_allow_ipv6;
    const char *ks_ifaces;
    const char *ks_iface_format;
    const char *ks_ifaces_hint;
    const char *ks_auto_resume;
    const char *ks_pins;
    const char *ks_pin_format;
    const char *ks_save;
    const char *ks_saved;
    const char *ks_invalid;
    const char *ks_unavailable;
    const char *profiles;
    const char *profiles_description;
    const char *profiles_empty;
    const char *profiles_add;
    const char *profiles_remove;
    const char *profiles_save;
    const char *profiles_saved;
    const char *profiles_invalid;
    const char *profiles_unavailable;
    const char *profile_name;
    const char *profile_expect_ip;
    const char *profile_country;
    const char *profile_tz_mode;
    const char *profile_tz;
    const char *profile_locale;
    const char *tz_follow_ip;
    const char *tz_system;
    const char *tz_custom;
    const char *dns_settings;
    const char *dns_description;
    const char *dns_unavailable;
    const char *dns_enable;
    const char *dns_takeover;
    const char *dns_listen;
    const char *dns_upstream;
    const char *dns_doh;
    const char *dns_dot;
    const char *dns_save;
    const char *dns_saved;
    const char *dns_invalid;
    const char *geo_settings;
    const char *geo_description;
    const char *geo_unavailable;
    const char *geo_url;
    const char *geo_path;
    const char *geo_invalid;
    const char *section_protection;
    const char *section_tools;
    const char *section_system;
    const char *status_connected;
    const char *status_version_mismatch;
    const char *hero_protected;
    const char *hero_paused;
    const char *hero_blocked;
    const char *hero_protected_description;
    const char *hero_blocked_ip_description;
    const char *hero_blocked_net_description;
    const char *hero_inactive_description;
    const char *hero_start_format;
    const char *tunnel_present;
    const char *tunnel_explainer;
    const char *timezone;
    const char *metric_seen_format;
    const char *since_now;
    const char *since_min;
    const char *since_hour;
    const char *since_day;
    const char *settings_tab_ks;
    const char *settings_tab_dns;
    const char *settings_tab_network;
    const char *settings_ip_checks;
    const char *settings_stored_format;
    const char *unsaved;
    const char *ks_expected_hint;
    const char *ks_allow_lan_hint;
    const char *ks_allow_ipv6_hint;
    const char *ks_block_on_stop_hint;
    const char *ks_auto_resume_hint;
    const char *dns_enable_hint;
    const char *dns_mode_hint;
    const char *dns_takeover_hint;
    const char *dns_takeover_off_hint;
    const char *settings_tab_appearance;
    const char *appearance_description;
    const char *appearance_theme;
    const char *appearance_theme_hint;
    const char *appearance_light;
    const char *appearance_dark;
    const char *appearance_system;
    const char *appearance_accent;
    const char *appearance_motion;
    const char *appearance_motion_hint;
    const char *appearance_save;
    const char *appearance_saved;
    const char *appearance_invalid;
    const char *appearance_unavailable;
    const char *appearance_accent_neutral;
    const char *appearance_accent_violet;
    const char *appearance_accent_blue;
    const char *appearance_accent_green;
    const char *appearance_accent_amber;
    const char *appearance_accent_orange;
    const char *appearance_accent_coral;
    const char *appearance_accent_rose;
    const char *profiles_unnamed;
    const char *profile_tz_hint;
    const char *rules;
    const char *rules_description;
    const char *rules_empty;
    const char *rules_add;
    const char *rules_remove;
    const char *rules_move_up;
    const char *rules_move_down;
    const char *rules_save;
    const char *rules_saved;
    const char *rules_invalid;
    const char *rules_unavailable;
    const char *rule_title_format;
    const char *rule_match;
    const char *rule_match_site;
    const char *rule_match_domain;
    const char *rule_match_cgroup;
    const char *rule_action;
    const char *rule_action_profile;
    const char *rule_action_ip;
    const char *rule_action_block;
    const char *rule_action_direct;
    const char *rule_pattern;
    const char *rule_pattern_hint;
    const char *rule_target;
    const char *rule_target_profile_hint;
    const char *rule_target_ip_hint;
    const char *rules_enforced_hint;
    const char *history;
    const char *history_description;
    const char *history_unavailable;
    const char *history_locked_banner;
    const char *history_locked_banner_checks_on;
    const char *history_create_hint;
    const char *history_create;
    const char *history_passphrase;
    const char *history_passphrase_hint;
    const char *history_unlock;
    const char *history_lock;
    const char *history_wrong_passphrase;
    const char *history_create_failed;
    const char *history_locked_toast;
    const char *history_unlocked_toast;
    const char *history_created_toast;
    const char *history_sites_format;
    const char *loading;
    const char *no_events_description;
    const char *export_button;
    const char *export_title;
    const char *export_name_format;
    const char *export_saved;
    const char *export_failed;
    const char *log_tab;
    const char *unsafe_tab;
    const char *no_unsafe_moments;
    const char *no_unsafe_moments_description;
    const char *unsafe_unavailable;
    const char *unsafe_cause_paused;
    const char *unsafe_cause_unarmed;
    const char *unsafe_ongoing;
    const char *unsafe_started_format;
    const char *mismatch_title;
    const char *mismatch_description;
    const char *mismatch_seen_format;
    const char *mismatch_seen_ip_format;
    const char *mismatch_now_format;
    const char *mismatch_now_ip_format;
    const char *mismatch_why;
    const char *mismatch_hint;
    const char *mismatch_close;
    const char *mismatch_allow_once;
    const char *mismatch_remember;
    const char *mismatch_block;
    const char *mismatch_allowed_toast;
    const char *mismatch_remembered_toast;
    const char *mismatch_blocked_toast;
    const char *history_sites_heading;
    const char *history_sites_loading;
    const char *history_sites_empty;
    const char *history_forget;
    const char *history_forgot_toast;
    const char *history_export_name_format;
    const char *history_export_hint;
    const char *history_export_saved;
    const char *history_export_failed;
    const char *history_wipe;
    const char *history_wipe_title;
    const char *history_wipe_description;
    const char *history_wipe_confirm;
    const char *history_wiped_toast;
    const char *settings_tab_timezone;
    const char *tz_description;
    const char *tz_unavailable;
    const char *tz_unreadable;
    const char *tz_original_format;
    const char *tz_current_format;
    const char *tz_applied_format;
    const char *tz_unchanged;
    const char *tz_revert_on_exit;
    const char *tz_revert_on_exit_hint;
    const char *tz_follow_profile;
    const char *tz_follow_profile_hint;
    const char *tz_zone_label;
    const char *tz_zone_hint;
    const char *tz_apply;
    const char *tz_revert;
    const char *tz_set_toast;
    const char *tz_restored_toast;
    const char *tz_saved_toast;
    const char *rule_tz_format;
    const char *apps;
    const char *apps_description;
    const char *apps_empty;
    const char *apps_add;
    const char *apps_remove;
    const char *apps_launch;
    const char *apps_save;
    const char *apps_saved;
    const char *apps_invalid;
    const char *apps_unavailable;
    const char *apps_unnamed;
    const char *apps_name;
    const char *apps_command;
    const char *apps_args;
    const char *apps_profile;
    const char *apps_netns;
    const char *apps_netns_hint;
    const char *apps_netns_unsupported;
    const char *apps_running_format;
    const char *apps_launched_format;
    const char *apps_launch_failed;
    const char *apps_launch_invalid;
    const char *apps_launch_unreachable;
    const char *browser;
    const char *browser_description;
    const char *browser_unavailable;
    const char *browser_ext_title;
    const char *browser_ext_none;
    const char *browser_ext_format;
    const char *browser_mode_title;
    const char *browser_mode_off;
    const char *browser_mode_ext;
    const char *browser_mode_hardened;
    const char *browser_mode_both;
    const char *browser_mode_hint;
    const char *browser_mode_off_warn;
    const char *browser_save;
    const char *browser_saved;
    const char *browser_launch_title;
    const char *browser_profile;
    const char *browser_kind;
    const char *browser_firefox;
    const char *browser_chromium;
    const char *browser_url;
    const char *browser_profiles_hint;
    const char *browser_no_profiles;
    const char *browser_launch;
    const char *browser_running_format;
    const char *browser_launched_format;
    const char *browser_launch_invalid;
    const char *leak_test;
    const char *leak_description;
    const char *leak_unavailable;
    const char *leak_run;
    const char *leak_run_again;
    const char *leak_drill;
    const char *leak_drill_hint;
    const char *leak_never_run;
    const char *leak_never_run_hint;
    const char *leak_summary_format;
    const char *leak_status_pass;
    const char *leak_status_fail;
    const char *leak_status_warn;
    const char *leak_status_skip;
    const char *leak_fix_format;
    const char *leak_failed_format;
    const char *leak_clear;
    const char *settings_tab_reconnect;
    const char *rc_description;
    const char *rc_enable;
    const char *rc_enable_hint;
    const char *rc_command;
    const char *rc_command_hint;
    const char *rc_run;
    const char *rc_save;
    const char *rc_saved;
    const char *rc_invalid;
    const char *rc_unavailable;
    const char *rc_never;
    const char *rc_last_ok_format;
    const char *rc_last_fail_format;
    const char *rc_ran_ok;
    const char *rc_ran_fail;
    const char *rc_run_unavailable;
    const char *reputation_settings;
    const char *reputation_description;
    const char *reputation_enable;
    const char *reputation_url;
    const char *reputation_what_sent;
    const char *reputation_response_hint;
    const char *reputation_never;
    const char *reputation_result_unknown_format;
    const char *reputation_result_clean_format;
    const char *reputation_result_flagged_format;
    const char *reputation_detail_format;
    const char *reputation_check_now;
    const char *reputation_invalid;
    const char *reputation_unavailable;
    const char *reputation_ran_clean;
    const char *reputation_ran_flagged;
    const char *reputation_ran_unknown;
    const char *reputation_run_unavailable;
    const char *reputation_flagged;
    const char *reputation_flagged_hint;
    const char *reputation_suggested;
    const char *reputation_suggested_filled;
    const char *reputation_checking;
    const char *hotkey_title;
    const char *hotkey_description;
    const char *hotkey_start;
    const char *hotkey_stop;
    const char *hotkey_running_format;
    const char *hotkey_not_running;
    const char *hotkey_failed;
    const char *dns_state_ok;
    const char *dns_state_degraded;
    const char *dns_state_partial;
    const char *dns_state_rollback_failed;
    const char *dns_status_format;
    const char *dns_last_error_format;
    const char *dns_active_config_format;
    /* BUG-148: shown as the kill-switch metric card's detail line, in place
     * of the expected-IP line, when the daemon reports the state as
     * armed-ok but its own firewall probe could not confirm it (fw_truth
     * "unknown"). Surfacing the doubt takes priority over the expected-IP
     * detail, since an unconfirmed armed state is the more important thing
     * for the user to see. */
    const char *kill_switch_unverified;
    /* D5b: label for the dashboard's DNS takeover metric card. Its value
     * text reuses the existing dns_state_ok/degraded/partial/rollback_failed
     * strings already defined above for the Settings -> DNS tab, so only the
     * card's own label needs a new string. */
    const char *dns_truth_metric_label;
    /* D5c: label and value wording for the dashboard's timezone-integrity
     * metric card (main.c reply_status tz_truth), shown only when this
     * daemon has applied a timezone change. "match" is the confident state;
     * "mismatch" means an independent live read disagrees with what the
     * daemon believes it applied (something else changed it); "unknown"
     * means the live read itself failed. */
    const char *tz_truth_metric_label;
    const char *tz_state_match;
    const char *tz_state_mismatch;
    const char *tz_state_unknown;
    /* D5d-2: label and value wording for the dashboard's ruleset-integrity
     * metric card (main.c reply_status ruleset_truth, mw_ksctl_ruleset_truth),
     * shown only when a kill-switch ruleset (blocked or armed-baseline) is
     * currently supposed to be installed. "match" is the confident state;
     * "mismatch" means an independent live read of the installed nft table
     * disagrees with the configured exempt interfaces, pins, or LAN accept
     * (something else changed it); "unknown" means the live read or parse
     * itself failed. Reuses the tz_state_* wording values at the call site
     * rather than duplicating them, since the three states mean the same
     * thing for either card; only the metric label itself differs. */
    const char *ruleset_truth_metric_label;
    /* D5e-2: labels for the per-app cgroup rules, cgroup-directory existence,
     * and resolver site/domain policy truth cards. Values reuse tz_state_*
     * match/mismatch/unknown wording. */
    const char *app_rules_truth_metric_label;
    const char *cgroup_dirs_truth_metric_label;
    const char *dns_rules_truth_metric_label;
    /* D4: warning under a setting whose startup value comes from a CLI flag. */
    const char *override_note_format;
    /* D2: honest connection lifecycle states, last-updated age and the
     * dashboard explanations for failure states. */
    const char *status_connecting;
    const char *status_not_running;
    const char *status_permission_denied;
    const char *status_unresponsive;
    const char *status_connection_failed;
    const char *status_retrying;
    const char *last_updated_now;
    const char *last_updated_seconds_format;
    const char *last_updated_minutes_format;
    const char *last_updated_hours_format;
    const char *daemon_not_running;
    const char *hero_not_running_description;
    const char *hero_permission_denied;
    const char *hero_permission_denied_description;
    const char *hero_unresponsive;
    const char *hero_unresponsive_description;
    const char *hero_connection_failed;
    const char *hero_connection_failed_description;
    /* D9 diagnostics / Health panel. */
    const char *health_title;
    const char *health_description;
    const char *health_run;
    const char *health_rerun;
    const char *health_copy;
    const char *health_include_ips;
    const char *health_include_ips_hint;
    const char *health_checking;
    const char *health_copied_redacted;
    const char *health_copied_ips;
    const char *health_copy_failed;
    const char *health_no_checks;
    const char *ks_arm_at_startup;
    const char *ks_arm_at_startup_hint;
    const char *first_run_title;
    const char *first_run_body;
    const char *first_run_action;
    const char *first_run_hint;
    const char *service_start_command;
    const char *status_stale_banner;
    const char *ks_group_exceptions;
    const char *ks_exceptions_description;
    const char *ks_group_recovery;
    const char *ks_recovery_description;
    const char *history_sites_empty_hint;
    const char *health_empty_title;
    const char *profile_locale_none;
    const char *rule_target_profile_placeholder;
    const char *rule_no_profiles;
    const char *version_beta;
    const char *github_tooltip;
    const char *donate;
    const char *made_by;
    const char *desktop_settings_title;
    const char *desktop_settings_description;
    const char *autostart_launch;
    const char *autostart_hint;
    const char *autostart_saved;
    const char *autostart_failed;
    const char *autostart_unavailable;
    const char *desktop_tray_hint;
    const char *tray_open;
    const char *tray_settings;
    const char *tray_event_log;
    const char *tray_quit;
    const char *hero_armed;
    const char *alerts_more_format;
    const char *alerts_less;
    const char *firewall_truth_label;
    const char *truth_badge_format;
    const char *health_diagnostics_title;
    const char *health_summary_pass;
    const char *health_summary_warn;
    const char *health_summary_fail;
    const char *health_summary_format;
    const char *health_needs_attention_title;
    const char *health_passed_format;
    const char *health_fix_label;
    const char *leak_summary_fail;
    const char *leak_summary_warn;
    const char *leak_summary_pass;
    const char *leak_checks_title;
    const char *leak_fix_label;
    const char *leak_passed_format;
    const char *leak_skipped_format;
    const char *leak_options_title;
    const char *rules_enforced_title;
    const char *history_unlocked_title;
    const char *history_actions_title;
    const char *history_locked_title;
    const char *history_locked_detail;
    const char *history_locked_checks_on_detail;
    const char *history_create_title;
    const char *history_create_detail;
    const char *service_title;
    const char *service_running;
    const char *service_stopped;
    const char *service_stopping;
    const char *service_unavailable;
    const char *service_running_description;
    const char *service_stopped_description;
    const char *service_stopping_description;
    const char *service_unavailable_description;
    const char *service_stop;
    const char *service_start;
    const char *service_stop_title;
    const char *service_stop_description;
    const char *service_stopped_toast;
    const char *service_started_toast;
    const char *service_start_failed;
    const char *service_start_failed_help;
    const char *service_stop_failed;
    const char *service_stop_confirm;
} ui_strings;

extern const ui_strings text;

/* Page entry points. Each draws from the state it is given and asks
 * daemon_client for any action the user triggers; none owns a connection.
 * The shell calls them through one registry, so the signatures are uniform. */
void draw_dashboard(cui_ctx *ui, const char *socket_path,
                    dashboard_state *dashboard);
void draw_event_log(cui_ctx *ui, const char *socket_path,
                    dashboard_state *dashboard);
void draw_settings(cui_ctx *ui, const char *socket_path,
                   dashboard_state *dashboard);
void draw_profiles(cui_ctx *ui, const char *socket_path,
                   dashboard_state *dashboard);
void draw_rules(cui_ctx *ui, const char *socket_path,
                dashboard_state *dashboard);
void draw_history(cui_ctx *ui, const char *socket_path,
                  dashboard_state *dashboard);
void draw_apps(cui_ctx *ui, const char *socket_path,
               dashboard_state *dashboard);
void draw_browser(cui_ctx *ui, const char *socket_path,
                  dashboard_state *dashboard);
void draw_leak(cui_ctx *ui, const char *socket_path,
               dashboard_state *dashboard);
void draw_health(cui_ctx *ui, const char *socket_path,
                 dashboard_state *dashboard);
void health_request(cui_ctx *ui, const char *socket_path,
                    dashboard_state *dashboard);
/* Runs the self-test once against the daemon and fills the page state (M11.2).
 * Safe to call from the frame loop: it pages through the daemon's checks and
 * comes back when done or on the first failure. */
void leak_refresh(const char *socket_path, leak_state *leak);
/* D2: starts the paged selftest load as an off-frame action (or inline in
 * synchronous test mode). */
void leak_request(cui_ctx *ui, const char *socket_path,
                  dashboard_state *dashboard);
/* Reaps a finished hardened-browser launcher child; safe every frame. */
void browser_reap(browser_state *browser);
/* Reaps launcher children that finished; safe to call on every frame. */
void apps_reap(apps_state *apps);
/* The site-mismatch dialog (M7.3), drawn on every frame regardless of tab: it
 * explains a request the resolver refused and closes on its own flag. */
void draw_mismatch_dialog(cui_ctx *ui, const char *socket_path,
                          dashboard_state *dashboard);

/* Fills d with a fixed state from MW_UI_DEMO_STATE (demo.c). 1 when the name
 * was known. Only the screenshot harness sets that variable. */
int demo_apply(dashboard_state *d, const char *name);

#define MW_UI_HELPER_PATH_MAX 4096
/* Resolves a helper installed beside this executable, so release binaries
 * carry no build-tree path. */
const char *ui_sibling_binary(const char *name, char *out, size_t cap);
/* Starts the background service via pkexec/systemctl. Exec form is exposed
 * for tests (fake binaries); production uses the installed absolute paths. */
int ui_service_start_exec(const char *pkexec, const char *systemctl,
                          const char *unit);
int ui_service_start(void);
#ifdef _WIN32
/* Windows launcher/helper process and temp-export helpers. */
void ui_desktop_init(void);
int ui_process_start(const char *const *argv, int *pid_out);
int ui_process_running(int pid);
int ui_process_terminate(int pid);
int ui_process_wait(int pid, int timeout_ms, int *exit_code);
int ui_temp_file_path(char *out, size_t cap, const char *prefix);
void ui_temp_file_delete(const char *path);
#endif

#endif /* MW_UI_H */
