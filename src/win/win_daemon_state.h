#ifndef MW_WIN_DAEMON_STATE_H
#define MW_WIN_DAEMON_STATE_H

#include "win_daemon_internal.h"
#include <mw/apps.h>
#include <mw/config.h>
#include <mw/geo.h>
#include <mw/history.h>
#include <mw/daemon_core.h>
#include <mw/reputation.h>
#include <mw/fw.h>
#include <mw/ipc.h>
#include <mw/ipc_auth.h>
#include <mw/ipmon.h>
#include <mw/profile.h>
#include <mw/rules.h>
#include <mw/ksctl.h>
#include <mw/netmon.h>
#include <mw/reconnect.h>
#include <mw/tz.h>

#define MW_WIN_D_PATH_MAX 1024
#define MW_WIN_D_CONFIG_MAX 1400
#define MW_WIN_D_EVENTS 8
#define MW_WIN_D_EVENT_MAX MW_WIN_DAEMON_EVENT_MAX
#define MW_WIN_D_UNSAFE_MAX 32

struct win_unsafe_period {
    unsigned long long start;
    unsigned long long end;
    unsigned cause;
};

struct ip_job;
struct geo_job;
struct rep_job;

struct mw_win_daemon {
    const mw_win_daemon_ops *ops;
    void *ctx;
    mw_eventlog *log;
    char data_dir[MW_WIN_D_PATH_MAX];
    char marker_path[MW_WIN_D_CONFIG_MAX];
    char config_path[MW_WIN_D_CONFIG_MAX];
    char users_path[MW_WIN_D_CONFIG_MAX];
    char profiles_path[MW_WIN_D_CONFIG_MAX];
    char rules_path[MW_WIN_D_CONFIG_MAX];
    char apps_path[MW_WIN_D_CONFIG_MAX];
    char history_path[MW_WIN_D_CONFIG_MAX];

    mw_profile_set profiles;
    mw_rule_set rules;
    mw_app_set apps;
    mw_history history;
    int history_locked; /* persisted UI list lock; checks stay on if key exists */
    unsigned long long mismatch_seq;
    char mismatch_site[MW_HISTORY_HOST_MAX];
    char mismatch_seen_ip[MW_HISTORY_IP_MAX];
    char mismatch_now_ip[MW_HISTORY_IP_MAX];
    char mismatch_seen_where[128];
    char mismatch_now_where[128];
    char mismatch_outcome[24];
    char allow_sites[MW_DNS_ALLOW_MAX][MW_HISTORY_HOST_MAX];
    unsigned char allow_visits[MW_DNS_ALLOW_MAX];
    size_t allow_count;
    int store_warned;
    int browser_mode;
    unsigned long long ext_contexts;
    unsigned long long ext_visits;
    unsigned long long ext_last_seen;
    int ui_theme;
    int ui_accent;
    int ui_reduce_motion;

    mw_ipc_auth auth;
    int users_present;
    int config_error;
    int config_dirty;
    int64_t config_retry_at;
    int local_disarm_warned;
    int local_disarm_clear_warned;

    char endpoint_text[MW_ENDPOINT_MAX][MW_ENDPOINT_URL_MAX];
    const char *endpoints[MW_ENDPOINT_MAX];
    size_t endpoint_count;
    int64_t interval_ms;
    int64_t next_check_ms;

    int geo_mode;
    char geo_url_text[MW_GEO_URL_MAX];
    char geodb_path_text[MW_GEO_PATH_MAX];
    void *geodb;
    mw_geo geo;
    int geo_valid;
    unsigned geo_gen;
    int geo_pending;
    struct geo_job *geo_job;

    int reputation_enabled;
    char reputation_urls[MW_REPUTATION_SOURCES_MAX][MW_REPUTATION_URL_MAX];
    size_t reputation_count;
    mw_reputation_result reputation;
    unsigned rep_gen;
    int rep_pending;
    struct rep_job *rep_job;

    mw_ip_state state;
    unsigned ip_gen;
    struct ip_job *ip_job;
    int check_reschedule;

    int ks_enabled;
    int ks_adopted;
    int arm_at_startup;
    int block_on_stop;
    unsigned auto_resume;
    char ks_expected_text[MW_IPC_EXPECTED_IP_MAX];
    mw_public_ip ks_expected;
    mw_fw_policy fw_cfg;
    mw_fw_backend *fw;
    mw_ksctl ksctl;
    int64_t ks_retry_at;

    mw_reconnect reconnect;
    int reconnect_authorized; /* persisted marker for post-VF-001 config */

    char dns_listen_text[MW_IPC_DNS_LISTEN_MAX];
    char dns_upstream_text[MW_IPC_DNS_UPSTREAM_MAX];
    char dns_doh_text[MW_IPC_DNS_DOH_MAX];
    char dns_dot_text[MW_IPC_DNS_DOT_MAX];
    int dns_mode;
    int dns_takeover;
    int dns_takeover_active;
    int dns_rollback_failed;
    int dns_failing;
    char dns_last_error[MW_IPC_LAST_ERROR_MAX];
    int64_t dns_retry_at;
    int dns_retry_logged;
    void *dns;

    mw_tz_state tz;
    char tz_saved_original[MW_TZ_ID_MAX];
    char tz_saved_applied[MW_TZ_ID_MAX];
    int tz_revert_on_exit;
    int tz_follow_profile;
    int tz_locked;

    mw_daemon_core core;

    char events[MW_WIN_D_EVENTS][MW_WIN_D_EVENT_MAX];
    size_t ev_head;
    size_t ev_count;

    struct win_unsafe_period unsafe[MW_WIN_D_UNSAFE_MAX];
    size_t unsafe_count;
    size_t unsafe_oldest;
    unsigned long long unsafe_start;
    unsigned unsafe_cause;

    size_t subscribers_total;
    struct {
        char sid[MW_IPC_SID_MAX];
        size_t count;
    } subscribers[MW_WIN_DAEMON_MAX_SUBSCRIBERS];
};

/* Shared between daemon_win32.c and daemon_ipc_win32.c. */
void daemon_log(mw_win_daemon *d, mw_log_level level, const char *fmt, ...)
    MW_PRINTF(3, 4);
size_t daemon_json_escape(char *out, size_t cap, const char *in, size_t len);
int daemon_has_control_chars(const char *s);
int daemon_endpoint_valid(const char *url);
int daemon_reputation_current(const mw_win_daemon *d);
int daemon_reputation_running(const mw_win_daemon *d);
const char *daemon_reputation_name(const mw_win_daemon *d);
void daemon_fetch_geo(mw_win_daemon *d);
void daemon_fetch_reputation(mw_win_daemon *d);
void daemon_cancel_geo_job(mw_win_daemon *d);
void daemon_cancel_reputation_job(mw_win_daemon *d);
mw_err daemon_persist(mw_win_daemon *d);
void daemon_sync_dns_rules(mw_win_daemon *d);
void daemon_apply_rules(mw_win_daemon *d);
int daemon_honor_local_disarm(mw_win_daemon *d);
void daemon_track_unsafe(mw_win_daemon *d);
void daemon_on_site(void *user, const char *site, const char *seen_ip,
                    const char *now_ip);
int daemon_host_exempt(mw_win_daemon *d, const char *host);
const char *daemon_dns_takeover_state(const mw_win_daemon *d);
const char *daemon_dns_truth_state(const mw_win_daemon *d);
mw_err daemon_set_dns(mw_win_daemon *d, int enable, int mode,
                      const char *listen, const char *upstream,
                      const char *doh, const char *dot, int takeover);
mw_err daemon_tz_restore_logged(mw_win_daemon *d, const char *why);
int daemon_tz_resolve(const char *zone, char *out, size_t cap);
void daemon_event_push(mw_win_daemon *d, const char *text);
void daemon_apply_ip_result(mw_win_daemon *d, const char *reason, mw_err rc,
                            const mw_public_ip *ip);
void daemon_ip_check_failed(mw_win_daemon *d, const char *reason, mw_err rc);
void daemon_ks_log_transition(mw_win_daemon *d, const mw_ks_result *ks,
                              const char *observed_ip);
void daemon_maybe_reconnect(mw_win_daemon *d);
int daemon_cmd_restricted(const char *cmd);

#endif /* MW_WIN_DAEMON_STATE_H */
