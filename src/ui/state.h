#ifndef MW_UI_STATE_H
#define MW_UI_STATE_H

#include <cui/cui.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include <mw/apps.h>
#include <mw/diagnostics.h>
#include <mw/geo.h>
#include <mw/history.h>
#include <mw/ipcheck.h>
#include <mw/json.h>
#include <mw/leakcheck.h>
#include <mw/reconnect.h>
#include <mw/reputation.h>
#include <mw/nft_rules.h>
#include <mw/profile.h>
#include <mw/rules.h>
#include <mw/tz.h>

#define MW_UI_NOTICE_MAX 384
#define MW_UI_NOTICE_LINGER_SEC 60.0

typedef struct settings_state {
    char endpoints[MW_ENDPOINT_MAX][MW_ENDPOINT_URL_MAX];
    double interval;
    int endpoint_count; /* daemon's configured count (first-run screen) */
    int section; /* selected Settings tab: 0 kill switch, 1 DNS, 2 Network,
                  * 3 Appearance, 4 Timezone, 5 Reconnect */
    char interfaces[MW_JSON_STR_MAX];
    int ok;
    int loaded; /* the form was filled from this daemon instance */
    int dirty;  /* edited since the last load or successful save */
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} settings_state;

typedef struct tz_state {
    int ok;
    int loaded; /* the switches were filled from this daemon instance */
    int readable;
    int changed;
    int revert_on_exit;
    int follow_profile;
    char original[MW_TZ_ID_MAX];
    char applied[MW_TZ_ID_MAX];
    char current[MW_TZ_ID_MAX];
    char zone[MW_TZ_ID_MAX]; /* manual set input */
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} tz_state;

typedef struct kill_switch_settings_state {
    int ok;
    int loaded;
    int enabled;
    int arm_at_startup;
    int block_on_stop;
    char expected[MW_IPC_EXPECTED_IP_MAX];
    char pins[MW_NFT_MAX_PINS][MW_IPC_PIN_TEXT_MAX];
    size_t pin_count;
    int allow_lan;
    int allow_ipv6_tunnel;
    char exempt[MW_NFT_MAX_EXEMPT][MW_NFT_IFNAME_MAX];
    size_t exempt_count;
    double auto_resume;
    int dirty; /* edited since the last load or successful save */
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} kill_switch_settings_state;

typedef struct reconnect_settings_state {
    int ok;
    int loaded;
    int enabled;
    /* One argument per line, exactly the argv array the daemon runs. Newlines
     * are the only separator, so a space inside a line is part of that
     * argument. */
    char command[MW_RECONNECT_MAX_ARGS * MW_RECONNECT_ARG_MAX];
    unsigned attempts;
    int last_ok;
    unsigned long long last_age; /* seconds, 0 when never run */
    int dirty; /* edited since the last load or successful save */
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} reconnect_settings_state;

typedef struct dns_settings_state {
    int ok;
    int loaded;
    int enabled; /* requested forwarder configured (legacy IPC field) */
    int mode;     /* 0 plain, 1 DoH, 2 DoT */
    int takeover; /* legacy resolv.conf active/retained state */
    int listening;
    int requested_takeover;
    int resolvconf_state;
    int nm_state;
    int resolved_state;
    int takeover_active;
    char takeover_state[32];
    char active_config[1024];
    char last_error[MW_IPC_LAST_ERROR_MAX];
    char listen[MW_IPC_DNS_LISTEN_MAX];
    char upstream[MW_IPC_DNS_UPSTREAM_MAX];
    char doh[MW_IPC_DNS_DOH_MAX];
    char dot[MW_IPC_DNS_DOT_MAX];
    int dirty; /* edited since the last load or successful save */
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} dns_settings_state;

typedef struct geo_settings_state {
    int ok;
    int loaded;
    int mode; /* 0 off, 1 online, 2 offline */
    char url[MW_GEO_URL_MAX];
    char path[MW_GEO_PATH_MAX];
    int dirty; /* edited since the last load or successful save */
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} geo_settings_state;

typedef struct reputation_settings_state {
    int ok;
    int loaded;
    int enabled;
    /* One service address per line, exactly the daemon's source list. */
    char sources[MW_REPUTATION_SOURCES_MAX * MW_REPUTATION_URL_MAX];
    mw_reputation_state result;
    char detail[MW_REPUTATION_DETAIL_MAX];
    char ip[MW_IP_TEXT_MAX];
    int checked; /* a check was attempted at least once */
    unsigned long long last_age; /* seconds, 0 when never checked */
    unsigned long long at; /* daemon monotonic time of the last attempt */
    int checking; /* a Check now is in flight (spinner shown) */
    int running; /* daemon reports a reputation fetch queued/running */
    unsigned long long check_from_at; /* at value when the check started */
    int dirty; /* edited since the last load or successful save */
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} reputation_settings_state;

typedef struct appearance_settings_state {
    int ok;
    int loaded;
    int theme;   /* 0 light, 1 dark, 2 follow the system */
    int accent;  /* cui_accent index */
    int reduce_motion;
    int dirty; /* edited since the last load or successful save */
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} appearance_settings_state;

typedef struct desktop_state {
    int checked;   /* the local autostart file was read */
    int available; /* a per-user XDG config folder is available */
    int autostart; /* Start at login */
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} desktop_state;

typedef struct profiles_state {
    mw_profile_set set;
    /* Stable widget ids, one per row: never the list index, so deleting a
     * card does not hand its widget state to the next one. */
    unsigned row_id[MW_PROFILE_MAX];
    unsigned next_id;
    int ok;
    int loaded;  /* the form was filled from this daemon instance */
    int checked; /* a read was attempted since the page was opened */
    int dirty;   /* edited since the last load or successful save */
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} profiles_state;

typedef struct rules_state {
    mw_rule_set set;
    /* Stable widget ids, one per row: never the list index, so deleting or
     * reordering a card does not hand its widget state to another one. */
    unsigned row_id[MW_RULE_MAX];
    unsigned next_id;
    int ok;
    int loaded;  /* the form was filled from this daemon instance */
    int checked; /* a read was attempted since the page was opened */
    int dirty;   /* edited since the last load or successful save */
    /* A copy of the profiles (M8.4), so the editor can name the timezone a
     * required profile brings to a site rule. Read only for display. */
    profiles_state profiles;
    int profiles_ok;
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} rules_state;

typedef struct apps_state {
    mw_app_set set;
    /* Stable widget ids, one per row: never the list index, so deleting a
     * card does not hand its widget state to the next one. */
    unsigned row_id[MW_APP_MAX];
    unsigned next_id;
    /* Launches the UI started: pid and running flag per row slot, plus the
     * profile snapshotted at launch so the badge stays honest if the field is
     * edited while the app is still running. */
    pid_t pid[MW_APP_MAX];
    int running[MW_APP_MAX];
    char running_profile[MW_APP_MAX][MW_APP_PROFILE_MAX];
    int ok;
    int loaded;  /* the form was filled from this daemon instance */
    int checked; /* a read was attempted since the page was opened */
    int dirty;   /* edited since the last load or successful save */
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} apps_state;

typedef struct browser_state {
    int ok;
    int loaded;  /* the form was filled from this daemon instance */
    int checked; /* a read was attempted since the page was opened */
    int mode;        /* daemon mode: 0 off, 1 extension, 2 hardened, 3 both */
    int form_mode;   /* segmented-control value, saved via Apply */
    int dirty;       /* form_mode edited since the last load or save */
    unsigned long long last_seen; /* epoch seconds, 0 = never seen */
    unsigned long long contexts;
    unsigned long long visits;
    /* A copy of the profiles, so the launch card can name them. */
    profiles_state profiles;
    /* Hardened launch form + the one tracked launch (like Apps). */
    char launch_profile[MW_PROFILE_NAME_MAX];
    int launch_kind; /* 0 firefox, 1 chromium */
    char launch_url[256];
    pid_t pid;
    int running;
    char running_label[96];
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} browser_state;

typedef struct leak_state {
    int checked; /* a run was attempted since the page was opened */
    int running; /* an off-frame selftest action is in flight */
    int ok;      /* the run reached the daemon and every check arrived */
    int drill;   /* include the safe simulated drop in the next run */
    size_t count;
    mw_leak_check checks[MW_LEAK_MAX + 1];
    unsigned passed, failed, warned, skipped;
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} leak_state;

typedef struct site_mismatch {
    unsigned long long seq; /* 0 = the daemon reported none yet */
    char site[MW_HISTORY_HOST_MAX];
    char seen_ip[MW_HISTORY_IP_MAX];
    char seen_where[96]; /* "City, CC", "" when the geo source had nothing */
    char now_ip[MW_HISTORY_IP_MAX];
    char now_where[96];
} site_mismatch;

typedef struct history_state {
    int ok;
    int checked;  /* a read was attempted since the page was opened */
    int locked;
    int exists;   /* a history file exists */
    int has_key;  /* the auto-unlock key file exists */
    int checks_on; /* site checks are active even when the list is locked */
    size_t count; /* remembered sites, 0 while locked */
    char passphrase[MW_HISTORY_PASS_MAX + 1];
    /* The remembered sites (M7.4), read only while unlocked. sites_loaded is
     * 0 until a read succeeded, and again whenever the count changed. */
    mw_history_site sites[MW_HISTORY_MAX];
    size_t sites_count;
    int sites_loaded;
    /* Newest site the resolver refused for a changed IP (M7.3). The dialog
     * opens once per seq, so a browser retrying the same name is quiet. */
    site_mismatch mismatch;
    unsigned long long mismatch_seen;
    bool mismatch_dialog;
    bool mismatch_raise; /* a new mismatch should bring the window forward */
    cui_tone notice_tone;
    const char *notice;
    char error_notice[MW_UI_NOTICE_MAX];
} history_state;

/* D2: honest daemon link state shown in the sidebar/dashboard. Legacy tests
 * and demo states that only set connected/version_mismatch are mapped by
 * ui_link_state() to connected/mismatch/not-running. */
typedef enum ui_link_state {
    UI_LINK_CHECKING = 0,      /* first attempt not finished yet */
    UI_LINK_CONNECTING,        /* retrying after a failure */
    UI_LINK_CONNECTED,
    UI_LINK_NOT_RUNNING,       /* socket missing or connection refused */
    UI_LINK_PERMISSION_DENIED, /* connect EACCES/EPERM */
    UI_LINK_VERSION_MISMATCH,  /* hello protocol/product differs */
    UI_LINK_UNRESPONSIVE,      /* daemon accepted but did not answer in time */
    UI_LINK_CONNECTION_FAILED  /* closed/malformed before a reply */
} ui_link_state;

typedef struct health_state {
    int checked;
    int running;
    int include_ips;
    mw_diag_report report;
    int copying;
    cui_tone notice_tone;
    const char *notice;
} health_state;

typedef struct dashboard_state {
    mw_json_obj status;
    char events[MW_JSON_STR_MAX];
    /* Unsafe-moments list (M5.11): "<start>|<end>|<cause>" lines. */
    char unsafe_periods[MW_JSON_STR_MAX];
    settings_state settings;
    kill_switch_settings_state kill_switch;
    reconnect_settings_state reconnect;
    dns_settings_state dns;
    geo_settings_state geo;
    reputation_settings_state reputation;
    appearance_settings_state appearance;
    desktop_state desktop;
    tz_state tz;
    profiles_state profiles;
    rules_state rules;
    apps_state apps;
    browser_state browser;
    leak_state leak;
    health_state health;
    history_state history;
    int connected;
    int version_mismatch; /* hello handshake failed: versions differ */
    ui_link_state link_state;
    unsigned link_backoff_ms; /* current reconnect delay (exponential) */
    double link_retry_at;     /* monotonic seconds; 0 = retry now */
    double last_updated;      /* monotonic time of last complete refresh */
    int have_updated;         /* last_updated is valid (old data may remain) */
    double link_transient_since; /* connected; brief daemon-timeout grace start */
    unsigned long long daemon_pid; /* last status pid, detects restarts */
    int events_ok;
    int unsafe_ok;
    int status_checked;   /* a status read was attempted (loading is over) */
    int events_checked;   /* an event read was attempted */
    int unsafe_checked;
    int settings_checked; /* a settings read was attempted for this visit */
    int tab;
    int eventlog_section; /* event log page: 0 log, 1 unsafe moments */
    bool pause_dialog;
    bool resume_dialog;
    bool service_stop_dialog;
    int service_start_failed; /* last Start service attempt failed */
    int service_stopping;     /* Stop acknowledged; waiting for disconnect */
    int hotkey_pid; /* panic hotkey helper child, 0 when not running */
    int refresh_now;
    /* Sidebar brand textures, created lazily for the active CUI context. */
    cui_texture brand_logo_light; /* light-tone transparent mark on dark theme */
    cui_texture brand_logo_dark;  /* dark-tone transparent mark on light theme */
    cui_texture brand_github;
    cui_texture brand_heart;
    const cui_ctx *brand_ui;
    cui_tone notice_tone;
    const char *notice;
    /* Monotonic deadline for the dashboard action notice (0 = no deadline).
     * Transient notices fade out after MW_UI_NOTICE_LINGER_SEC. */
    double notice_until;
    char error_notice[MW_UI_NOTICE_MAX];
} dashboard_state;

#endif /* MW_UI_STATE_H */
