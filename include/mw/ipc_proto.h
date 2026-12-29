#ifndef MW_IPC_PROTO_H
#define MW_IPC_PROTO_H

/* Single source of truth for the daemon <-> client IPC contract (D1):
 * protocol version, command names, JSON field names, field limits and error
 * codes. The daemon, UI, CLI, native host, launcher, hotkey and Windows
 * client/service all include this header; tests supply literal wire JSON
 * independently so a change here is caught as a contract change. */

/* Wire framing version (2-byte frame header) and contract version carried by
 * the "hello" handshake. They are deliberately separate: a contract bump keeps
 * the fixed frame version so old and new peers can still parse each other's
 * hello and report a version mismatch instead of failing at framing. */
#define MW_IPC_FRAME_VERSION 1
#define MW_IPC_PROTO_VERSION 1
#define MW_IPC_MAX_BODY     (64u * 1024u)
#define MW_IPC_MAX_CMD      24  /* bytes including NUL */
#define MW_IPC_MAX_CODE     32  /* bytes including NUL */
#define MW_IPC_MAX_ERROR    128 /* bytes including NUL */
#define MW_IPC_MAX_VERSION  32  /* bytes including NUL */

/* Flat JSON parser limits for one IPC message. */
#define MW_IPC_MAX_MEMBERS 31
#define MW_IPC_MAX_KEY     32
#define MW_IPC_MAX_STRING  16385 /* includes trailing NUL */

/* Field limits shared by the daemon, UI, CLI and native host. Values are in
 * bytes including NUL for text buffers, otherwise elements or seconds. */
#define MW_IPC_IP_TEXT_MAX                     46
#define MW_IPC_ENDPOINT_MAX                    4
#define MW_IPC_ENDPOINT_URL_MAX                256
#define MW_IPC_POLL_MIN_S                      1
#define MW_IPC_POLL_MAX_S                      3600
#define MW_IPC_GEO_COUNTRY_MAX                 3
#define MW_IPC_GEO_TEXT_MAX                    64
#define MW_IPC_GEO_LOC_MAX                     32
#define MW_IPC_GEO_URL_MAX                     256
#define MW_IPC_GEO_PATH_MAX                    256
#define MW_IPC_NFT_MAX_PINS                    4
#define MW_IPC_NFT_MAX_EXEMPT                  16
#define MW_IPC_NFT_IFNAME_MAX                  16
#define MW_IPC_NFT_ADDR_MAX                    46
#define MW_IPC_RECONNECT_MAX_ARGS              8
#define MW_IPC_RECONNECT_ARG_MAX               128
#define MW_IPC_REPUTATION_SOURCES_MAX          4
#define MW_IPC_REPUTATION_URL_MAX              256
#define MW_IPC_REPUTATION_DETAIL_MAX           128
#define MW_IPC_PROFILE_MAX                     16
#define MW_IPC_PROFILE_NAME_MAX                32
#define MW_IPC_PROFILE_TZ_MAX                  64
#define MW_IPC_PROFILE_LOCALE_MAX              16
#define MW_IPC_PROFILE_TEXT_MAX                3072
#define MW_IPC_RULE_MAX                        64
#define MW_IPC_RULE_PATTERN_MAX                128
#define MW_IPC_RULE_TARGET_MAX                 64
#define MW_IPC_RULE_TEXT_MAX                   16384
#define MW_IPC_APP_MAX                         8
#define MW_IPC_APP_NAME_MAX                    32
#define MW_IPC_APP_CMD_MAX                     128
#define MW_IPC_APP_ARGS_MAX                    128
#define MW_IPC_APP_PROFILE_MAX                 32
#define MW_IPC_APP_TEXT_MAX                    3072
#define MW_IPC_APP_MAX_ARGS                    64
#define MW_IPC_HISTORY_MAX                     1024
#define MW_IPC_HISTORY_HOST_MAX                128
#define MW_IPC_HISTORY_IP_MAX                  64
#define MW_IPC_HISTORY_PASS_MIN                8
#define MW_IPC_HISTORY_PASS_MAX                256
#define MW_IPC_DNS_MSG_MAX                     65535
#define MW_IPC_DNS_EXEMPT_MAX                  8
#define MW_IPC_DNS_ALLOW_MAX                   16
#define MW_IPC_DNS_HOST_MAX                    256
#define MW_IPC_DNS_LISTEN_MAX                  64
#define MW_IPC_DNS_UPSTREAM_MAX                256
#define MW_IPC_DNS_DOH_MAX                     256
#define MW_IPC_DNS_DOT_MAX                     256
#define MW_IPC_LEAK_MAX                        8
#define MW_IPC_LEAK_NAME_MAX                   24
#define MW_IPC_LEAK_TITLE_MAX                  48
#define MW_IPC_LEAK_DETAIL_MAX                 320
#define MW_IPC_LEAK_FIX_MAX                    320
#define MW_IPC_KS_PAUSE_MAX                    86400u
#define MW_IPC_KS_AUTO_RESUME_MAX              86400u
#define MW_IPC_TZ_ID_MAX                       64
#define MW_IPC_THEME_MAX                       2u
#define MW_IPC_ACCENT_MAX                      7u
#define MW_IPC_EXPECTED_IP_MAX                 64
#define MW_IPC_PIN_TEXT_MAX                    64
#define MW_IPC_LAST_ERROR_MAX                  160

/* Command names ("cmd" field). MW_IPC_COMMAND_LIST is the complete command
 * set; the daemon dispatcher and the contract test both derive from it. */
#define MW_IPC_CMD_HELLO                     "hello"
#define MW_IPC_CMD_STATUS                    "status"
#define MW_IPC_CMD_EVENTS                    "events"
#define MW_IPC_CMD_EVENTS_EXPORT             "events-export"
#define MW_IPC_CMD_UNSAFE_PERIODS            "unsafe-periods"
#define MW_IPC_CMD_SELFTEST                  "selftest"
#define MW_IPC_CMD_DIAGNOSTICS               "diagnostics"
#define MW_IPC_CMD_SETTINGS                  "settings"
#define MW_IPC_CMD_SET_SETTINGS              "set-settings"
#define MW_IPC_CMD_IP_CHECK                  "ip-check"
#define MW_IPC_CMD_KILL_SWITCH_SETTINGS      "kill-switch-settings"
#define MW_IPC_CMD_SET_KILL_SWITCH           "set-kill-switch"
#define MW_IPC_CMD_RECONNECT_SETTINGS        "reconnect-settings"
#define MW_IPC_CMD_SET_RECONNECT             "set-reconnect"
#define MW_IPC_CMD_RECONNECT_RUN             "reconnect-run"
#define MW_IPC_CMD_PROFILES                  "profiles"
#define MW_IPC_CMD_SET_PROFILES              "set-profiles"
#define MW_IPC_CMD_RULES                     "rules"
#define MW_IPC_CMD_SET_RULES                 "set-rules"
#define MW_IPC_CMD_APPS                      "apps"
#define MW_IPC_CMD_SET_APPS                  "set-apps"
#define MW_IPC_CMD_BROWSER_CONTEXT           "browser-context"
#define MW_IPC_CMD_SITE_VISIT                "site-visit"
#define MW_IPC_CMD_BROWSER_STATUS            "browser-status"
#define MW_IPC_CMD_SET_BROWSER_MODE          "set-browser-mode"
#define MW_IPC_CMD_HISTORY_STATUS            "history-status"
#define MW_IPC_CMD_TZ_STATUS                 "tz-status"
#define MW_IPC_CMD_TZ_SET                    "tz-set"
#define MW_IPC_CMD_TZ_RESTORE                "tz-restore"
#define MW_IPC_CMD_TZ_SETTINGS               "tz-settings"
#define MW_IPC_CMD_LAUNCH_PREP               "launch-prep"
#define MW_IPC_CMD_SITE_MISMATCHES           "site-mismatches"
#define MW_IPC_CMD_UNLOCK_HISTORY            "unlock-history"
#define MW_IPC_CMD_CREATE_HISTORY            "create-history"
#define MW_IPC_CMD_LOCK_HISTORY              "lock-history"
#define MW_IPC_CMD_HISTORY_SITES             "history-sites"
#define MW_IPC_CMD_FORGET_SITE               "forget-site"
#define MW_IPC_CMD_WIPE_HISTORY              "wipe-history"
#define MW_IPC_CMD_SITE_ACTION               "site-action"
#define MW_IPC_CMD_DNS_SETTINGS              "dns-settings"
#define MW_IPC_CMD_SET_DNS                   "set-dns"
#define MW_IPC_CMD_GEO_SETTINGS              "geo-settings"
#define MW_IPC_CMD_SET_GEO                   "set-geo"
#define MW_IPC_CMD_REPUTATION_SETTINGS       "reputation-settings"
#define MW_IPC_CMD_SET_REPUTATION            "set-reputation"
#define MW_IPC_CMD_REPUTATION_RUN            "reputation-run"
#define MW_IPC_CMD_APPEARANCE_SETTINGS       "appearance-settings"
#define MW_IPC_CMD_SET_APPEARANCE            "set-appearance"
#define MW_IPC_CMD_SUBSCRIBE                 "subscribe"
#define MW_IPC_CMD_PAUSE                     "pause"
#define MW_IPC_CMD_RESUME                    "resume"
#define MW_IPC_CMD_PANIC                     "panic"
#define MW_IPC_CMD_SERVICE_STOP              "service-stop"

#define MW_IPC_COMMAND_LIST(X) \
    X(MW_IPC_CMD_HELLO) \
    X(MW_IPC_CMD_STATUS) \
    X(MW_IPC_CMD_EVENTS) \
    X(MW_IPC_CMD_EVENTS_EXPORT) \
    X(MW_IPC_CMD_UNSAFE_PERIODS) \
    X(MW_IPC_CMD_SELFTEST) \
    X(MW_IPC_CMD_DIAGNOSTICS) \
    X(MW_IPC_CMD_SETTINGS) \
    X(MW_IPC_CMD_SET_SETTINGS) \
    X(MW_IPC_CMD_IP_CHECK) \
    X(MW_IPC_CMD_KILL_SWITCH_SETTINGS) \
    X(MW_IPC_CMD_SET_KILL_SWITCH) \
    X(MW_IPC_CMD_RECONNECT_SETTINGS) \
    X(MW_IPC_CMD_SET_RECONNECT) \
    X(MW_IPC_CMD_RECONNECT_RUN) \
    X(MW_IPC_CMD_PROFILES) \
    X(MW_IPC_CMD_SET_PROFILES) \
    X(MW_IPC_CMD_RULES) \
    X(MW_IPC_CMD_SET_RULES) \
    X(MW_IPC_CMD_APPS) \
    X(MW_IPC_CMD_SET_APPS) \
    X(MW_IPC_CMD_BROWSER_CONTEXT) \
    X(MW_IPC_CMD_SITE_VISIT) \
    X(MW_IPC_CMD_BROWSER_STATUS) \
    X(MW_IPC_CMD_SET_BROWSER_MODE) \
    X(MW_IPC_CMD_HISTORY_STATUS) \
    X(MW_IPC_CMD_TZ_STATUS) \
    X(MW_IPC_CMD_TZ_SET) \
    X(MW_IPC_CMD_TZ_RESTORE) \
    X(MW_IPC_CMD_TZ_SETTINGS) \
    X(MW_IPC_CMD_LAUNCH_PREP) \
    X(MW_IPC_CMD_SITE_MISMATCHES) \
    X(MW_IPC_CMD_UNLOCK_HISTORY) \
    X(MW_IPC_CMD_CREATE_HISTORY) \
    X(MW_IPC_CMD_LOCK_HISTORY) \
    X(MW_IPC_CMD_HISTORY_SITES) \
    X(MW_IPC_CMD_FORGET_SITE) \
    X(MW_IPC_CMD_WIPE_HISTORY) \
    X(MW_IPC_CMD_SITE_ACTION) \
    X(MW_IPC_CMD_DNS_SETTINGS) \
    X(MW_IPC_CMD_SET_DNS) \
    X(MW_IPC_CMD_GEO_SETTINGS) \
    X(MW_IPC_CMD_SET_GEO) \
    X(MW_IPC_CMD_REPUTATION_SETTINGS) \
    X(MW_IPC_CMD_SET_REPUTATION) \
    X(MW_IPC_CMD_REPUTATION_RUN) \
    X(MW_IPC_CMD_APPEARANCE_SETTINGS) \
    X(MW_IPC_CMD_SET_APPEARANCE) \
    X(MW_IPC_CMD_SUBSCRIBE) \
    X(MW_IPC_CMD_PAUSE) \
    X(MW_IPC_CMD_RESUME) \
    X(MW_IPC_CMD_PANIC) \
    X(MW_IPC_CMD_SERVICE_STOP)

/* JSON field names. Indexed fields are "<prefix><index>" from 0. */
#define MW_IPC_F_ACCENT                      "accent"
#define MW_IPC_F_ACTIVE_CONFIG               "active_config"
#define MW_IPC_F_AGE                         "age"
#define MW_IPC_F_ALLOW_IPV6_TUNNEL           "allow_ipv6_tunnel"
#define MW_IPC_F_ALLOW_LAN                   "allow_lan"
#define MW_IPC_F_APP_RULES_TRUTH             "app_rules_truth"
#define MW_IPC_F_APPLIED                     "applied"
#define MW_IPC_F_APPS                        "apps"
#define MW_IPC_F_ARGC                        "argc"
#define MW_IPC_F_AT                          "at"
#define MW_IPC_F_ATTEMPTS                    "attempts"
#define MW_IPC_F_ARM_AT_STARTUP               "arm_at_startup"
#define MW_IPC_F_AUTO_RESUME                 "auto_resume"
#define MW_IPC_F_BLOCK_ON_STOP               "block_on_stop"
#define MW_IPC_F_BLOCKED                     "blocked"
#define MW_IPC_F_CGROUP_DIRS_TRUTH           "cgroup_dirs_truth"
#define MW_IPC_F_CHANGED                     "changed"
#define MW_IPC_F_CHECKED                     "checked"
#define MW_IPC_F_CHUNK                       "chunk"
#define MW_IPC_F_CITY                        "city"
#define MW_IPC_F_CHECKS_ON                   "checks_on"
#define MW_IPC_F_CMD                         "cmd"
#define MW_IPC_F_CODE                        "code"
#define MW_IPC_F_CONTEXTS                    "contexts"
#define MW_IPC_F_COUNT                       "count"
#define MW_IPC_F_COUNTRY                     "country"
#define MW_IPC_F_CURRENT                     "current"
#define MW_IPC_F_DETAIL                      "detail"
#define MW_IPC_F_DNS_RULES_TRUTH             "dns_rules_truth"
#define MW_IPC_F_DNS_TRUTH                   "dns_truth"
#define MW_IPC_F_DOH                         "doh"
#define MW_IPC_F_DOT                         "dot"
#define MW_IPC_F_DRILL                       "drill"
#define MW_IPC_F_ENABLED                     "enabled"
#define MW_IPC_F_ENDPOINT_COUNT              "endpoint_count"
#define MW_IPC_F_ENTRIES                     "entries"
#define MW_IPC_F_ERROR                       "error"
#define MW_IPC_F_EVENT                       "event"
#define MW_IPC_F_EVENTS                      "events"
#define MW_IPC_F_EXEMPT_COUNT                "exempt_count"
#define MW_IPC_F_EXISTS                      "exists"
#define MW_IPC_F_EXIT_OK                     "exit_ok"
#define MW_IPC_F_EXPECTED                    "expected"
#define MW_IPC_F_FAMILY                      "family"
#define MW_IPC_F_FIX                         "fix"
#define MW_IPC_F_FOLLOW_PROFILE              "follow_profile"
#define MW_IPC_F_FLAG_OVERRIDES              "flag_overrides"
#define MW_IPC_F_FW_TRUTH                    "fw_truth"
#define MW_IPC_F_GROUP                       "group"
#define MW_IPC_F_HAS_KEY                     "has_key"
#define MW_IPC_F_HOST                        "host"
#define MW_IPC_F_ID                          "id"
#define MW_IPC_F_INDEX                       "index"
#define MW_IPC_F_INTERFACES                  "interfaces"
#define MW_IPC_F_INTERVAL                    "interval"
#define MW_IPC_F_IP                          "ip"
#define MW_IPC_F_KILLSWITCH                  "killswitch"
#define MW_IPC_F_LAST_AGE                    "last_age"
#define MW_IPC_F_LAST_ERROR                  "last_error"
#define MW_IPC_F_LAST_OK                     "last_ok"
#define MW_IPC_F_LAST_SEEN                   "last_seen"
#define MW_IPC_F_LAT                         "lat"
#define MW_IPC_F_LISTEN                      "listen"
#define MW_IPC_F_LISTENER_ACTIVE             "listener_active"
#define MW_IPC_F_LISTENING                   "listening"
#define MW_IPC_F_LOC                         "loc"
#define MW_IPC_F_LOCALE                      "locale"
#define MW_IPC_F_LOCKED                      "locked"
#define MW_IPC_F_LON                         "lon"
#define MW_IPC_F_MODE                        "mode"
#define MW_IPC_F_NAME                        "name"
#define MW_IPC_F_NEXT                        "next"
#define MW_IPC_F_NM_STATE                    "nm_state"
#define MW_IPC_F_NOW_IP                      "now_ip"
#define MW_IPC_F_NOW_WHERE                   "now_where"
#define MW_IPC_F_OFFSET                      "offset"
#define MW_IPC_F_OK                          "ok"
#define MW_IPC_F_ORIGINAL                    "original"
#define MW_IPC_F_OUTCOME                     "outcome"
#define MW_IPC_F_PANIC                       "panic"
#define MW_IPC_F_PASSPHRASE_HEX              "passphrase_hex"
#define MW_IPC_F_PATH                        "path"
#define MW_IPC_F_PAUSE_SECONDS               "pause_seconds"
#define MW_IPC_F_PERIODS                     "periods"
#define MW_IPC_F_PID                         "pid"
#define MW_IPC_F_PIN_COUNT                   "pin_count"
#define MW_IPC_F_PROFILE                     "profile"
#define MW_IPC_F_PROFILES                    "profiles"
#define MW_IPC_F_PROTOCOL                    "protocol"
#define MW_IPC_F_READABLE                    "readable"
#define MW_IPC_F_REDUCE_MOTION               "reduce_motion"
#define MW_IPC_F_REGION                      "region"
#define MW_IPC_F_REPUTATION                  "reputation"
#define MW_IPC_F_REPUTATION_DETAIL           "reputation_detail"
#define MW_IPC_F_REQUESTED_TAKEOVER          "requested_takeover"
#define MW_IPC_F_RESOLVCONF_STATE            "resolvconf_state"
#define MW_IPC_F_RESOLVED_STATE              "resolved_state"
#define MW_IPC_F_RESULT                      "result"
#define MW_IPC_F_REVERT_ON_EXIT              "revert_on_exit"
#define MW_IPC_F_ROLLBACK_FAILED             "rollback_failed"
#define MW_IPC_F_RULES                       "rules"
#define MW_IPC_F_RULESET_TRUTH               "ruleset_truth"
#define MW_IPC_F_RUNNING                     "running"
#define MW_IPC_F_SECONDS                     "seconds"
#define MW_IPC_F_SEED                        "seed"
#define MW_IPC_F_SEEN_IP                     "seen_ip"
#define MW_IPC_F_SEEN_WHERE                  "seen_where"
#define MW_IPC_F_SEQ                         "seq"
#define MW_IPC_F_SINCE                       "since"
#define MW_IPC_F_SITE                        "site"
#define MW_IPC_F_STATUS                      "status"
#define MW_IPC_F_SUBSCRIBED                  "subscribed"
#define MW_IPC_F_TAKEOVER                    "takeover"
#define MW_IPC_F_TAKEOVER_ACTIVE             "takeover_active"
#define MW_IPC_F_TAKEOVER_STATE              "takeover_state"
#define MW_IPC_F_THEME                       "theme"
#define MW_IPC_F_TIMEZONE                    "timezone"
#define MW_IPC_F_TITLE                       "title"
#define MW_IPC_F_TOTAL                       "total"
#define MW_IPC_F_TUNNEL                      "tunnel"
#define MW_IPC_F_TZ                          "tz"
#define MW_IPC_F_TZ_MODE                     "tz_mode"
#define MW_IPC_F_TZ_TRUTH                    "tz_truth"
#define MW_IPC_F_UPSTREAM                    "upstream"
#define MW_IPC_F_URL                         "url"
#define MW_IPC_F_USE_KEY                     "use_key"
#define MW_IPC_F_VERSION                     "version"
#define MW_IPC_F_VISITS                      "visits"
#define MW_IPC_F_ZONE                        "zone"

#define MW_IPC_F_ENDPOINT_PREFIX             "endpoint"
#define MW_IPC_F_PIN_PREFIX                  "pin"
#define MW_IPC_F_EXEMPT_PREFIX               "exempt"
#define MW_IPC_F_ARG_PREFIX                  "arg"
#define MW_IPC_F_URL_PREFIX                  "url"

/* Wire error codes ("code" field of an error reply) and canonical protocol
 * error messages ("error" field). Handlers that fail validation use
 * MW_IPC_CODE_FAILED. */
#define MW_IPC_CODE_FAILED                         "failed"
#define MW_IPC_CODE_BAD_REQUEST                    "bad_request"
#define MW_IPC_CODE_MISSING_CMD                    "missing_cmd"
#define MW_IPC_CODE_UNKNOWN_COMMAND                "unknown_command"
#define MW_IPC_CODE_TOO_MANY_SUBSCRIBERS           "too_many_subscribers"
#define MW_IPC_CODE_VERSION_MISMATCH               "version_mismatch"
#define MW_IPC_CODE_DAEMON_UNREACHABLE             "daemon_unreachable"
#define MW_IPC_CODE_DAEMON_NO_ANSWER               "daemon_no_answer"
#define MW_IPC_CODE_BAD_REPLY                      "bad_reply"
#define MW_IPC_CODE_INVALID_MESSAGE                "invalid_message"
#define MW_IPC_CODE_COMMAND_NOT_ALLOWED            "command_not_allowed"

#define MW_IPC_ERR_BAD_REQUEST                     "bad request"
#define MW_IPC_ERR_MISSING_CMD                     "missing cmd"
#define MW_IPC_ERR_UNKNOWN_COMMAND                 "unknown command"
#define MW_IPC_ERR_TOO_MANY_SUBSCRIBERS            "too many subscribers"
#define MW_IPC_ERR_VERSION_MISMATCH                "version mismatch"
#define MW_IPC_ERR_BAD_DAEMON_REPLY                "bad daemon reply"
#define MW_IPC_ERR_DAEMON_UNREACHABLE              "daemon unreachable"
#define MW_IPC_ERR_DAEMON_NO_ANSWER                "daemon did not answer"
#define MW_IPC_ERR_INVALID_MESSAGE                 "invalid message"
#define MW_IPC_ERR_COMMAND_NOT_ALLOWED             "command not allowed"

#endif /* MW_IPC_PROTO_H */
