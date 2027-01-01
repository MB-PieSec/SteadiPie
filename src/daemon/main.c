/* Daemon: waits for stop signals, watches network changes, refreshes the
 * public IP, and serves IPC requests. IP endpoint fetches run in a short-lived
 * child process so a slow endpoint cannot block status, pause/resume/panic or
 * other IPC requests; the result is applied on the main loop. */
#define _GNU_SOURCE

#include <mw/apps.h>
#include <mw/branding.h>
#include <mw/config.h>
#include <mw/daemon_core.h>
#include <mw/diagnostics.h>
#include <mw/event_loop.h>
#include <mw/net_job.h>
#include <mw/priv.h>
#include <mw/dns.h>
#include <mw/dnsquery.h>
#include <mw/eventlog.h>
#include <mw/fw.h>
#include <mw/geo.h>
#include <mw/geodb.h>
#include <mw/gwmon.h>
#include <mw/heartbeat.h>
#include <mw/history.h>
#include <mw/ipcheck.h>
#include <mw/ipmon.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <mw/ksctl.h>
#include <mw/killswitch.h>
#include <mw/leakcheck.h>
#include <mw/log.h>
#include <mw/mem.h>
#include <mw/netmon.h>
#include <mw/nft_rules.h>
#include <mw/profile.h>
#include <mw/psl.h>
#include <mw/reconnect.h>
#include <mw/reputation.h>
#include <mw/rules.h>
#include <mw/rules_truth.h>
#include <mw/resolvconf.h>
#include <mw/resolved.h>
#include <mw/tz.h>
#include <mw/nm.h>
#include <mw/version.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MW_USERS_MAX         256 /* IPC allow-list uids (TD2) */
#define MW_CHECK_INTERVAL_MS 5000
#define MW_EVENT_DELAY_MS    1000
#ifndef SYS_pidfd_open
#define SYS_pidfd_open       434 /* linux/*/unistd*.h, supported since 5.3 */
#endif
/* Ring of finished unsafe periods (M5.11). 32 lines keep the IPC reply far
 * below the JSON string limit. */
#define MW_UNSAFE_MAX        32

struct unsafe_period {
    unsigned long long start;
    unsigned long long end;   /* 0 = still ongoing */
    unsigned cause;            /* 1 paused by you, 2 not armed */
};

/* Accent indexes are the UI's accent list (CUI's cui_accent values). The
 * daemon stores and range-checks them but never uses them. */
#define MW_APPEARANCE_ACCENT_MAX MW_IPC_ACCENT_MAX
#define MW_APPEARANCE_THEME_MAX  MW_IPC_THEME_MAX

/* Command-line flags that override matching settings.conf keys at startup.
 * Exposed in status so the UI can show which controls a flag wins over. */
#define MW_OVR_INTERVAL      (1u << 0)
#define MW_OVR_ENDPOINT      (1u << 1)
#define MW_OVR_GEO_URL       (1u << 2)
#define MW_OVR_GEO_DB        (1u << 3)
#define MW_OVR_DNS_LISTEN    (1u << 4)
#define MW_OVR_DNS_UPSTREAM  (1u << 5)
#define MW_OVR_DNS_DOH       (1u << 6)
#define MW_OVR_DNS_DOT       (1u << 7)
#define MW_OVR_DNS_TAKEOVER  (1u << 8)
#define MW_OVR_EXPECT_IP     (1u << 9)
#define MW_OVR_PIN           (1u << 10)
#define MW_OVR_ALLOW_LAN     (1u << 11)
#define MW_OVR_ALLOW_IPV6    (1u << 12)
#define MW_OVR_AUTO_RESUME   (1u << 13)
#define MW_OVR_BLOCK_ON_STOP (1u << 14)
#define MW_OVR_DNS_MASK (MW_OVR_DNS_LISTEN | MW_OVR_DNS_UPSTREAM | \
                         MW_OVR_DNS_DOH | MW_OVR_DNS_DOT | \
                         MW_OVR_DNS_TAKEOVER)

struct daemon;
static void log_line(struct daemon *d, mw_log_level level, const char *fmt, ...);

static void send_reply(struct daemon *d, mw_ipc_conn *conn,
                       const void *body, size_t len)
{
    mw_err rc = mw_ipc_conn_send(conn, body, len);

    /* MW_ERR_TIMEOUT is the normal "queued, flush still pending" result. */
    if (rc != MW_OK && rc != MW_ERR_TIMEOUT)
        log_line(d, MW_LOG_WARN, "ipc: reply delivery failed: %s",
                 mw_strerror(rc));
}

/* The notify socket path is captured once at startup and removed from the
 * environment so helper children (resolvectl/timedatectl and similar) cannot
 * inherit NOTIFY_SOCKET and emit notifications systemd will reject under
 * NotifyAccess=main (BUG-187). */
static char notify_socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
static int notify_socket_set;

static void notify_capture_env(void)
{
    const char *path = getenv("NOTIFY_SOCKET");

    notify_socket_set = 0;
    if (path && (path[0] == '/' || path[0] == '@')) {
        size_t plen = strlen(path);

        if (plen < sizeof notify_socket_path) {
            memcpy(notify_socket_path, path, plen + 1);
            notify_socket_set = 1;
        }
    }
    (void)unsetenv("NOTIFY_SOCKET");
}

/* Tells systemd readiness/watchdog state directly; implemented without
 * linking libsystemd for two small datagrams. */
static void notify_state(const char *state, size_t len)
{
    struct sockaddr_un sa;
    const char *path = notify_socket_path;
    size_t plen;
    int fd;

    if (!notify_socket_set)
        return;
    plen = strlen(path);
    if (plen >= sizeof sa.sun_path)
        return;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, path, plen + 1);
    if (path[0] == '@')
        sa.sun_path[0] = '\0';
    fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return;
    (void)sendto(fd, state, len, MSG_NOSIGNAL | MSG_DONTWAIT,
                 (struct sockaddr *)&sa, sizeof sa);
    close(fd);
}

static void notify_ready(void)
{
    notify_state("READY=1", 7);
}

static void notify_watchdog(void)
{
    notify_state("WATCHDOG=1", 10);
}

static int notify_configured(void)
{
    return notify_socket_set;
}

/* Send WATCHDOG=1 well inside systemd's WatchdogSec only while the main
 * thread/network helpers keep ticking the heartbeat; a genuinely hung daemon
 * stops being confirmed and systemd restarts it. */
struct watchdog_thread {
    pthread_t tid;
    pthread_mutex_t lock;
    int stop;
    int started;
    int64_t interval_ms;
    int64_t threshold_ms;
    int64_t poll_cap_ms;
};

#define MW_IPC_PENDING 32
#define MW_IPC_PENDING_PER_UID 16 /* fairness cap: one uid cannot fill all slots */
#define MW_IPC_OUTPUT_TIMEOUT_MS 2000
#define MW_IPC_RATE_BUCKETS (MW_USERS_MAX + 1) /* all allowed uids + root */
#define MW_IPC_RATE_BURST 1024  /* connections per uid before throttling */
#define MW_IPC_RATE_REFILL_PER_SEC 16

struct pending_ipc {
    mw_ipc_conn *conn;
    int64_t deadline;
    int64_t output_deadline;
    int subscribed;
};

/* Private request channel (stdin pipe): keeps user-configured URLs and the
 * public IP out of the worker's world-readable /proc/<pid>/cmdline. */

struct daemon {
    char endpoint_text[MW_ENDPOINT_MAX][MW_ENDPOINT_URL_MAX];
    const char *endpoints[MW_ENDPOINT_MAX]; /* point into endpoint_text */
    size_t endpoint_count;
    mw_ipc_server *server;
    const char *socket_path; /* path passed to the diagnostics service check */
    mw_netmon *netmon;
    mw_eventlog *events;
    mw_ip_state state;
    /* Geo source (M5.8): 0 off, 1 online template, 2 offline database. The
     * --geo-* flags seed these and set-geo replaces them at runtime. */
    int geo_mode;
    char geo_url_text[MW_GEO_URL_MAX];
    char geodb_path_text[MW_GEO_PATH_MAX];
    mw_geodb *geodb;
    mw_geo geo;
    int geo_valid;
    const char *fw_backend;
    mw_fw_backend *fw;
    const char *tz_backend;
    int ks_enabled;
    int ks_flag; /* --kill-switch passed: allows KS settings/arming */
    int ks_config_dirty; /* set-kill-switch changed persisted KS fields */
    /* TD4: "Arm at startup" persisted setting (default off). The packaged
     * service starts disarmed unless this is on; --kill-switch remains an
     * explicit CLI startup-arm override. */
    int arm_at_startup;
    char ks_expected_text[MW_IPC_EXPECTED_IP_MAX]; /* persisted expected IP */
    unsigned flag_overrides; /* MW_OVR_* flags given on the command line */
    int config_present; /* settings file exists (even if empty/bad, BUG-152) */
    int config_error;   /* existing settings file failed to load */
    int ks_adopted;     /* surviving product table adopted before READY */
    int local_disarm_warned; /* marker probe error already logged */
    int local_disarm_clear_warned; /* marker clear failure already logged */
    mw_ksctl ksctl;
    mw_nft_config nft_cfg;
    unsigned auto_resume;
    /* D8: keep the installed rules when the service is stopped cleanly
     * (otherwise a clean stop disarms them). Default off; crashes and
     * systemd restarts always keep the rules. */
    int block_on_stop;
    /* VPN reconnect command (M11.3): owner-supplied argv, run when the kill
     * switch blocks and auto-reconnect is on. Never a shell string. */
    mw_reconnect reconnect;
    int reconnect_authorized; /* persisted marker for post-VF-001 config */
    /* IP reputation (M11.4): off by default, no built-in service. The result
     * is memory-only: a restart starts from unknown, with the setting kept. */
    int reputation_enabled;
    char reputation_urls[MW_REPUTATION_SOURCES_MAX][MW_REPUTATION_URL_MAX];
    size_t reputation_count;
    mw_reputation_result reputation;
    const char *dns_listen;
    const char *dns_upstream;
    const char *dns_doh;
    const char *dns_dot;
    mw_dns *dns;
    /* Runtime DNS settings (M5.7): --dns-* seed these, set-dns replaces them. */
    char dns_listen_text[MW_IPC_DNS_LISTEN_MAX];
    char dns_upstream_text[MW_IPC_DNS_UPSTREAM_MAX];
    char dns_doh_text[MW_IPC_DNS_DOH_MAX];
    char dns_dot_text[MW_IPC_DNS_DOT_MAX];
    int dns_mode; /* 0 plain, 1 DoH, 2 DoT */
    int dns_failing; /* only the first failure in a row is logged */
    const char *resolvconf_path; /* --resolvconf, only with --dns-takeover */
    const char *nm_conf_path;    /* --nm-conf, only with --dns-takeover */
    int dns_takeover; /* requested/persisted takeover setting */
    mw_resolvconf resolvconf;
    int resolvconf_active; /* marker written; cleared only after full restore */
    int resolvconf_error;  /* capture/point/restore error or retained handle */
    int resolvconf_recovered_early; /* startup restored a crash backup */
    int startup_resolvconf_pending; /* early resolv.conf recovery failed */
    int startup_resolved_pending;   /* early resolved-state recovery failed */
    int last_error_from_startup;    /* dns_last_error text is early recovery */
    mw_resolved *resolved;
    int resolved_warned;
    int resolved_error;         /* apply/partial/revert error */
    int resolved_restore_pending; /* revert failed; links retained for retry */
    mw_nm nm;
    int nm_skipped;         /* NM absent/refused cleanly; not an error */
    int nm_error;           /* apply/restore error or retained handle */
    int nm_restore_pending; /* restore reload failed; retry pending */
    int dns_rollback_failed; /* last runtime rollback left residual state */
    int64_t dns_takeover_retry_at; /* clean startup rollback: next retry ms */
    int dns_takeover_retry_logged; /* suppress repeated retry failure logs */
    int dns_retry_quiet; /* suppress component logs during auto retry */
    char dns_last_error[MW_IPC_LAST_ERROR_MAX];
    /* Active listener snapshot, separate from requested persisted fields. */
    char dns_active_listen_text[MW_IPC_DNS_LISTEN_MAX];
    char dns_active_upstream_text[MW_IPC_DNS_UPSTREAM_MAX];
    char dns_active_doh_text[MW_IPC_DNS_DOH_MAX];
    char dns_active_dot_text[MW_IPC_DNS_DOT_MAX];
    int dns_active_mode;
    int runtime_dir_fd; /* validated /run/<slug> fd kept for local disarm */
    mw_profile_set profiles;
    const char *profiles_path;
    mw_rule_set rules;
    const char *rules_path;
    /* Launchable apps (M9.4): stored here, edited over IPC, started by the UI
     * through the launcher. Profiles referenced by name must exist. */
    mw_app_set apps;
    const char *apps_path;
    /* Encrypted site memory (M7.1/M7.5). The passphrase is saved in a
     * root-only key file so startup auto-unlocks it; the derived key alone
     * stays in memory while unlocked. */
    mw_history history;
    /* Persisted UI list lock (owner decision, M7.6): hides the remembered
     * site list until unlocked, while site checks stay on whenever the key
     * file auto-unlocked the store. */
    int history_locked;
    int store_warned; /* one warning per unlock when visits cannot be saved */
    /* Newest site mismatch (M7.3): the last site refused because it was seen
     * with another IP, kept so the UI can explain it. The sequence number
     * rises per newly blocked site, so a browser retrying the same name does
     * not reopen the dialog. */
    unsigned long long mismatch_seq;
    char mismatch_site[MW_HISTORY_HOST_MAX];
    char mismatch_outcome[16]; /* how the last mismatch was resolved */
    char mismatch_seen_ip[MW_HISTORY_IP_MAX];
    char mismatch_seen_where[96];
    char mismatch_now_ip[MW_HISTORY_IP_MAX];
    char mismatch_now_where[96];
    /* Sites the user allowed once (M7.4): the resolver lets them through but
     * the store keeps the old IP. Memory only; cleared when the identity
     * changes and when the history is locked or reopened. */
    char allow_sites[MW_DNS_ALLOW_MAX][MW_HISTORY_HOST_MAX];
    unsigned char allow_visits[MW_DNS_ALLOW_MAX]; /* 0: visit still due, 1: used */
    size_t allow_count;
    /* Timezone (M8.1/M8.2): the zone in effect at startup, changed only
     * through the tz-set IPC; the original is kept so it can be put back. */
    mw_tz_state tz;
    /* Persisted timezone leftovers (M8.2): what a previous run applied and
     * the original it came from, so a restart (or a failed shutdown revert)
     * retries the restore. tz_revert_on_exit defaults to on. */
    char tz_saved_original[MW_TZ_ID_MAX];
    char tz_saved_applied[MW_TZ_ID_MAX];
    int tz_revert_on_exit;
    /* Profile-driven zones (M8.3): when on, the first matching profile's
     * timezone mode sets the system zone on identity/profile changes.
     * tz_failed remembers the last zone that could not be applied so the
     * warning is logged once, not on every poll. */
    int tz_follow_profile;
    char tz_failed[MW_TZ_ID_MAX];
    /* Browser protection mode (M10.7): 0 off, 1 extension, 2 hardened,
     * 3 both (default). Persisted in the settings file. Extension
     * activity counters are memory-only. */
    int browser_mode;
    unsigned long long ext_last_seen; /* wall-clock seconds, 0 = never */
    unsigned long long ext_contexts;
    unsigned long long ext_visits;
    /* Cgroup subtree root (M9.2): profile groups live under
     * <root>/<product>-run/<profile>. Defaults to the cgroupfs mount. */
    char cgroup_root[PATH_MAX];
    char cgroup_warned[MW_RULE_PATTERN_MAX]; /* last failed pattern warned */
    struct pending_ipc pending[MW_IPC_PENDING];
    int64_t next_check;       /* monotonic ms; ignored without endpoints */
    pid_t check_pid;          /* in-flight worker child pid, 0 when none */
    int check_fd;             /* worker result pipe read end, -1 when none */
    int check_running;        /* worker child active */
    int check_kind;           /* mw_net_job_kind of the active worker */
    unsigned check_gen;       /* geo/reputation generation snapshot */
    int64_t check_deadline;   /* monotonic kill/reap deadline for the worker */
    int check_reschedule;     /* link/route event arrived during the check */
    char check_reason[16];    /* startup/periodic/event log reason */
    unsigned ip_gen;          /* bumped when endpoint settings change */
    unsigned geo_gen;         /* bumped when geo settings change */
    unsigned rep_gen;         /* bumped when reputation settings change */
    int geo_pending;          /* deferred geo worker request */
    int rep_pending;          /* deferred reputation worker request */
    /* Platform-neutral stop/service-stop state and command dispatch. */
    mw_daemon_core core;
    int64_t ks_retry_at;      /* retry failed pause-expiry firewall sync */
    int64_t ks_resync_retry_at; /* retry pending ksctl firewall resync */
    int ks_resync_retry_logged; /* suppress repeated pending retry failures */
    int64_t check_interval_ms; /* fallback poll when no netlink event */
    /* Settings persistence (M5.9): empty disables loading/saving. */
    char config_path[PATH_MAX];
    /* IPC peer authorization (TD2, BUG-015): uids allowed on the daemon
     * socket besides root, loaded once at startup from --users (default
     * /etc/<slug>/users.conf when present). users_strict means a file
     * governs: no same-euid fallback (the dev/test convenience when no
     * file exists). */
    uid_t allow_uids[MW_USERS_MAX];
    size_t users_count;
    int users_strict;
    uid_t daemon_euid;
    /* Rejection-log rate limit (BUG-105, rework 2: per-uid buckets so
     * one flooding uid cannot suppress another's lines): first 5 per
     * uid per minute logged, rest counted and summarized on rollover. */
    struct reject_bucket {
        uid_t uid;
        uint64_t window_ms;
        unsigned count;
        unsigned suppressed;
        int started;
    } reject_buckets[8];
    /* Accepted-connection rate limit (D3): per-uid token bucket. A local
     * uid can burst above normal UI/CLI use but cannot sustain a connection
     * flood; excess connections are closed before entering pending slots. */
    struct ipc_rate_bucket {
        uid_t uid;
        int64_t tokens;
        int64_t last_ms;
        int started;
    } rate_buckets[MW_IPC_RATE_BUCKETS];
    /* UI appearance (R7b1). The daemon only stores it; the UI applies it. */
    int ui_theme;  /* 0 light, 1 dark, 2 follow the system */
    int ui_accent; /* index into the UI's accent list */
    int ui_reduce_motion;
    /* Unsafe moments (M5.11): periods when the kill switch was armed but
     * paused, or not armed at all. Kept in memory for the daemon's own
     * lifetime; the counts survive restart only via the log. */
    struct unsafe_period unsafe[MW_UNSAFE_MAX];
    size_t unsafe_count; /* entries in the ring, at most MW_UNSAFE_MAX */
    size_t unsafe_oldest; /* ring start once wrapped */
    unsigned long long unsafe_start;
    unsigned unsafe_cause; /* 0 = protection up, 1 paused, 2 unarmed */
};

struct dns_status_view {
    int resolvconf_state; /* 0 off, 1 active, 2 error/retained */
    int nm_state;         /* 0 off, 1 active, 2 error, 3 restore pending,
                            4 skipped/absent */
    int resolved_state;   /* 0 off, 1 active, 2 error/partial, 3 restore
                            pending, 4 active/no default-route links */
    unsigned resolved_links;
    int any_active;
    int complete;
    int partial;
    int degraded;
    int rollback_failed;
    int legacy_takeover;
};

static void dns_status_view(const struct daemon *d, struct dns_status_view *v)
{
    size_t links = d->resolved ? mw_resolved_link_count(d->resolved) : 0;

    memset(v, 0, sizeof *v);
    if (d->resolvconf_active && !d->resolvconf_error)
        v->resolvconf_state = 1;
    else if (d->resolvconf.dir_open || d->resolvconf_error)
        v->resolvconf_state = 2;
    if (d->nm.active)
        v->nm_state = d->nm_restore_pending ? 3 : (d->nm_error ? 2 : 1);
    else if (d->nm_error)
        v->nm_state = 2;
    else if (d->nm_skipped)
        v->nm_state = 4;
    if (!d->resolved)
        v->resolved_state = d->resolved_error ? 2 : 0;
    else if (d->resolved_restore_pending)
        v->resolved_state = 3;
    else if (d->resolved_error)
        v->resolved_state = 2;
    else if (links == 0)
        v->resolved_state = 4;
    else
        v->resolved_state = 1;
    v->resolved_links = (unsigned)links;
    v->any_active = d->resolvconf_active || d->resolvconf.dir_open ||
                    d->nm.active || d->resolved != NULL;
    v->legacy_takeover = d->resolvconf_active || d->resolvconf.dir_open;
    v->rollback_failed = d->dns_rollback_failed;
    if (d->dns_takeover) {
        int rc_ok = d->resolvconf_active && !d->resolvconf_error;
        int nm_ok = d->nm_skipped ||
                    (d->nm.active && !d->nm_error && !d->nm_restore_pending);
        int res_ok = d->resolved != NULL && !d->resolved_error &&
                     !d->resolved_restore_pending;

        v->complete = rc_ok && nm_ok && res_ok && !d->dns_rollback_failed;
    } else {
        v->complete = !v->any_active && !d->resolvconf_error &&
                      !d->nm_skipped && !d->nm_error &&
                      !d->nm_restore_pending && !d->resolved_error &&
                      !d->resolved_restore_pending && !d->dns_rollback_failed;
    }
    v->degraded = !v->complete;
    v->partial = v->degraded &&
                 (v->any_active || v->resolvconf_state == 2 ||
                  v->nm_state == 2 || v->nm_state == 3 ||
                  v->resolved_state == 2 || v->resolved_state == 3);
}

/* D5b: forward declaration so reply_status (defined earlier in the file) can
 * report the same honest takeover state the dns-settings/dns-error replies
 * already use; the function body stays where it was, next to its other DNS
 * reply callers. */
static const char *dns_takeover_state_name(const struct dns_status_view *v);

static void dns_set_error(struct daemon *d, const char *fmt, ...)
{
    va_list ap;

    /* Keep the first/specific backend cause instead of overwriting it with a
     * generic wrapper later in the transaction. Callers clear on success or
     * at the start of a new operation. */
    if (d->dns_last_error[0] != '\0')
        return;
    va_start(ap, fmt);
    (void)vsnprintf(d->dns_last_error, sizeof d->dns_last_error, fmt, ap);
    va_end(ap);
    d->last_error_from_startup = 0;
}

/* Clears only an early-recovery error once no recovery/error remains, so it
 * cannot mask a later failure and a successful rollback cannot erase an
 * unrelated operation error. */
static void dns_maybe_clear_startup_error(struct daemon *d)
{
    if (d->last_error_from_startup &&
        !d->startup_resolvconf_pending && !d->startup_resolved_pending &&
        !d->resolvconf_error && !d->resolved_error &&
        !d->resolved_restore_pending && !d->nm_error &&
        !d->nm_restore_pending && !d->dns_rollback_failed) {
        d->dns_last_error[0] = '\0';
        d->last_error_from_startup = 0;
    }
}

static void usage(void)
{
    fprintf(stderr,
            "usage: %s-daemon [--socket PATH] [--log PATH] [--profiles PATH] "
            "[--rules PATH] [--apps PATH] [--history PATH] [--config PATH] "
            "[--users PATH] [--cgroup-root PATH] [--endpoint URL]... "
            "[--interval SECONDS] [--geo-url URL] [--geo-db PATH]\n"
            "       %s-daemon --kill-switch --expect-ip IP "
            "[--pin IP:PORT]... [--allow-lan] [--allow-ipv6-tunnel] "
            "[--auto-resume SEC] [--block-on-stop] [--fw-backend nft|mock] "
            "[--tz-backend linux|mock] ...\n"
            "       %s-daemon --dns-listen ADDR:PORT"
            " (--dns-upstream ADDR:PORT | --dns-doh HTTPS_URL |"
            " --dns-dot HOST:PORT)"
            " [--dns-takeover [--resolvconf PATH] [--nm-conf PATH]] ...\n"
            "  --endpoint may be repeated (max %d); no endpoint is contacted "
            "by default.\n"
            "  --interval is the fallback poll, %d-%d seconds (default %d); "
            "network events trigger a check after 1s.\n"
            "  --geo-url is an https:// URL containing {ip}; --geo-db is a "
            "MaxMind DB file.\n"
            "  Use one geo source at most; neither is on by default.\n"
            "  --dns-listen opens the plain-DNS forwarder and --dns-upstream is "
            "the\n  server it forwards to (both literal IP:PORT; v6 in "
            "brackets). Or use --dns-doh for HTTPS or --dns-dot HOST:PORT"
            " for verified TLS. Port 53\n  needs root, so the forwarder is off"
            " unless listen plus one upstream is given.\n"
            "  --dns-takeover points %s at the forwarder and restores it when"
            " the\n  daemon stops; it needs one listen address on port 53"
            " (resolv.conf has\n  no port field). It also points"
            " systemd-resolved at the forwarder when\n  resolvectl is usable,"
            " and stops NetworkManager from changing DNS.\n"
            "  --resolvconf and --nm-conf override those files, for containers"
            " and tests.\n"
            "  The kill switch needs root with the nft backend; it holds "
            "traffic until the observed IP matches --expect-ip.\n"
            "  --profiles is the profile file (default /var/lib/%s/profiles"
            ".conf);\n  the UI writes it over IPC.\n"
            "  --rules is the rule file (default /var/lib/%s/rules.conf);\n"
            "  the UI writes it over IPC.\n"
            "  --apps is the launchable app file (default /var/lib/%s/apps"
            ".conf);\n  the Apps screen writes it over IPC.\n"
            "  --history is the encrypted site history file (default\n"
            "  /var/lib/%s/history.bin); a private key file (<path>.key) "
            "auto-unlocks\n  it so site checks start on.\n"
            "  --config is the settings file (default /var/lib/%s/settings"
            ".conf); it is loaded at startup and rewritten on every settings"
            " save.\n"
            "  --cgroup-root is the cgroup v2 mount for per-app groups"
            " (default /sys/fs/cgroup).\n",
            MW_PRODUCT_SLUG, MW_PRODUCT_SLUG, MW_PRODUCT_SLUG,
            MW_ENDPOINT_MAX, MW_POLL_MIN_S, MW_POLL_MAX_S,
            MW_CHECK_INTERVAL_MS / 1000, MW_PRODUCT_SLUG, MW_PRODUCT_SLUG,
            MW_PRODUCT_SLUG, MW_PRODUCT_SLUG, MW_PRODUCT_SLUG,
            MW_PRODUCT_SLUG);
    fprintf(stderr,
            "  --users is the IPC allow-list file (one uid per line; "
            "default /etc/%s/users.conf when present).\n"
            "  -h, --help  show this usage and exit.\n",
            MW_PRODUCT_SLUG);
}

static int64_t mono_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void watchdog_timing(int64_t *interval_ms, int64_t *threshold_ms)
{
    unsigned long long usec = 60000000ULL; /* 60 s WatchdogSec default */
    const char *u = getenv("WATCHDOG_USEC");
    char *end = NULL;
    unsigned long long interval, threshold;

    if (u && u[0]) {
        errno = 0;
        usec = strtoull(u, &end, 10);
        if (errno != 0 || end == u || *end != '\0' || usec == 0)
            usec = 60000000ULL;
    }
    if (usec > 3600000000ULL)
        usec = 3600000000ULL; /* cap at 1 h */
    interval = usec / 3000; /* send about three times per WatchdogSec */
    if (interval < 100)
        interval = 100;
    if (interval > 600000)
        interval = 600000;
    threshold = usec * 3 / 4000; /* 75% of WatchdogSec */
    if (threshold <= interval)
        threshold = interval * 2;
    *interval_ms = (int64_t)interval;
    *threshold_ms = (int64_t)threshold;
}

static void *watchdog_thread_main(void *arg)
{
    struct watchdog_thread *w = arg;
    int64_t last_send = mono_ms();

    for (;;) {
        int stop;
        int64_t now, age;
        struct timespec delay;

        pthread_mutex_lock(&w->lock);
        stop = w->stop;
        pthread_mutex_unlock(&w->lock);
        if (stop)
            break;
        now = mono_ms();
        age = mw_hb_age_ms();
        if (age >= 0 && age < w->threshold_ms &&
            now - last_send >= w->interval_ms) {
            notify_watchdog();
            last_send = now;
        }
        {
            int64_t sleep_ms = w->interval_ms / 4;

            if (sleep_ms > 100)
                sleep_ms = 100;
            if (sleep_ms < 10)
                sleep_ms = 10;
            delay.tv_sec = (time_t)(sleep_ms / 1000);
            delay.tv_nsec = (long)((sleep_ms % 1000) * 1000000L);
        }
        while (nanosleep(&delay, &delay) != 0 && errno == EINTR)
            ;
    }
    return NULL;
}

/* Returns 0 only when the thread was required and could not be created. */
static int watchdog_start(struct watchdog_thread *w)
{
    int64_t interval = 0, threshold = 0, cap;

    memset(w, 0, sizeof *w);
    if (!notify_configured())
        return 1; /* no systemd notification socket: nothing to keep alive */
    watchdog_timing(&interval, &threshold);
    w->interval_ms = interval;
    w->threshold_ms = threshold;
    cap = threshold / 3;
    if (cap > 10000)
        cap = 10000;
    if (cap < 100)
        cap = 100;
    w->poll_cap_ms = cap;
    if (pthread_mutex_init(&w->lock, NULL) != 0)
        return 0;
    if (pthread_create(&w->tid, NULL, watchdog_thread_main, w) != 0) {
        pthread_mutex_destroy(&w->lock);
        return 0;
    }
    w->started = 1;
    return 1;
}

static void watchdog_stop(struct watchdog_thread *w)
{
    if (!w->started)
        return;
    pthread_mutex_lock(&w->lock);
    w->stop = 1;
    pthread_mutex_unlock(&w->lock);
    (void)pthread_join(w->tid, NULL);
    pthread_mutex_destroy(&w->lock);
    w->started = 0;
}

/* Wall-clock seconds for the unsafe timeline: periods must line up with the
 * event log's timestamps, which are wall-clock, not monotonic. */
static unsigned long long wall_secs(void)
{
    time_t now = time(NULL);

    return now < 0 ? 0 : (unsigned long long)now;
}

/* Why protection is down right now, or 0 when it is up. The kill switch
 * being off counts: nothing is filtering traffic then. A paused switch is
 * armed but deliberately not blocking. Blocked states are safe (traffic is
 * dropped), so they do not count. */
static unsigned unsafe_cause_now(const struct daemon *d)
{
    if (!d->ks_enabled)
        return 2;
    if (mw_ksctl_state(&d->ksctl) == MW_KS_PAUSED_BY_USER)
        return 1;
    return 0;
}

/* Closes or opens the current unsafe period. Called once per loop pass, so
 * every transition (pause, resume, arm, disarm, expiry) is seen right after
 * the command that made it, with no timers of its own. */
static void track_unsafe(struct daemon *d)
{
    unsigned cause = unsafe_cause_now(d);
    unsigned long long now;

    if (cause == d->unsafe_cause)
        return;
    now = wall_secs();
    if (d->unsafe_cause != 0) {
        struct unsafe_period *p =
            &d->unsafe[(d->unsafe_oldest + d->unsafe_count) % MW_UNSAFE_MAX];

        /* The ring keeps the newest MW_UNSAFE_MAX periods: at capacity the
         * oldest slot is overwritten and the start moves past it. */
        if (d->unsafe_count == MW_UNSAFE_MAX) {
            d->unsafe_oldest = (d->unsafe_oldest + 1) % MW_UNSAFE_MAX;
            d->unsafe_count--;
        }
        p->start = d->unsafe_start;
        p->end = now;
        p->cause = d->unsafe_cause;
        d->unsafe_count++;
    }
    d->unsafe_cause = cause;
    d->unsafe_start = cause != 0 ? now : 0;
}

static void log_line(struct daemon *d, mw_log_level level, const char *fmt, ...)
{
    char msg[256];
    va_list ap;
    int n;
    size_t i;

    va_start(ap, fmt);
    n = vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n >= sizeof msg)
        memcpy(msg + sizeof msg - 4, "...", 4); /* visible truncation */
    /* Scrub CR/LF so one entry cannot split stderr or the event log. */
    for (i = 0; msg[i] != '\0'; i++) {
        if (msg[i] == '\n' || msg[i] == '\r')
            msg[i] = ' ';
    }
    mw_log(level, "%s", msg);
    if (d->events)
        (void)mw_eventlog_write(d->events, level, "%s", msg);
}

/* BUG-161: a root-owned local-disarm marker in /run/<slug> is written by
 * steadipiectl disarm before it clears the product table. The daemon must
 * honor it by clearing any concurrently-applied table and disabling the kill
 * switch, instead of re-locking the host on the next state transition or
 * settings sync. Probe failures never disable protection. */
static int local_disarm_marker_present(struct daemon *d)
{
    int fd;
    struct stat st;

    if (d->runtime_dir_fd < 0)
        return 0;
    fd = openat(d->runtime_dir_fd, MW_LOCAL_DISARM_MARKER,
                O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ENOENT)
            return 0;
        return -1;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (st.st_uid != 0 && st.st_uid != geteuid()) || st.st_nlink != 1) {
        (void)close(fd);
        errno = EPERM;
        return -1;
    }
    (void)close(fd);
    return 1;
}

static void local_disarm_marker_remove(struct daemon *d)
{
    if (d->runtime_dir_fd >= 0)
        (void)unlinkat(d->runtime_dir_fd, MW_LOCAL_DISARM_MARKER, 0);
}

static int honor_local_disarm(struct daemon *d)
{
    int marker;
    mw_err crc;

    if (!d || !d->fw)
        return 0;
    marker = local_disarm_marker_present(d);
    if (marker < 0) {
        if (!d->local_disarm_warned) {
            log_line(d, MW_LOG_WARN,
                     "kill switch: cannot inspect local disarm marker: %s",
                     strerror(errno));
            d->local_disarm_warned = 1;
        }
        return 0;
    }
    d->local_disarm_warned = 0;
    if (marker == 0)
        return 0;
    crc = mw_fw_clear(d->fw);
    if (crc != MW_OK) {
        if (!d->local_disarm_clear_warned) {
            log_line(d, MW_LOG_ERROR,
                     "kill switch: cannot clear firewall for local disarm: %s",
                     mw_strerror(crc));
            d->local_disarm_clear_warned = 1;
        }
        return 0;
    }
    d->local_disarm_clear_warned = 0;
    if (!d->ks_enabled && !mw_ksctl_applied(&d->ksctl) &&
        !mw_ksctl_rules_applied(&d->ksctl) && !d->ksctl.resync_pending) {
        local_disarm_marker_remove(d);
        return 0;
    }
    d->ks_enabled = 0;
    d->ksctl.applied = 0;
    d->ksctl.rules_applied = 0;
    d->ksctl.resync_pending = 0;
    d->ksctl.resync_target = MW_KS_RESYNC_NONE;
    d->ks_retry_at = 0;
    d->ks_resync_retry_at = 0;
    d->ks_resync_retry_logged = 0;
    local_disarm_marker_remove(d);
    log_line(d, MW_LOG_WARN,
             "kill switch: local disarm detected; firewall cleared and kill"
             " switch disabled (re-arm in the UI to enable it again)");
    return 1;
}

/* Reset pending-retry bookkeeping whenever the controller pending flag
 * clears; a previously logged failure emits one recovery line regardless of
 * which handler cleared pending. Returns 1 when a local-disarm marker was
 * honored and the kill switch was disabled by it. */
static int ks_sync_cleared(struct daemon *d)
{
    if (honor_local_disarm(d))
        return 1;
    if (d->ksctl.resync_pending)
        return 0;
    if (d->ks_resync_retry_logged)
        log_line(d, MW_LOG_INFO,
                 "kill switch: pending firewall sync retry succeeded");
    d->ks_resync_retry_at = 0;
    d->ks_resync_retry_logged = 0;
    return 0;
}

/* A post-rename directory-fsync failure means the file already holds the new
 * contents; report a warning instead of pretending the save failed. */
static void log_durability_warning(struct daemon *d, const char *what,
                                   mw_err rc)
{
    if (rc == MW_ERR_DURABILITY)
        log_line(d, MW_LOG_WARN, "%s: %s", what, mw_strerror(rc));
}

static mw_err save_config(struct daemon *d);
static int persist_config_reply(struct daemon *d, mw_ipc_conn *conn,
                                uint64_t id);
static mw_err tz_restore_logged(struct daemon *d, const char *why);
static int tz_follow_profile(struct daemon *d, const char *why);
static void allow_clear(struct daemon *d);
static void net_job_cancel(struct daemon *d);
static mw_err apply_rules(struct daemon *d);

/* Endpoints come from argv or IPC, so they are validated before use: https
 * only, bounded length, and no bytes that would break the JSON reply. */
static int has_control_chars(const char *s)
{
    size_t i;

    if (!s)
        return 1;
    for (i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];

        if (c < 0x20 || c == 0x7f)
            return 1;
    }
    return 0;
}

static int endpoint_valid(const char *url)
{
    size_t len, i;

    if (!url || strncmp(url, "https://", 8) != 0)
        return 0;
    len = strlen(url);
    if (len >= MW_ENDPOINT_URL_MAX)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)url[i];

        if (ch <= 0x20 || ch >= 0x7f || ch == '"' || ch == '\\')
            return 0;
    }
    return 1;
}

static int tunnel_present(void)
{
    mw_iface *list = NULL;
    size_t count = 0;
    size_t i;
    int found = 0;

    if (mw_iface_list(&list, &count) != MW_OK)
        return 0;
    for (i = 0; i < count; i++) {
        if (list[i].kind == MW_IFACE_TUNNEL) {
            found = 1;
            break;
        }
    }
    mw_iface_list_free(list);
    return found;
}

static void reply_error_code(struct daemon *d, mw_ipc_conn *conn,
                             uint64_t id, const char *code,
                             const char *message)
{
    char buf[MW_IPC_MAX_ERROR + MW_IPC_MAX_CODE + 96];
    int n;

    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":0,"
                 "\"" MW_IPC_F_CODE "\":\"%s\",\"" MW_IPC_F_ERROR
                 "\":\"%s\"}",
                 (unsigned long long)id, code, message);
    if (n > 0 && (size_t)n < sizeof buf)
        send_reply(d, conn, buf, (size_t)n);
    else if (d)
        log_line(d, MW_LOG_ERROR, "ipc: error reply buffer too small");
}

static void reply_error(struct daemon *d, mw_ipc_conn *conn, uint64_t id,
                        const char *message)
{
    reply_error_code(d, conn, id, MW_IPC_CODE_FAILED, message);
}

/* Writes len bytes of in to out as a JSON string body. Newline, quote and
 * backslash are escaped; other control bytes are dropped. Returns the written
 * length; out is always NUL-terminated. cap must be nonzero. */
static size_t json_escape(char *out, size_t cap, const char *in, size_t len)
{
    size_t i, k, j = 0;

    for (i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)in[i];
        char plain[2] = { (char)ch, '\0' };
        const char *seq = plain;
        size_t seq_len;

        if (ch == '\n')
            seq = "\\n";
        else if (ch == '\t')
            seq = "\\t";
        else if (ch == '\\')
            seq = "\\\\";
        else if (ch == '"')
            seq = "\\\"";
        else if (ch < 0x20)
            continue;
        seq_len = strlen(seq);
        if (seq_len > 2)
            seq_len = 2; /* every sequence above is at most two bytes */
        if (j + seq_len >= cap)
            break;
        for (k = 0; k < seq_len; k++)
            out[j++] = seq[k];
    }
    out[j] = '\0';
    return j;
}

static void reply_events(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    /* Every log byte can become two escaped bytes, so the tail is half the
     * reply string limit. */
    char tail[MW_JSON_STR_MAX / 2];
    char escaped[MW_JSON_STR_MAX];
    char buf[MW_JSON_STR_MAX + 64];
    size_t used = 0;
    int n;

    if (mw_eventlog_tail(d->events, tail, sizeof tail, &used) != MW_OK) {
        reply_error(d, conn, id, "cannot read event log");
        return;
    }
    json_escape(escaped, sizeof escaped, tail, used);

    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_EVENTS "\":\"%s\"}",
                 (unsigned long long)id, escaped);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "event log reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

/* One page of the full log for export. The client drives the offset; the
 * daemon caps the window so a reply always fits the JSON string buffer.
 * Every byte can become two escaped bytes, so MW_JSON_STR_MAX/4 raw bytes
 * always escape into MW_JSON_STR_MAX bytes -- `next` can never claim bytes
 * the chunk did not carry. mw_eventlog_read needs buf_size + 1 storage for
 * its trailing NUL, so `page` below reserves that extra byte. */
#define MW_EVENTLOG_EXPORT_CAP (MW_JSON_STR_MAX / 4)

static void reply_events_export(struct daemon *d, mw_ipc_conn *conn,
                                const mw_json_obj *req, uint64_t id)
{
    char page[MW_EVENTLOG_EXPORT_CAP + 1];
    char escaped[MW_JSON_STR_MAX];
    char buf[MW_JSON_STR_MAX + 96];
    uint64_t offset, next;
    size_t used = 0;
    int n;

    if (!mw_json_uint(req, MW_IPC_F_OFFSET, &offset)) {
        reply_error(d, conn, id, "missing export offset");
        return;
    }
    if (mw_eventlog_read(d->events, offset, page, MW_EVENTLOG_EXPORT_CAP,
                         &used, &next) != MW_OK) {
        reply_error(d, conn, id, "cannot read event log");
        return;
    }
    json_escape(escaped, sizeof escaped, page, used);

    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_CHUNK "\":\"%s\",\"" MW_IPC_F_NEXT "\":%llu}",
                 (unsigned long long)id, escaped,
                 (unsigned long long)next);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "event log reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

/* One line per period, oldest first: "start|end|cause\n". The ongoing
 * period, when any, is last with end = 0. */
static void reply_unsafe_periods(struct daemon *d, mw_ipc_conn *conn,
                                 uint64_t id)
{
    char text[MW_JSON_STR_MAX / 2];
    char escaped[MW_JSON_STR_MAX];
    char buf[MW_JSON_STR_MAX + 64];
    size_t used = 0, i;
    int n, k;

    for (i = 0; i < d->unsafe_count; i++) {
        const struct unsafe_period *p =
            &d->unsafe[(d->unsafe_oldest + i) % MW_UNSAFE_MAX];
        int w = snprintf(text + used, sizeof text - used, "%llu|%llu|%u\n",
                         p->start, p->end, p->cause);

        if (w < 0 || (size_t)w >= sizeof text - used)
            break;
        used += (size_t)w;
    }
    if (d->unsafe_cause != 0) {
        k = snprintf(text + used, sizeof text - used, "%llu|0|%u\n",
                     d->unsafe_start, d->unsafe_cause);
        if (k > 0 && (size_t)k < sizeof text - used)
            used += (size_t)k;
    }
    json_escape(escaped, sizeof escaped, text, used);

    n = snprintf(buf, sizeof buf, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_PERIODS "\":\"%s\"}",
                 (unsigned long long)id, escaped);
    if (n == 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "unsafe periods reply too large");
        return;
    }
    send_reply(d, conn, buf, n);
}

static void reply_settings(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    char ifaces[1024];
    char escaped[2048];
    char buf[MW_JSON_STR_MAX];
    mw_iface *list = NULL;
    size_t count = 0, used = 0, i;
    int n;

    ifaces[0] = '\0';
    if (mw_iface_list(&list, &count) == MW_OK) {
        for (i = 0; i < count && used < sizeof ifaces; i++) {
            n = snprintf(ifaces + used, sizeof ifaces - used, "%s %d\n",
                         list[i].name, (int)list[i].kind);
            if (n < 0 || (size_t)n >= sizeof ifaces - used)
                break;
            used += (size_t)n;
        }
        mw_iface_list_free(list);
    }
    json_escape(escaped, sizeof escaped, ifaces, used);

    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_INTERVAL "\":%lld,\"" MW_IPC_F_ENDPOINT_COUNT "\":%zu",
                 (unsigned long long)id,
                 (long long)(d->check_interval_ms / 1000), d->endpoint_count);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "settings reply too large");
        return;
    }
    used = (size_t)n;

    for (i = 0; i < d->endpoint_count; i++) {
        /* endpoint_valid() keeps URLs free of JSON metacharacters. */
        n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_ENDPOINT_PREFIX "%zu\":\"%s\"",
                     i, d->endpoints[i]);
        if (n < 0 || (size_t)n >= sizeof buf - used) {
            reply_error(d, conn, id, "settings reply too large");
            return;
        }
        used += (size_t)n;
    }

    n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_INTERFACES "\":\"%s\"}",
                 escaped);
    if (n < 0 || (size_t)n >= sizeof buf - used) {
        reply_error(d, conn, id, "settings reply too large");
        return;
    }
    send_reply(d, conn, buf, used + (size_t)n);
}

static void reply_kill_switch_settings(struct daemon *d, mw_ipc_conn *conn,
                                       uint64_t id)
{
    char pin_text[128];
    char buf[2048];
    size_t used = 0;
    int n, i;

    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_ENABLED "\":%d,"
                 "\"" MW_IPC_F_ARM_AT_STARTUP "\":%d,\"" MW_IPC_F_AUTO_RESUME "\":%u,"
                 "\"" MW_IPC_F_BLOCK_ON_STOP "\":%d",
                 (unsigned long long)id, d->ks_enabled, d->arm_at_startup,
                 d->auto_resume, d->block_on_stop);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "settings reply too large");
        return;
    }
    used = (size_t)n;
    /* Persisted kill-switch values are reported even while disabled so a
     * form save never drops the expected IP or pins. */
    n = snprintf(buf + used, sizeof buf - used,
                 ",\"" MW_IPC_F_EXPECTED "\":\"%s\",\"" MW_IPC_F_ALLOW_LAN "\":%d,"
                 "\"" MW_IPC_F_ALLOW_IPV6_TUNNEL "\":%d,\"" MW_IPC_F_PIN_COUNT "\":%zu",
                 d->ks_expected_text, d->nft_cfg.allow_lan,
                 d->nft_cfg.ipv6_allow_tunnel, d->nft_cfg.pin_count);
    if (n < 0 || (size_t)n >= sizeof buf - used) {
        reply_error(d, conn, id, "settings reply too large");
        return;
    }
    used += (size_t)n;
    for (i = 0; i < (int)d->nft_cfg.pin_count; i++) {
        const mw_nft_pin *pin = &d->nft_cfg.pins[i];

        if (mw_nft_pin_format(pin, pin_text, sizeof pin_text) != MW_OK) {
            reply_error(d, conn, id, "invalid firewall pin");
            return;
        }
        n = snprintf(buf + used, sizeof buf - used,
                     ",\"" MW_IPC_F_PIN_PREFIX "%u\":\"%s\"", (unsigned)i, pin_text);
        if (n < 0 || (size_t)n >= sizeof buf - used) {
            reply_error(d, conn, id, "settings reply too large");
            return;
        }
        used += (size_t)n;
    }
    n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_EXEMPT_COUNT "\":%zu",
                 d->nft_cfg.exempt_count);
    if (n < 0 || (size_t)n >= sizeof buf - used) {
        reply_error(d, conn, id, "settings reply too large");
        return;
    }
    used += (size_t)n;
    for (i = 0; i < (int)d->nft_cfg.exempt_count; i++) {
        n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_EXEMPT_PREFIX "%u\":\"%s\"",
                     (unsigned)i, d->nft_cfg.exempt[i]);
        if (n < 0 || (size_t)n >= sizeof buf - used) {
            reply_error(d, conn, id, "settings reply too large");
            return;
        }
        used += (size_t)n;
    }
    if (used + 2 > sizeof buf) {
        reply_error(d, conn, id, "settings reply too large");
        return;
    }
    buf[used++] = '}';
    buf[used] = '\0';
    send_reply(d, conn, buf, used);
}

/* A cached verdict is current only while its checked address is still the
 * daemon's known public IP. Endpoint removal/IP changes clear it explicitly;
 * this guard also covers any racing reply. */
static int reputation_current(const struct daemon *d)
{
    return d && d->reputation_enabled && d->reputation.at != 0 &&
           (d->state.flags & MW_IPSTATE_VALID) != 0 &&
           d->reputation.ip[0] &&
           strcmp(d->reputation.ip, d->state.ip.address) == 0;
}

/* The stored verdict is OFF (the zero value) until the first check runs, so
 * an enabled daemon that has not checked yet reports unknown, not off. */
static const char *reputation_name(const struct daemon *d)
{
    if (!d->reputation_enabled)
        return "off";
    if (d->reputation.state == MW_REPUTATION_OFF || !reputation_current(d))
        return mw_reputation_state_name(MW_REPUTATION_UNKNOWN);
    return mw_reputation_state_name(d->reputation.state);
}

static void reply_reconnect_settings(struct daemon *d, mw_ipc_conn *conn,
                                     uint64_t id)
{
    char buf[2048];
    char arg[MW_RECONNECT_ARG_MAX * 2 + 2];
    unsigned long long now = (unsigned long long)(mono_ms() / 1000);
    unsigned long long age = 0;
    size_t used;
    size_t i;
    int n;

    if (d->reconnect.last_at != 0 && now > d->reconnect.last_at)
        age = now - d->reconnect.last_at;
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_ENABLED "\":%d,\"" MW_IPC_F_ARGC "\":%zu,"
                 "\"" MW_IPC_F_ATTEMPTS "\":%u,\"" MW_IPC_F_LAST_OK "\":%d,\"" MW_IPC_F_LAST_AGE "\":%llu",
                 (unsigned long long)id, d->reconnect.enabled,
                 d->reconnect.argc, d->reconnect.attempts,
                 d->reconnect.last_ok, age);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "reconnect settings reply too large");
        return;
    }
    used = (size_t)n;
    for (i = 0; i < d->reconnect.argc; i++) {
        json_escape(arg, sizeof arg, d->reconnect.args[i],
                    strlen(d->reconnect.args[i]));
        n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_ARG_PREFIX "%zu\":\"%s\"", i,
                     arg);
        if (n < 0 || (size_t)n >= sizeof buf - used) {
            reply_error(d, conn, id, "reconnect settings reply too large");
            return;
        }
        used += (size_t)n;
    }
    if (used + 2 > sizeof buf) {
        reply_error(d, conn, id, "reconnect settings reply too large");
        return;
    }
    buf[used++] = '}';
    buf[used] = '\0';
    send_reply(d, conn, buf, used);
}

static int reconnect_peer_allowed(mw_ipc_conn *conn);

/* Runs the command now, because the owner asked from the settings screen.
 * The kill switch state is not consulted: this is a test of the command. */
static void handle_reconnect_run(struct daemon *d, mw_ipc_conn *conn,
                                 uint64_t id)
{
    unsigned long long now = (unsigned long long)(mono_ms() / 1000);
    char buf[96];
    int ok, n;

    if (!reconnect_peer_allowed(conn)) {
        reply_error_code(d, conn, id, MW_IPC_CODE_COMMAND_NOT_ALLOWED,
                         "reconnect command requires root");
        return;
    }
    if (d->reconnect.argc == 0) {
        reply_error(d, conn, id, "no reconnect command is set");
        return;
    }
    if (!d->reconnect.enabled) {
        reply_error(d, conn, id, "reconnect command is disabled");
        return;
    }
    ok = mw_reconnect_run(&d->reconnect, now);
    log_line(d, ok ? MW_LOG_INFO : MW_LOG_WARN,
             "reconnect command run on request: %s", ok ? "ok" : "failed");
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_EXIT_OK "\":%d}",
                 (unsigned long long)id, ok);
    if (n > 0 && (size_t)n < sizeof buf)
        send_reply(d, conn, buf, (size_t)n);
    else
        reply_error(d, conn, id, "reconnect reply too large");
}

/* Version handshake (D1): the client sends its protocol version and gets the
 * daemon's protocol version and product version back. A protocol mismatch is
 * an error reply that still carries both daemon versions so the UI can show
 * the exact "restart the app or service" state. */
static void reply_hello(struct daemon *d, mw_ipc_conn *conn,
                        const mw_json_obj *req, uint64_t id)
{
    uint64_t protocol = 0;
    char buf[MW_IPC_MAX_VERSION + MW_IPC_MAX_ERROR + 128];
    int n;

    if (!mw_json_uint(req, MW_IPC_F_PROTOCOL, &protocol) ||
        protocol != MW_IPC_PROTO_VERSION) {
        n = snprintf(buf, sizeof buf,
                     "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":0,"
                     "\"" MW_IPC_F_CODE "\":\"" MW_IPC_CODE_VERSION_MISMATCH
                     "\",\"" MW_IPC_F_ERROR "\":\""
                     MW_IPC_ERR_VERSION_MISMATCH "\",\""
                     MW_IPC_F_PROTOCOL "\":%d,\"" MW_IPC_F_VERSION
                     "\":\"%s\"}",
                     (unsigned long long)id, (int)MW_IPC_PROTO_VERSION,
                     mw_version());
    } else {
        n = snprintf(buf, sizeof buf,
                     "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,"
                     "\"" MW_IPC_F_PROTOCOL "\":%d,\"" MW_IPC_F_VERSION
                     "\":\"%s\"}",
                     (unsigned long long)id, (int)MW_IPC_PROTO_VERSION,
                     mw_version());
    }
    if (n <= 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "hello reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

static void reply_status(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    char buf[4096];
    char loc[MW_GEO_LOC_MAX];
    const mw_geo *geo = d->geo_valid ? &d->geo : NULL;
    size_t used;
    int n;

    if ((d->state.flags & MW_IPSTATE_VALID) != 0) {
        n = snprintf(buf, sizeof buf,
                     "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_PID "\":%ld,\"" MW_IPC_F_VERSION "\":\"%s\","
                     "\"" MW_IPC_F_STATUS "\":\"running\",\"" MW_IPC_F_IP "\":\"%s\",\"" MW_IPC_F_FAMILY "\":%d,"
                     "\"" MW_IPC_F_TUNNEL "\":%d,\"" MW_IPC_F_SINCE "\":%llu",
                     (unsigned long long)id, (long)getpid(), mw_version(),
                     d->state.ip.address, (int)d->state.ip.family,
                     d->state.tunnel,
                     (unsigned long long)d->state.changed_at);
    } else {
        n = snprintf(buf, sizeof buf,
                     "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_PID "\":%ld,\"" MW_IPC_F_VERSION "\":\"%s\","
                     "\"" MW_IPC_F_STATUS "\":\"running\",\"" MW_IPC_F_IP "\":\"\",\"" MW_IPC_F_FAMILY "\":0,"
                     "\"" MW_IPC_F_TUNNEL "\":0,\"" MW_IPC_F_SINCE "\":0",
                     (unsigned long long)id, (long)getpid(), mw_version());
    }
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "status reply too large");
        return;
    }
    used = (size_t)n;

    if (geo && mw_geo_has_data(geo)) {
        if (geo->has_coords) {
            if (snprintf(loc, sizeof loc, "%.6f,%.6f", geo->lat, geo->lon) < 0)
                loc[0] = '\0';
        } else {
            loc[0] = '\0';
        }
        n = snprintf(buf + used, sizeof buf - used,
                     ",\"" MW_IPC_F_COUNTRY "\":\"%s\",\"" MW_IPC_F_REGION "\":\"%s\",\"" MW_IPC_F_CITY "\":\"%s\","
                     "\"" MW_IPC_F_TIMEZONE "\":\"%s\",\"" MW_IPC_F_LOC "\":\"%s\"",
                     geo->country, geo->region, geo->city, geo->timezone, loc);
        if (n < 0 || (size_t)n >= sizeof buf - used) {
            reply_error(d, conn, id, "status reply too large");
            return;
        }
        used += (size_t)n;
    }

    if (d->ks_enabled) {
        n = snprintf(buf + used, sizeof buf - used,
                     ",\"" MW_IPC_F_KILLSWITCH "\":\"%s\",\"" MW_IPC_F_EXPECTED "\":\"%s\"",
                     mw_ks_state_name(mw_ksctl_state(&d->ksctl)),
                     mw_ksctl_expected(&d->ksctl)->address);
        if (n < 0 || (size_t)n >= sizeof buf - used) {
            reply_error(d, conn, id, "status reply too large");
            return;
        }
        used += (size_t)n;
        /* D5a truth check: report the firewall's own probed state
         * alongside the kill-switch state machine's belief, so a caller
         * (and the dashboard) can tell "armed, verified" from "armed,
         * unverified" instead of only ever trusting what the daemon
         * thinks it applied. mw_fw_is_armed() itself distinguishes a real
         * absence from a probe failure (BUG-133); a probe failure must
         * never be reported as a confident armed/unarmed answer. */
        {
            int fw_real_armed = 0;
            mw_err fw_rc = d->fw ? mw_fw_is_armed(d->fw, &fw_real_armed)
                                 : MW_ERR_INVALID;

            n = snprintf(buf + used, sizeof buf - used,
                         ",\"" MW_IPC_F_FW_TRUTH "\":\"%s\"",
                         fw_rc != MW_OK ? "unknown"
                                        : (fw_real_armed ? "armed" : "unarmed"));
            if (n < 0 || (size_t)n >= sizeof buf - used) {
                reply_error(d, conn, id, "status reply too large");
                return;
            }
            used += (size_t)n;
        }
        {
            unsigned long long until = mw_ks_pause_until(&d->ksctl.ks);

            if (until != 0) {
                unsigned long long now =
                    (unsigned long long)(mono_ms() / 1000);
                unsigned long long remaining = until > now ? until - now : 0;

                n = snprintf(buf + used, sizeof buf - used,
                             ",\"" MW_IPC_F_PAUSE_SECONDS "\":%llu", remaining);
                if (n < 0 || (size_t)n >= sizeof buf - used) {
                    reply_error(d, conn, id, "status reply too large");
                    return;
                }
                used += (size_t)n;
            }
            if (mw_ks_panic_latched(&d->ksctl.ks)) {
                n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_PANIC "\":1");
                if (n < 0 || (size_t)n >= sizeof buf - used) {
                    reply_error(d, conn, id, "status reply too large");
                    return;
                }
                used += (size_t)n;
            }
        }
    }

    /* D5b DNS takeover truth check: the same honest signal dns-settings and
     * dns-error already expose (dns_takeover_state_name over dns_status_view,
     * see the D5a fw_truth precedent above), now also riding along on the
     * ordinary status poll the dashboard already does -- so a DNS takeover
     * problem is visible without opening Settings -> DNS or running the leak
     * self-test. Only emitted when a takeover was actually requested, so its
     * mere presence on the dashboard already means "this applies to you"
     * (DESIGN 5.2: cards only for data the daemon reported). Early startup
     * recovery failures also surface here even when takeover is not currently
     * requested, so a crash-left resolver state cannot sit silently degraded.
     * This reuses the daemon's own last-apply bookkeeping (dns_status_view),
     * the same source dns-settings/dns-error already trust; it is not a fresh
     * re-probe of the live resolv.conf/NetworkManager/resolvectl state on
     * every poll -- doing that would add real IO/exec to every status request
     * and is a bigger architectural step needing its own sign-off (see
     * completion report). */
    {
        struct dns_status_view dv;

        dns_status_view(d, &dv);
        if (d->dns_takeover || dv.degraded) {
            n = snprintf(buf + used, sizeof buf - used,
                         ",\"" MW_IPC_F_DNS_TRUTH "\":\"%s\"",
                         dns_takeover_state_name(&dv));
            if (n < 0 || (size_t)n >= sizeof buf - used) {
                reply_error(d, conn, id, "status reply too large");
                return;
            }
            used += (size_t)n;
        }
    }

    /* D5c truth check: when this daemon applied a timezone change, report
     * whether an independent live read (the same backend->get() tz-status
     * already uses, see reply_tz_status) still agrees with what it thinks
     * it applied, mirroring the D5a fw_truth / D5b dns_truth precedent --
     * the daemon's own belief (d->tz.applied) is never trusted blindly.
     * "unknown" means the live read itself failed (not that it disagrees);
     * only emitted when mw_tz_changed() is true, so its mere presence means
     * "this applies to you" (DESIGN 5.2). */
    if (mw_tz_changed(&d->tz)) {
        char live[MW_TZ_ID_MAX] = "";
        mw_err tz_rc = d->tz.backend && d->tz.backend->get
                           ? d->tz.backend->get(live, sizeof live)
                           : MW_ERR_INVALID;
        const char *tz_truth = tz_rc != MW_OK
                                    ? "unknown"
                                    : (strcmp(live, d->tz.applied) == 0
                                           ? "match"
                                           : "mismatch");

        n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_TZ_TRUTH "\":\"%s\"",
                     tz_truth);
        if (n < 0 || (size_t)n >= sizeof buf - used) {
            reply_error(d, conn, id, "status reply too large");
            return;
        }
        used += (size_t)n;
    }

    /* D5d-2/D5e-2 truth checks: one shared live-ruleset capture produces
     * both the baseline facts truth and the embedded per-app cgroup rules
     * truth. Each is emitted only when its plane is supposed to be active. */
    {
        const char *ruleset_truth;
        const char *app_rules_truth;

        mw_ksctl_rules_truth_pair(&d->ksctl, &ruleset_truth,
                                  &app_rules_truth);
        if (!d->ks_enabled)
            app_rules_truth = NULL;
        if (ruleset_truth) {
            n = snprintf(buf + used, sizeof buf - used,
                         ",\"" MW_IPC_F_RULESET_TRUTH "\":\"%s\"", ruleset_truth);
            if (n < 0 || (size_t)n >= sizeof buf - used) {
                reply_error(d, conn, id, "status reply too large");
                return;
            }
            used += (size_t)n;
        }
        if (app_rules_truth) {
            n = snprintf(buf + used, sizeof buf - used,
                         ",\"" MW_IPC_F_APP_RULES_TRUTH "\":\"%s\"", app_rules_truth);
            if (n < 0 || (size_t)n >= sizeof buf - used) {
                reply_error(d, conn, id, "status reply too large");
                return;
            }
            used += (size_t)n;
        }
        /* Cgroup-directory existence is only relevant when app firewall
         * rules are actually applicable: kill switch enabled, backend
         * supports live read, rules configured and a ruleset applied
         * (app_rules_truth is non-NULL in exactly those states). */
        if (app_rules_truth) {
            const char *cg_truth =
                mw_rules_cgroup_dirs_truth(&d->rules, d->cgroup_root);

            if (cg_truth) {
                n = snprintf(buf + used, sizeof buf - used,
                             ",\"" MW_IPC_F_CGROUP_DIRS_TRUTH "\":\"%s\"", cg_truth);
                if (n < 0 || (size_t)n >= sizeof buf - used) {
                    reply_error(d, conn, id, "status reply too large");
                    return;
                }
                used += (size_t)n;
            }
        }
    }
    {
        const mw_rule_set *active_rules =
            mw_history_unlocked(&d->history) ? &d->rules : NULL;
        int has_dns_rule = 0;

        if (active_rules) {
            size_t ri;

            for (ri = 0; ri < active_rules->count; ri++) {
                if (active_rules->items[ri].match == MW_RULE_SITE ||
                    active_rules->items[ri].match == MW_RULE_DOMAIN) {
                    has_dns_rule = 1;
                    break;
                }
            }
        }
        if (d->dns || has_dns_rule) {
            const char *ip = (d->state.flags & MW_IPSTATE_VALID)
                                 ? d->state.ip.address
                                 : "";
            const char *country = d->geo_valid ? d->geo.country : "";
            const char *dns_rules_truth =
                mw_dns_rules_truth(d->dns, active_rules, &d->profiles, ip,
                                   country);

            if (dns_rules_truth) {
                n = snprintf(buf + used, sizeof buf - used,
                             ",\"" MW_IPC_F_DNS_RULES_TRUTH "\":\"%s\"",
                             dns_rules_truth);
                if (n < 0 || (size_t)n >= sizeof buf - used) {
                    reply_error(d, conn, id, "status reply too large");
                    return;
                }
                used += (size_t)n;
            }
        }
    }

    /* Reputation rides along so the dashboard can warn about a flagged IP
     * without another round trip. The detail is the server's first line,
     * already sanitized when stored; it is escaped again here. */
    {
        const char *state = reputation_name(d);

        n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_REPUTATION "\":\"%s\"",
                     state);
        if (n < 0 || (size_t)n >= sizeof buf - used) {
            reply_error(d, conn, id, "status reply too large");
            return;
        }
        used += (size_t)n;
        if (reputation_current(d) &&
            d->reputation.state == MW_REPUTATION_FLAGGED &&
            d->reputation.detail[0]) {
            char detail[MW_REPUTATION_DETAIL_MAX * 2 + 2];

            json_escape(detail, sizeof detail, d->reputation.detail,
                        strlen(d->reputation.detail));
            n = snprintf(buf + used, sizeof buf - used,
                         ",\"" MW_IPC_F_REPUTATION_DETAIL "\":\"%s\"", detail);
            if (n < 0 || (size_t)n >= sizeof buf - used) {
                reply_error(d, conn, id, "status reply too large");
                return;
            }
            used += (size_t)n;
        }
    }

    {
        static const struct {
            unsigned bit;
            const char *flag;
        } overrides[] = {
            { MW_OVR_INTERVAL,      "--interval" },
            { MW_OVR_ENDPOINT,      "--endpoint" },
            { MW_OVR_GEO_URL,       "--geo-url" },
            { MW_OVR_GEO_DB,        "--geo-db" },
            { MW_OVR_DNS_LISTEN,    "--dns-listen" },
            { MW_OVR_DNS_UPSTREAM,  "--dns-upstream" },
            { MW_OVR_DNS_DOH,       "--dns-doh" },
            { MW_OVR_DNS_DOT,       "--dns-dot" },
            { MW_OVR_DNS_TAKEOVER,  "--dns-takeover" },
            { MW_OVR_EXPECT_IP,     "--expect-ip" },
            { MW_OVR_PIN,           "--pin" },
            { MW_OVR_ALLOW_LAN,     "--allow-lan" },
            { MW_OVR_ALLOW_IPV6,    "--allow-ipv6-tunnel" },
            { MW_OVR_AUTO_RESUME,   "--auto-resume" },
            { MW_OVR_BLOCK_ON_STOP, "--block-on-stop" },
        };
        size_t oi;
        int first = 1;

        n = snprintf(buf + used, sizeof buf - used,
                     ",\"" MW_IPC_F_FLAG_OVERRIDES "\":\"");
        if (n <= 0 || (size_t)n >= sizeof buf - used) {
            reply_error(d, conn, id, "status reply too large");
            return;
        }
        used += (size_t)n;
        for (oi = 0; oi < sizeof overrides / sizeof overrides[0]; oi++) {
            if ((d->flag_overrides & overrides[oi].bit) == 0)
                continue;
            n = snprintf(buf + used, sizeof buf - used, "%s%s",
                         first ? "" : ",", overrides[oi].flag);
            if (n <= 0 || (size_t)n >= sizeof buf - used) {
                reply_error(d, conn, id, "status reply too large");
                return;
            }
            used += (size_t)n;
            first = 0;
        }
        n = snprintf(buf + used, sizeof buf - used, "\"}");
        if (n <= 0 || (size_t)n >= sizeof buf - used) {
            reply_error(d, conn, id, "status reply too large");
            return;
        }
        send_reply(d, conn, buf, used + (size_t)n);
        return;
    }
}

static void reply_ok(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    char buf[64];
    int n = snprintf(buf, sizeof buf, "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1}",
                     (unsigned long long)id);

    if (n > 0 && (size_t)n < sizeof buf)
        send_reply(d, conn, buf, (size_t)n);
    else
        reply_error(d, conn, id, "reply too large");
}

/* Applies settings from IPC atomically: everything is validated into locals
 * before the daemon state changes. */
static void handle_settings(struct daemon *d, mw_ipc_conn *conn,
                            const mw_json_obj *req, uint64_t id)
{
    char urls[MW_ENDPOINT_MAX][MW_ENDPOINT_URL_MAX];
    char key[24];
    uint64_t interval, count, i;
    int endpoints_changed;
    char old_endpoint_text[MW_ENDPOINT_MAX][MW_ENDPOINT_URL_MAX];
    size_t old_count = d->endpoint_count;
    int64_t old_interval = d->check_interval_ms;
    int64_t old_next_check = d->next_check;
    mw_err prc;

    if (!mw_json_uint(req, MW_IPC_F_INTERVAL, &interval) ||
        interval < MW_POLL_MIN_S || interval > MW_POLL_MAX_S) {
        reply_error(d, conn, id, "interval out of range");
        return;
    }
    if (!mw_json_uint(req, MW_IPC_F_ENDPOINT_COUNT, &count) ||
        count > MW_ENDPOINT_MAX) {
        reply_error(d, conn, id, "bad endpoint count");
        return;
    }
    for (i = 0; i < count; i++) {
        const char *url;

        (void)snprintf(key, sizeof key, MW_IPC_F_ENDPOINT_PREFIX "%u", (unsigned)i);
        url = mw_json_str(req, key);
        if (!endpoint_valid(url)) {
            reply_error(d, conn, id, "endpoint must be an https:// URL");
            return;
        }
        (void)snprintf(urls[i], sizeof urls[i], "%s", url);
    }
    endpoints_changed = d->endpoint_count != (size_t)count;
    for (i = 0; i < (size_t)count && !endpoints_changed; i++) {
        if (strcmp(d->endpoint_text[i], urls[i]) != 0)
            endpoints_changed = 1;
    }
    memcpy(old_endpoint_text, d->endpoint_text, sizeof old_endpoint_text);
    for (i = 0; i < count; i++) {
        (void)snprintf(d->endpoint_text[i], MW_ENDPOINT_URL_MAX, "%s",
                       urls[i]);
        d->endpoints[i] = d->endpoint_text[i];
    }
    d->endpoint_count = count;
    d->check_interval_ms = (int64_t)interval * 1000;
    d->next_check = d->endpoint_count ? mono_ms() : 0;
    prc = save_config(d);
    if (!mw_err_committed(prc)) {
        memcpy(d->endpoint_text, old_endpoint_text, sizeof old_endpoint_text);
        d->endpoint_count = old_count;
        for (i = 0; i < MW_ENDPOINT_MAX; i++)
            d->endpoints[i] = d->endpoint_text[i];
        d->check_interval_ms = old_interval;
        d->next_check = old_next_check;
        reply_error(d, conn, id, "cannot save settings");
        return;
    }
    log_line(d, MW_LOG_INFO,
             "settings changed over ipc: %zu endpoint(s), interval %llu s",
             d->endpoint_count, (unsigned long long)interval);
    if (endpoints_changed) {
        /* The old public IP came from the old endpoint set. Never keep it
         * (or its geo/reputation verdict) after endpoints are removed or
         * replaced. Bump ip_gen so an in-flight fetch for the old set cannot
         * repopulate it; only a failure is still forwarded to the kill
         * switch as fail-closed connection loss (apply_ip_result's error
         * path). With replacement endpoints, cancel the old worker so the
         * fresh fetch starts immediately. */
        int had_ip = (d->state.flags & MW_IPSTATE_VALID) != 0;

        d->ip_gen++;
        /* Replacement endpoints start fresh immediately. With zero endpoints
         * keep only an in-flight IP worker so its failure can still trip the
         * kill switch fail-closed; cancel stale GEO/REP workers whose
         * generations were just bumped (results would be ignored anyway). */
        if (d->endpoint_count > 0 ||
            (d->check_running && d->check_kind != MW_NET_JOB_IP)) {
            int resched = d->check_reschedule;

            net_job_cancel(d);
            d->check_reschedule = resched;
        }
        d->geo_pending = 0;
        d->rep_pending = 0;
        memset(&d->state, 0, sizeof d->state);
        memset(&d->geo, 0, sizeof d->geo);
        d->geo_valid = 0;
        d->geo_gen++;
        memset(&d->reputation, 0, sizeof d->reputation);
        d->rep_gen++;
        allow_clear(d);
        if (had_ip)
            log_line(d, MW_LOG_INFO,
                     "public IP state cleared: endpoint settings changed");
        apply_rules(d);
    }
    reply_ok(d, conn, id);
}

static mw_err apply_rules(struct daemon *d);
static mw_err sync_fw_config(struct daemon *d);

static void handle_kill_switch_settings(struct daemon *d, mw_ipc_conn *conn,
                                        const mw_json_obj *req, uint64_t id)
{
    mw_public_ip expected;
    mw_nft_config cfg;
    uint64_t enabled, count, i, auto_resume;
    uint64_t block_on_stop = (uint64_t)d->block_on_stop;
    uint64_t arm_at_startup = (uint64_t)d->arm_at_startup;
    const char *expected_text;
    int have_expected = 0;
    mw_ksctl old_ksctl;
    mw_nft_config old_nft_cfg;
    int old_ks_enabled;
    unsigned old_auto_resume;
    int old_block_on_stop;
    int old_arm_at_startup;
    int old_ks_config_dirty;
    char old_expected_text[sizeof d->ks_expected_text];
    int64_t old_next_check;
    int64_t old_resync_retry_at;
    int old_resync_retry_logged;
    mw_err rc;

    if (!mw_json_uint(req, MW_IPC_F_ENABLED, &enabled) || enabled > 1 ||
        !mw_json_uint(req, MW_IPC_F_AUTO_RESUME, &auto_resume) ||
        auto_resume > MW_KS_AUTO_RESUME_MAX)
        { reply_error(d, conn, id, "invalid kill switch settings"); return; }
    if (mw_json_str(req, MW_IPC_F_BLOCK_ON_STOP) != NULL ||
        (mw_json_uint(req, MW_IPC_F_BLOCK_ON_STOP, &block_on_stop) &&
         block_on_stop > 1))
        { reply_error(d, conn, id, "invalid stop setting"); return; }
    if (mw_json_str(req, MW_IPC_F_ARM_AT_STARTUP) != NULL ||
        (mw_json_uint(req, MW_IPC_F_ARM_AT_STARTUP, &arm_at_startup) &&
         arm_at_startup > 1))
        { reply_error(d, conn, id, "invalid startup setting"); return; }

    expected_text = mw_json_str(req, MW_IPC_F_EXPECTED);
    if (expected_text && expected_text[0] != '\0') {
        if (mw_ip_parse(expected_text, strlen(expected_text), &expected) !=
            MW_OK) {
            reply_error(d, conn, id, "invalid expected IP");
            return;
        }
        have_expected = 1;
    } else if (enabled) {
        reply_error(d, conn, id, "invalid expected IP");
        return;
    }

    cfg = d->nft_cfg;
    if (!mw_json_uint(req, MW_IPC_F_ALLOW_LAN, &i) || i > 1)
        { reply_error(d, conn, id, "invalid LAN setting"); return; }
    cfg.allow_lan = (int)i;
    if (!mw_json_uint(req, MW_IPC_F_ALLOW_IPV6_TUNNEL, &i) || i > 1)
        { reply_error(d, conn, id, "invalid IPv6 setting"); return; }
    cfg.ipv6_allow_tunnel = (int)i;
    if (!mw_json_uint(req, MW_IPC_F_PIN_COUNT, &count) || count > MW_NFT_MAX_PINS)
        { reply_error(d, conn, id, "bad pinned endpoint count"); return; }

    cfg.pin_count = 0;
    for (i = 0; i < count; i++) {
        char key[32];
        const char *text;

        (void)snprintf(key, sizeof key, MW_IPC_F_PIN_PREFIX "%llu", (unsigned long long)i);
        text = mw_json_str(req, key);
        if (!text || mw_nft_pin_parse(text, &cfg.pins[cfg.pin_count]) != MW_OK)
            { reply_error(d, conn, id, "invalid pinned endpoint"); return; }
        cfg.pin_count++;
    }

    /* Replace-all, like pins. Absent means no exemption: protect everything. */
    if (!mw_json_uint(req, MW_IPC_F_EXEMPT_COUNT, &count))
        count = 0;
    if (count > MW_NFT_MAX_EXEMPT)
        { reply_error(d, conn, id, "bad exempt interface count"); return; }
    cfg.exempt_count = 0;
    for (i = 0; i < count; i++) {
        char key[32];
        const char *name;

        (void)snprintf(key, sizeof key, MW_IPC_F_EXEMPT_PREFIX "%llu", (unsigned long long)i);
        name = mw_json_str(req, key);
        if (!name || !mw_nft_ifname_valid(name))
            { reply_error(d, conn, id, "invalid exempt interface"); return; }
        (void)snprintf(cfg.exempt[cfg.exempt_count], MW_NFT_IFNAME_MAX, "%s",
                       name);
        cfg.exempt_count++;
    }

    old_ksctl = d->ksctl;
    old_nft_cfg = d->nft_cfg;
    old_ks_enabled = d->ks_enabled;
    old_auto_resume = d->auto_resume;
    old_block_on_stop = d->block_on_stop;
    old_arm_at_startup = d->arm_at_startup;
    old_ks_config_dirty = d->ks_config_dirty;
    (void)snprintf(old_expected_text, sizeof old_expected_text, "%s",
                   d->ks_expected_text);
    old_next_check = d->next_check;
    old_resync_retry_at = d->ks_resync_retry_at;
    old_resync_retry_logged = d->ks_resync_retry_logged;

    if (enabled) {
        if (!d->ks_enabled) {
            rc = mw_ksctl_init(&d->ksctl, d->fw, &cfg, &expected,
                               (unsigned)auto_resume);
            if (rc != MW_OK) {
                ks_sync_cleared(d);
                log_line(d, MW_LOG_ERROR,
                         "cannot arm kill switch: %s", mw_strerror(rc));
                reply_error(d, conn, id, "cannot arm kill switch");
                return;
            }
            d->ks_enabled = 1;
            if (ks_sync_cleared(d)) {
                /* A local disarm marker appeared during init and was
                 * honored; never overwrite its disabled state. */
                log_line(d, MW_LOG_WARN,
                         "kill switch: arming superseded by local disarm");
                reply_error(d, conn, id, "local disarm in progress");
                return;
            }
            apply_rules(d); /* ksctl_init reset controller; restore user rules */
            if (!d->ks_enabled) {
                /* A local disarm marker arrived during apply_rules() and was
                 * honored; never overwrite that disabled state. */
                log_line(d, MW_LOG_WARN,
                         "kill switch: arming superseded by local disarm");
                reply_error(d, conn, id, "local disarm in progress");
                return;
            }
        } else {
            const mw_public_ip *old_expected = mw_ksctl_expected(&d->ksctl);
            const mw_public_ip *observed = NULL;
            mw_ks_result ks;
            int expected_changed =
                old_expected->family != expected.family ||
                strcmp(old_expected->address, expected.address) != 0;

            if (expected_changed && (d->state.flags & MW_IPSTATE_VALID) != 0)
                observed = &d->state.ip;
            rc = mw_ksctl_reconfigure_observe(
                &d->ksctl, &cfg, &expected, (unsigned)auto_resume, observed,
                (unsigned long long)(mono_ms() / 1000),
                observed ? &ks : NULL);
            ks_sync_cleared(d);
            if (rc != MW_OK) {
                log_line(d, MW_LOG_ERROR,
                         "cannot update kill switch settings: %s",
                         mw_strerror(rc));
                reply_error(d, conn, id, "cannot update kill switch");
                return;
            }
            if (!d->ks_enabled) {
                log_line(d, MW_LOG_WARN,
                         "kill switch: update superseded by local disarm");
                reply_error(d, conn, id, "local disarm in progress");
                return;
            }
            if (observed && ks.changed)
                log_line(d, ks.to == MW_KS_ARMED_OK ? MW_LOG_INFO
                                                     : MW_LOG_WARN,
                         "kill switch: %s -> %s after expected IP change",
                         mw_ks_state_name(ks.from), mw_ks_state_name(ks.to));
            if (expected_changed && d->endpoint_count > 0)
                d->next_check = mono_ms();
        }
    } else {
        if (d->fw) {
            mw_err frc = mw_fw_clear(d->fw);

            if (frc != MW_OK) {
                log_line(d, MW_LOG_ERROR,
                         "kill switch: cannot remove firewall rules: %s",
                         mw_strerror(frc));
                reply_error(d, conn, id, "cannot disable kill switch");
                return;
            }
        }
        d->ks_enabled = 0;
        d->ksctl.applied = 0;
        d->ksctl.rules_applied = 0;
        d->ksctl.resync_pending = 0;
        d->ksctl.resync_target = MW_KS_RESYNC_NONE;
        ks_sync_cleared(d);
    }

    d->nft_cfg = cfg;
    d->auto_resume = (unsigned)auto_resume;
    d->block_on_stop = (int)block_on_stop;
    d->arm_at_startup = (int)arm_at_startup;
    if (have_expected)
        (void)snprintf(d->ks_expected_text, sizeof d->ks_expected_text,
                       "%s", expected.address);
    d->ks_config_dirty = 1;
    rc = save_config(d);
    if (!mw_err_committed(rc)) {
        mw_err rrc = MW_OK;
        int new_applied = d->ks_enabled ? d->ksctl.applied : 0;
        int new_rules = d->ks_enabled ? d->ksctl.rules_applied : 0;

        d->ksctl = old_ksctl;
        d->nft_cfg = old_nft_cfg;
        d->ks_enabled = old_ks_enabled;
        d->auto_resume = old_auto_resume;
        d->block_on_stop = old_block_on_stop;
        d->arm_at_startup = old_arm_at_startup;
        d->ks_config_dirty = old_ks_config_dirty;
        (void)snprintf(d->ks_expected_text, sizeof d->ks_expected_text,
                       "%s", old_expected_text);
        d->next_check = old_next_check;
        d->ks_resync_retry_at = old_resync_retry_at;
        d->ks_resync_retry_logged = old_resync_retry_logged;
        if (old_ks_enabled)
            rrc = mw_ksctl_set_config(&d->ksctl, &old_nft_cfg);
        else if (d->fw) {
            rrc = mw_fw_clear(d->fw);
            if (rrc != MW_OK) {
                /* The attempted arming may have left rules installed. Keep
                 * a controller binding with an explicit CLEAR retry so the
                 * main loop (and clean stop) cannot forget the residual
                 * table while reporting disarmed forever. */
                d->ksctl.fw = d->fw;
                d->ksctl.applied = new_applied;
                d->ksctl.rules_applied = new_rules;
                d->ksctl.resync_pending = 1;
                d->ksctl.resync_target = MW_KS_RESYNC_CLEAR;
                d->ks_resync_retry_at = mono_ms() + 1000;
            }
        }
        if (rrc != MW_OK) {
            log_line(d, MW_LOG_ERROR,
                     "kill switch: rollback after save failure failed: %s",
                     mw_strerror(rrc));
            if (d->ksctl.resync_pending)
                d->ks_resync_retry_at = mono_ms() + 1000;
        }
        reply_error(d, conn, id, "cannot save settings");
        return;
    }
    log_line(d, MW_LOG_INFO,
             "kill switch settings changed over ipc: enabled=%llu,"
             " arm_at_startup=%llu, pins=%zu, exempt=%zu, block_on_stop=%d",
             (unsigned long long)enabled,
             (unsigned long long)arm_at_startup, cfg.pin_count,
             cfg.exempt_count, d->block_on_stop);
    reply_ok(d, conn, id);
}

/* A root daemon must not execute a reconnect argv configured by an
 * unprivileged allowlisted user: exec runs as UID 0. Non-root daemons already
 * execute reconnect commands with the caller's own privilege, so the peer uid
 * check is only needed when the daemon itself is root. */
static int reconnect_peer_allowed(mw_ipc_conn *conn)
{
    const mw_ipc_peer *peer = mw_ipc_conn_peer(conn);

    return geteuid() != 0 || (peer && peer->uid == 0);
}

/* Reconnect command settings (M11.3). The command is an argv array, never a
 * shell string, so nothing is parsed or expanded. */
static void handle_reconnect_settings(struct daemon *d, mw_ipc_conn *conn,
                                      const mw_json_obj *req, uint64_t id)
{
    const char *args[MW_RECONNECT_MAX_ARGS];
    uint64_t enabled, count, i;

    if (!reconnect_peer_allowed(conn)) {
        reply_error_code(d, conn, id, MW_IPC_CODE_COMMAND_NOT_ALLOWED,
                         "reconnect command requires root");
        return;
    }

    if (!mw_json_uint(req, MW_IPC_F_ENABLED, &enabled) || enabled > 1 ||
        !mw_json_uint(req, MW_IPC_F_ARGC, &count) || count > MW_RECONNECT_MAX_ARGS) {
        reply_error(d, conn, id, "invalid reconnect settings");
        return;
    }
    for (i = 0; i < count; i++) {
        char key[24];

        (void)snprintf(key, sizeof key, MW_IPC_F_ARG_PREFIX "%llu", (unsigned long long)i);
        args[i] = mw_json_str(req, key);
        if (!args[i]) {
            reply_error(d, conn, id, "missing reconnect argument");
            return;
        }
    }
    {
        mw_reconnect old = d->reconnect;
        int old_authorized = d->reconnect_authorized;

        if (mw_reconnect_set(&d->reconnect, (int)enabled, args,
                             (size_t)count) != MW_OK) {
            reply_error(d, conn, id, "invalid reconnect command");
            return;
        }
        d->reconnect_authorized = 1;
        if (!persist_config_reply(d, conn, id)) {
            d->reconnect = old;
            d->reconnect_authorized = old_authorized;
            return;
        }
    }
    log_line(d, MW_LOG_INFO,
             "reconnect command changed over ipc: enabled=%llu, %llu arg(s)",
             (unsigned long long)enabled, (unsigned long long)count);
    reply_ok(d, conn, id);
}

/* UI-requested clean service stop: reply ok first, then let the event loop
 * flush the reply and run the normal clean-stop cleanup (SIGTERM path). */
static void handle_service_stop(struct daemon *d, mw_ipc_conn *conn,
                                uint64_t id)
{
    if (mw_daemon_core_service_stop_requested(&d->core)) {
        reply_error(d, conn, id, "service stop already requested");
        return;
    }
    mw_daemon_core_request_service_stop(&d->core, mono_ms());
    log_line(d, MW_LOG_WARN,
             "background service stop requested over ipc by pid %ld",
             (long)mw_ipc_conn_peer(conn)->pid);
    reply_ok(d, conn, id);
}

static void handle_ks_command(struct daemon *d, mw_ipc_conn *conn,
                              const mw_json_obj *req, const char *cmd,
                              uint64_t id)
{
    mw_ks_result result;
    unsigned long long now = (unsigned long long)(mono_ms() / 1000);
    uint64_t seconds;
    mw_err rc;

    if (!d->ks_enabled) {
        reply_error(d, conn, id, "kill switch is not enabled");
        return;
    }
    if (strcmp(cmd, MW_IPC_CMD_PAUSE) == 0) {
        if (!mw_json_uint(req, MW_IPC_F_SECONDS, &seconds) || seconds == 0 ||
            seconds > MW_KS_PAUSE_MAX) {
            reply_error(d, conn, id, "pause seconds must be 1..86400");
            return;
        }
        rc = mw_ksctl_pause(&d->ksctl, (unsigned)seconds, now, &result);
        if (rc == MW_OK)
            log_line(d, MW_LOG_WARN, "kill switch paused for %llu seconds",
                     seconds);
    } else if (strcmp(cmd, MW_IPC_CMD_RESUME) == 0) {
        rc = mw_ksctl_resume(&d->ksctl, now, &result);
        if (rc == MW_OK)
            log_line(d, MW_LOG_WARN, "kill switch resume confirmed by user");
    } else {
        rc = mw_ksctl_panic(&d->ksctl, now, &result);
        if (rc == MW_OK)
            log_line(d, MW_LOG_WARN, "panic: kill switch forced to blocked");
        /* Panic also reverts the timezone (F21), whatever the kill switch
         * just did; a failure is logged and retried at next start. */
        (void)tz_restore_logged(d, "panic");
    }
    if (ks_sync_cleared(d)) {
        log_line(d, MW_LOG_WARN,
                 "kill switch command %s superseded by local disarm", cmd);
        reply_error(d, conn, id, "local disarm in progress");
        return;
    }

    if (rc != MW_OK) {
        log_line(d, MW_LOG_WARN, "kill switch command %s failed: %s", cmd,
                 mw_strerror(rc));
        reply_error(d, conn, id, "kill switch action failed");
        return;
    }
    reply_ok(d, conn, id);
}

/* Reply text is the config file format with newlines escaped: profile fields
 * are validated to contain no '|', '"' or '\', so nothing else needs escaping
 * and 16 lines stay under the size clients can parse. */
/* "City, CC" for the mismatch dialog, or "" when the geo source had nothing. */
static void where_text(const mw_geo *geo, char *out, size_t cap)
{
    out[0] = '\0';
    if (!geo || !mw_geo_has_data(geo))
        return;
    if (geo->city[0] && geo->country[0])
        (void)snprintf(out, cap, "%s, %s", geo->city, geo->country);
    else if (geo->city[0])
        (void)snprintf(out, cap, "%s", geo->city);
    else
        (void)snprintf(out, cap, "%s", geo->country);
}

/* Host part of a URL or HOST:PORT spec, lower-cased, without port or
 * brackets. Returns 1 only for a hostname: a numeric host is never resolved,
 * so it needs no exemption. */
static int url_host(const char *text, char *out, size_t cap)
{
    const char *start;
    size_t len, i;
    struct in_addr v4;

    if (!text)
        return 0;
    start = strstr(text, "://");
    start = start ? start + 3 : text;
    len = strcspn(start, "/:?#");
    if (len == 0 || len >= cap || memchr(start, '@', len) != NULL)
        return 0;
    memcpy(out, start, len);
    out[len] = '\0';
    for (i = 0; i < len; i++)
        if (out[i] >= 'A' && out[i] <= 'Z')
            out[i] = (char)(out[i] - 'A' + 'a');
    if (out[0] == '[' || inet_pton(AF_INET, out, &v4) == 1)
        return 0;
    return 1;
}

/* The daemon's own endpoint hosts: the resolver's exempt set and the
 * extension site-visit path must agree exactly so neither records nor blocks
 * the daemon's own lookups. During a failed rollback the active listener can
 * differ from requested settings; its upstream host must stay exempt too. */
static size_t collect_exempt_hosts(
    const struct daemon *d,
    char buf[MW_DNS_EXEMPT_MAX][MW_DNS_HOST_MAX])
{
    size_t count = 0, i;

    for (i = 0; i < d->endpoint_count && count < MW_DNS_EXEMPT_MAX; i++) {
        if (url_host(d->endpoints[i], buf[count], MW_DNS_HOST_MAX))
            count++;
    }
    if (d->geo_mode == 1 && count < MW_DNS_EXEMPT_MAX &&
        url_host(d->geo_url_text, buf[count], MW_DNS_HOST_MAX))
        count++;
    for (i = 0; d->reputation_enabled && i < d->reputation_count &&
                count < MW_DNS_EXEMPT_MAX; i++) {
        if (url_host(d->reputation_urls[i], buf[count], MW_DNS_HOST_MAX))
            count++;
    }
    if (d->dns_mode == 1 && count < MW_DNS_EXEMPT_MAX &&
        url_host(d->dns_doh_text, buf[count], MW_DNS_HOST_MAX))
        count++;
    if (d->dns_mode == 2 && count < MW_DNS_EXEMPT_MAX &&
        url_host(d->dns_dot_text, buf[count], MW_DNS_HOST_MAX))
        count++;
    if (d->dns_active_mode == 1 && count < MW_DNS_EXEMPT_MAX &&
        url_host(d->dns_active_doh_text, buf[count], MW_DNS_HOST_MAX))
        count++;
    if (d->dns_active_mode == 2 && count < MW_DNS_EXEMPT_MAX &&
        url_host(d->dns_active_dot_text, buf[count], MW_DNS_HOST_MAX))
        count++;
    return count;
}

/* The daemon resolves its own endpoints through its own resolver under DNS
 * takeover, so the site check must never store nor block them: otherwise the
 * IP check (and with it the kill switch) would deadlock the moment the
 * identity changed. */
static void sync_dns_exempt(struct daemon *d)
{
    const char *hosts[MW_DNS_EXEMPT_MAX];
    char buf[MW_DNS_EXEMPT_MAX][MW_DNS_HOST_MAX];
    size_t count, i;

    if (!d->dns)
        return;
    count = collect_exempt_hosts(d, buf);
    for (i = 0; i < count; i++)
        hosts[i] = buf[i];
    if (mw_dns_set_exempt(d->dns, hosts, count) != MW_OK)
        log_line(d, MW_LOG_WARN, "site check: cannot set exempt hosts");
}

/* The "allow once" list (M7.4) lives in the daemon and is mirrored to the
 * resolver here, like the exempt hosts. Each entry allows one top-level site
 * visit; the visit after that consumes the entry and faces the check again. */
static void allow_clear(struct daemon *d)
{
    d->allow_count = 0;
    memset(d->allow_visits, 0, sizeof d->allow_visits);
}

static int allow_find(const struct daemon *d, const char *site)
{
    size_t i;

    for (i = 0; i < d->allow_count; i++)
        if (strcmp(d->allow_sites[i], site) == 0)
            return (int)i;
    return -1;
}

static void allow_remove_at(struct daemon *d, size_t index)
{
    size_t i;

    if (index >= d->allow_count)
        return;
    for (i = index; i + 1 < d->allow_count; i++) {
        memcpy(d->allow_sites[i], d->allow_sites[i + 1],
               sizeof d->allow_sites[i]);
        d->allow_visits[i] = d->allow_visits[i + 1];
    }
    d->allow_count--;
    memset(d->allow_sites[d->allow_count], 0,
           sizeof d->allow_sites[d->allow_count]);
    d->allow_visits[d->allow_count] = 0;
}

static void sync_dns_allow(struct daemon *d)
{
    const char *hosts[MW_DNS_ALLOW_MAX];
    size_t i;

    if (!d->dns)
        return;
    for (i = 0; i < d->allow_count; i++)
        hosts[i] = d->allow_sites[i];
    if (mw_dns_set_allow(d->dns, hosts, d->allow_count) != MW_OK)
        log_line(d, MW_LOG_WARN, "site check: cannot set allowed sites");
}

/* Site memory (M7.3). A new site is recorded with the current IP; a site
 * remembered with another IP was already refused by the resolver, and this
 * reports it for the UI and the log. */
static void on_site(void *user, const char *site, const char *seen_ip,
                    const char *now_ip)
{
    struct daemon *d = user;

    if (!seen_ip) {
        mw_err rc = mw_history_put_save(&d->history, site, now_ip);

        if (!mw_err_committed(rc)) {
            /* Full (MW_HISTORY_MAX) or unwritable: say it once, without the
             * hostname, rather than one log line per query. */
            if (!d->store_warned) {
                d->store_warned = 1;
                log_line(d, MW_LOG_WARN,
                         "site check: cannot remember new sites "
                         "(history full or unwritable)");
            }
        } else if (rc == MW_ERR_DURABILITY) {
            log_durability_warning(d, "site history", rc);
        }
        return;
    }
    if (strcmp(site, d->mismatch_site) == 0 &&
        strcmp(seen_ip, d->mismatch_seen_ip) == 0 &&
        strcmp(now_ip, d->mismatch_now_ip) == 0)
        return; /* exact same mismatch already reported */
    d->mismatch_seq++;
    d->mismatch_outcome[0] = '\0';
    (void)snprintf(d->mismatch_site, sizeof d->mismatch_site, "%s", site);
    (void)snprintf(d->mismatch_seen_ip, sizeof d->mismatch_seen_ip, "%s",
                   seen_ip);
    (void)snprintf(d->mismatch_now_ip, sizeof d->mismatch_now_ip, "%s",
                   now_ip);
    d->mismatch_seen_where[0] = '\0';
    if (d->geo_mode == 2 && d->geodb) {
        mw_geo seen;

        if (mw_geodb_lookup(d->geodb, seen_ip, &seen) == MW_OK)
            where_text(&seen, d->mismatch_seen_where,
                       sizeof d->mismatch_seen_where);
    }
    where_text(d->geo_valid ? &d->geo : NULL, d->mismatch_now_where,
               sizeof d->mismatch_now_where);
    log_line(d, MW_LOG_WARN, "site check: %s blocked (remembered %s, now %s)",
             site, seen_ip, now_ip);
}

/* mkdir -p for rel under the cgroup root. rel components come from validated
 * profile names and rule patterns (no "..", no leading slash), and this runs
 * as root in the daemon. An existing directory is success. */
static mw_err ensure_cgroup_path(struct daemon *d, const char *rel)
{
    char path[PATH_MAX];
    size_t i;
    int n;

    if (!d || !rel || !rel[0] || rel[0] == '/' || strstr(rel, ".."))
        return MW_ERR_INVALID;
    n = snprintf(path, sizeof path, "%s/%s", d->cgroup_root, rel);
    if (n < 0 || (size_t)n >= sizeof path)
        return MW_ERR_RANGE;
    for (i = 1; i < strlen(path); i++) {
        if (path[i] == '/') {
            path[i] = '\0';
            if (mkdir(path, 0755) != 0 && errno != EEXIST)
                return MW_ERR_IO;
            path[i] = '/';
        }
    }
    if (mkdir(path, 0755) != 0 && errno != EEXIST)
        return MW_ERR_IO;
    return MW_OK;
}

/* Pushes the current rule set to both enforcement planes (M6.4): the cgroup
 * block/direct statements into the kill-switch controller (firewall), and
 * the site/domain policy plus current identity into the DNS forwarder.
 * Safe to call when either plane is off; each side keeps its last state.
 * A locked site history turns the resolver plane off (F6, M7.1): with no
 * identity store there are no site checks, so queries are forwarded as if no
 * policy existed. The firewall plane stays on: the kill switch must never
 * depend on whether the history is unlocked. */
static mw_err apply_rules(struct daemon *d)
{
    mw_fw_user_rules fw_rules;
    mw_err result = MW_OK;

    /* nftables refuses a cgroup rule whose path does not exist yet, so the
     * groups under our own subtree are created before compiling. Paths
     * outside the subtree must already exist, created by their owner. */
    {
        char prefix[64];
        size_t plen, i;

        (void)snprintf(prefix, sizeof prefix, "%s-run", MW_PRODUCT_SLUG);
        plen = strlen(prefix);
        for (i = 0; i < d->rules.count; i++) {
            const mw_rule *r = &d->rules.items[i];
            const char *pat = r->pattern;

            if (r->match != MW_RULE_CGROUP ||
                (r->action != MW_RULE_BLOCK &&
                 r->action != MW_RULE_DIRECT))
                continue;
            if (strncmp(pat, prefix, plen) != 0 ||
                (pat[plen] != '\0' && pat[plen] != '/'))
                continue;
            if (ensure_cgroup_path(d, pat) != MW_OK &&
                strcmp(d->cgroup_warned, pat) != 0) {
                (void)snprintf(d->cgroup_warned, sizeof d->cgroup_warned,
                               "%s", pat);
                log_line(d, MW_LOG_WARN,
                         "rules: cannot create cgroup %s; its firewall rule "
                         "will not load",
                         pat);
            }
        }
    }

    if (mw_rules_compile_fw(&d->rules, &fw_rules) != MW_OK) {
        log_line(d, MW_LOG_ERROR, "rules: cannot compile user rules");
        return MW_ERR_INVALID;
    }
    if (d->ks_enabled && d->ksctl.fw) {
        mw_err rc = mw_ksctl_set_user_rules(&d->ksctl, &fw_rules);
        ks_sync_cleared(d);

        if (rc != MW_OK) {
            log_line(d, MW_LOG_WARN, "rules: cannot apply firewall rules: %s",
                     mw_strerror(rc));
            result = rc;
        }
    }
    if (d->dns) {
        const char *ip = (d->state.flags & MW_IPSTATE_VALID)
                             ? d->state.ip.address
                             : "";
        const char *country = d->geo_valid ? d->geo.country : "";
        const mw_rule_set *rules =
            mw_history_unlocked(&d->history) ? &d->rules : NULL;

        if (mw_dns_set_rules(d->dns, rules, &d->profiles, ip, country) !=
            MW_OK) {
            log_line(d, MW_LOG_WARN, "rules: cannot apply resolver rules");
            if (result == MW_OK)
                result = MW_ERR_IO;
        }
        /* Site memory (M7.3) runs on the same identity as the rules. */
        (void)mw_dns_set_history(d->dns, &d->history, on_site, d);
        sync_dns_exempt(d);
        sync_dns_allow(d);
    }
    return result;
}

static void reply_profiles(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    char text[MW_PROFILE_TEXT_MAX];
    char escaped[MW_PROFILE_TEXT_MAX * 2];
    char buf[MW_PROFILE_TEXT_MAX * 2 + 64];
    size_t used = 0;
    int n;

    if (mw_profiles_format(&d->profiles, text, sizeof text, &used) != MW_OK) {
        reply_error(d, conn, id, "cannot format profiles");
        return;
    }
    json_escape(escaped, sizeof escaped, text, used);
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_COUNT "\":%zu,\"" MW_IPC_F_PROFILES "\":\"%s\"}",
                 (unsigned long long)id, d->profiles.count, escaped);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "profiles reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

static int profile_exists(const mw_profile_set *set, const char *name)
{
    size_t i;

    for (i = 0; i < set->count; i++) {
        if (strcmp(set->items[i].name, name) == 0)
            return 1;
    }
    return 0;
}

/* Replaces the whole set. The text is validated and saved before the daemon
 * state changes, so a rejected or unsavable list leaves the old one in place. */
static void handle_profiles(struct daemon *d, mw_ipc_conn *conn,
                            const mw_json_obj *req, uint64_t id)
{
    const char *text = mw_json_str(req, MW_IPC_F_PROFILES);
    mw_profile_set set;
    size_t i;
    mw_err rc;

    if (!text) {
        reply_error(d, conn, id, "missing profiles");
        return;
    }
    rc = mw_profiles_parse(&set, text, strlen(text));
    if (rc != MW_OK) {
        reply_error(d, conn, id, "bad profile list");
        return;
    }
    for (i = 0; i < d->rules.count; i++) {
        if (d->rules.items[i].action == MW_RULE_REQUIRE_PROFILE &&
            !profile_exists(&set, d->rules.items[i].target)) {
            reply_error(d, conn, id,
                        "profile is still used by a rule or app");
            return;
        }
    }
    for (i = 0; i < d->apps.count; i++) {
        if (!profile_exists(&set, d->apps.items[i].profile)) {
            reply_error(d, conn, id,
                        "profile is still used by a rule or app");
            return;
        }
    }
    {
        mw_profile_set old_profiles = d->profiles;

        d->profiles = set;
        rc = apply_rules(d); /* a profile edit changes what rules resolve to */
        if (rc != MW_OK) {
            d->profiles = old_profiles;
            (void)apply_rules(d);
            reply_error(d, conn, id, "cannot apply profiles");
            return;
        }
        rc = mw_profiles_save(d->profiles_path, &set);
        if (!mw_err_committed(rc)) {
            d->profiles = old_profiles;
            (void)apply_rules(d);
            log_line(d, MW_LOG_ERROR, "cannot save profiles to %s: %s",
                     d->profiles_path, mw_strerror(rc));
            reply_error(d, conn, id, "cannot save profiles");
            return;
        }
        log_durability_warning(d, "profiles", rc);
    }
    tz_follow_profile(d, "profiles changed");
    log_line(d, MW_LOG_INFO, "profiles changed over ipc: %zu profile(s)",
             set.count);
    reply_ok(d, conn, id);
}

/* Same shape as the profile reply: the rule text with only its newlines
 * escaped, because the format forbids JSON metacharacters in fields. */
static void reply_rules(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    char text[MW_RULE_TEXT_MAX];
    char escaped[MW_RULE_TEXT_MAX * 2];
    char buf[MW_RULE_TEXT_MAX * 2 + 64];
    size_t used = 0;
    int n;

    if (mw_rules_format(&d->rules, text, sizeof text, &used) != MW_OK) {
        reply_error(d, conn, id, "cannot format rules");
        return;
    }
    json_escape(escaped, sizeof escaped, text, used);
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_COUNT "\":%zu,\"" MW_IPC_F_RULES "\":\"%s\"}",
                 (unsigned long long)id, d->rules.count, escaped);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "rules reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

/* Replaces the whole set like profiles do. A rule that names a profile must
 * name one that exists, or the UI would store a rule nothing can resolve. */
static void handle_rules(struct daemon *d, mw_ipc_conn *conn,
                         const mw_json_obj *req, uint64_t id)
{
    const char *text = mw_json_str(req, MW_IPC_F_RULES);
    mw_rule_set set;
    size_t i;
    mw_err rc;

    if (!text) {
        reply_error(d, conn, id, "missing rules");
        return;
    }
    rc = mw_rules_parse(&set, text, strlen(text));
    if (rc == MW_ERR_UNSUPPORTED) {
        reply_error(d, conn, id, "app match rules are not supported");
        return;
    }
    if (rc != MW_OK) {
        reply_error(d, conn, id, "bad rule list");
        return;
    }
    for (i = 0; i < set.count; i++) {
        if (set.items[i].action == MW_RULE_REQUIRE_PROFILE &&
            !profile_exists(&d->profiles, set.items[i].target)) {
            reply_error(d, conn, id, "rule names an unknown profile");
            return;
        }
    }
    {
        mw_rule_set old_rules = d->rules;

        d->rules = set;
        rc = apply_rules(d);
        if (rc != MW_OK) {
            d->rules = old_rules;
            (void)apply_rules(d);
            reply_error(d, conn, id, "cannot apply rules");
            return;
        }
        rc = mw_rules_save(d->rules_path, &set);
        if (!mw_err_committed(rc)) {
            d->rules = old_rules;
            (void)apply_rules(d);
            log_line(d, MW_LOG_ERROR, "cannot save rules to %s: %s",
                     d->rules_path, mw_strerror(rc));
            reply_error(d, conn, id, "cannot save rules");
            return;
        }
        log_durability_warning(d, "rules", rc);
    }
    log_line(d, MW_LOG_INFO, "rules changed over ipc: %zu rule(s)",
             set.count);
    reply_ok(d, conn, id);
}

static void reply_apps(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    char text[MW_APP_TEXT_MAX];
    char escaped[MW_APP_TEXT_MAX * 2];
    char buf[MW_APP_TEXT_MAX * 2 + 64];
    size_t used = 0;
    int n;

    if (mw_apps_format(&d->apps, text, sizeof text, &used) != MW_OK) {
        reply_error(d, conn, id, "cannot format apps");
        return;
    }
    json_escape(escaped, sizeof escaped, text, used);
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_COUNT "\":%zu,\"" MW_IPC_F_APPS "\":\"%s\"}",
                 (unsigned long long)id, d->apps.count, escaped);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "apps reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

/* Replaces the whole set like profiles do. Every app names a profile that
 * must exist, or the UI would save one the launcher cannot resolve. */
static void handle_apps(struct daemon *d, mw_ipc_conn *conn,
                        const mw_json_obj *req, uint64_t id)
{
    const char *text = mw_json_str(req, MW_IPC_F_APPS);
    mw_app_set set;
    size_t i;
    mw_err rc;

    if (!text) {
        reply_error(d, conn, id, "missing apps");
        return;
    }
    rc = mw_apps_parse(&set, text, strlen(text));
    if (rc != MW_OK) {
        reply_error(d, conn, id, "bad app list");
        return;
    }
    for (i = 0; i < set.count; i++) {
        if (!profile_exists(&d->profiles, set.items[i].profile)) {
            reply_error(d, conn, id, "app names an unknown profile");
            return;
        }
    }
    rc = mw_apps_save(d->apps_path, &set);
    if (!mw_err_committed(rc)) {
        log_line(d, MW_LOG_ERROR, "cannot save apps to %s: %s",
                 d->apps_path, mw_strerror(rc));
        reply_error(d, conn, id, "cannot save apps");
        return;
    }
    log_durability_warning(d, "apps", rc);
    d->apps = set;
    log_line(d, MW_LOG_INFO, "apps changed over ipc: %zu app(s)", set.count);
    reply_ok(d, conn, id);
}

static const mw_profile *profile_by_name(const mw_profile_set *set,
                                         const char *name)
{
    size_t i;

    for (i = 0; i < set->count; i++) {
        if (strcmp(set->items[i].name, name) == 0)
            return &set->items[i];
    }
    return NULL;
}

/* Normalizes a hostname for rule matching: lower case, one trailing dot
 * stripped. Returns 0 when the name is not a plausible DNS host name. */
static int browser_host_ok(const char *in, char *out, size_t cap)
{
    size_t len = strlen(in);
    size_t i;
    int label_start = 1;

    if (len == 0 || len >= cap)
        return 0;
    if (in[len - 1] == '.')
        len--;
    if (len == 0 || len > 253)
        return 0;
    for (i = 0; i < len; i++) {
        char ch = in[i];

        if (ch >= 'A' && ch <= 'Z')
            ch = (char)(ch - 'A' + 'a');
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
              ch == '-' || ch == '.'))
            return 0;
        if (ch == '.') {
            if (label_start)
                return 0; /* leading dot or ".." */
            label_start = 1;
        } else if (ch == '-') {
            if (label_start && i + 1 < len && in[i + 1] != '.')
                return 0; /* label starting with '-' */
            label_start = 0;
        } else {
            label_start = 0;
        }
        out[i] = ch;
    }
    if (label_start)
        return 0; /* trailing dot (after strip) or trailing '-' label edge */
    out[len] = '\0';
    return 1;
}

/* Deterministic small jitter (F2: city-level, fixed per profile so a site
 * sees one stable approximate location per identity). FNV-1a over the seed;
 * offsets in [-0.030, 0.030] degrees. */
static uint32_t fnv1a32(const char *text)
{
    uint32_t h = 2166136261u;
    const unsigned char *p = (const unsigned char *)text;

    while (*p) {
        h ^= *p++;
        h *= 16777619u;
    }
    return h;
}

static void geo_jitter(const char *seed, double *lat_off, double *lon_off)
{
    uint32_t h = fnv1a32(seed);

    *lat_off = (double)((int)(h % 61u) - 30) / 1000.0;
    *lon_off = (double)((int)((h >> 8) % 61u) - 30) / 1000.0;
}

/* Browser context (M10.3): what the extension should present on one site.
 * Profile selection mirrors the resolver's first-match order: a matching
 * require-profile rule names the profile (a dangling target yields none);
 * anything else falls back to the profile matching the current identity.
 * Timezone follows the profile mode (custom / geo for follow-ip / none for
 * system); coordinates are the geo fix plus per-profile jitter. Every
 * field is a string (possibly empty) so the flat IPC shape carries it;
 * empty means "no override", never a guess. */
static void handle_browser_context(struct daemon *d, mw_ipc_conn *conn,
                                   const mw_json_obj *req, uint64_t id)
{
    const char *host_in = mw_json_str(req, MW_IPC_F_HOST);
    char host[254];
    char profile_name[MW_PROFILE_NAME_MAX];
    char tz[MW_TZ_ID_MAX];
    char locale[MW_PROFILE_LOCALE_MAX];
    char lat[24];
    char lon[24];
    const mw_profile *profile = NULL;
    const mw_rule *rule;
    const char *ip;
    const char *country;
    char e_profile[MW_PROFILE_NAME_MAX * 2];
    char e_tz[MW_TZ_ID_MAX * 2];
    char e_locale[MW_PROFILE_LOCALE_MAX * 2];
    char e_country[8];
    char buf[1024];
    int n;

    if (!host_in || !browser_host_ok(host_in, host, sizeof host)) {
        reply_error(d, conn, id, "bad host");
        return;
    }
    d->ext_contexts++;
    d->ext_last_seen = wall_secs();
    ip = (d->state.flags & MW_IPSTATE_VALID) != 0 ? d->state.ip.address : "";
    country = d->geo_valid ? d->geo.country : "";

    rule = mw_rules_site_match(&d->rules, host);
    if (rule && rule->action == MW_RULE_REQUIRE_PROFILE)
        profile = profile_by_name(&d->profiles, rule->target);
    else
        profile = mw_profile_match(&d->profiles, ip, country);

    profile_name[0] = '\0';
    tz[0] = '\0';
    locale[0] = '\0';
    if (profile) {
        (void)snprintf(profile_name, sizeof profile_name, "%s", profile->name);
        (void)snprintf(locale, sizeof locale, "%s", profile->locale);
        if (profile->tz_mode == MW_TZ_CUSTOM)
            (void)snprintf(tz, sizeof tz, "%s", profile->tz);
        else if (profile->tz_mode == MW_TZ_FOLLOW_IP && d->geo_valid)
            (void)snprintf(tz, sizeof tz, "%s", d->geo.timezone);
        /* MW_TZ_SYSTEM: no override */
    } else if (d->geo_valid) {
        (void)snprintf(tz, sizeof tz, "%s", d->geo.timezone);
    }
    if (tz[0] && mw_tz_validate(tz) != MW_OK)
        tz[0] = '\0';

    lat[0] = '\0';
    lon[0] = '\0';
    if (d->geo_valid && d->geo.has_coords) {
        double lat_off, lon_off, la, lo;
        const char *seed = profile ? profile->name : d->geo.city;

        geo_jitter(seed, &lat_off, &lon_off);
        la = d->geo.lat + lat_off;
        lo = d->geo.lon + lon_off;
        if (la > 85.0)
            la = 85.0;
        if (la < -85.0)
            la = -85.0;
        if (lo > 180.0)
            lo = 180.0;
        if (lo < -180.0)
            lo = -180.0;
        (void)snprintf(lat, sizeof lat, "%.4f", la);
        (void)snprintf(lon, sizeof lon, "%.4f", lo);
    }

    /* Fingerprint seed (M10.6): deterministic per profile (or per geo
     * place / current IP when there is no profile), so the extension's
     * canvas/audio/screen/UA presentation is stable across visits and
     * sessions -- stable beats random (F17). Numeric, like ids. */
    uint32_t fp_seed;

    if (profile)
        fp_seed = fnv1a32(profile->name);
    else if (d->geo_valid && (d->geo.city[0] || d->geo.country[0])) {
        char seed_text[MW_GEO_TEXT_MAX * 2 + 4];

        (void)snprintf(seed_text, sizeof seed_text, "%s,%s", d->geo.city,
                       d->geo.country);
        fp_seed = fnv1a32(seed_text);
    } else {
        char seed_text[80];

        (void)snprintf(seed_text, sizeof seed_text, "ip:%s",
                       (d->state.flags & MW_IPSTATE_VALID) != 0
                           ? d->state.ip.address
                           : "");
        fp_seed = fnv1a32(seed_text);
    }

    json_escape(e_profile, sizeof e_profile, profile_name, strlen(profile_name));
    json_escape(e_tz, sizeof e_tz, tz, strlen(tz));
    json_escape(e_locale, sizeof e_locale, locale, strlen(locale));
    json_escape(e_country, sizeof e_country, country, strlen(country));
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_PROFILE "\":\"%s\",\"" MW_IPC_F_TZ "\":\"%s\","
                 "\"" MW_IPC_F_LOCALE "\":\"%s\",\"" MW_IPC_F_LAT "\":\"%s\",\"" MW_IPC_F_LON "\":\"%s\","
                 "\"" MW_IPC_F_COUNTRY "\":\"%s\",\"" MW_IPC_F_SEED "\":%llu,\"" MW_IPC_F_MODE "\":%d}",
                 (unsigned long long)id, e_profile, e_tz, e_locale, lat, lon,
                 e_country, (unsigned long long)fp_seed, d->browser_mode);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "browser context too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

/* Whether host (full name) is one of the daemon's own endpoint hosts: the
 * same endpoint exemptions the resolver applies (M7.3), mirrored here for
 * extension reports. Allow-once sites are handled separately by the visit
 * allowance logic in handle_site_visit. */
static int site_visit_exempt(struct daemon *d, const char *host)
{
    char buf[MW_DNS_EXEMPT_MAX][MW_DNS_HOST_MAX];
    size_t count, i;

    count = collect_exempt_hosts(d, buf);
    for (i = 0; i < count; i++) {
        if (strcmp(host, buf[i]) == 0)
            return 1;
    }
    return 0;
}

/* Site visit report (M10.4): the extension reports the hostname it is
 * loading. The judgement mirrors the resolver exactly (M7.3): locked
 * history, unknown current IP, unusable site key, or an exempt/allowed
 * site all answer blocked:0 with checked:0/1 as appropriate; a known
 * site seen on another IP goes through on_site() like a refused DNS
 * answer (which also arms the site-action commands) and answers
 * blocked:1 with the mismatch details for the interstitial page; a new
 * site is remembered with the current IP. Hostname only, never a URL. */
static void handle_site_visit(struct daemon *d, mw_ipc_conn *conn,
                              const mw_json_obj *req, uint64_t id)
{
    const char *host_in = mw_json_str(req, MW_IPC_F_HOST);
    char host[254];
    char site[MW_HISTORY_HOST_MAX];
    const char *now_ip;
    const mw_history_site *seen;
    char e_site[MW_HISTORY_HOST_MAX * 2];
    char e_seen_ip[MW_HISTORY_IP_MAX * 2];
    char e_now_ip[MW_HISTORY_IP_MAX * 2];
    char e_seen_where[2 * sizeof d->mismatch_seen_where];
    char e_now_where[2 * sizeof d->mismatch_now_where];
    char buf[1536];
    int blocked = 0;
    int checked = 0;
    int n;

    if (!host_in || !browser_host_ok(host_in, host, sizeof host)) {
        reply_error(d, conn, id, "bad host");
        return;
    }
    now_ip = (d->state.flags & MW_IPSTATE_VALID) != 0
                 ? d->state.ip.address
                 : "";
    site[0] = '\0';
    if (d->browser_mode != 0) {
        d->ext_visits++;
        d->ext_last_seen = wall_secs();
    }
    if (d->browser_mode != 0 && !d->history.locked && now_ip[0] &&
        mw_psl_registrable(host, site, sizeof site) == MW_PSL_OK &&
        strlen(site) < MW_HISTORY_HOST_MAX &&
        !site_visit_exempt(d, host)) {
        int allow = allow_find(d, site);
        int allowed_once = 0;

        checked = 1;
        if (allow >= 0) {
            if (d->allow_visits[allow] == 0) {
                /* The allowed visit itself: keep the resolver allowance for
                 * its subresource lookups, and consume it on the next visit. */
                d->allow_visits[allow] = 1;
                allowed_once = 1;
            } else {
                allow_remove_at(d, (size_t)allow);
                sync_dns_allow(d);
            }
        }
        if (!allowed_once) {
            seen = mw_history_find(&d->history, site);
            if (seen && seen->ip[0] && strcmp(seen->ip, now_ip) != 0) {
                on_site(d, site, seen->ip, now_ip);
                blocked = 1;
            } else if (!seen) {
                on_site(d, site, NULL, now_ip);
            } else if (strcmp(site, d->mismatch_site) == 0) {
                /* The IP came back to the remembered one: the pending
                 * mismatch is resolved, so stale interstitial tabs must not
                 * find an actionable mismatch anymore. */
                d->mismatch_site[0] = '\0';
                (void)snprintf(d->mismatch_outcome,
                               sizeof d->mismatch_outcome, "%s", "resolved");
            }
        }
    }

    json_escape(e_site, sizeof e_site, site, strlen(site));
    json_escape(e_seen_ip, sizeof e_seen_ip, d->mismatch_seen_ip,
                strlen(d->mismatch_seen_ip));
    json_escape(e_now_ip, sizeof e_now_ip, d->mismatch_now_ip,
                strlen(d->mismatch_now_ip));
    json_escape(e_seen_where, sizeof e_seen_where, d->mismatch_seen_where,
                strlen(d->mismatch_seen_where));
    json_escape(e_now_where, sizeof e_now_where, d->mismatch_now_where,
                strlen(d->mismatch_now_where));
    /* The mismatch fields only describe this visit when it was blocked;
     * otherwise they may still hold an older, unrelated mismatch. */
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_BLOCKED "\":%d,\"" MW_IPC_F_CHECKED "\":%d,"
                 "\"" MW_IPC_F_SEQ "\":%llu,\"" MW_IPC_F_SITE "\":\"%s\",\"" MW_IPC_F_SEEN_IP "\":\"%s\",\"" MW_IPC_F_NOW_IP "\":\"%s\","
                 "\"" MW_IPC_F_SEEN_WHERE "\":\"%s\",\"" MW_IPC_F_NOW_WHERE "\":\"%s\"}",
                 (unsigned long long)id, blocked, checked,
                 d->mismatch_seq,
                 blocked ? e_site : "",
                 blocked ? e_seen_ip : "", blocked ? e_now_ip : "",
                 blocked ? e_seen_where : "", blocked ? e_now_where : "");
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "site visit reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

/* Browser status (M10.7): persisted browser mode, memory-only extension
 * activity counters, and the read-only identity snapshot the extension's
 * popup shows (current public IP, geo, matching profile/timezone/locale).
 * The native host is the extension's only path here; the snapshot carries
 * no write commands and no secrets. */
static void reply_browser_status(struct daemon *d, mw_ipc_conn *conn,
                                 uint64_t id)
{
    char buf[2048];
    char profile_name[MW_PROFILE_NAME_MAX];
    char tz[MW_TZ_ID_MAX];
    char tz_mode[16];
    char locale[MW_PROFILE_LOCALE_MAX];
    char lat[24];
    char lon[24];
    char e_version[64];
    char e_ip[MW_IP_TEXT_MAX * 2];
    char e_country[MW_GEO_COUNTRY_MAX * 2];
    char e_region[MW_GEO_TEXT_MAX * 2];
    char e_city[MW_GEO_TEXT_MAX * 2];
    char e_timezone[MW_GEO_TEXT_MAX * 2];
    char e_profile[MW_PROFILE_NAME_MAX * 2];
    char e_tz[MW_TZ_ID_MAX * 2];
    char e_tz_mode[32];
    char e_locale[MW_PROFILE_LOCALE_MAX * 2];
    const char *ip;
    const char *country;
    const char *version;
    const mw_profile *profile;
    int has_geo;
    int n;

    has_geo = d->geo_valid && mw_geo_has_data(&d->geo);
    ip = (d->state.flags & MW_IPSTATE_VALID) != 0 ? d->state.ip.address : "";
    country = has_geo ? d->geo.country : "";
    profile = mw_profile_match(&d->profiles, ip, country);

    profile_name[0] = '\0';
    tz[0] = '\0';
    tz_mode[0] = '\0';
    locale[0] = '\0';
    if (profile) {
        (void)snprintf(profile_name, sizeof profile_name, "%s", profile->name);
        (void)snprintf(locale, sizeof locale, "%s", profile->locale);
        (void)snprintf(tz_mode, sizeof tz_mode, "%s",
                       mw_tz_mode_name(profile->tz_mode));
        if (profile->tz_mode == MW_TZ_CUSTOM)
            (void)snprintf(tz, sizeof tz, "%s", profile->tz);
        else if (profile->tz_mode == MW_TZ_FOLLOW_IP && d->geo_valid)
            (void)snprintf(tz, sizeof tz, "%s", d->geo.timezone);
    } else if (has_geo && d->geo.timezone[0]) {
        (void)snprintf(tz, sizeof tz, "%s", d->geo.timezone);
        (void)snprintf(tz_mode, sizeof tz_mode, "%s", "follow-ip");
    }
    if (tz[0] && mw_tz_validate(tz) != MW_OK)
        tz[0] = '\0';

    lat[0] = '\0';
    lon[0] = '\0';
    if (has_geo && d->geo.has_coords) {
        (void)snprintf(lat, sizeof lat, "%.4f", d->geo.lat);
        (void)snprintf(lon, sizeof lon, "%.4f", d->geo.lon);
    }

    version = mw_version();
    json_escape(e_version, sizeof e_version, version, strlen(version));
    json_escape(e_ip, sizeof e_ip, ip, strlen(ip));
    json_escape(e_country, sizeof e_country, country, strlen(country));
    json_escape(e_region, sizeof e_region, has_geo ? d->geo.region : "",
                strlen(has_geo ? d->geo.region : ""));
    json_escape(e_city, sizeof e_city, has_geo ? d->geo.city : "",
                strlen(has_geo ? d->geo.city : ""));
    json_escape(e_timezone, sizeof e_timezone,
                has_geo ? d->geo.timezone : "",
                strlen(has_geo ? d->geo.timezone : ""));
    json_escape(e_profile, sizeof e_profile, profile_name,
                strlen(profile_name));
    json_escape(e_tz, sizeof e_tz, tz, strlen(tz));
    json_escape(e_tz_mode, sizeof e_tz_mode, tz_mode, strlen(tz_mode));
    json_escape(e_locale, sizeof e_locale, locale, strlen(locale));

    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,"
                 "\"" MW_IPC_F_MODE "\":%d,\"" MW_IPC_F_LAST_SEEN "\":%llu,"
                 "\"" MW_IPC_F_CONTEXTS "\":%llu,\"" MW_IPC_F_VISITS "\":%llu,"
                 "\"" MW_IPC_F_VERSION "\":\"%s\",\"" MW_IPC_F_IP "\":\"%s\","
                 "\"" MW_IPC_F_FAMILY "\":%d,\"" MW_IPC_F_TUNNEL "\":%d,"
                 "\"" MW_IPC_F_COUNTRY "\":\"%s\",\"" MW_IPC_F_REGION "\":\"%s\","
                 "\"" MW_IPC_F_CITY "\":\"%s\",\"" MW_IPC_F_TIMEZONE "\":\"%s\","
                 "\"" MW_IPC_F_LAT "\":\"%s\",\"" MW_IPC_F_LON "\":\"%s\","
                 "\"" MW_IPC_F_PROFILE "\":\"%s\",\"" MW_IPC_F_TZ "\":\"%s\","
                 "\"" MW_IPC_F_TZ_MODE "\":\"%s\",\"" MW_IPC_F_LOCALE "\":\"%s\"}",
                 (unsigned long long)id, d->browser_mode,
                 d->ext_last_seen, d->ext_contexts, d->ext_visits,
                 e_version, e_ip,
                 (d->state.flags & MW_IPSTATE_VALID) != 0
                     ? (int)d->state.ip.family : 0,
                 d->state.tunnel ? 1 : 0,
                 e_country, e_region, e_city, e_timezone, lat, lon,
                 e_profile, e_tz, e_tz_mode, e_locale);

    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "browser status too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

static void handle_set_browser_mode(struct daemon *d, mw_ipc_conn *conn,
                                    const mw_json_obj *req, uint64_t id)
{
    uint64_t mode;

    if (!mw_json_uint(req, MW_IPC_F_MODE, &mode) || mode > 3) {
        reply_error(d, conn, id, "invalid browser mode");
        return;
    }
    {
        int old_mode = d->browser_mode;
        mw_err prc;

        d->browser_mode = (int)mode;
        prc = save_config(d);
        if (!mw_err_committed(prc)) {
            d->browser_mode = old_mode;
            reply_error(d, conn, id, "cannot save settings");
            return;
        }
    }
    log_line(d, MW_LOG_INFO, "browser mode changed over ipc: %llu",
             (unsigned long long)mode);
    reply_ok(d, conn, id);
}

/* Self-test (F13, M11.1): gathers what this daemon can observe, turns it into
 * checks with mw/leakcheck.h, and returns them as flat cN_* fields (the IPC
 * JSON parser has no arrays). "drill":1 appends the safe simulated drop. */
static void leak_expected_tz(struct daemon *d, const mw_profile **profile_out,
                             char *tz, size_t cap)
{
    const mw_profile *p;

    tz[0] = '\0';
    p = mw_profile_match(&d->profiles,
                         (d->state.flags & MW_IPSTATE_VALID) != 0
                             ? d->state.ip.address
                             : "",
                         d->geo_valid ? d->geo.country : "");
    if (profile_out)
        *profile_out = p;
    if (!d->tz_follow_profile || !p)
        return;
    if (p->tz_mode == MW_TZ_SYSTEM) {
        if (d->tz.original[0])
            (void)snprintf(tz, cap, "%s", d->tz.original);
    } else if (p->tz_mode == MW_TZ_CUSTOM) {
        (void)snprintf(tz, cap, "%s", p->tz);
    } else if (d->geo_valid) {
        (void)snprintf(tz, cap, "%s", d->geo.timezone);
    }
}

/* Installation health diagnostics (D9) run with the daemon's privileges so
 * nftables and root-only config checks work while the UI stays unprivileged. */
static void reply_diagnostics(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    mw_diag_report report;
    char entries[8192];
    char esc[MW_JSON_STR_MAX];
    char buf[MW_JSON_STR_MAX + 200];
    int n;

    int table_expected = d->ks_enabled &&
                         mw_ksctl_state(&d->ksctl) != MW_KS_PAUSED_BY_USER;

    mw_diag_run_for_state(&report, d->socket_path, table_expected);
    if (!mw_diag_report_serialize(&report, entries, sizeof entries)) {
        reply_error(d, conn, id, "reply too large");
        return;
    }
    json_escape(esc, sizeof esc, entries, strlen(entries));
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_COUNT "\":%zu,\"" MW_IPC_F_ENTRIES "\":\"%s\"}",
                 (unsigned long long)id, report.count, esc);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

static void reply_selftest(struct daemon *d, mw_ipc_conn *conn,
                           const mw_json_obj *req, uint64_t id)
{
    mw_leak_input in;
    mw_leak_check checks[MW_LEAK_MAX];
    mw_leak_check one;
    mw_public_ip none;
    const mw_profile *profile = NULL;
    const char *upstream;
    char buf[4096];
    char esc[MW_LEAK_FIX_MAX * 2 + 8];
    size_t base = 0, i;
    unsigned passed = 0, failed = 0, warned = 0, skipped = 0;
    uint64_t drill = 0, index = 0, total;
    int n;

    memset(&in, 0, sizeof in);
    memset(&none, 0, sizeof none);
    in.ip_known = (d->state.flags & MW_IPSTATE_VALID) != 0;
    if (in.ip_known) {
        (void)snprintf(in.ip, sizeof in.ip, "%s", d->state.ip.address);
        in.ip_family = (int)d->state.ip.family;
    }
    in.via_tunnel = d->state.tunnel;
    if (d->ks_enabled)
        (void)snprintf(in.expected, sizeof in.expected, "%s",
                       mw_ksctl_expected(&d->ksctl)->address);

    in.ipv6_found = mw_iface_public_ipv6(in.ipv6_iface,
                                         sizeof in.ipv6_iface, in.ipv6_addr,
                                         sizeof in.ipv6_addr);
    if (in.ipv6_found)
        in.ipv6_tunnel =
            mw_iface_classify(in.ipv6_iface) == MW_IFACE_TUNNEL;

    in.ks_enabled = d->ks_enabled;
    in.ks_state = mw_ks_state_name(mw_ksctl_state(&d->ksctl));
    if (d->fw) {
        int armed = 0;
        mw_err frc = mw_fw_is_armed(d->fw, &armed);

        if (frc == MW_OK)
            in.fw_armed = armed;
        else {
            in.fw_probe_error = 1;
            log_line(d, MW_LOG_WARN,
                     "self-test: cannot read firewall state: %s",
                     mw_strerror(frc));
        }
    }

    {
        struct dns_status_view dv;

        dns_status_view(d, &dv);
        in.dns_up = d->dns != NULL;
        in.dns_takeover_requested = d->dns_takeover;
        in.dns_takeover_active = dv.any_active;
        in.dns_degraded = dv.degraded;
        (void)snprintf(in.dns_state, sizeof in.dns_state,
                       "resolv.conf=%d NetworkManager=%d resolved=%d%s%.130s",
                       dv.resolvconf_state, dv.nm_state, dv.resolved_state,
                       d->dns_last_error[0] ? "; " : "",
                       d->dns_last_error);
    }
    upstream = d->dns_active_mode == 1 ? d->dns_active_doh_text
               : d->dns_active_mode == 2 ? d->dns_active_dot_text
                                         : d->dns_active_upstream_text;
    (void)snprintf(in.dns_upstream, sizeof in.dns_upstream, "%s", upstream);

    if (d->tz.backend && d->tz.backend->get)
        (void)d->tz.backend->get(in.tz_current, sizeof in.tz_current);
    leak_expected_tz(d, &profile, in.tz_expected, sizeof in.tz_expected);
    if (profile) {
        (void)snprintf(in.profile_name, sizeof in.profile_name, "%s",
                       profile->name);
        (void)snprintf(in.profile_locale, sizeof in.profile_locale, "%s",
                       profile->locale);
    }

    in.browser_mode = d->browser_mode;
    in.ext_last_seen = d->ext_last_seen;
    in.now = wall_secs();

    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &base);
    (void)mw_json_uint(req, MW_IPC_F_DRILL, &drill);
    total = base + (drill != 0 ? 1 : 0);
    (void)mw_json_uint(req, MW_IPC_F_INDEX, &index);
    if (index >= total) {
        reply_error(d, conn, id, "no such check");
        return;
    }
    if (index < base) {
        one = checks[index];
    } else {
        const mw_public_ip *expected =
            d->ks_enabled ? mw_ksctl_expected(&d->ksctl) : &none;

        mw_leakcheck_drill(&d->nft_cfg, expected, &one);
    }

    /* The run is visible in the event log once, on its first page. */
    if (index == 0) {
        for (i = 0; i < base; i++) {
            switch (checks[i].status) {
            case MW_LEAK_PASS:
                passed++;
                break;
            case MW_LEAK_FAIL:
                failed++;
                break;
            case MW_LEAK_WARN:
                warned++;
                break;
            case MW_LEAK_SKIP:
                skipped++;
                break;
            }
        }
        log_line(d, failed ? MW_LOG_WARN : MW_LOG_INFO,
                 "self-test: %zu checks, %u passed, %u failed, %u warnings, "
                 "%u skipped%s", base, passed, failed, warned, skipped,
                 drill ? " (drill requested)" : "");
    }

    json_escape(esc, sizeof esc, one.name, strlen(one.name));
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_COUNT "\":%llu,\"" MW_IPC_F_INDEX "\":%llu,"
                 "\"" MW_IPC_F_NAME "\":\"%s\"",
                 (unsigned long long)id, (unsigned long long)total,
                 (unsigned long long)index, esc);
    if (n < 0 || (size_t)n >= sizeof buf)
        goto too_large;
    {
        size_t used = (size_t)n;

        n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_STATUS "\":\"%s\"",
                     mw_leak_status_name(one.status));
        if (n < 0 || (size_t)n >= sizeof buf - used)
            goto too_large;
        used += (size_t)n;
        json_escape(esc, sizeof esc, one.title, strlen(one.title));
        n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_TITLE "\":\"%s\"",
                     esc);
        if (n < 0 || (size_t)n >= sizeof buf - used)
            goto too_large;
        used += (size_t)n;
        json_escape(esc, sizeof esc, one.detail, strlen(one.detail));
        n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_DETAIL "\":\"%s\"",
                     esc);
        if (n < 0 || (size_t)n >= sizeof buf - used)
            goto too_large;
        used += (size_t)n;
        json_escape(esc, sizeof esc, one.fix, strlen(one.fix));
        n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_FIX "\":\"%s\"", esc);
        if (n < 0 || (size_t)n >= sizeof buf - used)
            goto too_large;
        used += (size_t)n;
        if (used + 2 > sizeof buf)
            goto too_large;
        buf[used++] = '}';
        buf[used] = '\0';
        send_reply(d, conn, buf, used);
    }
    return;

too_large:
    log_line(d, MW_LOG_ERROR, "ipc: self-test reply buffer too small");
    reply_error(d, conn, id, "self-test reply too large");
}

static void reply_history(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    char buf[256];
    int locked = d->history.locked || d->history_locked;
    int checks_on = !d->history.locked;
    int n = snprintf(buf, sizeof buf,
                     "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_LOCKED "\":%d,\"" MW_IPC_F_EXISTS "\":%d,"
                     "\"" MW_IPC_F_COUNT "\":%zu,\"" MW_IPC_F_HAS_KEY "\":%d,"
                     "\"" MW_IPC_F_CHECKS_ON "\":%d}",
                     (unsigned long long)id, locked, d->history.exists,
                     locked ? 0 : mw_history_count(&d->history),
                     mw_history_has_saved_key(&d->history) ? 1 : 0,
                     checks_on);

    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "history reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

/* Timezone status (M8.1/M8.2): the zone captured at startup, the zone we
 * applied (if any), and the zone in effect now, read fresh. `readable` is 0
 * when no original could be captured, which is when the toggle must refuse
 * to change anything. */
static void reply_tz_status(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    char current[MW_TZ_ID_MAX] = "";
    char orig_esc[2 * MW_TZ_ID_MAX];
    char applied_esc[2 * MW_TZ_ID_MAX];
    char cur_esc[2 * MW_TZ_ID_MAX];
    char buf[640];
    int n;

    if (d->tz.backend && d->tz.backend->get)
        (void)d->tz.backend->get(current, sizeof current);
    json_escape(orig_esc, sizeof orig_esc, d->tz.original,
                strlen(d->tz.original));
    json_escape(applied_esc, sizeof applied_esc, d->tz.applied,
                strlen(d->tz.applied));
    json_escape(cur_esc, sizeof cur_esc, current, strlen(current));
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_READABLE "\":%d,\"" MW_IPC_F_CHANGED "\":%d,"
                 "\"" MW_IPC_F_REVERT_ON_EXIT "\":%d,\"" MW_IPC_F_FOLLOW_PROFILE "\":%d,"
                 "\"" MW_IPC_F_ORIGINAL "\":\"%s\",\"" MW_IPC_F_APPLIED "\":\"%s\",\"" MW_IPC_F_CURRENT "\":\"%s\"}",
                 (unsigned long long)id, d->tz.original[0] != '\0',
                 mw_tz_changed(&d->tz), d->tz_revert_on_exit,
                 d->tz_follow_profile, orig_esc, applied_esc, cur_esc);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "timezone reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

/* Snapshot of every piece of timezone state that a failed persistence step
 * must roll back together. */
struct tz_snapshot {
    mw_tz_state tz;
    char saved_original[MW_TZ_ID_MAX];
    char saved_applied[MW_TZ_ID_MAX];
    int revert_on_exit;
    int follow_profile;
    char failed[MW_TZ_ID_MAX];
};

struct tz_follow_result {
    int matched;
    int changed;
    int system;
    mw_tz_mode mode;
    char profile[MW_PROFILE_NAME_MAX];
    char desired[MW_TZ_ID_MAX];
};

static void tz_snapshot_take(const struct daemon *d, struct tz_snapshot *s)
{
    s->tz = d->tz;
    (void)snprintf(s->saved_original, sizeof s->saved_original, "%s",
                   d->tz_saved_original);
    (void)snprintf(s->saved_applied, sizeof s->saved_applied, "%s",
                   d->tz_saved_applied);
    s->revert_on_exit = d->tz_revert_on_exit;
    s->follow_profile = d->tz_follow_profile;
    (void)snprintf(s->failed, sizeof s->failed, "%s", d->tz_failed);
}

/* Restores the live zone to the snapshot when the apply/restore differed,
 * then restores every in-memory timezone field. Best-effort live restore is
 * reported to the caller so a failed rollback can be logged. */
static mw_err tz_snapshot_restore(struct daemon *d, const struct tz_snapshot *s)
{
    mw_err rc = MW_OK;

    if (strcmp(d->tz.applied, s->tz.applied) != 0) {
        if (s->tz.applied[0])
            rc = mw_tz_apply(&d->tz, s->tz.applied);
        else
            rc = mw_tz_restore(&d->tz);
    }
    d->tz = s->tz;
    (void)snprintf(d->tz_saved_original, sizeof d->tz_saved_original, "%s",
                   s->saved_original);
    (void)snprintf(d->tz_saved_applied, sizeof d->tz_saved_applied, "%s",
                   s->saved_applied);
    d->tz_revert_on_exit = s->revert_on_exit;
    d->tz_follow_profile = s->follow_profile;
    (void)snprintf(d->tz_failed, sizeof d->tz_failed, "%s", s->failed);
    return rc;
}

/* Mirrors the live timezone state into the persisted fields and rewrites the
 * settings file, so a restart (or a failed shutdown/panic revert) retries
 * restoring the original. On a pre-commit failure the saved fields are rolled
 * back too; the caller must roll back the live state. */
static mw_err tz_persist(struct daemon *d)
{
    char old_original[MW_TZ_ID_MAX], old_applied[MW_TZ_ID_MAX];
    mw_err rc;

    (void)snprintf(old_original, sizeof old_original, "%s",
                   d->tz_saved_original);
    (void)snprintf(old_applied, sizeof old_applied, "%s",
                   d->tz_saved_applied);
    (void)snprintf(d->tz_saved_original, sizeof d->tz_saved_original, "%s",
                   d->tz.original);
    (void)snprintf(d->tz_saved_applied, sizeof d->tz_saved_applied, "%s",
                   d->tz.applied);
    rc = save_config(d);
    if (!mw_err_committed(rc)) {
        (void)snprintf(d->tz_saved_original, sizeof d->tz_saved_original,
                       "%s", old_original);
        (void)snprintf(d->tz_saved_applied, sizeof d->tz_saved_applied, "%s",
                       old_applied);
    }
    return rc;
}

/* Reverts an applied zone and persists the result. Returns MW_OK also when
 * nothing was applied. A pre-commit save failure is reported but leaves the
 * restored live zone in place: fail-safe direction for panic/shutdown, and
 * the stale on-disk applied marker simply retries restore on next start. */
static mw_err tz_restore_logged(struct daemon *d, const char *why)
{
    mw_err rc;

    if (!mw_tz_changed(&d->tz))
        return MW_OK;
    rc = mw_tz_restore(&d->tz);
    if (rc != MW_OK) {
        log_line(d, MW_LOG_ERROR,
                 "timezone: cannot restore %s (%s): %s; it stays applied "
                 "and will be retried at next start",
                 d->tz.original, why, mw_strerror(rc));
        return rc;
    }
    rc = tz_persist(d);
    if (!mw_err_committed(rc)) {
        log_line(d, MW_LOG_ERROR,
                 "timezone: restored %s (%s) but cannot save settings: %s",
                 d->tz.original, why, mw_strerror(rc));
        return rc;
    }
    log_line(d, MW_LOG_INFO, "timezone: restored to %s (%s)", d->tz.original,
             why);
    return MW_OK;
}

/* Applies the matching profile's timezone choice to d->tz without writing
 * config. The caller snapshots and persists/rolls back as one transaction. */
static mw_err tz_follow_apply(struct daemon *d, struct tz_follow_result *res)
{
    const mw_profile *p;
    const char *desired;
    mw_err rc;

    memset(res, 0, sizeof *res);
    if (!d->tz_follow_profile || !d->tz.original[0])
        return MW_OK;
    p = mw_profile_match(&d->profiles,
                         (d->state.flags & MW_IPSTATE_VALID) != 0
                             ? d->state.ip.address
                             : "",
                         d->geo_valid ? d->geo.country : "");
    if (!p)
        return MW_OK;
    res->matched = 1;
    res->mode = p->tz_mode;
    (void)snprintf(res->profile, sizeof res->profile, "%s", p->name);
    if (p->tz_mode == MW_TZ_SYSTEM) {
        res->system = 1;
        if (!mw_tz_changed(&d->tz)) {
            d->tz_failed[0] = '\0';
            return MW_OK;
        }
        rc = mw_tz_restore(&d->tz);
        if (rc == MW_OK) {
            res->changed = 1;
            d->tz_failed[0] = '\0';
        }
        return rc;
    }
    desired = p->tz_mode == MW_TZ_CUSTOM
                  ? p->tz
                  : (d->geo_valid ? d->geo.timezone : "");
    (void)snprintf(res->desired, sizeof res->desired, "%s", desired);
    if (!desired[0])
        return MW_OK; /* follow-ip with no geo timezone yet: nothing to apply */
    if (mw_tz_changed(&d->tz) && strcmp(d->tz.applied, desired) == 0)
        return MW_OK;
    rc = mw_tz_apply(&d->tz, desired);
    if (rc != MW_OK)
        return rc;
    res->changed = 1;
    d->tz_failed[0] = '\0';
    return MW_OK;
}

/* Profile-driven zone (M8.3): when follow-profile is on, the first profile
 * matching the current identity decides the system zone: custom applies its
 * id, follow-ip the geo timezone, system restores the original. Called on
 * startup, identity changes and profile edits; applying the zone already in
 * effect is skipped, and a zone that cannot be applied warns once.
 *
 * Returns 1 when a timezone change was committed to config, 0 when there was
 * no change (or the apply failed and was rolled back), and -1 when saving a
 * successful change failed pre-commit and the change was rolled back. */
static int tz_follow_profile(struct daemon *d, const char *why)
{
    struct tz_snapshot snap;
    struct tz_follow_result res;
    mw_err rc;

    tz_snapshot_take(d, &snap);
    rc = tz_follow_apply(d, &res);
    if (rc != MW_OK) {
        (void)tz_snapshot_restore(d, &snap);
        if (res.system) {
            log_line(d, MW_LOG_ERROR,
                     "timezone: cannot restore %s (profile %s (system), %s):"
                     " %s; it stays applied and will be retried next start",
                     snap.tz.original, res.profile, why, mw_strerror(rc));
        } else if (res.desired[0] && strcmp(snap.failed, res.desired) != 0) {
            (void)snprintf(d->tz_failed, sizeof d->tz_failed, "%s",
                           res.desired);
            log_line(d, MW_LOG_WARN,
                     "timezone: profile %s wants %s: %s", res.profile,
                     res.desired, mw_strerror(rc));
        }
        return 0;
    }
    if (!res.matched || !res.changed)
        return 0;
    rc = tz_persist(d);
    if (!mw_err_committed(rc)) {
        mw_err rrc = tz_snapshot_restore(d, &snap);

        log_line(d, MW_LOG_ERROR,
                 "timezone: profile %s change (%s) was rolled back: cannot "
                 "save settings: %s", res.profile, why, mw_strerror(rc));
        if (rrc != MW_OK)
            log_line(d, MW_LOG_ERROR,
                     "timezone: rollback after save failure failed: %s",
                     mw_strerror(rrc));
        return -1;
    }
    if (res.system) {
        log_line(d, MW_LOG_INFO,
                 "timezone: restored to %s (profile %s (system), %s)",
                 d->tz.original, res.profile, why);
    } else {
        log_line(d, MW_LOG_INFO, "timezone: profile %s sets %s (%s, %s)",
                 res.profile, res.desired, mw_tz_mode_name(res.mode), why);
    }
    return 1;
}

/* The global toggle's set half (M8.2): apply one validated zone. Profile
 * driven modes (follow-ip, custom) build on this in M8.3. */
static void handle_tz_set(struct daemon *d, mw_ipc_conn *conn,
                          const mw_json_obj *req, uint64_t id)
{
    const char *zone = mw_json_str(req, MW_IPC_F_ZONE);
    struct tz_snapshot snap;
    mw_err rc;

    if (!zone) {
        reply_error(d, conn, id, "missing zone");
        return;
    }
    tz_snapshot_take(d, &snap);
    rc = mw_tz_apply(&d->tz, zone);
    if (rc != MW_OK) {
        (void)tz_snapshot_restore(d, &snap);
        log_line(d, MW_LOG_WARN, "timezone: cannot set %s: %s", zone,
                 mw_strerror(rc));
        reply_error(d, conn, id, "cannot set timezone");
        return;
    }
    rc = tz_persist(d);
    if (!mw_err_committed(rc)) {
        mw_err rrc = tz_snapshot_restore(d, &snap);

        log_line(d, MW_LOG_ERROR,
                 "timezone: set %s rolled back: cannot save settings: %s",
                 zone, mw_strerror(rc));
        if (rrc != MW_OK)
            log_line(d, MW_LOG_ERROR,
                     "timezone: rollback after save failure failed: %s",
                     mw_strerror(rrc));
        reply_error(d, conn, id, "cannot save settings");
        return;
    }
    log_line(d, MW_LOG_INFO, "timezone: set to %s over ipc (original %s)",
             zone, d->tz.original);
    reply_ok(d, conn, id);
}

static void handle_tz_restore(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    struct tz_snapshot snap;
    int had_zone = mw_tz_changed(&d->tz);
    mw_err rc;

    if (!had_zone && !d->tz_follow_profile) {
        reply_ok(d, conn, id);
        return;
    }
    tz_snapshot_take(d, &snap);
    d->tz_follow_profile = 0;
    rc = mw_tz_restore(&d->tz);
    if (rc != MW_OK) {
        (void)tz_snapshot_restore(d, &snap);
        log_line(d, MW_LOG_ERROR,
                 "timezone: cannot restore %s (restore over ipc): %s",
                 d->tz.original, mw_strerror(rc));
        reply_error(d, conn, id, "cannot restore timezone");
        return;
    }
    rc = tz_persist(d);
    if (!mw_err_committed(rc)) {
        mw_err rrc = tz_snapshot_restore(d, &snap);

        log_line(d, MW_LOG_ERROR,
                 "timezone: restore over ipc rolled back: cannot save "
                 "settings: %s", mw_strerror(rc));
        if (rrc != MW_OK)
            log_line(d, MW_LOG_ERROR,
                     "timezone: rollback after save failure failed: %s",
                     mw_strerror(rrc));
        reply_error(d, conn, id, "cannot save settings");
        return;
    }
    if (had_zone)
        log_line(d, MW_LOG_INFO, "timezone: restored to %s (restore over ipc)",
                 d->tz.original);
    if (snap.follow_profile)
        log_line(d, MW_LOG_INFO,
                 "timezone: profile following turned off (restore over ipc)");
    reply_ok(d, conn, id);
}

static void handle_tz_settings(struct daemon *d, mw_ipc_conn *conn,
                               const mw_json_obj *req, uint64_t id)
{
    uint64_t revert = 0, follow = 0;
    int have_revert = mw_json_uint(req, MW_IPC_F_REVERT_ON_EXIT, &revert);
    int have_follow = mw_json_uint(req, MW_IPC_F_FOLLOW_PROFILE, &follow);
    struct tz_snapshot snap;
    mw_err rc;
    int follow_res = 0;

    if ((have_revert && revert > 1) || (have_follow && follow > 1) ||
        (!have_revert && !have_follow)) {
        reply_error(d, conn, id, "invalid timezone setting");
        return;
    }
    tz_snapshot_take(d, &snap);
    if (have_revert)
        d->tz_revert_on_exit = (int)revert;
    if (have_follow)
        d->tz_follow_profile = (int)follow;
    if (have_follow && follow)
        follow_res = tz_follow_profile(d, "tz-settings");
    if (follow_res < 0) {
        mw_err rrc = tz_snapshot_restore(d, &snap);

        if (rrc != MW_OK)
            log_line(d, MW_LOG_ERROR,
                     "timezone: rollback after save failure failed: %s",
                     mw_strerror(rrc));
        reply_error(d, conn, id, "cannot save settings");
        return;
    }
    if (follow_res == 0) {
        rc = tz_persist(d);
        if (!mw_err_committed(rc)) {
            mw_err rrc = tz_snapshot_restore(d, &snap);

            log_line(d, MW_LOG_ERROR,
                     "timezone: settings rolled back: cannot save settings: "
                     "%s", mw_strerror(rc));
            if (rrc != MW_OK)
                log_line(d, MW_LOG_ERROR,
                         "timezone: rollback after save failure failed: %s",
                         mw_strerror(rrc));
            reply_error(d, conn, id, "cannot save settings");
            return;
        }
    }
    log_line(d, MW_LOG_INFO,
             "timezone settings changed over ipc: revert_on_exit %s, "
             "follow_profile %s",
             d->tz_revert_on_exit ? "on" : "off",
             d->tz_follow_profile ? "on" : "off");
    reply_ok(d, conn, id);
}

/* Moves the IPC peer process into its profile cgroup. Cgroup v2 containment
 * forbids an unprivileged process in the user session slice from migrating
 * itself into the root-owned product subtree, so the root daemon performs
 * the migration. The launcher forks after this reply; the child inherits the
 * cgroup. pidfd pins the peer against PID reuse and /proc ownership confirms
 * it belongs to the authenticated peer uid. Returns 0 or -1 with *err_out. */
static int move_peer_into_cgroup(const char *parent_abs, const char *profile,
                                 const mw_ipc_peer *peer, int *err_out)
{
    char pidbuf[32];
    char procpath[64];
    struct stat st, dst;
    int parentfd = -1, dirfd = -1, procfd = -1, cfd = -1, pidfd = -1;
    int n, saved = 0;
    size_t len, done = 0;
    ssize_t wrote;

    *err_out = 0;
    if (!parent_abs || !profile || !peer || peer->pid <= 0) {
        *err_out = EINVAL;
        return -1;
    }
    pidfd = (int)syscall(SYS_pidfd_open, (long)peer->pid, 0);
    if (pidfd < 0) {
        saved = errno;
        goto fail;
    }
    n = snprintf(procpath, sizeof procpath, "/proc/%ld", (long)peer->pid);
    if (n < 0 || (size_t)n >= sizeof procpath) {
        saved = ENAMETOOLONG;
        goto fail;
    }
    procfd = open(procpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (procfd < 0) {
        saved = errno;
        goto fail;
    }
    if (fstat(procfd, &st) != 0) {
        saved = errno;
        goto fail;
    }
    if (st.st_uid != peer->uid) {
        saved = EPERM;
        goto fail;
    }
    parentfd = open(parent_abs, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (parentfd < 0) {
        saved = errno;
        goto fail;
    }
    /* Old builds chowned profile groups to callers (possibly 0700). Reclaim
     * through the parent before opening the leaf: a root daemon without
     * CAP_DAC_OVERRIDE cannot open a caller-owned 0700 directory first. */
    if (geteuid() == 0 &&
        fchownat(parentfd, profile, 0, (gid_t)0, AT_SYMLINK_NOFOLLOW) != 0) {
        saved = errno;
        goto fail;
    }
    dirfd = openat(parentfd, profile,
                   O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0) {
        saved = errno;
        goto fail;
    }
    if (fstat(dirfd, &dst) != 0) {
        saved = errno;
        goto fail;
    }
    if (geteuid() == 0 && (dst.st_mode & 07777) != 0755 &&
        fchmod(dirfd, 0755) != 0) {
        saved = errno;
        goto fail;
    }
    cfd = openat(dirfd, "cgroup.procs",
                 O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW);
    if (cfd < 0) {
        saved = errno;
        goto fail;
    }
    n = snprintf(pidbuf, sizeof pidbuf, "%ld\n", (long)peer->pid);
    if (n < 0 || (size_t)n >= sizeof pidbuf) {
        saved = EOVERFLOW;
        goto fail;
    }
    len = (size_t)n;
    while (done < len) {
        wrote = write(cfd, pidbuf + done, len - done);
        if (wrote < 0) {
            if (errno == EINTR)
                continue;
            saved = errno;
            goto fail;
        }
        if (wrote == 0) {
            saved = EIO;
            goto fail;
        }
        done += (size_t)wrote;
    }
    (void)close(cfd);
    (void)close(dirfd);
    (void)close(parentfd);
    (void)close(procfd);
    (void)close(pidfd);
    return 0;
fail:
    if (cfd >= 0)
        (void)close(cfd);
    if (dirfd >= 0)
        (void)close(dirfd);
    if (parentfd >= 0)
        (void)close(parentfd);
    if (procfd >= 0)
        (void)close(procfd);
    if (pidfd >= 0)
        (void)close(pidfd);
    *err_out = saved;
    return -1;
}

/* Prepares the cgroup group for one launcher run (M9.2): the group
 * <root>/<product>-run/<profile> is created if needed and the calling
 * launcher process (SO_PEERCRED pid) is migrated into it by the root daemon,
 * so the forked child inherits membership without root. The relative group
 * path goes back for the nft rule and for the launcher. A profile name that
 * cannot be a path component (it may contain '/') gets environment only. */
static void handle_launch_prep(struct daemon *d, mw_ipc_conn *conn,
                               const mw_json_obj *req, uint64_t id)
{
    const char *name = mw_json_str(req, MW_IPC_F_PROFILE);
    const mw_ipc_peer *peer = mw_ipc_conn_peer(conn);
    char rel[MW_PROFILE_NAME_MAX + 64];
    char parent_abs[PATH_MAX];
    char group_abs[PATH_MAX];
    const char *leaf;
    size_t i;
    int found = 0, syserr = 0;
    mw_err prep_rc;

    if (!name) {
        reply_error(d, conn, id, "missing profile");
        return;
    }
    for (i = 0; i < d->profiles.count; i++) {
        if (strcmp(d->profiles.items[i].name, name) == 0)
            found = 1;
    }
    if (!found) {
        reply_error(d, conn, id, "no such profile");
        return;
    }
    if (!peer || strchr(name, '/') || strcmp(name, ".") == 0 ||
        strcmp(name, "..") == 0) {
        reply_error(d, conn, id, "profile cannot have a cgroup");
        return;
    }
    (void)snprintf(rel, sizeof rel, "%s-run/%s", MW_PRODUCT_SLUG, name);
    if (snprintf(parent_abs, sizeof parent_abs, "%s/%s-run", d->cgroup_root,
                 MW_PRODUCT_SLUG) >= (int)sizeof parent_abs ||
        snprintf(group_abs, sizeof group_abs, "%s/%s", d->cgroup_root,
                 rel) >= (int)sizeof group_abs) {
        reply_error(d, conn, id, "cgroup path too long");
        return;
    }
    prep_rc = ensure_cgroup_path(d, rel);
    if (prep_rc != MW_OK) {
        log_line(d, MW_LOG_WARN,
                 "launcher: cannot prepare cgroup %s for uid %ld: %s", rel,
                 (long)peer->uid, mw_strerror(prep_rc));
        reply_error(d, conn, id, "cannot prepare cgroup");
        return;
    }
    leaf = strrchr(rel, '/');
    leaf = leaf ? leaf + 1 : rel;
    if (move_peer_into_cgroup(parent_abs, leaf, peer, &syserr) != 0) {
        log_line(d, MW_LOG_WARN,
                 "launcher: cannot move pid %ld into cgroup %s for uid %ld: %s",
                 (long)peer->pid, rel, (long)peer->uid, strerror(syserr));
        reply_error(d, conn, id, "cannot prepare cgroup");
        return;
    }
    {
        char buf[384];
        int n = snprintf(buf, sizeof buf,
                         "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_GROUP "\":\"%s\"}",
                         (unsigned long long)id, rel);

        if (n < 0 || (size_t)n >= sizeof buf) {
            reply_error(d, conn, id, "launch-prep reply too large");
            return;
        }
        send_reply(d, conn, buf, (size_t)n);
    }
}

/* The newest site mismatch (M7.3), empty site when there is none: the UI
 * shows it once per sequence number. Site, stored IPs and geo where-fields
 * are all JSON-escaped here; geo already drops quotes/control bytes. */
static void reply_mismatch(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    char site[2 * MW_HISTORY_HOST_MAX];
    char seen_ip[2 * MW_HISTORY_IP_MAX];
    char now_ip[2 * MW_HISTORY_IP_MAX];
    char seen_where[2 * sizeof d->mismatch_seen_where];
    char now_where[2 * sizeof d->mismatch_now_where];
    char outcome[2 * sizeof d->mismatch_outcome];
    char buf[1536];
    int n;

    json_escape(site, sizeof site, d->mismatch_site, strlen(d->mismatch_site));
    json_escape(seen_ip, sizeof seen_ip, d->mismatch_seen_ip,
                strlen(d->mismatch_seen_ip));
    json_escape(now_ip, sizeof now_ip, d->mismatch_now_ip,
                strlen(d->mismatch_now_ip));
    json_escape(seen_where, sizeof seen_where, d->mismatch_seen_where,
                strlen(d->mismatch_seen_where));
    json_escape(now_where, sizeof now_where, d->mismatch_now_where,
                strlen(d->mismatch_now_where));
    json_escape(outcome, sizeof outcome, d->mismatch_outcome,
                strlen(d->mismatch_outcome));
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_SEQ "\":%llu,\"" MW_IPC_F_SITE "\":\"%s\","
                 "\"" MW_IPC_F_SEEN_IP "\":\"%s\",\"" MW_IPC_F_SEEN_WHERE "\":\"%s\",\"" MW_IPC_F_NOW_IP "\":\"%s\","
                 "\"" MW_IPC_F_NOW_WHERE "\":\"%s\",\"" MW_IPC_F_OUTCOME "\":\"%s\"}",
                 (unsigned long long)id, d->mismatch_seq, site,
                 seen_ip, seen_where, now_ip, now_where, outcome);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "mismatch reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

/* One page of the remembered sites (M7.4). The IPC body is 64 KiB, so the
 * list travels as "host<TAB>ip\n" lines in bounded chunks: offset is the
 * first record index, next the index after the last line included. Host and
 * IP are validated on the way into the store, but escaped anyway. */
static void reply_sites(struct daemon *d, mw_ipc_conn *conn,
                        const mw_json_obj *req, uint64_t id)
{
    /* Escaping can double a byte (quote, backslash), and the parser caps a
     * decoded string at MW_JSON_STR_MAX - 1. */
    char chunk[(MW_JSON_STR_MAX - 2) / 2];
    char esc[2 * MW_JSON_STR_MAX];
    char buf[2 * MW_JSON_STR_MAX + 160];
    uint64_t offset = 0;
    size_t used = 0;
    size_t i;
    int n;

    if (d->history.locked || d->history_locked) {
        reply_error(d, conn, id, "history locked");
        return;
    }
    (void)mw_json_uint(req, MW_IPC_F_OFFSET, &offset);
    if (offset > d->history.count)
        offset = d->history.count;
    for (i = (size_t)offset; i < d->history.count; i++) {
        char line[MW_HISTORY_HOST_MAX + MW_HISTORY_IP_MAX + 3];
        int len = snprintf(line, sizeof line, "%s\t%s\n",
                           d->history.sites[i].host,
                           d->history.sites[i].ip);

        if (len < 0 || used + (size_t)len + 1 > sizeof chunk)
            break;
        memcpy(chunk + used, line, (size_t)len);
        used += (size_t)len;
    }
    chunk[used] = '\0';
    json_escape(esc, sizeof esc, chunk, used);
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_TOTAL "\":%zu,\"" MW_IPC_F_NEXT "\":%zu,"
                 "\"" MW_IPC_F_CHUNK "\":\"%s\"}",
                 (unsigned long long)id, d->history.count, i, esc);
    if (n < 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "sites reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* The passphrase is hex-encoded on the wire: it then needs no JSON escaping
 * and every printable byte (quotes and backslashes included) survives
 * unchanged. Both ends bound it (MW_HISTORY_PASS_MAX); control bytes are
 * refused so a passphrase is always text. */
static int decode_passphrase(const char *hex, char *out, size_t cap)
{
    size_t len, i;

    if (!out || cap == 0)
        return 0;
    mw_memzero(out, cap);
    if (!hex)
        return 0;
    len = strlen(hex);
    if (len == 0 || len % 2 != 0 || len / 2 >= cap)
        return 0;
    for (i = 0; i < len; i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        int value;

        if (hi < 0 || lo < 0) {
            mw_memzero(out, cap);
            return 0;
        }
        value = (hi << 4) | lo;
        if (value < 0x20 || value >= 0x7f) {
            mw_memzero(out, cap);
            return 0;
        }
        out[i / 2] = (char)value;
    }
    out[len / 2] = '\0';
    return 1;
}

/* Persist the UI list lock flag in settings.conf; roll back the in-memory
 * value when the save did not commit. */
static mw_err persist_history_locked(struct daemon *d, int value)
{
    int old = d->history_locked;
    mw_err rc;

    if (old == value)
        return MW_OK;
    d->history_locked = value;
    rc = save_config(d);
    if (!mw_err_committed(rc)) {
        d->history_locked = old;
        return rc;
    }
    if (rc == MW_ERR_DURABILITY)
        log_durability_warning(d, "settings", rc);
    return rc;
}

/* Unlock or create the encrypted site history (M7.1). The daemon keeps no
 * copy of the passphrase in memory, only the key Argon2id derives from it,
 * and only while the store is unlocked. A successful manual unlock/create
 * also saves the passphrase in the private auto-unlock key file (M7.5); a
 * `use_key:1` request unlocks with that saved key without a passphrase.
 * Since M7.6 the list lock is separate from the store: unlocking only reveals
 * the hidden list when the store is already auto-unlocked, and site checks
 * stay on. A failed attempt changes nothing. */
static void handle_history_pass(struct daemon *d, mw_ipc_conn *conn,
                                const mw_json_obj *req, uint64_t id, int create)
{
    char pass[MW_HISTORY_PASS_MAX + 1];
    mw_err rc, key_rc = MW_OK, lock_rc;
    uint64_t use_key = 0;
    int keyed = !create &&
                mw_json_uint(req, MW_IPC_F_USE_KEY, &use_key) && use_key;
    int was_unlocked = mw_history_unlocked(&d->history);

    if (keyed) {
        if (was_unlocked) {
            rc = MW_OK;
        } else {
            rc = mw_history_auto_unlock(&d->history);
            if (!mw_err_committed(rc)) {
                log_line(d, MW_LOG_WARN,
                         "history: unlock with saved key failed: %s",
                         mw_strerror(rc));
                reply_error(d, conn, id, "cannot unlock history");
                return;
            }
        }
    } else {
        if (!decode_passphrase(mw_json_str(req, MW_IPC_F_PASSPHRASE_HEX),
                               pass, sizeof pass)) {
            mw_memzero(pass, sizeof pass);
            reply_error(d, conn, id, "bad passphrase encoding");
            return;
        }
        if (!create && was_unlocked) {
            if (!mw_history_passphrase_matches(&d->history, pass)) {
                mw_memzero(pass, sizeof pass);
                log_line(d, MW_LOG_WARN,
                         "history: unlock failed: wrong passphrase");
                reply_error(d, conn, id, "wrong passphrase");
                return;
            }
            rc = MW_OK;
            key_rc = mw_history_save_key(&d->history, pass);
        } else {
            rc = create ? mw_history_create(&d->history, pass)
                        : mw_history_unlock(&d->history, pass);
            if (mw_err_committed(rc))
                key_rc = mw_history_save_key(&d->history, pass);
        }
        mw_memzero(pass, sizeof pass);
        if (!mw_err_committed(rc)) {
            log_line(d, MW_LOG_WARN, "history: %s failed: %s",
                     create ? "create" : "unlock", mw_strerror(rc));
            reply_error(d, conn, id, create ? "cannot create history"
                                            : "wrong passphrase");
            return;
        }
        if (mw_err_committed(key_rc)) {
            if (key_rc == MW_ERR_DURABILITY)
                log_durability_warning(d, "site history key", key_rc);
            else
                log_line(d, MW_LOG_INFO, "history: auto-unlock key saved");
        } else {
            log_line(d, MW_LOG_WARN,
                     "history: cannot save auto-unlock key: %s",
                     mw_strerror(key_rc));
        }
    }
    log_durability_warning(d, "site history", rc);
    d->store_warned = 0;
    allow_clear(d); /* a new session starts with no one-off allowances */
    apply_rules(d); /* keep/return the resolver policy with history */
    lock_rc = persist_history_locked(d, 0);
    if (!mw_err_committed(lock_rc)) {
        log_line(d, MW_LOG_ERROR,
                 "history: cannot save unlocked list state: %s",
                 mw_strerror(lock_rc));
        reply_error(d, conn, id, "cannot save settings");
        return;
    }
    log_line(d, MW_LOG_INFO, "site history %s over ipc: %zu site(s)",
             create ? "created"
                    : was_unlocked ? "list unlocked"
                                   : keyed ? "unlocked with saved key"
                                           : "unlocked",
             mw_history_count(&d->history));
    reply_ok(d, conn, id);
}

static void handle_history_lock(struct daemon *d, mw_ipc_conn *conn,
                                uint64_t id)
{
    mw_err rc = persist_history_locked(d, 1);

    if (!mw_err_committed(rc)) {
        log_line(d, MW_LOG_ERROR, "history: cannot save locked list state: %s",
                 mw_strerror(rc));
        reply_error(d, conn, id, "cannot save settings");
        return;
    }
    if (d->history.locked) {
        /* No key: checks really are off, so clear pending mismatch state. */
        d->mismatch_site[0] = '\0';
        (void)snprintf(d->mismatch_outcome, sizeof d->mismatch_outcome, "%s",
                       "cleared");
        allow_clear(d);
        apply_rules(d);
        log_line(d, MW_LOG_INFO,
                 "site history locked; site checks off (key unavailable)");
    } else {
        /* M7.6: the list lock only hides the UI list; checks keep running. */
        log_line(d, MW_LOG_INFO,
                 "site history list locked; site checks stay on");
    }
    reply_ok(d, conn, id);
}

/* Drops one site (M7.4). The transactional history helper leaves both memory
 * and the encrypted file unchanged when the pre-commit save fails. */
static void handle_forget(struct daemon *d, mw_ipc_conn *conn,
                          const mw_json_obj *req, uint64_t id)
{
    const char *host = mw_json_str(req, MW_IPC_F_HOST);
    mw_err rc;

    if (d->history.locked || d->history_locked) {
        reply_error(d, conn, id, "history locked");
        return;
    }
    if (!host) {
        reply_error(d, conn, id, "cannot forget site");
        return;
    }
    rc = mw_history_forget_save(&d->history, host);
    if (!mw_err_committed(rc)) {
        reply_error(d, conn, id, "cannot forget site");
        return;
    }
    log_durability_warning(d, "site history", rc);
    if (d->mismatch_site[0] != '\0' &&
        strcmp(host, d->mismatch_site) == 0) {
        /* The warning is about a site no longer remembered; stop offering
         * actions for it and tell an open interstitial page it is cleared. */
        d->mismatch_site[0] = '\0';
        (void)snprintf(d->mismatch_outcome, sizeof d->mismatch_outcome, "%s",
                       "cleared");
    }
    log_line(d, MW_LOG_INFO, "site history: forgot %s", host);
    reply_ok(d, conn, id);
}

static void handle_history_wipe(struct daemon *d, mw_ipc_conn *conn,
                                uint64_t id)
{
    mw_err rc;

    if (d->history.locked || d->history_locked) {
        reply_error(d, conn, id, "history locked");
        return;
    }
    rc = mw_history_wipe_save(&d->history);
    if (!mw_err_committed(rc)) {
        reply_error(d, conn, id, "cannot wipe history");
        return;
    }
    log_durability_warning(d, "site history", rc);
    d->mismatch_site[0] = '\0';
    (void)snprintf(d->mismatch_outcome, sizeof d->mismatch_outcome, "%s",
                   "cleared");
    allow_clear(d);
    apply_rules(d);
    log_line(d, MW_LOG_WARN, "site history wiped over ipc");
    reply_ok(d, conn, id);
}

/* A site-action key is the registrable domain stored in history; reject
 * empty, public-suffix-only, non-lowercase or otherwise malformed values
 * before comparing them with the empty "no mismatch" sentinel. */
static int site_key_valid(const char *site)
{
    char canonical[MW_HISTORY_HOST_MAX];

    if (!site || site[0] == '\0' || strlen(site) >= sizeof canonical)
        return 0;
    return mw_psl_registrable(site, canonical, sizeof canonical) == MW_PSL_OK &&
           strcmp(canonical, site) == 0;
}

/* True only while the "newest mismatch" still describes the current identity
 * and remembered record; a stale mismatch cannot drive a site action. */
static int mismatch_is_current(const struct daemon *d)
{
    const mw_history_site *seen;

    if (d->mismatch_site[0] == '\0' || d->mismatch_now_ip[0] == '\0' ||
        (d->state.flags & MW_IPSTATE_VALID) == 0 ||
        strcmp(d->state.ip.address, d->mismatch_now_ip) != 0)
        return 0;
    seen = mw_history_find(&d->history, d->mismatch_site);
    return seen != NULL && seen->ip[0] != '\0' &&
           strcmp(seen->ip, d->mismatch_now_ip) != 0;
}

/* The mismatch actions (M7.4). Only the site the daemon just reported can be
 * acted on: a client cannot use this to edit the store or the rule list for an
 * arbitrary host. mode 0 allows this visit, 1 remembers the current IP, 2 adds
 * a block rule that the resolver and the Rules page both see. */
static void handle_site_action(struct daemon *d, mw_ipc_conn *conn,
                               const mw_json_obj *req, uint64_t id)
{
    const char *site = mw_json_str(req, MW_IPC_F_SITE);
    uint64_t mode;

    if (!mw_json_uint(req, MW_IPC_F_MODE, &mode) || mode > 2 ||
        !site_key_valid(site)) {
        reply_error(d, conn, id, "invalid site action");
        return;
    }
    if (d->history.locked) {
        reply_error(d, conn, id, "history locked");
        return;
    }
    if (!mismatch_is_current(d) || strcmp(site, d->mismatch_site) != 0) {
        /* Already resolved (e.g. a stale interstitial tab clicked after
         * the IP returned to the remembered one): allow/remember are
         * idempotent no-ops then, answered ok so the tab can proceed.
         * Block stays strict: it writes a rule, so it may only ever act
         * on the mismatch the daemon just reported. */
        const mw_history_site *seen =
            mode < 2 ? mw_history_find(&d->history, site) : NULL;
        const char *now_ip = (d->state.flags & MW_IPSTATE_VALID) != 0
                                 ? d->state.ip.address
                                 : "";

        if (seen && seen->ip[0] && now_ip[0] &&
            strcmp(seen->ip, now_ip) == 0) {
            if (d->mismatch_site[0] != '\0' &&
                strcmp(site, d->mismatch_site) == 0) {
                /* A late desktop action on a warning the returning IP already
                 * resolved must still release its open interstitial tab. */
                d->mismatch_site[0] = '\0';
                (void)snprintf(d->mismatch_outcome,
                               sizeof d->mismatch_outcome, "%s", "resolved");
            }
            log_line(d, MW_LOG_INFO,
                     "site check: %s already matches current IP "
                     "(late action ignored)",
                     site);
            reply_ok(d, conn, id);
            return;
        }
        reply_error(d, conn, id, "no such mismatch");
        return;
    }
    if (mode == 0) {
        int existing = allow_find(d, site);

        if (existing >= 0) {
            d->allow_visits[existing] = 0;
        } else {
            if (d->allow_count == MW_DNS_ALLOW_MAX) {
                reply_error(d, conn, id, "too many allowed sites");
                return;
            }
            (void)snprintf(d->allow_sites[d->allow_count],
                           MW_HISTORY_HOST_MAX, "%s", site);
            d->allow_visits[d->allow_count] = 0;
            d->allow_count++;
        }
        log_line(d, MW_LOG_INFO, "site check: %s allowed once", site);
    } else if (mode == 1) {
        mw_err rc;

        if (d->mismatch_now_ip[0] == '\0') {
            reply_error(d, conn, id, "cannot remember site");
            return;
        }
        rc = mw_history_put_save(&d->history, site, d->mismatch_now_ip);
        if (!mw_err_committed(rc)) {
            reply_error(d, conn, id, "cannot remember site");
            return;
        }
        log_durability_warning(d, "site history", rc);
        log_line(d, MW_LOG_INFO, "site check: %s remembered with %s", site,
                 d->mismatch_now_ip);
    } else {
        mw_rule rule;
        size_t i;

        memset(&rule, 0, sizeof rule);
        rule.match = MW_RULE_SITE;
        (void)snprintf(rule.pattern, sizeof rule.pattern, "%s", site);
        rule.action = MW_RULE_BLOCK;
        for (i = 0; i < d->rules.count; i++) {
            if (d->rules.items[i].match == MW_RULE_SITE &&
                d->rules.items[i].action == MW_RULE_BLOCK &&
                strcmp(d->rules.items[i].pattern, site) == 0)
                break;
        }
        if (i == d->rules.count) {
            mw_rule_set old_rules;
            mw_err rc;

            if (d->rules.count == MW_RULE_MAX) {
                reply_error(d, conn, id, "rule list is full");
                return;
            }
            old_rules = d->rules;
            d->rules.items[d->rules.count++] = rule;
            rc = apply_rules(d);
            if (rc != MW_OK) {
                d->rules = old_rules;
                (void)apply_rules(d);
                reply_error(d, conn, id, "cannot apply the block rule");
                return;
            }
            rc = mw_rules_save(d->rules_path, &d->rules);
            if (!mw_err_committed(rc)) {
                d->rules = old_rules;
                (void)apply_rules(d);
                reply_error(d, conn, id, "cannot save the block rule");
                return;
            }
            log_durability_warning(d, "rules", rc);
        }
        log_line(d, MW_LOG_WARN, "site check: %s blocked by a new rule",
                 site);
    }
    (void)snprintf(d->mismatch_outcome, sizeof d->mismatch_outcome, "%s",
                   mode == 0 ? "allow-once" : mode == 1 ? "remember" : "block");
    d->mismatch_site[0] = '\0';
    if (apply_rules(d) != MW_OK) {
        reply_error(d, conn, id, "cannot apply site action");
        return;
    }
    reply_ok(d, conn, id);
}

/* Handles one parsed request. Subscribers are tracked in d->pending[], so this
 * always returns 0 (the return type is kept for the early exits). */
static void reply_dns_settings(struct daemon *d, mw_ipc_conn *conn, uint64_t id);
static void handle_dns_settings(struct daemon *d, mw_ipc_conn *conn,
                                const mw_json_obj *req, uint64_t id);
static void reply_geo_settings(struct daemon *d, mw_ipc_conn *conn, uint64_t id);
static void handle_geo_settings(struct daemon *d, mw_ipc_conn *conn,
                                const mw_json_obj *req, uint64_t id);
static void reply_reputation_settings(struct daemon *d, mw_ipc_conn *conn,
                                      uint64_t id);
static void handle_reputation_settings(struct daemon *d, mw_ipc_conn *conn,
                                       const mw_json_obj *req, uint64_t id);
static void handle_reputation_run(struct daemon *d, mw_ipc_conn *conn,
                                  uint64_t id);
static void handle_ip_check(struct daemon *d, mw_ipc_conn *conn,
                            uint64_t id);
static void reply_appearance_settings(struct daemon *d, mw_ipc_conn *conn,
                                      uint64_t id);
static void handle_appearance_settings(struct daemon *d, mw_ipc_conn *conn,
                                       const mw_json_obj *req, uint64_t id);

/* Loads the IPC allow-list (one decimal uid per line, '#' comments and
 * blank lines ignored). An explicit file that cannot be read or parsed
 * is fatal; the default file is fatal only when present-but-broken —
 * absent means the non-strict fallback (root + daemon euid). */
static int load_users(struct daemon *d, const char *path, int explicit)
{
    FILE *fp;
    char line[128];

    fp = fopen(path, "r");
    if (!fp) {
        if (!explicit && errno == ENOENT)
            return 0;
        fprintf(stderr, "%s-daemon: cannot open users file %s: %s\n",
                MW_PRODUCT_SLUG, path, strerror(errno));
        return -1;
    }
    /* The file itself is part of the trust boundary (BUG-104): it must
     * be owned by root (or by the daemon user in unprivileged dev runs)
     * and not group/world-writable, or anyone who can write it can
     * grant themselves daemon access. */
    {
        struct stat st;

        if (fstat(fileno(fp), &st) != 0) {
            fprintf(stderr, "%s-daemon: cannot stat users file %s: %s\n",
                    MW_PRODUCT_SLUG, path, strerror(errno));
            (void)fclose(fp);
            return -1;
        }
        if (!S_ISREG(st.st_mode)) {
            fprintf(stderr, "%s-daemon: users file %s must be a regular file\n",
                    MW_PRODUCT_SLUG, path);
            (void)fclose(fp);
            return -1;
        }
        if (st.st_uid != 0 && st.st_uid != geteuid()) {
            fprintf(stderr,
                    "%s-daemon: users file %s must be owned by root or "
                    "the daemon user\n",
                    MW_PRODUCT_SLUG, path);
            (void)fclose(fp);
            return -1;
        }
        if ((st.st_mode & 022) != 0) {
            fprintf(stderr,
                    "%s-daemon: users file %s must not be group- or "
                    "world-writable\n",
                    MW_PRODUCT_SLUG, path);
            (void)fclose(fp);
            return -1;
        }
    }
    d->users_strict = 1;
    d->users_count = 0;
    while (fgets(line, sizeof line, fp)) {
        char *p = line;
        char *end;
        unsigned long v;

        if (!strchr(line, '\n') && !feof(fp)) {
            fprintf(stderr, "%s-daemon: overlong line in %s\n",
                    MW_PRODUCT_SLUG, path);
            (void)fclose(fp);
            return -1;
        }

        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '\0' || *p == '\n' || *p == '\r' || *p == '#')
            continue;
        errno = 0;
        v = strtoul(p, &end, 10);
        if (errno != 0 || end == p || v > 4294967294UL) {
            fprintf(stderr, "%s-daemon: bad uid in %s\n",
                    MW_PRODUCT_SLUG, path);
            (void)fclose(fp);
            return -1;
        }
        while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')
            end++;
        if (*end != '\0' && *end != '#') {
            fprintf(stderr, "%s-daemon: bad uid in %s\n",
                    MW_PRODUCT_SLUG, path);
            (void)fclose(fp);
            return -1;
        }
        if (d->users_count >= MW_USERS_MAX) {
            fprintf(stderr, "%s-daemon: too many uids in %s (max %d)\n",
                    MW_PRODUCT_SLUG, path, MW_USERS_MAX);
            (void)fclose(fp);
            return -1;
        }
        {
            size_t di;
            int dup = 0;

            for (di = 0; di < d->users_count; di++) {
                if (d->allow_uids[di] == (uid_t)v)
                    dup = 1;
            }
            if (dup) {
                fprintf(stderr, "%s-daemon: duplicate uid in %s\n",
                        MW_PRODUCT_SLUG, path);
                (void)fclose(fp);
                return -1;
            }
        }
        d->allow_uids[d->users_count++] = (uid_t)v;
    }
    if (ferror(fp)) {
        fprintf(stderr, "%s-daemon: cannot read users file %s\n",
                MW_PRODUCT_SLUG, path);
        (void)fclose(fp);
        return -1;
    }
    (void)fclose(fp);
    return 0;
}

static int peer_authorized(const struct daemon *d, uid_t uid)
{
    size_t i;

    if (uid == (uid_t)-1)
        return 0;
    if (uid == 0)
        return 1;
    for (i = 0; i < d->users_count; i++) {
        if (d->allow_uids[i] == uid)
            return 1;
    }
    return !d->users_strict && uid == d->daemon_euid;
}

static void log_ipc_reject(struct daemon *d, uid_t uid, long pid,
                           const char *reason)
{
    struct reject_bucket *b = NULL;
    size_t bi;
    int64_t now;

    for (bi = 0; bi < sizeof d->reject_buckets /
                          sizeof d->reject_buckets[0]; bi++) {
        if (d->reject_buckets[bi].started &&
            d->reject_buckets[bi].uid == uid)
            b = &d->reject_buckets[bi];
    }
    if (!b) {
        /* Free slot, else evict the bucket with the oldest window. */
        b = &d->reject_buckets[0];
        for (bi = 0; bi < sizeof d->reject_buckets /
                              sizeof d->reject_buckets[0]; bi++) {
            if (!d->reject_buckets[bi].started ||
                d->reject_buckets[bi].window_ms < b->window_ms)
                b = &d->reject_buckets[bi];
        }
        memset(b, 0, sizeof *b);
        b->uid = uid;
    }
    now = mono_ms();
    if (!b->started || now - (int64_t)b->window_ms >= 60000) {
        if (b->suppressed)
            log_line(d, MW_LOG_WARN,
                     "ipc: suppressed %u further rejected "
                     "connections from uid %ld",
                     b->suppressed, (long)uid);
        b->window_ms = now > 0 ? (uint64_t)now : 1;
        b->count = 0;
        b->suppressed = 0;
        b->started = 1;
    }
    if (b->count < 5) {
        log_line(d, MW_LOG_WARN, "ipc: rejected pid %ld uid %ld (%s)",
                 pid, (long)uid, reason);
        b->count++;
    } else {
        b->suppressed++;
    }
}

static int ipc_rate_allow(struct daemon *d, uid_t uid, int64_t now)
{
    struct ipc_rate_bucket *b = NULL;
    size_t i;

    for (i = 0; i < MW_IPC_RATE_BUCKETS; i++) {
        if (d->rate_buckets[i].started && d->rate_buckets[i].uid == uid) {
            b = &d->rate_buckets[i];
            break;
        }
    }
    if (!b) {
        b = &d->rate_buckets[0];
        for (i = 0; i < MW_IPC_RATE_BUCKETS; i++) {
            if (!d->rate_buckets[i].started ||
                d->rate_buckets[i].last_ms < b->last_ms)
                b = &d->rate_buckets[i];
        }
        memset(b, 0, sizeof *b);
        b->started = 1;
        b->uid = uid;
        b->tokens = MW_IPC_RATE_BURST;
        b->last_ms = now;
    }
    if (now > b->last_ms) {
        int64_t add = (now - b->last_ms) *
                      MW_IPC_RATE_REFILL_PER_SEC / 1000;

        if (add > 0) {
            if (b->tokens + add >= MW_IPC_RATE_BURST) {
                b->tokens = MW_IPC_RATE_BURST;
                b->last_ms = now;
            } else {
                b->tokens += add;
                b->last_ms += add * 1000 / MW_IPC_RATE_REFILL_PER_SEC;
            }
        }
    }
    if (b->tokens <= 0)
        return 0;
    b->tokens--;
    return 1;
}

static size_t pending_for_uid(const struct daemon *d, uid_t uid)
{
    size_t i, count = 0;

    for (i = 0; i < MW_IPC_PENDING; i++) {
        if (d->pending[i].conn &&
            mw_ipc_conn_peer(d->pending[i].conn)->uid == uid)
            count++;
    }
    return count;
}

static void handle_subscribe(struct daemon *d, mw_ipc_conn *conn,
                             uint64_t id)
{
    char buf[128];
    size_t i;
    int n;
    long peer = (long)mw_ipc_conn_peer(conn)->pid;

    for (i = 0; i < MW_IPC_PENDING; i++) {
        if (d->pending[i].conn == conn && !d->pending[i].subscribed)
            break;
    }
    if (i == MW_IPC_PENDING) {
        reply_error_code(d, conn, id, MW_IPC_CODE_TOO_MANY_SUBSCRIBERS,
                         MW_IPC_ERR_TOO_MANY_SUBSCRIBERS);
        return;
    }
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,"
                 "\"" MW_IPC_F_SUBSCRIBED "\":1}",
                 (unsigned long long)id);
    if (n <= 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "subscribe reply too large");
        return;
    }
    {
        mw_err send_rc = mw_ipc_conn_send(conn, buf, (size_t)n);

        /* MW_ERR_BUSY means the ack was not queued: never mark the client
         * subscribed without it. */
        if (send_rc != MW_OK && send_rc != MW_ERR_TIMEOUT) {
            log_line(d, MW_LOG_WARN, "ipc: subscribe ack not queued: %s",
                     mw_strerror(send_rc));
            return;
        }
    }
    {
        size_t p;

        for (p = 0; p < MW_IPC_PENDING; p++) {
            if (d->pending[p].conn == conn) {
                d->pending[p].subscribed = 1;
                if (mw_ipc_conn_has_pending_output(conn))
                    d->pending[p].output_deadline =
                        mono_ms() + MW_IPC_OUTPUT_TIMEOUT_MS;
                break;
            }
        }
        if (p == MW_IPC_PENDING)
            return;
    }
    log_line(d, MW_LOG_INFO, "ipc: subscriber pid %ld", peer);
}

#define CMD_REQ(tag, fn)                                                       \
    static int cmd_##tag(void *ctx, const char *cmd, mw_ipc_conn *conn,        \
                         const mw_json_obj *req, uint64_t id)                  \
    {                                                                          \
        (void)cmd;                                                             \
        fn((struct daemon *)ctx, conn, req, id);                               \
        return 1;                                                              \
    }
#define CMD_ID(tag, fn)                                                        \
    static int cmd_##tag(void *ctx, const char *cmd, mw_ipc_conn *conn,        \
                         const mw_json_obj *req, uint64_t id)                  \
    {                                                                          \
        (void)cmd;                                                             \
        (void)req;                                                             \
        fn((struct daemon *)ctx, conn, id);                                    \
        return 1;                                                              \
    }

CMD_REQ(hello, reply_hello)
CMD_ID(status, reply_status)
CMD_ID(events, reply_events)
CMD_REQ(events_export, reply_events_export)
CMD_ID(unsafe_periods, reply_unsafe_periods)
CMD_REQ(selftest, reply_selftest)
CMD_ID(diagnostics, reply_diagnostics)
CMD_ID(settings, reply_settings)
CMD_REQ(set_settings, handle_settings)
CMD_ID(ip_check, handle_ip_check)
CMD_ID(kill_switch_settings, reply_kill_switch_settings)
CMD_REQ(set_kill_switch, handle_kill_switch_settings)
CMD_ID(reconnect_settings, reply_reconnect_settings)
CMD_REQ(set_reconnect, handle_reconnect_settings)
CMD_ID(reconnect_run, handle_reconnect_run)
CMD_ID(profiles, reply_profiles)
CMD_REQ(set_profiles, handle_profiles)
CMD_ID(rules, reply_rules)
CMD_REQ(set_rules, handle_rules)
CMD_ID(apps, reply_apps)
CMD_REQ(set_apps, handle_apps)
CMD_REQ(browser_context, handle_browser_context)
CMD_REQ(site_visit, handle_site_visit)
CMD_ID(browser_status, reply_browser_status)
CMD_REQ(set_browser_mode, handle_set_browser_mode)
CMD_ID(history_status, reply_history)
CMD_ID(tz_status, reply_tz_status)
CMD_REQ(tz_set, handle_tz_set)
CMD_ID(tz_restore, handle_tz_restore)
CMD_REQ(tz_settings, handle_tz_settings)
CMD_REQ(launch_prep, handle_launch_prep)
CMD_ID(site_mismatches, reply_mismatch)
CMD_ID(lock_history, handle_history_lock)
CMD_REQ(history_sites, reply_sites)
CMD_REQ(forget_site, handle_forget)
CMD_ID(wipe_history, handle_history_wipe)
CMD_REQ(site_action, handle_site_action)
CMD_ID(dns_settings, reply_dns_settings)
CMD_REQ(set_dns, handle_dns_settings)
CMD_ID(geo_settings, reply_geo_settings)
CMD_REQ(set_geo, handle_geo_settings)
CMD_ID(reputation_settings, reply_reputation_settings)
CMD_REQ(set_reputation, handle_reputation_settings)
CMD_ID(reputation_run, handle_reputation_run)
CMD_ID(appearance_settings, reply_appearance_settings)
CMD_REQ(set_appearance, handle_appearance_settings)
CMD_ID(service_stop, handle_service_stop)
CMD_ID(subscribe, handle_subscribe)

static int cmd_unlock_history(void *ctx, const char *cmd,
                              mw_ipc_conn *conn, const mw_json_obj *req,
                              uint64_t id)
{
    (void)cmd;
    handle_history_pass((struct daemon *)ctx, conn, req, id, 0);
    return 1;
}

static int cmd_create_history(void *ctx, const char *cmd,
                              mw_ipc_conn *conn, const mw_json_obj *req,
                              uint64_t id)
{
    (void)cmd;
    handle_history_pass((struct daemon *)ctx, conn, req, id, 1);
    return 1;
}

static int cmd_ks(void *ctx, const char *cmd, mw_ipc_conn *conn,
                  const mw_json_obj *req, uint64_t id)
{
    handle_ks_command((struct daemon *)ctx, conn, req, cmd, id);
    return 1;
}

#undef CMD_REQ
#undef CMD_ID

static const mw_daemon_cmd daemon_cmds[] = {
    { MW_IPC_CMD_HELLO, cmd_hello },
    { MW_IPC_CMD_STATUS, cmd_status },
    { MW_IPC_CMD_EVENTS, cmd_events },
    { MW_IPC_CMD_EVENTS_EXPORT, cmd_events_export },
    { MW_IPC_CMD_UNSAFE_PERIODS, cmd_unsafe_periods },
    { MW_IPC_CMD_SELFTEST, cmd_selftest },
    { MW_IPC_CMD_DIAGNOSTICS, cmd_diagnostics },
    { MW_IPC_CMD_SETTINGS, cmd_settings },
    { MW_IPC_CMD_SET_SETTINGS, cmd_set_settings },
    { MW_IPC_CMD_IP_CHECK, cmd_ip_check },
    { MW_IPC_CMD_KILL_SWITCH_SETTINGS, cmd_kill_switch_settings },
    { MW_IPC_CMD_SET_KILL_SWITCH, cmd_set_kill_switch },
    { MW_IPC_CMD_RECONNECT_SETTINGS, cmd_reconnect_settings },
    { MW_IPC_CMD_SET_RECONNECT, cmd_set_reconnect },
    { MW_IPC_CMD_RECONNECT_RUN, cmd_reconnect_run },
    { MW_IPC_CMD_PROFILES, cmd_profiles },
    { MW_IPC_CMD_SET_PROFILES, cmd_set_profiles },
    { MW_IPC_CMD_RULES, cmd_rules },
    { MW_IPC_CMD_SET_RULES, cmd_set_rules },
    { MW_IPC_CMD_APPS, cmd_apps },
    { MW_IPC_CMD_SET_APPS, cmd_set_apps },
    { MW_IPC_CMD_BROWSER_CONTEXT, cmd_browser_context },
    { MW_IPC_CMD_SITE_VISIT, cmd_site_visit },
    { MW_IPC_CMD_BROWSER_STATUS, cmd_browser_status },
    { MW_IPC_CMD_SET_BROWSER_MODE, cmd_set_browser_mode },
    { MW_IPC_CMD_HISTORY_STATUS, cmd_history_status },
    { MW_IPC_CMD_TZ_STATUS, cmd_tz_status },
    { MW_IPC_CMD_TZ_SET, cmd_tz_set },
    { MW_IPC_CMD_TZ_RESTORE, cmd_tz_restore },
    { MW_IPC_CMD_TZ_SETTINGS, cmd_tz_settings },
    { MW_IPC_CMD_LAUNCH_PREP, cmd_launch_prep },
    { MW_IPC_CMD_SITE_MISMATCHES, cmd_site_mismatches },
    { MW_IPC_CMD_UNLOCK_HISTORY, cmd_unlock_history },
    { MW_IPC_CMD_CREATE_HISTORY, cmd_create_history },
    { MW_IPC_CMD_LOCK_HISTORY, cmd_lock_history },
    { MW_IPC_CMD_HISTORY_SITES, cmd_history_sites },
    { MW_IPC_CMD_FORGET_SITE, cmd_forget_site },
    { MW_IPC_CMD_WIPE_HISTORY, cmd_wipe_history },
    { MW_IPC_CMD_SITE_ACTION, cmd_site_action },
    { MW_IPC_CMD_DNS_SETTINGS, cmd_dns_settings },
    { MW_IPC_CMD_SET_DNS, cmd_set_dns },
    { MW_IPC_CMD_GEO_SETTINGS, cmd_geo_settings },
    { MW_IPC_CMD_SET_GEO, cmd_set_geo },
    { MW_IPC_CMD_REPUTATION_SETTINGS, cmd_reputation_settings },
    { MW_IPC_CMD_SET_REPUTATION, cmd_set_reputation },
    { MW_IPC_CMD_REPUTATION_RUN, cmd_reputation_run },
    { MW_IPC_CMD_APPEARANCE_SETTINGS, cmd_appearance_settings },
    { MW_IPC_CMD_SET_APPEARANCE, cmd_set_appearance },
    { MW_IPC_CMD_SUBSCRIBE, cmd_subscribe },
    { MW_IPC_CMD_SERVICE_STOP, cmd_service_stop },
    { MW_IPC_CMD_PAUSE, cmd_ks },
    { MW_IPC_CMD_RESUME, cmd_ks },
    { MW_IPC_CMD_PANIC, cmd_ks },
};

static int handle_conn(struct daemon *d, mw_ipc_conn *conn,
                       const void *body, size_t len)
{
    mw_json_obj req;
    mw_err rc;
    uint64_t id = 0;
    const char *cmd;
    long peer = (long)mw_ipc_conn_peer(conn)->pid;

    /* Accepted peers were already authorized at accept; keep this check as
     * defense in depth for any future non-socket caller (TD2). */
    if (!peer_authorized(d, mw_ipc_conn_peer(conn)->uid)) {
        log_ipc_reject(d, mw_ipc_conn_peer(conn)->uid, peer,
                       "not authorized");
        return 0;
    }

    rc = mw_json_parse(body, len, &req);
    if (rc != MW_OK) {
        log_line(d, MW_LOG_WARN, "ipc: malformed request from pid %ld", peer);
        reply_error_code(d, conn, 0, MW_IPC_CODE_BAD_REQUEST,
                         MW_IPC_ERR_BAD_REQUEST);
        return 0;
    }

    (void)mw_json_uint(&req, MW_IPC_F_ID, &id);
    cmd = mw_json_str(&req, MW_IPC_F_CMD);
    if (!cmd) {
        reply_error_code(d, conn, id, MW_IPC_CODE_MISSING_CMD,
                         MW_IPC_ERR_MISSING_CMD);
        return 0;
    }
    if (mw_daemon_dispatch(daemon_cmds,
                           sizeof daemon_cmds / sizeof daemon_cmds[0],
                           cmd, d, conn, &req, id))
        return 0;
    log_line(d, MW_LOG_WARN, "ipc: unknown command from pid %ld", peer);
    reply_error_code(d, conn, id, MW_IPC_CODE_UNKNOWN_COMMAND,
                     MW_IPC_ERR_UNKNOWN_COMMAND);
    return 0;
}

static void broadcast(struct daemon *d)
{
    char body[512];
    const mw_geo *geo = d->geo_valid ? &d->geo : NULL;
    mw_err rc;
    size_t i;

    rc = mw_ip_event_json(&d->state, geo, body, sizeof body);
    if (rc != MW_OK) {
        log_line(d, MW_LOG_ERROR, "cannot format ip event: %s",
                 mw_strerror(rc));
        return;
    }
    for (i = 0; i < MW_IPC_PENDING; i++) {
        if (!d->pending[i].conn || !d->pending[i].subscribed)
            continue;
        rc = mw_ipc_conn_send(d->pending[i].conn, body, strlen(body));
        if (rc == MW_ERR_BUSY || rc == MW_ERR_NOMEM) {
            /* Event dropped, not the subscriber: it stays for the next one. */
            log_line(d, MW_LOG_WARN, "ipc: subscriber event dropped: %s",
                     mw_strerror(rc));
            continue;
        }
        if (rc != MW_OK && rc != MW_ERR_TIMEOUT) {
            log_line(d, MW_LOG_WARN, "ipc: dropping subscriber: %s",
                     mw_strerror(rc));
            mw_ipc_conn_close(d->pending[i].conn);
            d->pending[i].conn = NULL;
            d->pending[i].subscribed = 0;
        } else if (mw_ipc_conn_has_pending_output(d->pending[i].conn) &&
                   d->pending[i].output_deadline == 0) {
            d->pending[i].output_deadline =
                mono_ms() + MW_IPC_OUTPUT_TIMEOUT_MS;
        }
    }
}

static void net_job_kick(struct daemon *d);

static void apply_geo_result(struct daemon *d, mw_err rc, const mw_geo *geo)
{
    if (rc != MW_OK) {
        int had_geo = d->geo_valid;

        memset(&d->geo, 0, sizeof d->geo);
        d->geo_valid = 0;
        log_line(d, MW_LOG_WARN, "geo lookup failed (%s): %s",
                 d->geo_mode == 2 ? "offline database" :
                 "online endpoint", mw_strerror(rc));
        apply_rules(d);
        tz_follow_profile(d, "geo lookup failed");
        if (had_geo)
            broadcast(d);
        return;
    }
    d->geo = *geo;
    d->geo_valid = 1;
    log_line(d, MW_LOG_INFO, "geo %s / %s / %s", geo->country, geo->city,
             geo->timezone);
    apply_rules(d);
    tz_follow_profile(d, "geo lookup");
    broadcast(d);
}

/* Only called when the IP changed, so a third-party geo service sees at most
 * one request per change. Offline lookups are local and synchronous; online
 * fetches run in the network worker so status/actions stay responsive. */
static void fetch_geo(struct daemon *d)
{
    mw_geo geo;
    mw_err rc;

    if ((d->state.flags & MW_IPSTATE_VALID) == 0)
        return;
    if (d->geo_mode == 2 && d->geodb) {
        rc = mw_geodb_lookup(d->geodb, d->state.ip.address, &geo);
        apply_geo_result(d, rc, &geo);
        return;
    }
    if (d->geo_mode == 1 && d->geo_url_text[0]) {
        d->geo_pending = 1;
        net_job_kick(d);
    }
}

static void apply_reputation_result(struct daemon *d, mw_err rc,
                                    const mw_reputation_result *r)
{
    mw_reputation_result copy = *r;

    if ((d->state.flags & MW_IPSTATE_VALID) == 0 || !r->ip[0] ||
        strcmp(r->ip, d->state.ip.address) != 0)
        return; /* result belongs to an older/unknown IP */
    copy.at = (unsigned long long)(mono_ms() / 1000);
    d->reputation = copy;
    if (copy.state == MW_REPUTATION_FLAGGED)
        log_line(d, MW_LOG_WARN, "ip reputation for %s: flagged (%s)",
                 copy.ip, copy.detail[0] ? copy.detail : "no detail given");
    else if (rc != MW_OK)
        log_line(d, MW_LOG_WARN, "ip reputation check for %s failed: %s",
                 copy.ip, mw_strerror(rc));
    else
        log_line(d, MW_LOG_INFO, "ip reputation for %s: clean", copy.ip);
}

/* Only called when the IP changed (or from the settings/run request), so each
 * listed service sees at most one request per change. The fetch runs in the
 * network worker; a failed check replaces the verdict with unknown so a stale
 * "clean" for an old address never survives. */
static void fetch_reputation(struct daemon *d)
{
    if ((d->state.flags & MW_IPSTATE_VALID) == 0 || !d->reputation_enabled ||
        d->reputation_count == 0)
        return;
    d->rep_pending = 1;
    net_job_kick(d);
}

/* Shared tail for a ksctl transition result: logs it and fires the owner's
 * reconnect command on a fresh block. observed_ip is NULL when the
 * transition came from mw_ksctl_connection_lost() rather than an observed
 * IP (BUG-138), so this one spot covers both paths instead of a
 * hand-maintained duplicate. */
static void log_ks_transition(struct daemon *d, const mw_ks_result *ks,
                              const char *observed_ip)
{
    if (!ks->changed)
        return;
    log_line(d, ks->to == MW_KS_ARMED_OK ? MW_LOG_INFO : MW_LOG_WARN,
             "kill switch: %s -> %s (expected %s, observed %s)",
             mw_ks_state_name(ks->from), mw_ks_state_name(ks->to),
             mw_ksctl_expected(&d->ksctl)->address,
             observed_ip ? observed_ip : "none (connection lost)");
    /* A block means the tunnel is down or moved: this is exactly the moment
     * the owner's reconnect command is for (F18). Cooldown stops a broken
     * command from running on every change. */
    if ((ks->to == MW_KS_BLOCKED_IP_CHANGED ||
         ks->to == MW_KS_BLOCKED_NO_CONNECTION) &&
        d->reconnect_authorized &&
        mw_reconnect_due(&d->reconnect,
                         (unsigned long long)(mono_ms() / 1000))) {
        int ok = mw_reconnect_run(&d->reconnect,
                                  (unsigned long long)(mono_ms() / 1000));

        log_line(d, ok ? MW_LOG_INFO : MW_LOG_WARN,
                 "reconnect command after kill switch block: %s",
                 ok ? "ok" : "failed");
    }
}

static void ip_check_failed(struct daemon *d, const char *reason, mw_err rc)
{
    log_line(d, MW_LOG_WARN, "ip check failed (%s): %s", reason,
             mw_strerror(rc));
    /* BUG-138: every configured endpoint was unreachable (e.g. the
     * tunnel's link just went down). MW_KS_EV_CONNECTION_LOST was
     * defined in the state machine but no caller ever raised it, so the
     * daemon just kept logging this warning forever while staying
     * ARMED_OK. Feed it directly so a real link loss fails closed
     * immediately, instead of only reacting whenever the next
     * *successful* check happens to see a different IP. */
    if (d->ks_enabled) {
        mw_ks_result ks = {0};
        mw_err krc = mw_ksctl_connection_lost(
            &d->ksctl, (unsigned long long)(mono_ms() / 1000), &ks);

        ks_sync_cleared(d);
        log_ks_transition(d, &ks, NULL);
        if (krc != MW_OK)
            log_line(d, MW_LOG_ERROR,
                     "kill switch: cannot update firewall: %s",
                     mw_strerror(krc));
    }
}

/* Keep the blocked ruleset's narrow local-DNS bootstrap exception pointed at
 * the current IPv4 default gateway, so a VPN client that resolves its server
 * by hostname can start while the kill switch is fail-closed. Re-syncs the
 * live ruleset when the gateway changes and the kill switch is active. */
static void refresh_local_dns_gateway(struct daemon *d)
{
    char gw[MW_IP_TEXT_MAX] = "";
    char old[sizeof d->nft_cfg.local_dns4];
    mw_err rc;

    rc = mw_gwmon_default_gateway_v4(gw, sizeof gw);
    if (rc != MW_OK)
        gw[0] = '\0';
    if (strcmp(d->nft_cfg.local_dns4, gw) == 0)
        return;
    (void)snprintf(old, sizeof old, "%s", d->nft_cfg.local_dns4);
    (void)snprintf(d->nft_cfg.local_dns4, sizeof d->nft_cfg.local_dns4,
                   "%s", gw);
    if (d->ks_enabled && d->ksctl.fw) {
        mw_err krc = mw_ksctl_set_config(&d->ksctl, &d->nft_cfg);

        if (krc != MW_OK) {
            (void)snprintf(d->nft_cfg.local_dns4,
                           sizeof d->nft_cfg.local_dns4, "%s", old);
            log_line(d, MW_LOG_WARN,
                     "kill switch: cannot apply local DNS bootstrap gateway "
                     "%s: %s", gw[0] ? gw : "none", mw_strerror(krc));
            return;
        }
        log_line(d, MW_LOG_INFO,
                 "kill switch: local DNS bootstrap gateway %s",
                 gw[0] ? gw : "none");
    }
}

static void apply_ip_result(struct daemon *d, const char *reason, mw_err rc,
                            const mw_public_ip *result_ip)
{
    mw_public_ip ip;
    time_t now;

    if (d->ks_enabled)
        refresh_local_dns_gateway(d);
    if (rc != MW_OK) {
        ip_check_failed(d, reason, rc);
        return;
    }

    memset(&ip, 0, sizeof ip);
    if (result_ip)
        ip = *result_ip;
    d->state.tunnel = tunnel_present();
    now = time(NULL);
    if (d->ks_enabled) {
        mw_ks_result ks = {0};
        mw_gw_state gw;
        mw_err krc, grc;

        /* BUG-139 Fix-X: resolve the tunnel's current default-route gateway
         * so ksctl can gate ARMED_OK on the configured pins (F18). A failed
         * lookup is reported as unknown, never as a stale match -- ksctl
         * already treats known == 0 as fail-closed. */
        grc = mw_gwmon_lookup(ip.family, &gw);
        if (grc != MW_OK) {
            memset(&gw, 0, sizeof gw);
            log_line(d, MW_LOG_WARN, "gateway lookup failed: %s",
                     mw_strerror(grc));
        }
        mw_ksctl_set_gateway(&d->ksctl, &gw);

        krc = mw_ksctl_observe(&d->ksctl, &ip,
                               (unsigned long long)(mono_ms() / 1000), &ks);
        ks_sync_cleared(d);
        log_ks_transition(d, &ks, ip.address);
        /* Distinguishable from an ordinary expected-IP mismatch: arming was
         * withheld because no configured pin matches the resolved tunnel
         * gateway (BUG-139 Fix-X), not because the public IP itself
         * changed. */
        if (ks.changed && mw_ksctl_pin_blocked(&d->ksctl))
            log_line(d, MW_LOG_WARN,
                     "kill switch: arming withheld -- no configured "
                     "pin matches the resolved tunnel gateway (%s)",
                     gw.known ? gw.gw.address : "unknown");
        if (krc != MW_OK)
            log_line(d, MW_LOG_ERROR,
                     "kill switch: cannot update firewall: %s",
                     mw_strerror(krc));
    }
    if (mw_ip_state_update(&d->state, &ip,
                           now < 0 ? 0 : (uint64_t)now)) {
        log_line(d, MW_LOG_INFO, "public IP %s (v%d, tunnel %s, %s)",
                 ip.address, (int)ip.family,
                 d->state.tunnel ? "yes" : "no", reason);
        /* "Allow once" was for one identity; a new one faces the check again.
         * The old reputation verdict belongs to the old address, never show
         * it for the new one while a fresh check is pending. */
        allow_clear(d);
        memset(&d->reputation, 0, sizeof d->reputation);
        d->rep_gen++;
        d->rep_pending = 0;
        memset(&d->geo, 0, sizeof d->geo);
        d->geo_valid = 0;
        d->geo_gen++;
        d->geo_pending = 0;
        fetch_geo(d);
        fetch_reputation(d);
        broadcast(d);
    }
    apply_rules(d); /* identity may have changed: refresh resolver policy */
    tz_follow_profile(d, reason); /* identity may make a profile's zone apply */
}

/* Hidden worker entry point: exec'd as a fresh single-threaded process so
 * libcurl/DNS initialization never inherits a lock held by the watchdog
 * thread at fork time. The job request arrives on stdin (never argv), and
 * one mw_net_job_result is written to stdout. */
struct net_job_worker_io {
    int in_fd;
    int out_fd;
};

static int worker_read_exact(void *ctx, void *buf, size_t len)
{
    struct net_job_worker_io *fds = ctx;
    size_t got = 0;

    while (got < len) {
        ssize_t r = read(fds->in_fd, (char *)buf + got, len - got);

        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return 0;
        got += (size_t)r;
    }
    return 1;
}

static int worker_write_exact(void *ctx, const void *buf, size_t len)
{
    struct net_job_worker_io *fds = ctx;
    size_t done = 0;

    while (done < len) {
        ssize_t w = write(fds->out_fd, (const char *)buf + done, len - done);

        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return 0;
        done += (size_t)w;
    }
    return 1;
}

static int net_job_worker_main(void)
{
    struct net_job_worker_io fds = { STDIN_FILENO, STDOUT_FILENO };
    mw_net_job_io io = { &fds, worker_read_exact, worker_write_exact };
    mw_err rc;

    (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (getppid() == 1)
        return 1;
    if (mw_priv_net_worker() != MW_OK)
        return 1;
    rc = mw_net_job_worker_run(&io);
    if (rc == MW_OK)
        return 0;
    return rc == MW_ERR_INVALID ? 2 : 1;
}

static int net_job_start(struct daemon *d, int kind, unsigned gen,
                         const char *const *args, size_t argc,
                         const char *reason)
{
    mw_net_job_request req;
    char *wargv[3];
    int in_pipe[2], out_pipe[2];
    ssize_t written = 0;
    pid_t pid;
    size_t i;
    int n;

    if (!d || d->check_running)
        return 0;
    if (mw_net_job_request_build((mw_net_job_kind)kind, args, argc,
                                 &req) != MW_OK)
        return 0;
    if (pipe(in_pipe) != 0)
        return 0;
    for (i = 0; i < 2; i++) {
        int fl = fcntl(in_pipe[i], F_GETFD);

        if (fl >= 0)
            (void)fcntl(in_pipe[i], F_SETFD, fl | FD_CLOEXEC);
    }
    while (written < (ssize_t)sizeof req) {
        ssize_t w = write(in_pipe[1], (const char *)&req + written,
                          sizeof req - (size_t)written);

        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0) {
            (void)close(in_pipe[0]);
            (void)close(in_pipe[1]);
            return 0;
        }
        written += w;
    }
    (void)close(in_pipe[1]);
    if (pipe(out_pipe) != 0) {
        (void)close(in_pipe[0]);
        return 0;
    }
    for (i = 0; i < 2; i++) {
        int fl = fcntl(out_pipe[i], F_GETFD);

        if (fl >= 0)
            (void)fcntl(out_pipe[i], F_SETFD, fl | FD_CLOEXEC);
    }
    wargv[0] = (char *)"/proc/self/exe";
    wargv[1] = (char *)"--internal-netjob";
    wargv[2] = NULL;
    pid = fork();
    if (pid < 0) {
        (void)close(in_pipe[0]);
        (void)close(out_pipe[0]);
        (void)close(out_pipe[1]);
        return 0;
    }
    if (pid == 0) {
        (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (in_pipe[0] != STDIN_FILENO) {
            if (dup2(in_pipe[0], STDIN_FILENO) < 0)
                _exit(127);
            (void)close(in_pipe[0]);
        }
        if (out_pipe[1] != STDOUT_FILENO) {
            if (dup2(out_pipe[1], STDOUT_FILENO) < 0)
                _exit(127);
            (void)close(out_pipe[1]);
        }
        (void)close(out_pipe[0]);
        execv("/proc/self/exe", wargv);
        _exit(127);
    }
    (void)close(in_pipe[0]);
    (void)close(out_pipe[1]);
    d->check_pid = pid;
    d->check_fd = out_pipe[0];
    d->check_running = 1;
    d->check_kind = kind;
    d->check_gen = gen;
    d->check_deadline = mono_ms() +
                        mw_net_job_timeout_ms((mw_net_job_kind)kind);
    n = snprintf(d->check_reason, sizeof d->check_reason, "%s", reason);
    if (n < 0 || (size_t)n >= sizeof d->check_reason)
        (void)snprintf(d->check_reason, sizeof d->check_reason, "%s", "check");
    return 1;
}

/* Starts one detached IP-check worker child. The child only fetches/parses
 * the public IP (endpoint/geo/reputation state is applied on the main loop
 * after the result arrives), and dies with the daemon. */
static int ip_check_spawn(struct daemon *d, const char *reason)
{
    const char *args[MW_ENDPOINT_MAX];
    size_t i;

    if (!d || d->endpoint_count == 0 || d->check_running ||
        d->endpoint_count > MW_ENDPOINT_MAX)
        return 0;
    for (i = 0; i < d->endpoint_count; i++)
        args[i] = d->endpoints[i];
    return net_job_start(d, MW_NET_JOB_IP, d->ip_gen, args, d->endpoint_count,
                         reason);
}

static int spawn_geo_job(struct daemon *d)
{
    const char *args[2];

    if (!d || d->geo_mode != 1 || !d->geo_url_text[0] ||
        (d->state.flags & MW_IPSTATE_VALID) == 0)
        return 0;
    args[0] = d->geo_url_text;
    args[1] = d->state.ip.address;
    return net_job_start(d, MW_NET_JOB_GEO, d->geo_gen, args, 2, "geo");
}

static int spawn_rep_job(struct daemon *d)
{
    const char *args[1 + MW_REPUTATION_SOURCES_MAX];
    size_t i;

    if (!d || !d->reputation_enabled || d->reputation_count == 0 ||
        d->reputation_count > MW_REPUTATION_SOURCES_MAX ||
        (d->state.flags & MW_IPSTATE_VALID) == 0)
        return 0;
    args[0] = d->state.ip.address;
    for (i = 0; i < d->reputation_count; i++)
        args[i + 1] = d->reputation_urls[i];
    return net_job_start(d, MW_NET_JOB_REP, d->rep_gen, args,
                         d->reputation_count + 1, "reputation");
}

static void net_job_kick(struct daemon *d)
{
    if (!d || d->check_running)
        return;
    if (d->geo_pending) {
        d->geo_pending = 0;
        if (spawn_geo_job(d))
            return;
    }
    if (d->rep_pending) {
        d->rep_pending = 0;
        if (spawn_rep_job(d))
            return;
    }
}

static void net_job_finish(struct daemon *d, int timeout_kill)
{
    mw_net_job_result res;
    char reason[sizeof d->check_reason];
    size_t off = 0;
    int status = 0;
    int kind;
    unsigned gen;

    if (!d || !d->check_running)
        return;
    kind = d->check_kind;
    gen = d->check_gen;
    (void)snprintf(reason, sizeof reason, "%s", d->check_reason);
    if (timeout_kill && d->check_pid > 0)
        (void)kill(d->check_pid, SIGKILL);
    memset(&res, 0, sizeof res);
    while (off < sizeof res) {
        ssize_t r = read(d->check_fd, (char *)&res + off, sizeof res - off);

        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        off += (size_t)r;
    }
    if (d->check_pid > 0) {
        while (waitpid(d->check_pid, &status, 0) < 0 && errno == EINTR)
            ;
    }
    (void)close(d->check_fd);
    d->check_fd = -1;
    d->check_pid = 0;
    if (timeout_kill || off != sizeof res) {
        res.rc = timeout_kill ? MW_ERR_TIMEOUT : MW_ERR_IO;
        memset(&res.ip, 0, sizeof res.ip);
        memset(&res.geo, 0, sizeof res.geo);
        memset(&res.rep, 0, sizeof res.rep);
        res.rep.state = MW_REPUTATION_UNKNOWN;
        if ((d->state.flags & MW_IPSTATE_VALID) != 0)
            (void)snprintf(res.rep.ip, sizeof res.rep.ip, "%s",
                           d->state.ip.address);
    }
    /* Keep check_running set during dispatch so fetch_geo/fetch_reputation
     * only queue follow-ups instead of spawning them re-entrantly. */
    if (kind == MW_NET_JOB_IP) {
        if (gen == d->ip_gen)
            apply_ip_result(d, reason, res.rc, &res.ip);
        else if (res.rc != MW_OK)
            ip_check_failed(d, reason, res.rc);
        if (d->check_reschedule) {
            d->check_reschedule = 0;
            d->next_check = mono_ms() + MW_EVENT_DELAY_MS;
        } else {
            d->next_check = mono_ms() + d->check_interval_ms;
        }
    } else if (kind == MW_NET_JOB_GEO) {
        if (gen == d->geo_gen)
            apply_geo_result(d, res.rc, &res.geo);
        if (d->check_reschedule) {
            d->check_reschedule = 0;
            d->next_check = mono_ms() + MW_EVENT_DELAY_MS;
        }
    } else if (kind == MW_NET_JOB_REP) {
        if (gen == d->rep_gen)
            apply_reputation_result(d, res.rc, &res.rep);
        if (d->check_reschedule) {
            d->check_reschedule = 0;
            d->next_check = mono_ms() + MW_EVENT_DELAY_MS;
        }
    }
    d->check_running = 0;
    d->check_deadline = 0;
    net_job_kick(d);
}

static void net_job_expire(struct daemon *d)
{
    if (!d || !d->check_running || d->check_deadline <= 0)
        return;
    if (mono_ms() < d->check_deadline)
        return;
    net_job_finish(d, 1);
}

static void net_job_cancel(struct daemon *d)
{
    int status = 0;

    if (!d || !d->check_running)
        return;
    if (d->check_pid > 0) {
        (void)kill(d->check_pid, SIGKILL);
        while (waitpid(d->check_pid, &status, 0) < 0 && errno == EINTR)
            ;
    }
    if (d->check_fd >= 0)
        (void)close(d->check_fd);
    d->check_fd = -1;
    d->check_pid = 0;
    d->check_running = 0;
    d->check_deadline = 0;
    d->check_reschedule = 0;
}

static void expire_pause(struct daemon *d)
{
    mw_ks_result result;
    int64_t now_ms = mono_ms();
    unsigned long long now = (unsigned long long)(now_ms / 1000);
    unsigned long long until;
    int retrying;
    mw_err rc;

    if (!d->ks_enabled)
        return;
    until = mw_ks_pause_until(&d->ksctl.ks);
    if (until == 0 || now < until)
        return;
    if (d->ks_retry_at > now_ms)
        return;
    retrying = d->ks_retry_at != 0;
    rc = mw_ksctl_expire_pause(&d->ksctl, now, &result);
    ks_sync_cleared(d);
    if (rc != MW_OK) {
        if (!retrying)
            log_line(d, MW_LOG_ERROR, "kill switch: pause expiry failed: %s",
                     mw_strerror(rc));
        d->ks_retry_at = now_ms + 1000;
    } else {
        d->ks_retry_at = 0;
        if (retrying)
            log_line(d, MW_LOG_INFO,
                     "kill switch: pause expiry firewall retry succeeded");
        if (result.changed)
            log_line(d, result.to == MW_KS_ARMED_OK ? MW_LOG_INFO : MW_LOG_WARN,
                     "kill switch: pause expired; state is %s",
                     mw_ks_state_name(result.to));
    }
}

/* Retry a pending controller firewall resync independent of IP-check
 * endpoints: failed reconfigure/observe rollback can leave the backend
 * unverified until this succeeds. */
static void retry_ks_pending(struct daemon *d)
{
    int64_t now_ms = mono_ms();
    mw_err rc;

    if (!d->ksctl.fw) {
        d->ks_resync_retry_at = 0;
        d->ks_resync_retry_logged = 0;
        return;
    }
    if (!d->ksctl.resync_pending) {
        ks_sync_cleared(d);
        return;
    }
    if (d->ks_resync_retry_at == 0)
        d->ks_resync_retry_at = now_ms;
    if (d->ks_resync_retry_at > now_ms)
        return;
    rc = mw_ksctl_retry_sync(&d->ksctl);
    if (rc == MW_OK) {
        ks_sync_cleared(d);
    } else {
        d->ks_resync_retry_at = now_ms + 1000;
        if (!d->ks_resync_retry_logged) {
            log_line(d, MW_LOG_WARN,
                     "kill switch: pending firewall sync retry failed: %s",
                     mw_strerror(rc));
            d->ks_resync_retry_logged = 1;
        }
    }
}

/* Captures the current resolv.conf state and, if a backup from an earlier
 * run is present, recovers it first. Kept separate from pointing so the
 * daemon's endpoint nameserver snapshot is taken from the recovered original,
 * never from our own 127.0.0.1 marker. */
static mw_err capture_resolvconf(struct daemon *d)
{
    const char *path = d->resolvconf_path ? d->resolvconf_path
                                          : MW_RC_DEFAULT_PATH;
    mw_err rc = mw_rc_capture(&d->resolvconf, path);

    d->resolvconf_active = 0;
    if (rc != MW_OK) {
        d->resolvconf_error = 1;
        if (!d->dns_retry_quiet)
            log_line(d, MW_LOG_ERROR,
                     "dns takeover skipped: cannot read %s: %s",
                     path, mw_strerror(rc));
        dns_set_error(d, "resolv.conf capture failed: %s", mw_strerror(rc));
        return rc;
    }
    d->resolvconf_error = 0;
    d->startup_resolvconf_pending = 0;
    if ((d->resolvconf.recovered || d->resolvconf_recovered_early) &&
        !d->dns_retry_quiet)
        log_line(d, MW_LOG_WARN, "dns: restored %s, left behind by a previous run",
                 path);
    d->resolvconf_recovered_early = 0;
    dns_maybe_clear_startup_error(d);
    return MW_OK;
}

/* Points the captured resolv.conf at the forwarder. Returns an error but
 * keeps the captured state on failure so stop_takeover() can retry the
 * restore. */
static mw_err point_resolvconf(struct daemon *d, const char *ns)
{
    const char *path = d->resolvconf_path ? d->resolvconf_path
                                          : MW_RC_DEFAULT_PATH;
    mw_err rc = mw_rc_point(&d->resolvconf, ns);

    if (rc != MW_OK) {
        mw_err restore;

        if (!d->dns_retry_quiet)
            log_line(d, MW_LOG_ERROR,
                     "dns takeover failed: cannot write %s: %s",
                     path, mw_strerror(rc));
        d->resolvconf_error = 1;
        restore = mw_rc_restore(&d->resolvconf);
        if (restore == MW_OK) {
            mw_rc_free(&d->resolvconf);
            d->resolvconf_error = 0;
            if (!d->dns_retry_quiet)
                log_line(d, MW_LOG_INFO,
                         "dns takeover failed; original %s restored", path);
        } else {
            if (!d->dns_retry_quiet)
                log_line(d, MW_LOG_ERROR,
                         "dns takeover failed and rolling %s back failed; backup"
                         " kept for retry", path);
            dns_set_error(d, "resolv.conf rollback failed: %s",
                          mw_strerror(restore));
        }
        return rc;
    }
    d->resolvconf_active = 1;
    d->resolvconf_error = 0;
    if (!d->dns_retry_quiet)
        log_line(d, MW_LOG_INFO,
                 "dns takeover: %s now says nameserver %s (restored on exit;"
                 " '%sctl dns-restore' recovers a crash)", path, ns,
                 MW_PRODUCT_SLUG);
    return MW_OK;
}

/* Stops NetworkManager from managing DNS, so it cannot put its own servers back
 * under the takeover. MW_ERR_NOTFOUND means NM is absent or skipped and is not
 * a failure; any other error leaves the drop-in state for stop_takeover(). */
static mw_err apply_nm(struct daemon *d, const char *path)
{
    mw_err rc;

    if (strlen(path) >= sizeof d->nm.path) {
        if (!d->dns_retry_quiet)
            log_line(d, MW_LOG_ERROR,
                     "nm: drop-in path is too long, skipped");
        d->nm_skipped = 0;
        d->nm_error = 1;
        dns_set_error(d, "NetworkManager drop-in path is too long");
        return MW_ERR_RANGE;
    }
    (void)snprintf(d->nm.path, sizeof d->nm.path, "%s", path);
    rc = mw_nm_apply(&d->nm);
    if (rc == MW_ERR_NOTFOUND) {
        if (!d->dns_retry_quiet)
            log_line(d, MW_LOG_INFO,
                     "nm: NetworkManager not running (or nmcli missing); its"
                     " DNS settings are left alone");
        d->nm_skipped = 1;
        d->nm_error = 0;
        d->nm_restore_pending = 0;
        return MW_OK;
    }
    if (rc != MW_OK) {
        if (!d->dns_retry_quiet)
            log_line(d, MW_LOG_WARN,
                     "nm: cannot make NetworkManager leave DNS alone: %s",
                     mw_strerror(rc));
        d->nm_skipped = 0;
        d->nm_error = 1;
        dns_set_error(d, "NetworkManager takeover failed: %s",
                      mw_strerror(rc));
        return rc;
    }
    if (d->nm.conf.recovered && !d->dns_retry_quiet)
        log_line(d, MW_LOG_WARN,
                 "nm: removed a drop-in left behind by a previous run");
    d->nm_skipped = 0;
    d->nm_error = 0;
    d->nm_restore_pending = 0;
    if (!d->dns_retry_quiet)
        log_line(d, MW_LOG_INFO,
                 "nm: NetworkManager no longer manages DNS while the takeover"
                 " is active");
    return MW_OK;
}

/* Opens the forwarder from explicit values and records the listener snapshot
 * separately from the requested/persisted DNS settings. */
static void dns_active_clear(struct daemon *d)
{
    d->dns_active_listen_text[0] = '\0';
    d->dns_active_upstream_text[0] = '\0';
    d->dns_active_doh_text[0] = '\0';
    d->dns_active_dot_text[0] = '\0';
    d->dns_active_mode = 0;
}

static void dns_active_fill(struct daemon *d, const char *listen, int mode,
                            const char *upstream, const char *doh,
                            const char *dot)
{
    (void)snprintf(d->dns_active_listen_text,
                   sizeof d->dns_active_listen_text, "%s", listen ? listen : "");
    (void)snprintf(d->dns_active_upstream_text,
                   sizeof d->dns_active_upstream_text, "%s",
                   upstream ? upstream : "");
    (void)snprintf(d->dns_active_doh_text, sizeof d->dns_active_doh_text, "%s",
                   doh ? doh : "");
    (void)snprintf(d->dns_active_dot_text, sizeof d->dns_active_dot_text, "%s",
                   dot ? dot : "");
    d->dns_active_mode = mode;
}

static int listen_port_low(const char *listen)
{
    const char *colon;
    char *end = NULL;
    long port;

    if (!listen)
        return 0;
    colon = strrchr(listen, ':');
    if (!colon || colon[1] == '\0')
        return 0;
    errno = 0;
    port = strtol(colon + 1, &end, 10);
    return errno == 0 && end != colon + 1 && *end == '\0' &&
           port > 0 && port < 1024;
}

static mw_err open_dns_values(struct daemon *d, const char *listen, int mode,
                              const char *upstream, const char *doh,
                              const char *dot)
{
    mw_dns *nd = NULL;
    mw_err rc;
    int low = listen_port_low(listen);

    if (low) {
        rc = mw_priv_set_bind_service(1);
        if (rc != MW_OK)
            return rc;
    }
    if (mode == 1)
        rc = mw_dns_open_doh(listen, doh, &nd);
    else if (mode == 2)
        rc = mw_dns_open_dot(listen, dot, &nd);
    else
        rc = mw_dns_open(listen, upstream, &nd);
    if (low) {
        mw_err drc = mw_priv_set_bind_service(0);

        if (drc != MW_OK) {
            if (nd)
                mw_dns_close(nd);
            if (rc != MW_OK)
                log_line(d, MW_LOG_ERROR,
                         "dns: listener open failed (%s) and disabling"
                         " CAP_NET_BIND_SERVICE failed (%s)",
                         mw_strerror(rc), mw_strerror(drc));
            else
                log_line(d, MW_LOG_ERROR,
                         "dns: listener opened but disabling"
                         " CAP_NET_BIND_SERVICE failed (%s)",
                         mw_strerror(drc));
            return drc;
        }
    }
    if (rc != MW_OK) {
        if (nd)
            mw_dns_close(nd);
        return rc;
    }
#ifndef _WIN32
    {
        mw_err arc = mw_dns_enable_async(nd);

        if (arc != MW_OK) {
            mw_dns_close(nd);
            return arc;
        }
    }
#endif
    d->dns = nd;
    dns_active_fill(d, listen, mode, upstream, doh, dot);
    return MW_OK;
}

static mw_err open_dns(struct daemon *d)
{
    return open_dns_values(d, d->dns_listen_text, d->dns_mode,
                           d->dns_upstream_text, d->dns_doh_text,
                           d->dns_dot_text);
}

/* Points systemd-resolved's default-route links at the forwarder. Called at
 * startup and again after link/route events: at boot the default route usually
 * does not exist yet, and DHCP or NetworkManager re-applies its own DNS later. */
static mw_err apply_resolved(struct daemon *d, const char *when)
{
    unsigned changed = 0;
    mw_err rc;

    if (!d->resolved)
        return MW_OK;
    rc = mw_resolved_apply(d->resolved, &changed);
    if (rc != MW_OK) {
        d->resolved_error = 1;
        if (!d->resolved_warned && !d->dns_retry_quiet) {
            log_line(d, MW_LOG_WARN,
                     "resolved: resolvectl could not make the forwarder its DNS"
                     " server (resolved absent, or the call refused)");
            d->resolved_warned = 1;
        }
        dns_set_error(d, "resolved apply failed: %s", mw_strerror(rc));
        return rc;
    }
    d->resolved_error = 0;
    d->startup_resolved_pending = 0;
    d->resolved_warned = 0;
    dns_maybe_clear_startup_error(d);
    if (changed > 0 && !d->dns_retry_quiet)
        log_line(d, MW_LOG_INFO,
                 "resolved: %u interface(s) now use the forwarder (%s)",
                 changed, when);
    return MW_OK;
}

/* ---------------- Settings persistence (M5.9) ----------------
 * One "key = value" file. It is read once at startup and only fills in what
 * the command line did not set, so a flag always wins. Every successful
 * settings change over IPC rewrites the whole file. */

/* Reads one integer key, accepting only an exact number in range. Leaves *out
 * alone on a missing or malformed value. */
static int config_int(mw_config *cfg, const char *key, long min, long max,
                      int *out)
{
    const char *value = mw_config_get(cfg, key);
    char *end = NULL;
    long parsed;

    if (!value)
        return 0;
    errno = 0;
    parsed = strtol(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' || parsed < min ||
        parsed > max)
        return 0;
    *out = (int)parsed;
    return 1;
}

/* Reads config_path and seeds interval, endpoints, geo and DNS. Kill-switch
 * settings are only taken when --kill-switch was given: arming must stay an
 * explicit operator decision, never a side effect of an old file. A broken
 * file is logged and skipped; it must never keep the daemon from starting.
 * The flags_* arguments record explicit CLI options (a flag always wins). */
static void load_config(struct daemon *d, int flags_interval,
                        int flags_auto_resume, int flags_allow_lan,
                        int flags_allow_ipv6, int flags_pin,
                        int flags_block_on_stop, mw_public_ip *expected,
                        int *expected_set)
{
    mw_config *cfg = NULL;
    const char *value;
    mw_err rc = mw_config_load(d->config_path, &cfg);

    if (rc == MW_ERR_NOTFOUND)
        return;
    d->config_present = 1;
    if (rc != MW_OK) {
        d->config_error = 1;
        log_line(d, MW_LOG_ERROR, "cannot load settings from %s: %s",
                 d->config_path, mw_strerror(rc));
        return;
    }
    {
        struct stat st;

        /* An existing zero-byte file parses as an empty config; treat it as
         * unreadable/corrupt so a no-gate service still starts fail-closed
         * (BUG-152 / DURABILITY empty settings contract). */
        if (stat(d->config_path, &st) == 0 && st.st_size == 0) {
            d->config_error = 1;
            log_line(d, MW_LOG_ERROR,
                     "settings file %s is empty; treating it as unreadable",
                     d->config_path);
            mw_config_free(cfg);
            return;
        }
    }

    if (!flags_interval && (value = mw_config_get(cfg, "interval")) != NULL) {
        char *end = NULL;
        long secs;

        errno = 0;
        secs = strtol(value, &end, 10);
        if (errno == 0 && end != value && *end == '\0' &&
            secs >= MW_POLL_MIN_S && secs <= MW_POLL_MAX_S)
            d->check_interval_ms = (int64_t)secs * 1000;
    }

    /* UI appearance (R7b1): the daemon stores it, the UI applies it. */
    (void)config_int(cfg, "ui_theme", 0, MW_APPEARANCE_THEME_MAX,
                     &d->ui_theme);
    (void)config_int(cfg, "ui_accent", 0, MW_APPEARANCE_ACCENT_MAX,
                     &d->ui_accent);
    (void)config_int(cfg, "ui_reduce_motion", 0, 1, &d->ui_reduce_motion);
    (void)config_int(cfg, "history_locked", 0, 1, &d->history_locked);

    if (d->endpoint_count == 0 &&
        (value = mw_config_get(cfg, "endpoint_count")) != NULL) {
        char *end = NULL;
        long count;

        errno = 0;
        count = strtol(value, &end, 10);
        if (errno == 0 && end != value && *end == '\0' && count >= 0 &&
            (size_t)count <= MW_ENDPOINT_MAX) {
            size_t i;

            for (i = 0; i < (size_t)count; i++) {
                char key[24];

                (void)snprintf(key, sizeof key, "endpoint%zu", i);
                value = mw_config_get(cfg, key);
                if (!endpoint_valid(value))
                    break;
                (void)snprintf(d->endpoint_text[i], MW_ENDPOINT_URL_MAX, "%s",
                               value);
                d->endpoints[i] = d->endpoint_text[i];
            }
            d->endpoint_count = i;
        }
    }

    if (d->geo_mode == 0) {
        value = mw_config_get(cfg, "geo_mode");
        if (value && (strcmp(value, "1") == 0 || strcmp(value, "2") == 0)) {
            const char *url = mw_config_get(cfg, "geo_url");
            const char *path = mw_config_get(cfg, "geo_db");

            if (strcmp(value, "1") == 0 && url &&
                strncmp(url, "https://", 8) == 0 && strstr(url, "{ip}") &&
                strlen(url) < sizeof d->geo_url_text) {
                d->geo_mode = 1;
                (void)snprintf(d->geo_url_text, sizeof d->geo_url_text, "%s",
                               url);
            } else if (strcmp(value, "2") == 0 && path &&
                       strlen(path) < sizeof d->geodb_path_text) {
                d->geo_mode = 2;
                (void)snprintf(d->geodb_path_text,
                               sizeof d->geodb_path_text, "%s", path);
            }
        }
    }

    /* Reputation (M11.4): the source list is kept even while off, so turning
     * it on later needs no retyping. One invalid stored URL disables the
     * whole check instead of failing the load. */
    value = mw_config_get(cfg, "reputation_count");
    if (value) {
        char *end = NULL;
        unsigned long count = strtoul(value, &end, 10);

        if (end != value && *end == '\0' &&
            count <= MW_REPUTATION_SOURCES_MAX) {
            const char *on = mw_config_get(cfg, "reputation_enabled");
            size_t i;

            for (i = 0; i < (size_t)count; i++) {
                char key[24];
                const char *url;

                (void)snprintf(key, sizeof key, "reputation_url%zu", i);
                url = mw_config_get(cfg, key);
                if (!url || !mw_reputation_url_valid(url))
                    break;
                (void)snprintf(d->reputation_urls[i],
                               sizeof d->reputation_urls[i], "%s", url);
            }
            if (i == (size_t)count) {
                d->reputation_count = i;
                d->reputation_enabled = on && strcmp(on, "1") == 0;
            } else {
                log_line(d, MW_LOG_WARN,
                         "ignoring invalid reputation source in %s",
                         d->config_path);
            }
        }
    }

    if ((d->flag_overrides & MW_OVR_DNS_MASK) == 0 &&
        (value = mw_config_get(cfg, "dns_listen")) != NULL &&
        *value != '\0' && strlen(value) < sizeof d->dns_listen_text) {
        const char *upstream = mw_config_get(cfg, "dns_upstream");
        const char *doh = mw_config_get(cfg, "dns_doh");
        const char *dot = mw_config_get(cfg, "dns_dot");
        const char *mode = mw_config_get(cfg, "dns_mode");

        /* Same rules as the flags: exactly one upstream, all bounded. */
        if (mode && (upstream || doh || dot) &&
            strlen(upstream ? upstream : "") < sizeof d->dns_upstream_text &&
            strlen(doh ? doh : "") < sizeof d->dns_doh_text &&
            strlen(dot ? dot : "") < sizeof d->dns_dot_text) {
            char *end = NULL;
            long parsed = strtol(mode, &end, 10);
            int m = (end != mode && *end == '\0') ? (int)parsed : -1;

            if (m >= 0 && m <= 2 &&
                !((m == 0 && !upstream) || (m == 1 && !doh) ||
                  (m == 2 && !dot))) {
                (void)snprintf(d->dns_listen_text, sizeof d->dns_listen_text,
                               "%s", value);
                (void)snprintf(d->dns_upstream_text,
                               sizeof d->dns_upstream_text, "%s",
                               upstream ? upstream : "");
                (void)snprintf(d->dns_doh_text, sizeof d->dns_doh_text, "%s",
                               doh ? doh : "");
                (void)snprintf(d->dns_dot_text, sizeof d->dns_dot_text, "%s",
                               dot ? dot : "");
                d->dns_mode = m;
                d->dns_listen = d->dns_listen_text;
                /* Only the chosen upstream is set, so the startup block below
                 * (which picks the mode from which pointer is non-NULL)
                 * agrees. */
                d->dns_upstream = m == 0 ? d->dns_upstream_text : NULL;
                d->dns_doh = m == 1 ? d->dns_doh_text : NULL;
                d->dns_dot = m == 2 ? d->dns_dot_text : NULL;
                value = mw_config_get(cfg, "dns_takeover");
                if (value && strcmp(value, "1") == 0) {
                    d->dns_takeover = 1;
                    d->nft_cfg.dns_takeover = 1;
                }
            }
        }
    }
    /* VPN reconnect (M11.3): argc + reconnect_argN keeps the argv array
     * exactly as it was entered, with no shell parsing anywhere. Only load
     * a command carrying the post-VF-001 authorization marker; a legacy
     * allowlisted-user command is ignored until root re-authorizes it. */
    value = mw_config_get(cfg, "reconnect_authorized");
    d->reconnect_authorized = value && strcmp(value, "1") == 0;
    value = mw_config_get(cfg, "reconnect_argc");
    if (value) {
        char *end = NULL;
        unsigned long count = strtoul(value, &end, 10);

        if (end != value && *end == '\0' &&
            count <= MW_RECONNECT_MAX_ARGS) {
            const char *args[MW_RECONNECT_MAX_ARGS];
            unsigned long i;
            size_t argc = 0;
            const char *enabled = mw_config_get(cfg, "reconnect_enabled");

            if (!d->reconnect_authorized) {
                if (count > 0 ||
                    (enabled && strcmp(enabled, "1") == 0))
                    log_line(d, MW_LOG_WARN,
                             "ignoring legacy reconnect command in %s; "
                             "root must re-authorize it", d->config_path);
            } else {
                for (i = 0; i < count; i++) {
                    char key[40];

                    (void)snprintf(key, sizeof key, "reconnect_arg%lu", i);
                    args[i] = mw_config_get(cfg, key);
                    if (!args[i])
                        break;
                    argc++;
                }
                if (argc == (size_t)count &&
                    mw_reconnect_set(&d->reconnect,
                                     enabled &&
                                         strcmp(enabled, "1") == 0,
                                     args, argc) != MW_OK)
                    log_line(d, MW_LOG_WARN,
                             "ignoring invalid reconnect command in %s",
                             d->config_path);
            }
        }
    }
    {
        /* Kill-switch settings are loaded even without --kill-switch so a
         * save never drops them, but the arm state is only applied when the
         * startup gate flag was passed (BUG-005/D4). */
        value = mw_config_get(cfg, "ks_enabled");
        if (d->ks_flag && value &&
            (strcmp(value, "0") == 0 || strcmp(value, "1") == 0))
            d->ks_enabled = strcmp(value, "1") == 0;
        value = mw_config_get(cfg, "ks_arm_at_startup");
        if (value && (strcmp(value, "0") == 0 || strcmp(value, "1") == 0))
            d->arm_at_startup = strcmp(value, "1") == 0;
        value = mw_config_get(cfg, "ks_expected");
        if (!*expected_set && value &&
            mw_ip_parse(value, strlen(value), expected) == MW_OK) {
            *expected_set = 1;
            (void)snprintf(d->ks_expected_text, sizeof d->ks_expected_text,
                           "%s", expected->address);
        }
        value = mw_config_get(cfg, "ks_auto_resume");
        if (value && !flags_auto_resume) {
            char *end = NULL;
            unsigned long secs = strtoul(value, &end, 10);

            if (end != value && *end == '\0' &&
                secs <= MW_KS_AUTO_RESUME_MAX)
                d->auto_resume = (unsigned)secs;
        }
        value = mw_config_get(cfg, "ks_allow_lan");
        if (value && !flags_allow_lan)
            d->nft_cfg.allow_lan = strcmp(value, "1") == 0;
        value = mw_config_get(cfg, "ks_allow_ipv6_tunnel");
        if (value && !flags_allow_ipv6)
            d->nft_cfg.ipv6_allow_tunnel = strcmp(value, "1") == 0;
        value = mw_config_get(cfg, "ks_block_on_stop");
        if (value && !flags_block_on_stop)
            d->block_on_stop = strcmp(value, "1") == 0;
        value = mw_config_get(cfg, "ks_pin_count");
        if (value && !flags_pin) {
            char *end = NULL;
            unsigned long count = strtoul(value, &end, 10);

            if (end != value && *end == '\0' && count <= MW_NFT_MAX_PINS) {
                unsigned long i;

                for (i = 0; i < count; i++) {
                    char key[16];
                    const char *pin;

                    (void)snprintf(key, sizeof key, "ks_pin%lu", i);
                    pin = mw_config_get(cfg, key);
                    if (!pin ||
                        mw_nft_pin_parse(pin, &d->nft_cfg.pins[i]) != MW_OK)
                        break;
                }
                d->nft_cfg.pin_count = i;
            }
        }
        value = mw_config_get(cfg, "ks_exempt_count");
        if (value) {
            char *end = NULL;
            unsigned long count = strtoul(value, &end, 10);

            if (end != value && *end == '\0' &&
                count <= MW_NFT_MAX_EXEMPT) {
                unsigned long i;

                for (i = 0; i < count; i++) {
                    char key[16];
                    const char *name;

                    (void)snprintf(key, sizeof key, "ks_exempt%lu", i);
                    name = mw_config_get(cfg, key);
                    if (!name || !mw_nft_ifname_valid(name) ||
                        strlen(name) >= MW_NFT_IFNAME_MAX)
                        break;
                    (void)snprintf(d->nft_cfg.exempt[i], MW_NFT_IFNAME_MAX,
                                   "%s", name);
                }
                d->nft_cfg.exempt_count = i;
            }
        }
    }
    /* Timezone (M8.2): the revert-on-exit setting and any leftover applied
     * zone from a previous run. Unlike the kill switch these are safe to take
     * from the file: restoring the original zone is the fail-safe direction. */
    {
        int revert = 1;

        if (config_int(cfg, "tz_revert_on_exit", 0, 1, &revert))
            d->tz_revert_on_exit = revert;
        else
            d->tz_revert_on_exit = 1;
        value = mw_config_get(cfg, "tz_original");
        if (value && mw_tz_validate(value) == MW_OK)
            (void)snprintf(d->tz_saved_original, sizeof d->tz_saved_original,
                           "%s", value);
        value = mw_config_get(cfg, "tz_applied");
        if (value && mw_tz_validate(value) == MW_OK)
            (void)snprintf(d->tz_saved_applied, sizeof d->tz_saved_applied,
                           "%s", value);
        {
            int follow = 0;

            if (config_int(cfg, "tz_follow_profile", 0, 1, &follow))
                d->tz_follow_profile = follow;
        }
    }
    {
        int mode = 3;

        if (config_int(cfg, "browser_mode", 0, 3, &mode))
            d->browser_mode = mode;
    }
    mw_config_free(cfg);
}

/* Every dynamic config value must round-trip through mw_config_set() and the
 * loader. A handler must never report success while the writer silently drops
 * a field (for example a leading/trailing space). */
static int config_values_valid(const struct daemon *d)
{
    size_t i;

    if (!mw_config_value_valid(d->geo_url_text) ||
        !mw_config_value_valid(d->geodb_path_text) ||
        !mw_config_value_valid(d->dns_listen_text) ||
        !mw_config_value_valid(d->dns_upstream_text) ||
        !mw_config_value_valid(d->dns_doh_text) ||
        !mw_config_value_valid(d->dns_dot_text) ||
        !mw_config_value_valid(d->ks_expected_text) ||
        !mw_config_value_valid(d->tz_saved_original) ||
        !mw_config_value_valid(d->tz_saved_applied))
        return 0;
    for (i = 0; i < d->endpoint_count; i++)
        if (!mw_config_value_valid(d->endpoint_text[i]))
            return 0;
    for (i = 0; i < d->reputation_count; i++)
        if (!mw_config_value_valid(d->reputation_urls[i]))
            return 0;
    for (i = 0; i < d->reconnect.argc; i++)
        if (!mw_config_value_valid(d->reconnect.args[i]))
            return 0;
    return 1;
}

/* Rewrites config_path with the current settings. A failure is logged, never
 * fatal: saving must not stop the daemon from protecting. Returns MW_OK when
 * written (or when no config path is configured), MW_ERR_DURABILITY when the
 * file was replaced but its durability was not confirmed, or the pre-commit
 * error so IPC handlers can tell the caller the settings were not persisted
 * (BUG-127). */
static mw_err save_config(struct daemon *d)
{
    mw_config *cfg = NULL;
    char nbuf[32];
    size_t i;
    mw_err rc;

    if (!d->config_path[0])
        return MW_OK;
    if (!config_values_valid(d)) {
        log_line(d, MW_LOG_ERROR,
                 "cannot save settings to %s: a value cannot be stored safely",
                 d->config_path);
        return MW_ERR_INVALID;
    }
    if (mw_config_new(&cfg) != MW_OK) {
        log_line(d, MW_LOG_ERROR, "cannot save settings to %s: out of memory",
                 d->config_path);
        return MW_ERR_NOMEM;
    }

    (void)snprintf(nbuf, sizeof nbuf, "%zu", d->endpoint_count);
    (void)mw_config_set(cfg, "endpoint_count", nbuf);
    for (i = 0; i < d->endpoint_count; i++) {
        (void)snprintf(nbuf, sizeof nbuf, "endpoint%zu", i);
        (void)mw_config_set(cfg, nbuf, d->endpoints[i]);
    }
    (void)snprintf(nbuf, sizeof nbuf, "%lld",
                   (long long)(d->check_interval_ms / 1000));
    (void)mw_config_set(cfg, "interval", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->geo_mode);
    (void)mw_config_set(cfg, "geo_mode", nbuf);
    (void)mw_config_set(cfg, "geo_url", d->geo_url_text);
    (void)mw_config_set(cfg, "geo_db", d->geodb_path_text);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->reputation_enabled);
    (void)mw_config_set(cfg, "reputation_enabled", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%zu", d->reputation_count);
    (void)mw_config_set(cfg, "reputation_count", nbuf);
    for (i = 0; i < d->reputation_count; i++) {
        char key[40];

        (void)snprintf(key, sizeof key, "reputation_url%zu", i);
        (void)mw_config_set(cfg, key, d->reputation_urls[i]);
    }

    (void)snprintf(nbuf, sizeof nbuf, "%d", d->ui_theme);
    (void)mw_config_set(cfg, "ui_theme", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->ui_accent);
    (void)mw_config_set(cfg, "ui_accent", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->ui_reduce_motion);
    (void)mw_config_set(cfg, "ui_reduce_motion", nbuf);

    (void)snprintf(nbuf, sizeof nbuf, "%d", d->dns_mode);
    (void)mw_config_set(cfg, "dns_mode", nbuf);
    (void)mw_config_set(cfg, "dns_listen", d->dns_listen_text);
    (void)mw_config_set(cfg, "dns_upstream", d->dns_upstream_text);
    (void)mw_config_set(cfg, "dns_doh", d->dns_doh_text);
    (void)mw_config_set(cfg, "dns_dot", d->dns_dot_text);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->dns_takeover);
    (void)mw_config_set(cfg, "dns_takeover", nbuf);

    (void)snprintf(nbuf, sizeof nbuf, "%d", d->tz_revert_on_exit);
    (void)mw_config_set(cfg, "tz_revert_on_exit", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->tz_follow_profile);
    (void)mw_config_set(cfg, "tz_follow_profile", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->browser_mode);
    (void)mw_config_set(cfg, "browser_mode", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->history_locked);
    (void)mw_config_set(cfg, "history_locked", nbuf);
    (void)mw_config_set(cfg, "tz_original", d->tz_saved_original);
    (void)mw_config_set(cfg, "tz_applied", d->tz_saved_applied);

    {
        mw_config *old = NULL;
        mw_err orc = mw_config_load(d->config_path, &old);
        int write_ks = d->ks_flag || d->ks_config_dirty || d->config_error;

        if (write_ks) {
            if (d->ks_flag) {
                (void)snprintf(nbuf, sizeof nbuf, "%d", d->ks_enabled);
                (void)mw_config_set(cfg, "ks_enabled", nbuf);
            } else if (orc == MW_OK && old) {
                /* Preserve the persisted arm state while updating values
                 * without the --kill-switch gate. */
                const char *en = mw_config_get(old, "ks_enabled");

                if (en)
                    (void)mw_config_set(cfg, "ks_enabled", en);
            }
            (void)mw_config_set(cfg, "ks_expected", d->ks_expected_text);
            (void)snprintf(nbuf, sizeof nbuf, "%u", d->auto_resume);
            (void)mw_config_set(cfg, "ks_auto_resume", nbuf);
            (void)snprintf(nbuf, sizeof nbuf, "%d", d->nft_cfg.allow_lan);
            (void)mw_config_set(cfg, "ks_allow_lan", nbuf);
            (void)snprintf(nbuf, sizeof nbuf, "%d",
                           d->nft_cfg.ipv6_allow_tunnel);
            (void)mw_config_set(cfg, "ks_allow_ipv6_tunnel", nbuf);
            (void)snprintf(nbuf, sizeof nbuf, "%d", d->block_on_stop);
            (void)mw_config_set(cfg, "ks_block_on_stop", nbuf);
            (void)snprintf(nbuf, sizeof nbuf, "%d", d->arm_at_startup);
            (void)mw_config_set(cfg, "ks_arm_at_startup", nbuf);
            (void)snprintf(nbuf, sizeof nbuf, "%zu", d->nft_cfg.pin_count);
            (void)mw_config_set(cfg, "ks_pin_count", nbuf);
            for (i = 0; i < d->nft_cfg.pin_count; i++) {
                char pin[MW_NFT_ADDR_MAX + 8];

                (void)snprintf(nbuf, sizeof nbuf, "ks_pin%zu", i);
                /* Addr and port together: the parser needs the port, and
                 * saving the address alone silently dropped every pinned
                 * endpoint on restart. */
                if (mw_nft_pin_format(&d->nft_cfg.pins[i], pin,
                                      sizeof pin) == MW_OK)
                    (void)mw_config_set(cfg, nbuf, pin);
            }
            (void)snprintf(nbuf, sizeof nbuf, "%zu", d->nft_cfg.exempt_count);
            (void)mw_config_set(cfg, "ks_exempt_count", nbuf);
            for (i = 0; i < d->nft_cfg.exempt_count; i++) {
                (void)snprintf(nbuf, sizeof nbuf, "ks_exempt%zu", i);
                (void)mw_config_set(cfg, nbuf, d->nft_cfg.exempt[i]);
            }
        } else if (orc == MW_OK && old) {
            /* No --kill-switch gate: leave every persisted KS key untouched. */
            (void)mw_config_copy_prefix(cfg, old, "ks_");
        } else if (orc != MW_ERR_NOTFOUND) {
            log_line(d, MW_LOG_WARN,
                     "cannot preserve kill-switch keys from %s: %s",
                     d->config_path, mw_strerror(orc));
        }
        if (old)
            mw_config_free(old);
    }

    if (d->reconnect_authorized)
        (void)mw_config_set(cfg, "reconnect_authorized", "1");
    (void)snprintf(nbuf, sizeof nbuf, "%d", d->reconnect.enabled);
    (void)mw_config_set(cfg, "reconnect_enabled", nbuf);
    (void)snprintf(nbuf, sizeof nbuf, "%zu", d->reconnect.argc);
    (void)mw_config_set(cfg, "reconnect_argc", nbuf);
    for (i = 0; i < d->reconnect.argc; i++) {
        char key[40];

        (void)snprintf(key, sizeof key, "reconnect_arg%zu", i);
        (void)mw_config_set(cfg, key, d->reconnect.args[i]);
    }

    rc = mw_config_save(d->config_path, cfg);
    if (!mw_err_committed(rc))
        log_line(d, MW_LOG_ERROR, "cannot save settings to %s: %s",
                 d->config_path, mw_strerror(rc));
    else
        log_durability_warning(d, "settings", rc);
    mw_config_free(cfg);
    if (mw_err_committed(rc)) {
        d->ks_config_dirty = 0;
        d->config_error = 0;
    }
    return rc;
}

/* Saves settings for an IPC handler and replies on a pre-commit failure, so
 * success is only reported when the settings reached disk (BUG-127). Returns
 * 1 when the caller should reply ok (including durability-warning commits). */
static int persist_config_reply(struct daemon *d, mw_ipc_conn *conn,
                                uint64_t id)
{
    mw_err rc = save_config(d);

    if (mw_err_committed(rc))
        return 1;
    reply_error(d, conn, id, "cannot save settings");
    return 0;
}


/* Takes the system DNS over to the forwarder. Every step reports its own
 * failure and keeps the handles needed for stop_takeover() to finish (or
 * retry) the restore, so callers can roll a partial takeover back. */
static mw_err start_takeover(struct daemon *d)
{
    char ns[64];
    const char *nmp = d->nm_conf_path;
    char nm_path[MW_RC_PATH_MAX];
    mw_err capture_rc;
    mw_err snapshot_rc;
    mw_err rc = mw_dns_nameserver(d->dns, ns, sizeof ns);

    if (!d->startup_resolvconf_pending)
        d->resolvconf_error = 0;
    if (!d->startup_resolved_pending) {
        d->resolved_error = 0;
        d->resolved_restore_pending = 0;
    }
    d->nm_error = 0;
    d->nm_restore_pending = 0;
    d->nm_skipped = 0;
    if (rc != MW_OK) {
        dns_set_error(d, "forwarder has no usable nameserver: %s",
                      mw_strerror(rc));
        return MW_ERR_INVALID;
    }
    if (d->resolved || d->resolvconf_active || d->resolvconf.dir_open ||
        d->nm.active) {
        dns_set_error(d, "a takeover is already active");
        return MW_ERR_INVALID;
    }
    /* Recover any resolv.conf backup before reading the system nameservers,
     * so a crash's 127.0.0.1 marker can never be snapshotted as our upstream.
     * A recovery failure is returned after NetworkManager apply so existing
     * rollback ordering/coverage stays the same. */
    capture_rc = capture_resolvconf(d);
    snapshot_rc = MW_OK;
    if (capture_rc == MW_OK)
        snapshot_rc = mw_dns_query_save_snapshot(d->runtime_dir_fd, ns);
    if (!nmp && mw_nm_default_path(nm_path, sizeof nm_path) == MW_OK)
        nmp = nm_path;
    if (nmp) {
        rc = apply_nm(d, nmp);
        if (rc != MW_OK)
            return rc; /* the drop-in state is kept for the rollback */
    }
    if (capture_rc != MW_OK)
        return capture_rc;
    if (!mw_err_committed(snapshot_rc)) {
        dns_set_error(d, "cannot snapshot endpoint nameservers: %s",
                      mw_strerror(snapshot_rc));
        return snapshot_rc;
    }
    /* Point resolved while /etc/resolv.conf is still its own stub symlink:
     * systemd-resolved reads foreign /etc/resolv.conf files as global system
     * DNS servers when it rewrites its state. Doing resolved before the
     * marker file avoids teaching it the local forwarder as a permanent
     * system server. */
    rc = mw_resolved_open(ns, &d->resolved);
    if (rc != MW_OK) {
        d->resolved_error = 1;
        dns_set_error(d, "resolved open failed: %s", mw_strerror(rc));
        return rc;
    }
    rc = mw_resolved_bind_state(d->resolved, d->runtime_dir_fd);
    if (rc != MW_OK) {
        d->resolved_error = 1;
        dns_set_error(d, "resolved state load failed: %s", mw_strerror(rc));
        mw_resolved_close(d->resolved);
        d->resolved = NULL;
        return rc;
    }
    /* A missing/failing resolvectl is a warning, not a fatal takeover error:
     * resolv.conf still gets pointed at the forwarder below and link/route
     * events retry the resolved apply (BUG-142). */
    (void)apply_resolved(d, "startup");
    rc = point_resolvconf(d, ns);
    if (rc != MW_OK)
        return rc; /* the captured resolv.conf state is kept */
    dns_maybe_clear_startup_error(d);
    return MW_OK;
}

/* Gives the system DNS back. Every step is attempted; a failed one keeps its
 * handle so a later call can retry instead of losing track of the unresolved
 * change. On success all per-component state is cleared. The marker file is
 * restored before any resolvectl call so systemd-resolved never reads our
 * 127.0.0.1 marker as a foreign global DNS server while rewriting its state. */
static mw_err stop_takeover(struct daemon *d)
{
    mw_err err = MW_OK;

    if (d->resolvconf.dir_open) {
        mw_err rc = mw_rc_restore(&d->resolvconf);

        if (rc != MW_OK) {
            d->resolvconf_error = 1;
            if (!d->dns_retry_quiet)
                log_line(d, MW_LOG_ERROR,
                         "dns: cannot restore resolv.conf; run '%sctl"
                         " dns-restore'", MW_PRODUCT_SLUG);
            dns_set_error(d, "resolv.conf restore incomplete: %s",
                          mw_strerror(rc));
            err = rc;
        } else {
            if (!d->dns_retry_quiet && d->resolvconf_active)
                log_line(d, MW_LOG_INFO,
                         "dns takeover: resolv.conf restored");
            mw_rc_free(&d->resolvconf);
            d->resolvconf_active = 0;
            d->resolvconf_error = 0;
            d->startup_resolvconf_pending = 0;
        }
    } else if (!d->startup_resolvconf_pending) {
        d->resolvconf_error = 0;
    }
    if (d->resolved) {
        mw_err rc = mw_resolved_revert(d->resolved);

        if (rc != MW_OK) {
            d->resolved_error = 1;
            d->resolved_restore_pending = 1;
            if (!d->dns_retry_quiet)
                log_line(d, MW_LOG_WARN,
                         "resolved: could not revert every interface; check"
                         " 'resolvectl status'");
            dns_set_error(d, "resolved revert incomplete");
            err = rc;
        } else {
            mw_resolved_close(d->resolved);
            d->resolved = NULL;
            d->resolved_error = 0;
            d->resolved_restore_pending = 0;
            d->startup_resolved_pending = 0;
        }
    } else if (!d->startup_resolved_pending) {
        d->resolved_error = 0;
        d->resolved_restore_pending = 0;
    }
    /* NetworkManager reloads last: it may re-apply DNS, but the marker file
     * is already back to its original state so that cannot poison resolved. */
    if (d->nm.active) {
        mw_err rc = mw_nm_restore(&d->nm);

        if (rc != MW_OK) {
            d->nm_error = 1;
            d->nm_restore_pending = 1;
            if (!d->dns_retry_quiet)
                log_line(d, MW_LOG_WARN,
                         "nm: could not restore NetworkManager's DNS settings");
            dns_set_error(d, "NetworkManager restore incomplete");
            err = rc;
        } else {
            if (!d->dns_retry_quiet)
                log_line(d, MW_LOG_INFO,
                         "nm: DNS management returned to NetworkManager");
            mw_nm_free(&d->nm);
            d->nm_error = 0;
            d->nm_restore_pending = 0;
            d->nm_skipped = 0;
        }
    } else {
        mw_nm_free(&d->nm);
        d->nm_error = 0;
        d->nm_restore_pending = 0;
        d->nm_skipped = 0;
    }
    if (err == MW_OK && !d->resolvconf_error && !d->resolved_error &&
        !d->resolved_restore_pending)
        mw_dns_query_remove_snapshot(d->runtime_dir_fd);
    dns_maybe_clear_startup_error(d);
    return err;
}

/* Retries a requested DNS takeover after a clean startup rollback. Retrying
 * from the main loop (not just a user action) lets the daemon recover once the
 * transient system failure clears, while keeping the honest degraded state
 * until a retry actually succeeds. */
static void retry_dns_takeover(struct daemon *d)
{
    int64_t now_ms = mono_ms();
    mw_err rc;

    if (d->dns_takeover_retry_at == 0)
        return;
    if (!d->dns || !d->dns_takeover) {
        d->dns_takeover_retry_at = 0;
        d->dns_takeover_retry_logged = 0;
        return;
    }
    if (d->dns_takeover_retry_at > now_ms)
        return;
    /* Only retry from a clean rolled-back baseline; residual or active
     * handles are left to explicit IPC/recovery paths. */
    if (d->dns_rollback_failed || d->resolved || d->resolvconf_active ||
        d->resolvconf.dir_open || d->nm.active) {
        d->dns_takeover_retry_at = 0;
        d->dns_takeover_retry_logged = 0;
        return;
    }
    d->dns_last_error[0] = '\0';
    d->dns_retry_quiet = 1;
    rc = start_takeover(d);
    if (rc == MW_OK) {
        struct dns_status_view v;

        dns_status_view(d, &v);
        if (v.complete) {
            d->dns_takeover_retry_at = 0;
            d->dns_takeover_retry_logged = 0;
            d->dns_rollback_failed = 0;
            d->dns_last_error[0] = '\0';
            d->dns_retry_quiet = 0;
            log_line(d, MW_LOG_INFO,
                     "dns: startup takeover retry succeeded");
            return;
        }
        /* start_takeover can return MW_OK while apply_resolved failed
         * (BUG-142 partial); keep the honest partial state and error for
         * the existing link/route resolver retry, not a fake success. */
        d->dns_takeover_retry_at = 0;
        d->dns_takeover_retry_logged = 0;
        d->dns_retry_quiet = 0;
        log_line(d, MW_LOG_WARN,
                 "dns: startup takeover retry partial; keeping degraded state");
        return;
    }
    dns_set_error(d, "startup takeover retry failed: %s", mw_strerror(rc));
    {
        mw_err cleanup = stop_takeover(d);

        d->dns_retry_quiet = 0;
        if (cleanup != MW_OK) {
            d->dns_rollback_failed = 1;
            d->dns_takeover_retry_at = 0;
            d->dns_takeover_retry_logged = 0;
            log_line(d, MW_LOG_ERROR,
                     "dns: takeover retry rollback incomplete; partial"
                     " takeover retained for retry");
            return;
        }
    }
    d->dns_takeover_retry_at = now_ms + 1000;
    if (!d->dns_takeover_retry_logged) {
        log_line(d, MW_LOG_WARN,
                 "dns: startup takeover retry failed: %s; keeping degraded"
                 " state and retrying", mw_strerror(rc));
        d->dns_takeover_retry_logged = 1;
    }
}

/* Reopens/enables the previous listener and takeover after a failed runtime
 * change, using the active snapshot (not the requested fields, which may already
 * differ after an earlier partial state). Caller clears rollout fields. */
static mw_err restore_previous_listener(struct daemon *d, const char *listen,
                                        int mode, const char *upstream,
                                        const char *doh, const char *dot,
                                        int had_listener, int had_takeover)
{
    mw_err rc;

    if (!had_listener) {
        if (had_takeover) {
            d->dns_rollback_failed = 1;
            dns_set_error(d, "previous takeover has no listener to restore");
            return MW_ERR_IO;
        }
        return MW_OK;
    }
    rc = open_dns_values(d, listen, mode, upstream, doh, dot);
    if (rc != MW_OK) {
        d->dns = NULL;
        dns_active_clear(d);
        log_line(d, MW_LOG_ERROR, "dns: cannot reopen the previous listener");
        dns_set_error(d, "previous listener reopen failed: %s",
                      mw_strerror(rc));
        return rc;
    }
    apply_rules(d);
    if (had_takeover) {
        rc = start_takeover(d);
        if (rc != MW_OK) {
            mw_err cleanup;

            log_line(d, MW_LOG_ERROR,
                     "dns: previous listener restored but its takeover could"
                     " not be restarted: %s", mw_strerror(rc));
            dns_set_error(d, "previous takeover restart failed: %s",
                          mw_strerror(rc));
            d->dns_rollback_failed = 1;
            cleanup = stop_takeover(d);
            if (cleanup != MW_OK) {
                log_line(d, MW_LOG_ERROR,
                         "dns: partial previous takeover could not be cleaned"
                         " up; state retained for retry");
            }
            return rc;
        }
    }
    return MW_OK;
}

static mw_err sync_fw_config(struct daemon *d)
{
    mw_err rc;

    if (!d->ks_enabled || !d->ksctl.fw)
        return MW_OK;
    rc = mw_ksctl_set_config(&d->ksctl, &d->nft_cfg);
    ks_sync_cleared(d);
    return rc;
}

/* Last-resort rollback when restoring the previous listener failed after the
 * new one was opened: reopen the new listener so DNS still answers, reconcile
 * the requested takeover/firewall snapshot with that live listener, and report
 * the exact active snapshot. */
static void fallback_new_listener(struct daemon *d, const char *listen,
                                  int mode, const char *upstream,
                                  const char *doh, const char *dot)
{
    mw_err rc;

    if (d->dns)
        return;
    rc = open_dns_values(d, listen, mode, upstream, doh, dot);
    if (rc != MW_OK) {
        d->dns = NULL;
        dns_active_clear(d);
        log_line(d, MW_LOG_ERROR,
                 "dns: neither the previous nor the new listener is active");
        dns_set_error(d, "new listener fallback failed: %s", mw_strerror(rc));
        return;
    }
    apply_rules(d);
    log_line(d, MW_LOG_WARN,
             "dns: previous listener could not be restored; the new"
             " listener stays active");
    /* Rollback stopped the old/new takeover. If the persisted/requested
     * setting still asks for takeover, retry it against the live fallback
     * listener so system DNS and firewall policy match that snapshot. */
    if (d->dns_takeover) {
        mw_err trc = start_takeover(d);

        if (trc != MW_OK) {
            log_line(d, MW_LOG_ERROR,
                     "dns: fallback listener could not restart the requested"
                     " takeover: %s", mw_strerror(trc));
            dns_set_error(d, "fallback takeover failed: %s",
                          mw_strerror(trc));
            d->dns_rollback_failed = 1;
            if (stop_takeover(d) != MW_OK) {
                log_line(d, MW_LOG_ERROR,
                         "dns: fallback partial takeover retained for retry");
                d->dns_rollback_failed = 1;
            }
        } else {
            log_line(d, MW_LOG_INFO,
                     "dns: requested takeover restarted on the fallback"
                     " listener");
        }
    }
    /* The active kill-switch ruleset must match the requested takeover
     * snapshot, not the abandoned request that failed to commit. On failure
     * keep d->nft_cfg equal to the snapshot mw_ksctl_set_config restored so
     * daemon fields, controller config and backend rules agree. */
    {
        int prev_nft = d->nft_cfg.dns_takeover;

        d->nft_cfg.dns_takeover = d->dns_takeover ? 1 : 0;
        rc = sync_fw_config(d);
        if (rc != MW_OK)
            d->nft_cfg.dns_takeover = prev_nft;
    }
    if (rc != MW_OK) {
        log_line(d, MW_LOG_ERROR,
                 "dns: cannot reconcile firewall takeover rules for the"
                 " fallback listener: %s", mw_strerror(rc));
        dns_set_error(d, "fallback firewall reconcile failed: %s",
                      mw_strerror(rc));
        d->dns_rollback_failed = 1;
    } else if (d->ks_enabled) {
        log_line(d, MW_LOG_INFO,
                 "dns: firewall takeover config reconciled to %d",
                 d->nft_cfg.dns_takeover);
    }
}

/* Applies a runtime DNS change transactionally. Order matters: the old takeover
 * goes first (it points at the old listener), then the listener is swapped,
 * then the new takeover, then firewall config, then requested/persisted fields
 * and resolver policy. The active listener snapshot always reports reality. */
static mw_err set_dns_runtime(struct daemon *d, const char *listen, int mode,
                              const char *upstream, const char *doh,
                              const char *dot, int takeover)
{
    char old_listen[sizeof d->dns_active_listen_text];
    char old_up[sizeof d->dns_active_upstream_text];
    char old_doh[sizeof d->dns_active_doh_text];
    char old_dot[sizeof d->dns_active_dot_text];
    int old_mode = d->dns_active_mode;
    int old_had_takeover = d->resolvconf_active || d->resolvconf.dir_open ||
                           d->nm.active || d->resolved != NULL;
    int old_had_listener = d->dns != NULL;
    int old_nft_takeover = d->nft_cfg.dns_takeover;
    mw_err rc;

    if (!d->startup_resolvconf_pending && !d->startup_resolved_pending) {
        d->dns_last_error[0] = '\0';
        d->last_error_from_startup = 0;
    }
    (void)snprintf(old_listen, sizeof old_listen, "%s",
                   d->dns_active_listen_text);
    (void)snprintf(old_up, sizeof old_up, "%s", d->dns_active_upstream_text);
    (void)snprintf(old_doh, sizeof old_doh, "%s", d->dns_active_doh_text);
    (void)snprintf(old_dot, sizeof old_dot, "%s", d->dns_active_dot_text);

    if (old_had_takeover) {
        rc = stop_takeover(d);
        if (rc != MW_OK) {
            log_line(d, MW_LOG_ERROR,
                     "dns: cannot release the old takeover; settings unchanged");
            dns_set_error(d, "old takeover release failed: %s",
                          mw_strerror(rc));
            return rc;
        }
    }
    /* The old listener is closed first so the new settings may reuse the same
     * address and port; on failure the previous active snapshot is reopened. */
    if (d->dns) {
        mw_dns_close(d->dns);
        d->dns = NULL;
    }
    dns_active_clear(d);
    rc = open_dns_values(d, listen, mode, upstream, doh, dot);
    if (rc != MW_OK) {
        log_line(d, MW_LOG_ERROR, "dns: cannot open the new listener: %s",
                 mw_strerror(rc));
        dns_set_error(d, "new listener open failed: %s", mw_strerror(rc));
        if (restore_previous_listener(d, old_listen, old_mode, old_up, old_doh,
                                      old_dot, old_had_listener,
                                      old_had_takeover) != MW_OK) {
            d->dns_rollback_failed = 1;
            fallback_new_listener(d, listen, mode, upstream, doh, dot);
        }
        return rc;
    }
    if (takeover) {
        rc = start_takeover(d);
        if (rc != MW_OK) {
            log_line(d, MW_LOG_ERROR,
                     "dns: forwarder is up but the takeover failed: %s",
                     mw_strerror(rc));
            dns_set_error(d, "new takeover failed: %s", mw_strerror(rc));
            /* Undo the partial takeover; keep the new listener only when that
             * undo fails, because the half-applied DNS state points at it. */
            if (stop_takeover(d) != MW_OK) {
                log_line(d, MW_LOG_ERROR,
                         "dns: cannot undo the partial takeover; the new"
                         " forwarder stays up for DNS to keep working");
                d->dns_rollback_failed = 1;
                return rc;
            }
            if (d->dns) {
                mw_dns_close(d->dns);
                d->dns = NULL;
            }
            dns_active_clear(d);
            if (restore_previous_listener(d, old_listen, old_mode, old_up,
                                          old_doh, old_dot, old_had_listener,
                                          old_had_takeover) != MW_OK) {
                d->dns_rollback_failed = 1;
                fallback_new_listener(d, listen, mode, upstream, doh, dot);
            }
            return rc;
        }
    }
    /* The active kill-switch ruleset is independent of the DNS listener.
     * Update its configuration before committing requested fields; on failure
     * roll the DNS transaction back so saved config and firewall never lie. */
    d->nft_cfg.dns_takeover = takeover;
    rc = sync_fw_config(d);
    if (rc != MW_OK)
        d->dns_rollback_failed = 1;
    if (rc != MW_OK) {
        d->nft_cfg.dns_takeover = old_nft_takeover;
        log_line(d, MW_LOG_ERROR,
                 "dns: cannot update firewall takeover rules: %s",
                 mw_strerror(rc));
        dns_set_error(d, "firewall ruleset update failed: %s",
                      mw_strerror(rc));
        if (stop_takeover(d) != MW_OK) {
            log_line(d, MW_LOG_ERROR,
                     "dns: cannot undo takeover after firewall failure; the"
                     " new forwarder stays up");
            d->dns_rollback_failed = 1;
            return rc;
        }
        if (d->dns) {
            mw_dns_close(d->dns);
            d->dns = NULL;
        }
        dns_active_clear(d);
        if (restore_previous_listener(d, old_listen, old_mode, old_up, old_doh,
                                      old_dot, old_had_listener,
                                      old_had_takeover) != MW_OK) {
            d->dns_rollback_failed = 1;
            fallback_new_listener(d, listen, mode, upstream, doh, dot);
        }
        return rc;
    }
    (void)snprintf(d->dns_listen_text, sizeof d->dns_listen_text, "%s",
                   listen);
    (void)snprintf(d->dns_upstream_text, sizeof d->dns_upstream_text, "%s",
                   upstream ? upstream : "");
    (void)snprintf(d->dns_doh_text, sizeof d->dns_doh_text, "%s",
                   doh ? doh : "");
    (void)snprintf(d->dns_dot_text, sizeof d->dns_dot_text, "%s",
                   dot ? dot : "");
    d->dns_mode = mode;
    d->dns_takeover = takeover;
    if (!takeover) {
        d->nm_error = 0;
        d->nm_restore_pending = 0;
        d->nm_skipped = 0;
    }
    d->dns_rollback_failed = 0;
    if (!d->startup_resolvconf_pending && !d->startup_resolved_pending) {
        d->dns_last_error[0] = '\0';
        d->last_error_from_startup = 0;
    }
    d->dns_takeover_retry_at = 0;
    d->dns_takeover_retry_logged = 0;
    /* Resolver rules and exempt hosts must see the committed DoH/DoT host. */
    apply_rules(d);
    log_line(d, MW_LOG_INFO, "dns settings changed over ipc: %s -> %s%s",
             d->dns_listen_text,
             d->dns_mode == 1 ? "DoH (HTTPS)" :
             d->dns_mode == 2 ? "DoT (TLS)" : d->dns_upstream_text,
             takeover ? " (system takeover)" : "");
    return MW_OK;
}

/* Turns the forwarder off (and gives DNS back). Firewall rules are updated
 * while the takeover is still active: if that fails nothing was stopped yet,
 * so the transaction returns with the old takeover/listener intact. If the
 * subsequent stop fails, the firewall config is restored to the retained
 * takeover snapshot so system DNS, status and firewall rules stay aligned. */
static mw_err clear_dns_runtime(struct daemon *d)
{
    int old_nft_takeover = d->nft_cfg.dns_takeover;
    mw_err rc;

    if (!d->startup_resolvconf_pending && !d->startup_resolved_pending) {
        d->dns_last_error[0] = '\0';
        d->last_error_from_startup = 0;
    }
    d->nft_cfg.dns_takeover = 0;
    rc = sync_fw_config(d);
    if (rc != MW_OK) {
        d->nft_cfg.dns_takeover = old_nft_takeover;
        d->dns_rollback_failed = 1;
        log_line(d, MW_LOG_ERROR,
                 "dns: cannot remove firewall takeover rules: %s",
                 mw_strerror(rc));
        dns_set_error(d, "firewall ruleset update failed: %s",
                      mw_strerror(rc));
        return rc;
    }
    rc = stop_takeover(d);
    if (rc != MW_OK) {
        mw_err fw_rc;

        int prev_nft = d->nft_cfg.dns_takeover;

        log_line(d, MW_LOG_ERROR,
                 "dns: cannot release the takeover; the forwarder stays up");
        dns_set_error(d, "disable rollback incomplete: %s", mw_strerror(rc));
        d->nft_cfg.dns_takeover = old_nft_takeover;
        fw_rc = sync_fw_config(d);
        if (fw_rc != MW_OK) {
            /* mw_ksctl_set_config restored the pre-restore controller/backend
             * snapshot (firewall takeover 0); keep daemon fields matching it. */
            d->nft_cfg.dns_takeover = prev_nft;
            log_line(d, MW_LOG_ERROR,
                     "dns: cannot restore firewall takeover rules after failed"
                     " disable: %s", mw_strerror(fw_rc));
            dns_set_error(d, "firewall restore failed after disable rollback:"
                          " %s", mw_strerror(fw_rc));
            d->dns_rollback_failed = 1;
        }
        return rc;
    }
    if (d->dns) {
        mw_dns_close(d->dns);
        d->dns = NULL;
    }
    dns_active_clear(d);
    d->dns_listen_text[0] = '\0';
    d->dns_upstream_text[0] = '\0';
    d->dns_doh_text[0] = '\0';
    d->dns_dot_text[0] = '\0';
    d->dns_takeover = 0;
    d->dns_rollback_failed = 0;
    if (!d->startup_resolvconf_pending && !d->startup_resolved_pending) {
        d->dns_last_error[0] = '\0';
        d->last_error_from_startup = 0;
    }
    d->dns_takeover_retry_at = 0;
    d->dns_takeover_retry_logged = 0;
    log_line(d, MW_LOG_INFO, "dns forwarder stopped over ipc");
    return MW_OK;
}

static const char *dns_takeover_state_name(const struct dns_status_view *v)
{
    if (v->rollback_failed)
        return "rollback_failed";
    if (v->partial)
        return "partial";
    if (v->degraded)
        return "degraded";
    return "ok";
}

static void reply_dns_error(struct daemon *d, mw_ipc_conn *conn, uint64_t id,
                            const char *message)
{
    struct dns_status_view v;
    char esc_last[sizeof d->dns_last_error * 2 + 8];
    char buf[1024];
    int n;

    dns_status_view(d, &v);
    json_escape(esc_last, sizeof esc_last, d->dns_last_error,
                strlen(d->dns_last_error));
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":0,"
                 "\"" MW_IPC_F_CODE "\":\"" MW_IPC_CODE_FAILED "\","
                 "\"" MW_IPC_F_ERROR "\":\"%s\","
                 "\"" MW_IPC_F_ROLLBACK_FAILED "\":%d,"
                 "\"" MW_IPC_F_LISTENER_ACTIVE "\":%d,"
                 "\"" MW_IPC_F_TAKEOVER_ACTIVE "\":%d,\"" MW_IPC_F_REQUESTED_TAKEOVER "\":%d,"
                 "\"" MW_IPC_F_TAKEOVER_STATE "\":\"%s\",\"" MW_IPC_F_LAST_ERROR "\":\"%s\"}",
                 (unsigned long long)id, message, v.rollback_failed,
                 d->dns != NULL, v.any_active, d->dns_takeover,
                 dns_takeover_state_name(&v), esc_last);
    if (n <= 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, message);
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

static void reply_dns_settings(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    struct dns_status_view v;
    char e_listen[sizeof d->dns_listen_text * 2 + 8];
    char e_up[sizeof d->dns_upstream_text * 2 + 8];
    char e_doh[sizeof d->dns_doh_text * 2 + 8];
    char e_dot[sizeof d->dns_dot_text * 2 + 8];
    char active_raw[sizeof d->dns_active_listen_text +
                     sizeof d->dns_active_upstream_text +
                     sizeof d->dns_active_doh_text +
                     sizeof d->dns_active_dot_text + 32];
    char e_active[sizeof active_raw * 2 + 8];
    char e_last[sizeof d->dns_last_error * 2 + 8];
    char buf[4096];
    int n;

    dns_status_view(d, &v);
    json_escape(e_listen, sizeof e_listen, d->dns_listen_text,
                strlen(d->dns_listen_text));
    json_escape(e_up, sizeof e_up, d->dns_upstream_text,
                strlen(d->dns_upstream_text));
    json_escape(e_doh, sizeof e_doh, d->dns_doh_text,
                strlen(d->dns_doh_text));
    json_escape(e_dot, sizeof e_dot, d->dns_dot_text,
                strlen(d->dns_dot_text));
    json_escape(e_last, sizeof e_last, d->dns_last_error,
                strlen(d->dns_last_error));
    if (d->dns) {
        (void)snprintf(active_raw, sizeof active_raw, "%d\n%s\n%s\n%s\n%s",
                       d->dns_active_mode, d->dns_active_listen_text,
                       d->dns_active_upstream_text, d->dns_active_doh_text,
                       d->dns_active_dot_text);
    } else {
        active_raw[0] = '\0';
    }
    json_escape(e_active, sizeof e_active, active_raw, strlen(active_raw));
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_ENABLED "\":%d,\"" MW_IPC_F_MODE "\":%d,"
                 "\"" MW_IPC_F_LISTENING "\":%d,\"" MW_IPC_F_TAKEOVER "\":%d,\"" MW_IPC_F_LISTEN "\":\"%s\","
                 "\"" MW_IPC_F_UPSTREAM "\":\"%s\",\"" MW_IPC_F_DOH "\":\"%s\",\"" MW_IPC_F_DOT "\":\"%s\","
                 "\"" MW_IPC_F_REQUESTED_TAKEOVER "\":%d,\"" MW_IPC_F_RESOLVCONF_STATE "\":%d,"
                 "\"" MW_IPC_F_NM_STATE "\":%d,\"" MW_IPC_F_RESOLVED_STATE "\":%d,"
                 "\"" MW_IPC_F_TAKEOVER_ACTIVE "\":%d,\"" MW_IPC_F_TAKEOVER_STATE "\":\"%s\","
                 "\"" MW_IPC_F_ACTIVE_CONFIG "\":\"%s\",\"" MW_IPC_F_LAST_ERROR "\":\"%s\"}",
                 (unsigned long long)id, d->dns_listen_text[0] != '\0',
                 d->dns_mode, d->dns != NULL, v.legacy_takeover, e_listen,
                 e_up, e_doh, e_dot, d->dns_takeover, v.resolvconf_state,
                 v.nm_state, v.resolved_state, v.any_active,
                 dns_takeover_state_name(&v), e_active, e_last);
    if (n <= 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "dns settings reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

struct dns_txn_snapshot {
    char listen[MW_IPC_DNS_LISTEN_MAX];
    char upstream[MW_IPC_DNS_UPSTREAM_MAX];
    char doh[MW_IPC_DNS_DOH_MAX];
    char dot[MW_IPC_DNS_DOT_MAX];
    int mode;
    int takeover;
    int rollback_failed;
    char last_error[MW_IPC_LAST_ERROR_MAX];
    int last_error_from_startup;
    int startup_resolvconf_pending;
    int startup_resolved_pending;
    int resolvconf_error;
    int nm_error;
    int nm_restore_pending;
    int nm_skipped;
    int resolved_error;
    int resolved_restore_pending;
    int64_t takeover_retry_at;
    int takeover_retry_logged;
};

static void dns_txn_take(const struct daemon *d, struct dns_txn_snapshot *s)
{
    (void)snprintf(s->listen, sizeof s->listen, "%s", d->dns_listen_text);
    (void)snprintf(s->upstream, sizeof s->upstream, "%s",
                   d->dns_upstream_text);
    (void)snprintf(s->doh, sizeof s->doh, "%s", d->dns_doh_text);
    (void)snprintf(s->dot, sizeof s->dot, "%s", d->dns_dot_text);
    s->mode = d->dns_mode;
    s->takeover = d->dns_takeover;
    s->rollback_failed = d->dns_rollback_failed;
    (void)snprintf(s->last_error, sizeof s->last_error, "%s",
                   d->dns_last_error);
    s->last_error_from_startup = d->last_error_from_startup;
    s->startup_resolvconf_pending = d->startup_resolvconf_pending;
    s->startup_resolved_pending = d->startup_resolved_pending;
    s->resolvconf_error = d->resolvconf_error;
    s->nm_error = d->nm_error;
    s->nm_restore_pending = d->nm_restore_pending;
    s->nm_skipped = d->nm_skipped;
    s->resolved_error = d->resolved_error;
    s->resolved_restore_pending = d->resolved_restore_pending;
    s->takeover_retry_at = d->dns_takeover_retry_at;
    s->takeover_retry_logged = d->dns_takeover_retry_logged;
}

/* Rebuilds the DNS runtime from the pre-handler requested settings. Even on
 * failure the requested snapshot metadata is restored to A (never left as
 * rejected B), with rollback_failed set and the rebuild error retained so the
 * mismatch between disk A and residual runtime state is visible and retryable. */
static mw_err dns_txn_restore(struct daemon *d,
                              const struct dns_txn_snapshot *s)
{
    char rollback_error[sizeof d->dns_last_error];
    mw_err rc;

    rollback_error[0] = '\0';
    if (s->listen[0])
        rc = set_dns_runtime(d, s->listen, s->mode, s->upstream, s->doh,
                             s->dot, s->takeover);
    else
        rc = clear_dns_runtime(d);
    if (rc != MW_OK)
        (void)snprintf(rollback_error, sizeof rollback_error, "%s",
                       d->dns_last_error);
    (void)snprintf(d->dns_listen_text, sizeof d->dns_listen_text, "%s",
                   s->listen);
    (void)snprintf(d->dns_upstream_text, sizeof d->dns_upstream_text, "%s",
                   s->upstream);
    (void)snprintf(d->dns_doh_text, sizeof d->dns_doh_text, "%s", s->doh);
    (void)snprintf(d->dns_dot_text, sizeof d->dns_dot_text, "%s", s->dot);
    d->dns_mode = s->mode;
    d->dns_takeover = s->takeover;
    d->dns_rollback_failed = rc == MW_OK ? s->rollback_failed : 1;
    (void)snprintf(d->dns_last_error, sizeof d->dns_last_error, "%s",
                   rc == MW_OK || !rollback_error[0] ? s->last_error
                                                     : rollback_error);
    d->last_error_from_startup = s->last_error_from_startup;
    d->startup_resolvconf_pending = s->startup_resolvconf_pending;
    d->startup_resolved_pending = s->startup_resolved_pending;
    d->resolvconf_error = s->resolvconf_error;
    d->nm_error = s->nm_error;
    d->nm_restore_pending = s->nm_restore_pending;
    d->nm_skipped = s->nm_skipped;
    d->resolved_error = s->resolved_error;
    d->resolved_restore_pending = s->resolved_restore_pending;
    d->dns_takeover_retry_at = rc == MW_OK ? s->takeover_retry_at : 0;
    d->dns_takeover_retry_logged =
        rc == MW_OK ? s->takeover_retry_logged : 0;
    return rc;
}

static void handle_dns_settings(struct daemon *d, mw_ipc_conn *conn,
                                const mw_json_obj *req, uint64_t id)
{
    uint64_t enabled, mode, takeover;
    const char *listen, *upstream, *doh, *dot;
    struct dns_txn_snapshot snap;
    mw_err rc, prc;

    if (!mw_json_uint(req, MW_IPC_F_ENABLED, &enabled) || enabled > 1 ||
        !mw_json_uint(req, MW_IPC_F_MODE, &mode) || mode > 2 ||
        !mw_json_uint(req, MW_IPC_F_TAKEOVER, &takeover) || takeover > 1 ||
        (listen = mw_json_str(req, MW_IPC_F_LISTEN)) == NULL ||
        (upstream = mw_json_str(req, MW_IPC_F_UPSTREAM)) == NULL ||
        (doh = mw_json_str(req, MW_IPC_F_DOH)) == NULL ||
        (dot = mw_json_str(req, MW_IPC_F_DOT)) == NULL) {
        reply_error(d, conn, id, "invalid dns settings");
        return;
    }
    dns_txn_take(d, &snap);
    if (!enabled) {
        if (clear_dns_runtime(d) != MW_OK) {
            reply_dns_error(d, conn, id, "cannot stop dns forwarder");
            return;
        }
        prc = save_config(d);
        if (!mw_err_committed(prc)) {
            if (dns_txn_restore(d, &snap) != MW_OK) {
                d->dns_rollback_failed = 1;
                log_line(d, MW_LOG_ERROR,
                         "dns: rollback after save failure incomplete");
            }
            reply_error(d, conn, id, "cannot save settings");
            return;
        }
        reply_ok(d, conn, id);
        return;
    }
    if (strlen(listen) >= sizeof d->dns_listen_text ||
        strlen(upstream) >= sizeof d->dns_upstream_text ||
        strlen(doh) >= sizeof d->dns_doh_text ||
        strlen(dot) >= sizeof d->dns_dot_text ||
        has_control_chars(listen) || has_control_chars(upstream) ||
        has_control_chars(doh) || has_control_chars(dot) ||
        !mw_config_value_valid(listen) ||
        !mw_config_value_valid(upstream) ||
        !mw_config_value_valid(doh) || !mw_config_value_valid(dot) ||
        ((mode == 0 && upstream[0] == '\0') ||
         (mode == 1 && strncmp(doh, "https://", 8) != 0) ||
         (mode == 2 && dot[0] == '\0'))) {
        reply_error(d, conn, id, "invalid dns settings");
        return;
    }
    rc = set_dns_runtime(d, listen, (int)mode, upstream, doh, dot,
                         (int)takeover);
    if (rc != MW_OK) {
        reply_dns_error(d, conn, id, "cannot change dns settings");
        return;
    }
    prc = save_config(d);
    if (!mw_err_committed(prc)) {
        if (dns_txn_restore(d, &snap) != MW_OK) {
            d->dns_rollback_failed = 1;
            log_line(d, MW_LOG_ERROR,
                     "dns: rollback after save failure incomplete");
        }
        reply_error(d, conn, id, "cannot save settings");
        return;
    }
    reply_ok(d, conn, id);
}

/* Validates/opens a candidate geo source without touching live daemon state.
 * The old source stays open until the new settings are persisted. */
static mw_err open_geo_runtime(int mode, const char *url, const char *path,
                               mw_geodb **new_db)
{
    *new_db = NULL;
    if (mode == 1) {
        if (strncmp(url, "https://", 8) != 0 || !strstr(url, "{ip}"))
            return MW_ERR_INVALID;
    } else if (mode == 2) {
        if (mw_geodb_open(path, new_db) != MW_OK)
            return MW_ERR_INVALID;
    }
    return MW_OK;
}

static void reply_geo_settings(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    /* Both strings max out at 256 bytes and every escaped byte is at most two
     * bytes, so 2*max + 2 (NUL) covers the worst case; the JSON scaffolding
     * adds well under a hundred bytes (BUG-134). */
    char buf[2 * (MW_GEO_URL_MAX * 2 + MW_GEO_PATH_MAX * 2) + 256];
    size_t used;
    int n;

    used = 0;
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_MODE "\":%d,\"" MW_IPC_F_URL "\":\"",
                 (unsigned long long)id, d->geo_mode);
    if (n <= 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "geo settings reply too large");
        return;
    }
    used = (size_t)n;
    /* Both saved strings are untrusted (CLI or IPC), so escape them into
     * temporaries first, then append with checked snprintf calls. */
    {
        char url_esc[MW_GEO_URL_MAX * 2];
        char path_esc[MW_GEO_PATH_MAX * 2];

        json_escape(url_esc, sizeof url_esc, d->geo_url_text,
                    strlen(d->geo_url_text));
        n = snprintf(buf + used, sizeof buf - used, "%s\",\"" MW_IPC_F_PATH "\":\"",
                     url_esc);
        if (n <= 0 || (size_t)n >= sizeof buf - used) {
            reply_error(d, conn, id, "geo settings reply too large");
            return;
        }
        used += (size_t)n;
        json_escape(path_esc, sizeof path_esc, d->geodb_path_text,
                    strlen(d->geodb_path_text));
        n = snprintf(buf + used, sizeof buf - used, "%s\"}", path_esc);
        if (n <= 0 || (size_t)n >= sizeof buf - used) {
            reply_error(d, conn, id, "geo settings reply too large");
            return;
        }
    }
    send_reply(d, conn, buf, used + (size_t)n);
}

static void handle_geo_settings(struct daemon *d, mw_ipc_conn *conn,
                                const mw_json_obj *req, uint64_t id)
{
    uint64_t mode;
    const char *url, *path;
    mw_geodb *new_db = NULL;
    mw_geodb *old_db;
    mw_geo old_geo;
    char old_url[sizeof d->geo_url_text];
    char old_path[sizeof d->geodb_path_text];
    int old_mode = d->geo_mode;
    int old_valid = d->geo_valid;
    int old_pending = d->geo_pending;
    unsigned old_gen = d->geo_gen;
    mw_err rc, prc;

    if (!mw_json_uint(req, MW_IPC_F_MODE, &mode) || mode > 2 ||
        (url = mw_json_str(req, MW_IPC_F_URL)) == NULL ||
        (path = mw_json_str(req, MW_IPC_F_PATH)) == NULL) {
        reply_error(d, conn, id, "invalid geo settings");
        return;
    }
    if (strlen(url) >= sizeof d->geo_url_text ||
        strlen(path) >= sizeof d->geodb_path_text ||
        has_control_chars(url) || has_control_chars(path) ||
        !mw_config_value_valid(url) || !mw_config_value_valid(path)) {
        reply_error(d, conn, id, "invalid geo settings");
        return;
    }
    rc = open_geo_runtime((int)mode, url, path, &new_db);
    if (rc != MW_OK) {
        reply_error(d, conn, id, "cannot change geo source");
        return;
    }
    old_db = d->geodb;
    (void)snprintf(old_url, sizeof old_url, "%s", d->geo_url_text);
    (void)snprintf(old_path, sizeof old_path, "%s", d->geodb_path_text);
    old_geo = d->geo;
    d->geodb = new_db;
    d->geo_mode = (int)mode;
    (void)snprintf(d->geo_url_text, sizeof d->geo_url_text, "%s", url);
    (void)snprintf(d->geodb_path_text, sizeof d->geodb_path_text, "%s", path);
    d->geo_gen++;
    d->geo_pending = 0;
    d->geo_valid = 0;
    memset(&d->geo, 0, sizeof d->geo);
    prc = save_config(d);
    if (!mw_err_committed(prc)) {
        mw_geodb_close(new_db);
        d->geodb = old_db;
        d->geo_mode = old_mode;
        (void)snprintf(d->geo_url_text, sizeof d->geo_url_text, "%s",
                       old_url);
        (void)snprintf(d->geodb_path_text, sizeof d->geodb_path_text, "%s",
                       old_path);
        d->geo_gen = old_gen;
        d->geo_pending = old_pending;
        d->geo_valid = old_valid;
        d->geo = old_geo;
        reply_error(d, conn, id, "cannot save settings");
        return;
    }
    mw_geodb_close(old_db);
    log_line(d, MW_LOG_INFO, "geo source changed over ipc: %s",
             d->geo_mode == 2 ? "offline database" :
             d->geo_mode == 1 ? "online endpoint" : "off");
    if (d->state.flags & MW_IPSTATE_VALID)
        fetch_geo(d);
    apply_rules(d);
    tz_follow_profile(d, "geo source changed");
    reply_ok(d, conn, id);
}

static void reply_reputation_settings(struct daemon *d, mw_ipc_conn *conn,
                                      uint64_t id)
{
    char buf[MW_REPUTATION_SOURCES_MAX * MW_REPUTATION_URL_MAX * 2 + 512];
    char escaped[MW_REPUTATION_URL_MAX * 2 + 2];
    char detail[MW_REPUTATION_DETAIL_MAX * 2 + 2];
    unsigned long long now = (unsigned long long)(mono_ms() / 1000);
    unsigned long long age = 0;
    int current = reputation_current(d);
    int running = d->rep_pending ||
                  (d->check_running && d->check_kind == MW_NET_JOB_REP &&
                   d->check_gen == d->rep_gen);
    const char *state = reputation_name(d);
    size_t used, i;
    int n;

    if (current && now > d->reputation.at)
        age = now - d->reputation.at;
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_ENABLED "\":%d,\"" MW_IPC_F_COUNT "\":%zu",
                 (unsigned long long)id, d->reputation_enabled,
                 d->reputation_count);
    if (n <= 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "reputation settings reply too large");
        return;
    }
    used = (size_t)n;
    for (i = 0; i < d->reputation_count; i++) {
        json_escape(escaped, sizeof escaped, d->reputation_urls[i],
                    strlen(d->reputation_urls[i]));
        n = snprintf(buf + used, sizeof buf - used, ",\"" MW_IPC_F_URL_PREFIX "%zu\":\"%s\"", i,
                     escaped);
        if (n < 0 || (size_t)n >= sizeof buf - used) {
            reply_error(d, conn, id, "reputation settings reply too large");
            return;
        }
        used += (size_t)n;
    }
    json_escape(detail, sizeof detail,
                current ? d->reputation.detail : "",
                strlen(current ? d->reputation.detail : ""));
    n = snprintf(buf + used, sizeof buf - used,
                 ",\"" MW_IPC_F_RESULT "\":\"%s\",\"" MW_IPC_F_DETAIL "\":\"%s\",\"" MW_IPC_F_IP "\":\"%s\","
                 "\"" MW_IPC_F_CHECKED "\":%d,\"" MW_IPC_F_AGE "\":%llu,\"" MW_IPC_F_AT "\":%llu,"
                 "\"" MW_IPC_F_RUNNING "\":%d}",
                 state, detail, current ? d->reputation.ip : "",
                 current ? 1 : 0,
                 current ? age : 0,
                 current ? d->reputation.at : 0,
                 running ? 1 : 0);
    if (n <= 0 || (size_t)n >= sizeof buf - used) {
        reply_error(d, conn, id, "reputation settings reply too large");
        return;
    }
    send_reply(d, conn, buf, used + (size_t)n);
}

static void handle_reputation_settings(struct daemon *d, mw_ipc_conn *conn,
                                       const mw_json_obj *req, uint64_t id){
    char urls[MW_REPUTATION_SOURCES_MAX][MW_REPUTATION_URL_MAX];
    char old_urls[MW_REPUTATION_SOURCES_MAX][MW_REPUTATION_URL_MAX];
    uint64_t enabled, count, i;
    int old_enabled = d->reputation_enabled;
    size_t old_count = d->reputation_count;
    unsigned old_gen = d->rep_gen;
    int old_pending = d->rep_pending;
    mw_err prc;

    if (!mw_json_uint(req, MW_IPC_F_ENABLED, &enabled) || enabled > 1 ||
        !mw_json_uint(req, MW_IPC_F_COUNT, &count) ||
        count > MW_REPUTATION_SOURCES_MAX ||
        (enabled && count == 0)) {
        reply_error(d, conn, id, "invalid reputation settings");
        return;
    }
    for (i = 0; i < count; i++) {
        char key[24];
        const char *url;

        (void)snprintf(key, sizeof key, MW_IPC_F_URL_PREFIX "%llu", (unsigned long long)i);
        url = mw_json_str(req, key);
        if (!url || !mw_reputation_url_valid(url)) {
            reply_error(d, conn, id, "invalid reputation source");
            return;
        }
        (void)snprintf(urls[i], sizeof urls[i], "%s", url);
    }
    memcpy(old_urls, d->reputation_urls, sizeof old_urls);
    for (i = 0; i < count; i++)
        (void)memcpy(d->reputation_urls[i], urls[i], sizeof urls[i]);
    d->reputation_count = (size_t)count;
    d->reputation_enabled = (int)enabled;
    d->rep_gen++;
    d->rep_pending = 0;
    sync_dns_exempt(d);
    prc = save_config(d);
    if (!mw_err_committed(prc)) {
        memcpy(d->reputation_urls, old_urls, sizeof old_urls);
        d->reputation_count = old_count;
        d->reputation_enabled = old_enabled;
        d->rep_gen = old_gen;
        d->rep_pending = old_pending;
        sync_dns_exempt(d);
        reply_error(d, conn, id, "cannot save settings");
        return;
    }
    log_line(d, MW_LOG_INFO,
             "reputation check changed over ipc: enabled=%llu, %llu source(s)",
             (unsigned long long)enabled, (unsigned long long)count);
    if (d->check_running && d->check_kind == MW_NET_JOB_REP) {
        int resched = d->check_reschedule;

        net_job_cancel(d);
        d->check_reschedule = resched;
    }
    memset(&d->reputation, 0, sizeof d->reputation);
    reply_ok(d, conn, id);
    /* After the reply: fetching every source can take seconds, longer than
     * the client's 2 s IPC timeout, and the save must not look failed. The
     * verdict still lands in the next status/settings read. */
    if (d->reputation_enabled)
        fetch_reputation(d);
    else
        net_job_kick(d);
}

/* Schedules one IP check now from the settings screen. The reply comes first
 * ("started") and the fetch runs in the worker afterward, so the UI never
 * waits on the network; the result lands in the next status refresh. */
static void handle_ip_check(struct daemon *d, mw_ipc_conn *conn, uint64_t id)
{
    char buf[96];
    int n;

    if (d->endpoint_count == 0) {
        reply_error(d, conn, id, "no IP check endpoints");
        return;
    }
    if (d->check_running) {
        if (d->check_kind != MW_NET_JOB_IP)
            d->check_reschedule = 1;
    } else {
        d->next_check = mono_ms();
    }
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_RESULT "\":\"started\"}",
                 (unsigned long long)id);
    if (n > 0 && (size_t)n < sizeof buf)
        send_reply(d, conn, buf, (size_t)n);
    else
        reply_error(d, conn, id, "reply too large");
}

/* Starts one check now, because the owner asked from the settings screen.
 * The reply comes first ("started") and the fetch runs after it, so the UI
 * never waits on the network: the verdict arrives through the next
 * settings/status read. A refused request is an error, a failed check is a
 * result. */
static void handle_reputation_run(struct daemon *d, mw_ipc_conn *conn,
                                  uint64_t id)
{
    char buf[96];
    int n;

    if (!d->reputation_enabled || d->reputation_count == 0) {
        reply_error(d, conn, id, "reputation check is off");
        return;
    }
    if ((d->state.flags & MW_IPSTATE_VALID) == 0) {
        reply_error(d, conn, id, "no public IP known yet");
        return;
    }
    n = snprintf(buf, sizeof buf,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_RESULT "\":\"started\"}",
                 (unsigned long long)id);
    if (n > 0 && (size_t)n < sizeof buf)
        send_reply(d, conn, buf, (size_t)n);
    else
        reply_error(d, conn, id, "reputation reply too large");
    fetch_reputation(d);
}

static void reply_appearance_settings(struct daemon *d, mw_ipc_conn *conn,
                                      uint64_t id)
{
    char buf[160];
    int n = snprintf(buf, sizeof buf,
                     "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_THEME "\":%d,\"" MW_IPC_F_ACCENT "\":%d,"
                     "\"" MW_IPC_F_REDUCE_MOTION "\":%d}",
                     (unsigned long long)id, d->ui_theme, d->ui_accent,
                     d->ui_reduce_motion);

    if (n <= 0 || (size_t)n >= sizeof buf) {
        reply_error(d, conn, id, "appearance settings reply too large");
        return;
    }
    send_reply(d, conn, buf, (size_t)n);
}

static void handle_appearance_settings(struct daemon *d, mw_ipc_conn *conn,
                                       const mw_json_obj *req, uint64_t id)
{
    uint64_t theme, accent, reduce_motion;

    if (!mw_json_uint(req, MW_IPC_F_THEME, &theme) ||
        theme > MW_APPEARANCE_THEME_MAX ||
        !mw_json_uint(req, MW_IPC_F_ACCENT, &accent) ||
        accent > MW_APPEARANCE_ACCENT_MAX ||
        !mw_json_uint(req, MW_IPC_F_REDUCE_MOTION, &reduce_motion) ||
        reduce_motion > 1) {
        reply_error(d, conn, id, "invalid appearance settings");
        return;
    }
    {
        int old_theme = d->ui_theme;
        int old_accent = d->ui_accent;
        int old_reduce = d->ui_reduce_motion;
        mw_err prc;

        d->ui_theme = (int)theme;
        d->ui_accent = (int)accent;
        d->ui_reduce_motion = (int)reduce_motion;
        prc = save_config(d);
        if (!mw_err_committed(prc)) {
            d->ui_theme = old_theme;
            d->ui_accent = old_accent;
            d->ui_reduce_motion = old_reduce;
            reply_error(d, conn, id, "cannot save settings");
            return;
        }
    }
    log_line(d, MW_LOG_INFO,
             "appearance changed over ipc: theme=%d, accent=%d,"
             " reduce_motion=%d", d->ui_theme, d->ui_accent,
             d->ui_reduce_motion);
    reply_ok(d, conn, id);
}

/* Closes every pending IPC connection whose request or queued-output deadline
 * has passed. Called on every loop pass, including poll timeouts: a silent
 * client must not hold one of the bounded slots forever. */
static void reap_pending(struct daemon *d)
{
    int64_t now = mono_ms();
    size_t i;

    for (i = 0; i < MW_IPC_PENDING; i++) {
        struct pending_ipc *p = &d->pending[i];
        int expired;

        if (!p->conn)
            continue;
        expired = p->subscribed
                      ? (p->output_deadline != 0 && now >= p->output_deadline)
                      : (now >= p->deadline);
        if (!expired)
            continue;
        log_line(d, MW_LOG_WARN, "ipc: dropping %s (deadline)", p->subscribed
                 ? "unreading subscriber" : "idle or trickling client");
        mw_ipc_conn_close(p->conn);
        p->conn = NULL;
        p->subscribed = 0;
        p->output_deadline = 0;
    }
}

/* Creates /run/<slug> when missing (direct/manual starts), opens it
 * descriptor-relative and validates the directory before returning the open
 * fd for lock setup: a directory, not a symlink, owned by root or the daemon
 * user, mode 0755 so any local client can reach the 0666 socket and be
 * rejected pre-parse by the uid allow-list (BUG-109). */
static int prepare_runtime_dir(int *out_fd)
{
    struct stat st;
    int run_fd;
    int dir_fd;

    if (!out_fd)
        return -1;
    *out_fd = -1;
    run_fd = open("/run", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (run_fd < 0)
        return -1;
    {
        mode_t old_mask = umask(0);
        int mrc = mkdirat(run_fd, MW_PRODUCT_SLUG, 0755);
        int saved = errno;

        (void)umask(old_mask);
        if (mrc != 0 && saved != EEXIST) {
            (void)close(run_fd);
            errno = saved;
            return -1;
        }
    }
    dir_fd = openat(run_fd, MW_PRODUCT_SLUG,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd < 0) {
        int saved = errno;

        (void)close(run_fd);
        errno = saved;
        return -1;
    }
    (void)close(run_fd);
    if (fstat(dir_fd, &st) != 0 || !S_ISDIR(st.st_mode) ||
        (st.st_uid != 0 && st.st_uid != geteuid()) ||
        (st.st_mode & 07000) != 0) {
        (void)close(dir_fd);
        errno = EPERM;
        return -1;
    }
    /* Migrate an older group-gated 0750 directory (and accept 0755) to the
     * world-traversable, non-writable 0755 contract (BUG-109). */
    if ((st.st_mode & 07777) == 0750) {
        if (fchmod(dir_fd, 0755) != 0 || fstat(dir_fd, &st) != 0) {
            (void)close(dir_fd);
            errno = EPERM;
            return -1;
        }
    }
    if ((st.st_mode & 07777) != 0755) {
        (void)close(dir_fd);
        errno = EPERM;
        return -1;
    }
    *out_fd = dir_fd;
    return 0;
}

/* Extracts the literal listen address from "1.2.3.4:53" or "[::1]:53". Used
 * only to keep the daemon's own forwarder address out of its pre-takeover
 * nameserver snapshot. */
static int listen_host_text(const struct daemon *d, char *out, size_t cap)
{
    const char *spec = d->dns_listen ? d->dns_listen : d->dns_listen_text;
    const char *host;
    const char *colon;
    size_t len;

    if (!spec || spec[0] == '\0' || cap == 0)
        return 0;
    if (spec[0] == '[') {
        const char *rb = strchr(spec, ']');

        if (!rb || rb[1] != ':')
            return 0;
        host = spec + 1;
        len = (size_t)(rb - host);
    } else {
        colon = strrchr(spec, ':');
        if (!colon)
            return 0;
        host = spec;
        len = (size_t)(colon - spec);
    }
    if (len == 0 || len >= cap)
        return 0;
    memcpy(out, host, len);
    out[len] = '\0';
    return 1;
}

/* Restores a resolv.conf backup left by a crash before anything (notably DoT
 * hostname resolution or the nameserver snapshot) reads system resolver
 * files. The real capture happens later in start_takeover(). */
static void recover_early_resolvconf(struct daemon *d)
{
    const char *path = d->resolvconf_path ? d->resolvconf_path
                                          : MW_RC_DEFAULT_PATH;
    mw_resolvconf tmp;
    mw_err rc;

    memset(&tmp, 0, sizeof tmp);
    tmp.dir_fd = -1;
    rc = mw_rc_capture(&tmp, path);
    if (rc == MW_OK && tmp.recovered)
        d->resolvconf_recovered_early = 1;
    else if (rc != MW_OK && rc != MW_ERR_NOTFOUND) {
        log_line(d, MW_LOG_WARN,
                 "dns: cannot check %s for a previous takeover backup: %s",
                 path, mw_strerror(rc));
        {
            struct stat path_st;
            int backup_present = 0;
            int backup_err = 1;
            int path_is_dir = stat(path, &path_st) == 0 &&
                              S_ISDIR(path_st.st_mode);

            if (rc == MW_ERR_INVALID && path_is_dir) {
                mw_err brc = mw_rc_has_backup(path, &backup_present);

                /* Suppress only when we positively know there is no backup. */
                if ((brc == MW_OK && !backup_present) ||
                    brc == MW_ERR_NOTFOUND)
                    backup_err = 0;
            }
            if (rc != MW_ERR_INVALID || backup_err) {
                d->resolvconf_error = 1;
                d->startup_resolvconf_pending = 1;
                dns_set_error(d, "startup resolv.conf recovery failed: %s",
                              mw_strerror(rc));
                d->last_error_from_startup = 1;
            }
        }
    }
    mw_rc_free(&tmp);
}

/* Restores per-link resolved DNS saved by a previous run before taking any
 * new snapshot, so a crash cannot leave the VPN link pointing at a dead local
 * forwarder or make the next snapshot record 127.0.0.1. */
static void recover_pending_resolved(struct daemon *d)
{
    mw_resolved *r = NULL;
    mw_err rc;
    size_t n;

    if (d->runtime_dir_fd < 0)
        return;
    rc = mw_resolved_open("127.0.0.1", &r);
    if (rc != MW_OK) {
        d->resolved_error = 1;
        d->startup_resolved_pending = 1;
        dns_set_error(d, "resolved startup recovery failed: %s",
                      mw_strerror(rc));
        d->last_error_from_startup = 1;
        return;
    }
    rc = mw_resolved_bind_state(r, d->runtime_dir_fd);
    if (rc != MW_OK) {
        d->resolved_error = 1;
        d->startup_resolved_pending = 1;
        dns_set_error(d, "resolved saved-state recovery failed: %s",
                      mw_strerror(rc));
        d->last_error_from_startup = 1;
        log_line(d, MW_LOG_WARN,
                 "resolved: cannot read saved per-link DNS state: %s",
                 mw_strerror(rc));
        mw_resolved_close(r);
        return;
    }
    n = mw_resolved_link_count(r);
    if (n > 0) {
        rc = mw_resolved_revert(r);
        if (rc == MW_OK) {
            log_line(d, MW_LOG_WARN,
                     "resolved: restored %zu interface(s) left over from a"
                     " previous run", n);
        } else {
            d->resolved_error = 1;
            d->startup_resolved_pending = 1;
            dns_set_error(d, "resolved startup recovery incomplete: %s",
                          mw_strerror(rc));
            d->last_error_from_startup = 1;
            log_line(d, MW_LOG_ERROR,
                     "resolved: could not restore every interface left over"
                     " from a previous run; state retained for the next start"
                     " or takeover stop");
        }
    }
    mw_resolved_close(r);
}

/* D8: a systemd restart runs stop then start, so the stop half must not disarm
 * or the restart would open an unfiltered gap. Both stop and restart send
 * SIGTERM; only systemd's queued job type tells them apart. $INVOCATION_ID is
 * set by systemd for service processes, and "systemctl list-jobs" reports the
 * active job type. A failed/unclear query under systemd is UNKNOWN and the
 * caller keeps the rules fail-closed. */
enum stop_job_kind {
    STOP_JOB_NOT_SYSTEMD = 0,
    STOP_JOB_RESTART,
    STOP_JOB_STOP,
    STOP_JOB_UNKNOWN
};

static enum stop_job_kind systemd_stop_job_kind(int allow_absent)
{
    char buf[8192];
    char unit[128];
    int fds[2];
    int n;
    pid_t pid;
    int status = 0;
    int exited = 0;
    int64_t deadline;
    size_t used = 0;
    const char *line;

    if (!getenv("INVOCATION_ID") || !getenv("INVOCATION_ID")[0])
        return STOP_JOB_NOT_SYSTEMD;
    n = snprintf(unit, sizeof unit, "%s.service", MW_PRODUCT_SLUG);
    if (n < 0 || (size_t)n >= sizeof unit)
        return STOP_JOB_UNKNOWN;
    if (pipe(fds) != 0)
        return STOP_JOB_UNKNOWN;
    pid = fork();
    if (pid < 0) {
        (void)close(fds[0]);
        (void)close(fds[1]);
        return STOP_JOB_UNKNOWN;
    }
    if (pid == 0) {
        int devnull;

        (void)close(fds[0]);
        if (dup2(fds[1], STDOUT_FILENO) < 0)
            _exit(127);
        (void)close(fds[1]);
        devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            (void)close(devnull);
        }
        execlp("systemctl", "systemctl", "--no-pager", "--no-legend",
               "list-jobs", (char *)NULL);
        _exit(127);
    }
    (void)close(fds[1]);
    deadline = mono_ms() + 2000;
    while (used + 1 < sizeof buf) {
        struct pollfd pfd;
        int64_t remain = deadline - mono_ms();
        int pr;

        if (remain <= 0)
            break;
        pfd.fd = fds[0];
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, (int)remain);
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr <= 0)
            break;
        if (pfd.revents & (POLLIN | POLLHUP)) {
            ssize_t got = read(fds[0], buf + used, sizeof buf - 1 - used);

            if (got > 0) {
                used += (size_t)got;
                continue;
            }
            if (got == 0) {
                exited = 1;
                break;
            }
            if (errno == EINTR)
                continue;
        }
        break;
    }
    (void)close(fds[0]);
    if (!exited)
        (void)kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return STOP_JOB_UNKNOWN;
    }
    /* Full output is required: a buffer-full loop exit leaves exited == 0
     * and is treated as UNKNOWN (fail closed). */
    if (!exited || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return STOP_JOB_UNKNOWN;
    buf[used] = '\0';
    line = buf;
    while (*line) {
        const char *eol = strchr(line, '\n');
        size_t len = eol ? (size_t)(eol - line) : strlen(line);
        char row[512];
        char *save = NULL;
        char *job;
        char *name;
        char *type;

        if (len >= sizeof row)
            len = sizeof row - 1;
        memcpy(row, line, len);
        row[len] = '\0';
        job = strtok_r(row, " \t\r", &save);
        name = job ? strtok_r(NULL, " \t\r", &save) : NULL;
        type = name ? strtok_r(NULL, " \t\r", &save) : NULL;
        if (name && type && strcmp(name, unit) == 0) {
            if (strstr(type, "restart") != NULL)
                return STOP_JOB_RESTART;
            if (strcmp(type, "stop") == 0)
                return STOP_JOB_STOP;
        }
        if (!eol)
            break;
        line = eol + 1;
    }
    /* A successful, complete job list with no row for this unit means no
     * systemd job owns this exit: an explicit IPC service-stop is an ordinary
     * clean stop. Signal exits keep the fail-closed UNKNOWN result because a
     * missing/unclear systemd job must not silently disarm. */
    return allow_absent ? STOP_JOB_STOP : STOP_JOB_UNKNOWN;
}

static void warn_firewall_left(struct daemon *d);

/* Called only on the SIGTERM/SIGINT stop path. Removes the firewall table on
 * a clean stop unless block_on_stop, a systemd restart job, or an unclear
 * systemd job query keeps it (fail closed). Returns 1 when rules were
 * deliberately kept, so the caller skips the generic "left in place" warning. */
static int stop_firewall(struct daemon *d)
{
    int has_rules;
    enum stop_job_kind kind;

    if (!d->fw)
        return 0;
    has_rules = mw_ksctl_applied(&d->ksctl) ||
                mw_ksctl_rules_applied(&d->ksctl) ||
                d->ksctl.resync_pending;
    if (!has_rules)
        return 0;
    if (d->block_on_stop) {
        log_line(d, MW_LOG_INFO,
                 "kill switch: block on stop is on; rules left in place"
                 " (run '%sctl disarm' to remove)", MW_PRODUCT_SLUG);
        return 1;
    }
    kind = systemd_stop_job_kind(
        mw_daemon_core_service_stop_requested(&d->core));
    if (kind == STOP_JOB_RESTART) {
        log_line(d, MW_LOG_INFO,
                 "kill switch: rules stay in place for systemd restart");
        return 1;
    }
    if (kind == STOP_JOB_UNKNOWN) {
        log_line(d, MW_LOG_WARN,
                 "kill switch: cannot determine the systemd job type; leaving"
                 " rules in place fail-closed (run '%sctl disarm' if this was"
                 " an ordinary stop)", MW_PRODUCT_SLUG);
        warn_firewall_left(d);
        return 1;
    }
    {
        mw_err crc = mw_fw_clear(d->fw);

        if (crc == MW_OK) {
            d->ksctl.applied = 0;
            d->ksctl.rules_applied = 0;
            d->ksctl.resync_pending = 0;
            d->ksctl.resync_target = MW_KS_RESYNC_NONE;
            log_line(d, MW_LOG_INFO,
                     "kill switch: disarmed on clean stop");
        } else {
            log_line(d, MW_LOG_ERROR,
                     "kill switch: cannot remove rules on clean stop: %s",
                     mw_strerror(crc));
        }
    }
    return 0;
}

/* Releases everything acquired after the instance lock and reverts any
 * system DNS/timezone state already applied (system_changed). The process is
 * exiting, so unresolved restore handles are logged and then released to stay
 * leak-free; the on-disk backup/state remains the next start's retry handle. */
/* Leaving firewall rules is the fail-closed choice; disarm is local.
 * Check the controller flags even if ks_enabled is inconsistent so a
 * failed/partial state never exits silently. Shared by shutdown and startup
 * failure cleanup (BUG-132): a later startup error must not close the
 * backend while blocking rules stay installed without saying so. */
static void warn_firewall_left(struct daemon *d)
{
    if (mw_ksctl_applied(&d->ksctl))
        log_line(d, MW_LOG_WARN,
                 "kill switch: blocked rules left in place; run"
                 " '%sctl disarm'", MW_PRODUCT_SLUG);
    else if (mw_ksctl_rules_applied(&d->ksctl))
        log_line(d, MW_LOG_WARN,
                 "kill switch: armed baseline rules left in place; run"
                 " '%sctl disarm'", MW_PRODUCT_SLUG);
    else if (d->ksctl.resync_pending)
        log_line(d, MW_LOG_WARN,
                 "kill switch: firewall table state unverified (resync"
                 " pending); run '%sctl disarm'", MW_PRODUCT_SLUG);
}

static void startup_cleanup(struct daemon *d, int lock_fd, int signal_fd,
                            int system_changed)
{
    net_job_cancel(d);
    if (system_changed) {
        mw_err rc = stop_takeover(d);

        if (rc != MW_OK)
            log_line(d, MW_LOG_ERROR,
                     "startup cleanup: DNS takeover not fully released: %s",
                     mw_strerror(rc));
        if (tz_restore_logged(d, "startup failure") != MW_OK)
            log_line(d, MW_LOG_ERROR,
                     "startup cleanup: timezone restore failed");
        if (d->resolved) {
            mw_resolved_close(d->resolved);
            d->resolved = NULL;
        }
        mw_nm_free(&d->nm);
        mw_rc_free(&d->resolvconf);
        d->resolvconf_active = 0;
    }
    if (signal_fd >= 0)
        (void)close(signal_fd);
    if (d->server) {
        mw_ipc_server_close(d->server);
        d->server = NULL;
    }
    mw_dns_close(d->dns);
    d->dns = NULL;
    dns_active_clear(d);
    if (d->runtime_dir_fd >= 0) {
        (void)close(d->runtime_dir_fd);
        d->runtime_dir_fd = -1;
    }
    if (d->fw) {
        warn_firewall_left(d);
        mw_fw_close(d->fw);
        d->fw = NULL;
    }
    mw_geodb_close(d->geodb);
    d->geodb = NULL;
    if (d->events) {
        mw_eventlog_close(d->events);
        d->events = NULL;
    }
    if (lock_fd >= 0)
        (void)close(lock_fd);
}

static int root_in_initial_userns(void)
{
    FILE *fp = fopen("/proc/self/uid_map", "r");
    unsigned long inside = 0, outside = 1, count = 0;
    int ok;

    if (!fp)
        return 0;
    ok = fscanf(fp, "%lu %lu %lu", &inside, &outside, &count) == 3;
    (void)fclose(fp);
    return ok && inside == 0 && outside == 0;
}

int main(int argc, char **argv)
{
    struct daemon d;

    /* Root helpers must never resolve through /usr/local or a user PATH.
     * A root-in-userns test process is not host root and keeps its test PATH. */
    if (geteuid() == 0 && root_in_initial_userns())
        (void)setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1);

    if (argc >= 2 && strcmp(argv[1], "--internal-netjob") == 0)
        return net_job_worker_main();
    mw_public_ip expected = {0};
    int expected_set = 0;
    char default_socket[128];
    int default_socket_used = 0;
    char default_log[128];
    char default_profiles[128];
    char default_rules[128];
    char default_apps[128];
    char default_history[128];
    char default_config[128];
    const char *socket_path = NULL;
    const char *log_path = NULL;
    const char *profiles_path = NULL;
    const char *rules_path = NULL;
    const char *apps_path = NULL;
    const char *history_path = NULL;
    const char *config_path = NULL;
    const char *users_path = NULL;
    int flags_interval = 0;
    int flags_auto_resume = 0;
    int flags_allow_lan = 0;
    int flags_allow_ipv6 = 0;
    int flags_pin = 0;
    int flags_block_on_stop = 0;
    sigset_t stop_set;
    int signal_fd = -1;
    int lock_fd = -1;
    int exit_code = EXIT_SUCCESS;
    struct watchdog_thread watchdog;
    int i;
    mw_err rc;

    notify_capture_env();
    memset(&watchdog, 0, sizeof watchdog);

    memset(&d, 0, sizeof d);
    mw_daemon_core_init(&d.core);
    d.check_fd = -1;
    d.runtime_dir_fd = -1;
    d.resolvconf.dir_fd = -1;
    d.check_interval_ms = MW_CHECK_INTERVAL_MS;
    d.fw_backend = "nft";
    d.tz_backend = "linux";
    d.daemon_euid = geteuid();
    d.ui_theme = 1; /* dark by default (DESIGN §4) */
    d.history_locked = 0;
    (void)snprintf(d.cgroup_root, sizeof d.cgroup_root, "%s",
                   "/sys/fs/cgroup");

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            socket_path = argv[++i];
        } else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
            log_path = argv[++i];
        } else if (strcmp(argv[i], "--profiles") == 0 && i + 1 < argc) {
            profiles_path = argv[++i];
        } else if (strcmp(argv[i], "--rules") == 0 && i + 1 < argc) {
            rules_path = argv[++i];
        } else if (strcmp(argv[i], "--apps") == 0 && i + 1 < argc) {
            apps_path = argv[++i];
        } else if (strcmp(argv[i], "--history") == 0 && i + 1 < argc) {
            history_path = argv[++i];
        } else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            config_path = argv[++i];
        } else if (strcmp(argv[i], "--users") == 0 && i + 1 < argc) {
            users_path = argv[++i];
        } else if (strcmp(argv[i], "--endpoint") == 0 && i + 1 < argc) {
            const char *url = argv[++i];

            if (d.endpoint_count >= MW_ENDPOINT_MAX) {
                fprintf(stderr, "%s-daemon: too many --endpoint (max %d)\n",
                        MW_PRODUCT_SLUG, MW_ENDPOINT_MAX);
                return EXIT_FAILURE;
            }
            if (!endpoint_valid(url)) {
                fprintf(stderr,
                        "%s-daemon: --endpoint must be an https:// URL under"
                        " %d bytes\n", MW_PRODUCT_SLUG, MW_ENDPOINT_URL_MAX);
                return EXIT_FAILURE;
            }
            (void)snprintf(d.endpoint_text[d.endpoint_count], MW_ENDPOINT_URL_MAX,
                           "%s", url);
            d.endpoints[d.endpoint_count] = d.endpoint_text[d.endpoint_count];
            d.endpoint_count++;
            d.flag_overrides |= MW_OVR_ENDPOINT;
        } else if (strcmp(argv[i], "--interval") == 0 && i + 1 < argc) {
            char *end = NULL;
            long secs;

            errno = 0;
            secs = strtol(argv[++i], &end, 10);
            if (errno != 0 || end == argv[i] || *end != '\0' ||
                secs < MW_POLL_MIN_S || secs > MW_POLL_MAX_S) {
                fprintf(stderr, "%s-daemon: --interval must be %d-%d seconds\n",
                        MW_PRODUCT_SLUG, MW_POLL_MIN_S,
                        MW_POLL_MAX_S);
                return EXIT_FAILURE;
            }
            d.check_interval_ms = (int64_t)secs * 1000;
            flags_interval = 1;
            d.flag_overrides |= MW_OVR_INTERVAL;
        } else if (strcmp(argv[i], "--geo-url") == 0 && i + 1 < argc) {
            const char *url = argv[++i];

            if (d.geo_mode != 0) {
                fprintf(stderr, "%s-daemon: give either --geo-url or"
                        " --geo-db, not both\n", MW_PRODUCT_SLUG);
                return EXIT_FAILURE;
            }
            if (strncmp(url, "https://", 8) != 0 || !strstr(url, "{ip}") ||
                strlen(url) >= sizeof d.geo_url_text) {
                fprintf(stderr,
                        "%s-daemon: --geo-url must start with https:// and "
                        "contain {ip}\n", MW_PRODUCT_SLUG);
                return EXIT_FAILURE;
            }
            d.geo_mode = 1;
            d.flag_overrides |= MW_OVR_GEO_URL;
            (void)snprintf(d.geo_url_text, sizeof d.geo_url_text, "%s", url);
        } else if (strcmp(argv[i], "--geo-db") == 0 && i + 1 < argc) {
            const char *path = argv[++i];

            if (d.geo_mode != 0) {
                fprintf(stderr, "%s-daemon: give either --geo-url or"
                        " --geo-db, not both\n", MW_PRODUCT_SLUG);
                return EXIT_FAILURE;
            }
            if (strlen(path) >= sizeof d.geodb_path_text) {
                fprintf(stderr, "%s-daemon: --geo-db path too long\n",
                        MW_PRODUCT_SLUG);
                return EXIT_FAILURE;
            }
            d.geo_mode = 2;
            d.flag_overrides |= MW_OVR_GEO_DB;
            (void)snprintf(d.geodb_path_text, sizeof d.geodb_path_text, "%s",
                           path);
        } else if (strcmp(argv[i], "--kill-switch") == 0) {
            d.ks_enabled = 1;
            d.ks_flag = 1;
        } else if (strcmp(argv[i], "--expect-ip") == 0 && i + 1 < argc) {
            const char *val = argv[++i];

            if (mw_ip_parse(val, strlen(val), &expected) != MW_OK) {
                fprintf(stderr, "%s-daemon: bad --expect-ip '%s'\n",
                        MW_PRODUCT_SLUG, val);
                return EXIT_FAILURE;
            }
            expected_set = 1;
            d.flag_overrides |= MW_OVR_EXPECT_IP;
            (void)snprintf(d.ks_expected_text, sizeof d.ks_expected_text,
                           "%s", expected.address);
        } else if (strcmp(argv[i], "--pin") == 0 && i + 1 < argc) {
            if (d.nft_cfg.pin_count == MW_NFT_MAX_PINS ||
                mw_nft_pin_parse(argv[++i],
                                 &d.nft_cfg.pins[d.nft_cfg.pin_count]) !=
                    MW_OK) {
                fprintf(stderr,
                        "%s-daemon: --pin needs IP:PORT (max %d, IPv6 in"
                        " brackets)\n", MW_PRODUCT_SLUG, MW_NFT_MAX_PINS);
                return EXIT_FAILURE;
            }
            d.nft_cfg.pin_count++;
            flags_pin = 1;
            d.flag_overrides |= MW_OVR_PIN;
        } else if (strcmp(argv[i], "--allow-lan") == 0) {
            d.nft_cfg.allow_lan = 1;
            flags_allow_lan = 1;
            d.flag_overrides |= MW_OVR_ALLOW_LAN;
        } else if (strcmp(argv[i], "--allow-ipv6-tunnel") == 0) {
            d.nft_cfg.ipv6_allow_tunnel = 1;
            flags_allow_ipv6 = 1;
            d.flag_overrides |= MW_OVR_ALLOW_IPV6;
        } else if (strcmp(argv[i], "--auto-resume") == 0 && i + 1 < argc) {
            char *end = NULL;
            long secs;

            errno = 0;
            secs = strtol(argv[++i], &end, 10);
            if (errno != 0 || end == argv[i] || *end != '\0' || secs < 0 ||
                secs > (long)MW_KS_AUTO_RESUME_MAX) {
                fprintf(stderr,
                        "%s-daemon: --auto-resume must be 0-%u seconds\n",
                        MW_PRODUCT_SLUG, MW_KS_AUTO_RESUME_MAX);
                return EXIT_FAILURE;
            }
            d.auto_resume = (unsigned)secs;
            flags_auto_resume = 1;
            d.flag_overrides |= MW_OVR_AUTO_RESUME;
        } else if (strcmp(argv[i], "--block-on-stop") == 0) {
            d.block_on_stop = 1;
            flags_block_on_stop = 1;
            d.flag_overrides |= MW_OVR_BLOCK_ON_STOP;
        } else if (strcmp(argv[i], "--fw-backend") == 0 && i + 1 < argc) {
            d.fw_backend = argv[++i];
        } else if (strcmp(argv[i], "--tz-backend") == 0 && i + 1 < argc) {
            d.tz_backend = argv[++i];
            if (strcmp(d.tz_backend, "linux") != 0 &&
                strcmp(d.tz_backend, "mock") != 0) {
                fprintf(stderr,
                        "%s-daemon: --tz-backend must be linux or mock\n",
                        MW_PRODUCT_SLUG);
                return EXIT_FAILURE;
            }
        } else if (strcmp(argv[i], "--cgroup-root") == 0 && i + 1 < argc) {
            if (strlen(argv[++i]) >= sizeof d.cgroup_root) {
                fprintf(stderr, "%s-daemon: --cgroup-root path too long\n",
                        MW_PRODUCT_SLUG);
                return EXIT_FAILURE;
            }
            (void)snprintf(d.cgroup_root, sizeof d.cgroup_root, "%s", argv[i]);
        } else if (strcmp(argv[i], "--dns-listen") == 0 && i + 1 < argc) {
            d.dns_listen = argv[++i];
            d.flag_overrides |= MW_OVR_DNS_LISTEN;
        } else if (strcmp(argv[i], "--dns-upstream") == 0 && i + 1 < argc) {
            d.dns_upstream = argv[++i];
            d.flag_overrides |= MW_OVR_DNS_UPSTREAM;
        } else if (strcmp(argv[i], "--dns-doh") == 0 && i + 1 < argc) {
            d.dns_doh = argv[++i];
            d.flag_overrides |= MW_OVR_DNS_DOH;
        } else if (strcmp(argv[i], "--dns-dot") == 0 && i + 1 < argc) {
            d.dns_dot = argv[++i];
            d.flag_overrides |= MW_OVR_DNS_DOT;
        } else if (strcmp(argv[i], "--dns-takeover") == 0) {
            d.dns_takeover = 1;
            d.nft_cfg.dns_takeover = 1;
            d.flag_overrides |= MW_OVR_DNS_TAKEOVER;
        } else if (strcmp(argv[i], "--resolvconf") == 0 && i + 1 < argc) {
            d.resolvconf_path = argv[++i];
        } else if (strcmp(argv[i], "--nm-conf") == 0 && i + 1 < argc) {
            d.nm_conf_path = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 ||
                   strcmp(argv[i], "--help") == 0) {
            usage();
            return EXIT_SUCCESS;
        } else {
            usage();
            return EXIT_FAILURE;
        }
    }

    /* Default settings file next to the default profile file. Loaded before
     * the checks below so a config-only setup passes them like flags would. */
    if (!config_path) {
        if (snprintf(default_config, sizeof default_config,
                     "/var/lib/%s/settings.conf", MW_PRODUCT_SLUG) < 0) {
            fprintf(stderr, "%s-daemon: config path too long\n",
                    MW_PRODUCT_SLUG);
            return EXIT_FAILURE;
        }
        config_path = default_config;
    }
    if (strlen(config_path) >= sizeof d.config_path) {
        fprintf(stderr, "%s-daemon: --config path too long\n",
                MW_PRODUCT_SLUG);
        return EXIT_FAILURE;
    }
    (void)snprintf(d.config_path, sizeof d.config_path, "%s", config_path);
    {
        char default_users[PATH_MAX];
        const char *users_file = users_path;
        int users_explicit = users_path != NULL;

        if (!users_file) {
            if (snprintf(default_users, sizeof default_users,
                         "/etc/%s/users.conf", MW_PRODUCT_SLUG) < 0) {
                fprintf(stderr, "%s-daemon: users path too long\n",
                        MW_PRODUCT_SLUG);
                return EXIT_FAILURE;
            }
            users_file = default_users;
        }
        if (load_users(&d, users_file, users_explicit) != 0)
            return EXIT_FAILURE;
    }
    d.tz_revert_on_exit = 1; /* default; the config file may turn it off */
    d.browser_mode = 3; /* default: extension + hardened both enabled */
    load_config(&d, flags_interval, flags_auto_resume, flags_allow_lan,
                flags_allow_ipv6, flags_pin, flags_block_on_stop, &expected,
                &expected_set);
    if (!d.ks_flag) {
        /* TD4: a fresh/missing config starts disarmed. An existing config
         * with arm_at_startup on arms; an unreadable existing config stays
         * fail-closed rather than silently dropping protection. Persist that
         * fail-closed intent if a later settings save rewrites the file. */
        if (d.arm_at_startup || d.config_error)
            d.ks_enabled = 1;
        else
            d.ks_enabled = 0;
        if (d.config_error)
            d.arm_at_startup = 1;
    }
    if (d.ks_enabled && !expected_set) {
        if (!d.config_present) {
            fprintf(stderr, "%s-daemon: --kill-switch needs --expect-ip\n",
                    MW_PRODUCT_SLUG);
            return EXIT_FAILURE;
        }
        /* BUG-152: an existing settings file that is empty/bad (for example
         * truncated to zero bytes) must not prevent the kill switch from
         * coming up. With no expected IP available, INIT still installs the
         * blocking ruleset and the daemon stays fail-closed until the user
         * supplies an expected IP (over IPC) or --expect-ip. */
        if (d.ks_flag)
            fprintf(stderr,
                    "%s-daemon: settings unreadable or empty; starting kill"
                    " switch fail-closed without an expected IP\n",
                    MW_PRODUCT_SLUG);
        else
            fprintf(stderr,
                    "%s-daemon: arm at startup is on but no valid expected IP"
                    " is stored; starting kill switch fail-closed without an"
                    " expected IP\n", MW_PRODUCT_SLUG);
    }
    if (!d.ks_flag &&
        (d.flag_overrides & (MW_OVR_EXPECT_IP | MW_OVR_PIN |
                             MW_OVR_ALLOW_LAN | MW_OVR_ALLOW_IPV6 |
                             MW_OVR_AUTO_RESUME | MW_OVR_BLOCK_ON_STOP)) != 0) {
        fprintf(stderr,
                "%s-daemon: --expect-ip, --pin, --allow-lan,"
                " --allow-ipv6-tunnel, --block-on-stop and --auto-resume "
                "need --kill-switch\n",
                MW_PRODUCT_SLUG);
        return EXIT_FAILURE;
    }

    /* E4: drop root capabilities except those the daemon itself needs (nft
     * and marked sockets, low-port DNS bind, cgroup handoff) and set
     * no_new_privs before any system side effect. Root UID remains only for
     * root-owned files and polkit/D-Bus helpers. */
    rc = mw_priv_drop(MW_PRIV_KEEP_NET_ADMIN |
                      MW_PRIV_KEEP_NET_BIND_SERVICE |
                      MW_PRIV_KEEP_CHOWN);
    if (rc != MW_OK) {
        fprintf(stderr, "%s-daemon: cannot reduce privileges: %s\n",
                MW_PRODUCT_SLUG, mw_strerror(rc));
        return EXIT_FAILURE;
    }

    if (!socket_path) {
        if (mw_ipc_default_path(default_socket, sizeof default_socket) !=
            MW_OK) {
            fprintf(stderr, "%s-daemon: socket path too long\n",
                    MW_PRODUCT_SLUG);
            mw_geodb_close(d.geodb);
            return EXIT_FAILURE;
        }
        socket_path = default_socket;
        default_socket_used = 1;
    }
    d.socket_path = socket_path;
    /* Acquire the instance lock before opening DNS or applying firewall
     * rules. A duplicate must have no system-side effects. */
    {
        char run_dir[PATH_MAX], lock_path[PATH_MAX];
        int dir_n = snprintf(run_dir, sizeof run_dir, "/run/%s",
                             MW_PRODUCT_SLUG);
        int lock_n = snprintf(lock_path, sizeof lock_path, "%s/daemon.lock",
                              run_dir);
        int runtime_fd = -1;

        if (dir_n < 0 || (size_t)dir_n >= sizeof run_dir || lock_n < 0 ||
            (size_t)lock_n >= sizeof lock_path) {
            fprintf(stderr, "%s-daemon: lock path too long\n",
                    MW_PRODUCT_SLUG);
            mw_geodb_close(d.geodb);
            return EXIT_FAILURE;
        }
        if (prepare_runtime_dir(&runtime_fd) != 0) {
            fprintf(stderr,
                    "%s-daemon: cannot prepare runtime directory %s: %s"
                    " (create it as root or the daemon user with mode 0755)\n",
                    MW_PRODUCT_SLUG, run_dir, strerror(errno));
            mw_geodb_close(d.geodb);
            return EXIT_FAILURE;
        }
        d.runtime_dir_fd = runtime_fd;
        {
            mode_t old_mask = umask(0);

            lock_fd = openat(runtime_fd, "daemon.lock",
                             O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW |
                                 O_NONBLOCK,
                             0600);
            (void)umask(old_mask);
        }
        if (lock_fd < 0 && errno == EACCES) {
            /* An older build created a 0400/0200 lock under restrictive
             * umask. Open it read-only or write-only, validate/migrate the
             * inode, then reopen normally and verify the reopened fd is the
             * same inode we migrated (BUG-118). */
            int mfd = openat(runtime_fd, "daemon.lock",
                             O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);

            if (mfd < 0 && errno == EACCES)
                mfd = openat(runtime_fd, "daemon.lock",
                             O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
            if (mfd >= 0) {
                struct stat mst;
                mode_t mmode;

                if (fstat(mfd, &mst) == 0 && S_ISREG(mst.st_mode) &&
                    (mst.st_uid == 0 || mst.st_uid == geteuid()) &&
                    mst.st_nlink == 1 && (mst.st_mode & 07000) == 0) {
                    mmode = (mode_t)(mst.st_mode & 0777);
                    if ((mmode == 0400 || mmode == 0200 || mmode == 0600 ||
                         mmode == 0640 || mmode == 0660) &&
                        fchmod(mfd, 0600) == 0) {
                        struct stat reopened;
                        mode_t restore_mask = umask(0);

                        lock_fd = openat(runtime_fd, "daemon.lock",
                                         O_CREAT | O_RDWR | O_CLOEXEC |
                                             O_NOFOLLOW | O_NONBLOCK,
                                         0600);
                        (void)umask(restore_mask);
                        if (lock_fd >= 0 &&
                            (fstat(lock_fd, &reopened) != 0 ||
                             !S_ISREG(reopened.st_mode) ||
                             reopened.st_dev != mst.st_dev ||
                             reopened.st_ino != mst.st_ino)) {
                            (void)close(lock_fd);
                            lock_fd = -1;
                            errno = EBUSY;
                        }
                    }
                }
                (void)close(mfd);
            }
        }
        if (lock_fd < 0) {
            fprintf(stderr, "%s-daemon: cannot open lock file %s: %s\n",
                    MW_PRODUCT_SLUG, lock_path, strerror(errno));
            (void)close(runtime_fd);
            d.runtime_dir_fd = -1;
            mw_geodb_close(d.geodb);
            return EXIT_FAILURE;
        }
        struct stat lock_st;
        {
            struct stat st;
            mode_t mode;
            int migratable;

            if (fstat(lock_fd, &st) != 0 || !S_ISREG(st.st_mode) ||
                (st.st_uid != 0 && st.st_uid != geteuid()) ||
                (st.st_mode & 07000) != 0 || st.st_nlink != 1) {
                fprintf(stderr,
                        "%s-daemon: lock file %s must be a regular 0600 file"
                        " owned by root or the daemon user\n",
                        MW_PRODUCT_SLUG, lock_path);
                (void)close(lock_fd);
                lock_fd = -1;
                (void)close(runtime_fd);
                d.runtime_dir_fd = -1;
                mw_geodb_close(d.geodb);
                return EXIT_FAILURE;
            }
            mode = (mode_t)(st.st_mode & 0777);
            /* Migrate locks created by older builds (0660 subject to umask
             * gave 0640) or a restrictive-umask creation; tighten to 0600
             * before validating. Other broad modes are still rejected. */
            migratable = mode == 0600 || mode == 0640 || mode == 0660 ||
                         mode == 0400 || mode == 0200;
            if (!migratable || fchmod(lock_fd, 0600) != 0 ||
                fstat(lock_fd, &st) != 0 || !S_ISREG(st.st_mode) ||
                (st.st_uid != 0 && st.st_uid != geteuid()) ||
                (st.st_mode & 0777) != 0600 || st.st_nlink != 1) {
                fprintf(stderr,
                        "%s-daemon: lock file %s must be a regular 0600 file"
                        " owned by root or the daemon user\n",
                        MW_PRODUCT_SLUG, lock_path);
                (void)close(lock_fd);
                lock_fd = -1;
                (void)close(runtime_fd);
                d.runtime_dir_fd = -1;
                mw_geodb_close(d.geodb);
                return EXIT_FAILURE;
            }
            lock_st = st;
        }
        if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
            int saved = errno;

            if (saved == EWOULDBLOCK || saved == EAGAIN)
                fprintf(stderr,
                        "%s-daemon: another instance is already running "
                        "(lock %s)\n", MW_PRODUCT_SLUG, lock_path);
            else
                fprintf(stderr, "%s-daemon: cannot lock %s: %s\n",
                        MW_PRODUCT_SLUG, lock_path, strerror(saved));
            (void)close(lock_fd);
            lock_fd = -1;
            (void)close(runtime_fd);
            d.runtime_dir_fd = -1;
            mw_geodb_close(d.geodb);
            return EXIT_FAILURE;
        }
        {
            struct stat pst;

            /* Re-anchor the locked inode to the still-open runtime directory
             * after flock (BUG-118), matching the recovery lock: a migration
             * or reopen race cannot swap in a different lock file unnoticed. */
            if (fstatat(runtime_fd, "daemon.lock", &pst,
                        AT_SYMLINK_NOFOLLOW) != 0 ||
                !S_ISREG(pst.st_mode) || pst.st_dev != lock_st.st_dev ||
                pst.st_ino != lock_st.st_ino ||
                (pst.st_uid != 0 && pst.st_uid != geteuid()) ||
                pst.st_nlink != 1 || (pst.st_mode & 07000) != 0 ||
                (pst.st_mode & 0777) != 0600) {
                fprintf(stderr,
                        "%s-daemon: lock file %s changed after locking\n",
                        MW_PRODUCT_SLUG, lock_path);
                (void)close(lock_fd);
                lock_fd = -1;
                (void)close(runtime_fd);
                d.runtime_dir_fd = -1;
                mw_geodb_close(d.geodb);
                return EXIT_FAILURE;
            }
        }
    }
    /* BUG-161: a marker left behind while no daemon was running is stale;
     * this start applies its configured arming policy afresh. */
    local_disarm_marker_remove(&d);
    /* Always open the firewall backend so the UI can arm/disarm without a
     * restart; a fresh service start still installs no rules while disarmed
     * (TD4). */
    {
        mw_err fw_rc = mw_fw_open(d.fw_backend, &d.fw);

        if (fw_rc != MW_OK) {
            fprintf(stderr, "%s-daemon: unknown firewall backend '%s'\n",
                    MW_PRODUCT_SLUG, d.fw_backend);
            startup_cleanup(&d, lock_fd, signal_fd, 0);
            return EXIT_FAILURE;
        }
        /* Backend is opened even while ks_enabled=0 so a later
         * set-kill-switch enabled=1 can arm without a daemon restart. */
        refresh_local_dns_gateway(&d);
        if (!d.ks_enabled) {
            int stale = 0;
            int armed = 0;
            mw_err probe_rc = mw_fw_is_armed(d.fw, &armed);

            if (probe_rc == MW_OK && armed) {
                stale = 1;
            } else {
                char *live = malloc(65536);

                if (live) {
                    mw_err live_rc = mw_fw_read_live(d.fw, live, 65536);

                    if (live_rc == MW_OK && live[0] != '\0')
                        stale = 1;
                    free(live);
                }
            }
            if (stale) {
                /* A crash/watchdog kill can leave the product table while
                 * arm_at_startup is off (interactive arming). Never report
                 * disarmed while that table filters: adopt it before READY. */
                d.ks_enabled = 1;
                d.ks_adopted = 1;
            } else if (probe_rc != MW_OK) {
                log_line(&d, MW_LOG_ERROR,
                         "kill switch: cannot check for surviving firewall"
                         " rules: %s", mw_strerror(probe_rc));
                if (geteuid() == 0) {
                    fprintf(stderr,
                            "%s-daemon: cannot verify surviving firewall"
                            " rules: %s\n", MW_PRODUCT_SLUG,
                            mw_strerror(probe_rc));
                    startup_cleanup(&d, lock_fd, signal_fd, 0);
                    return EXIT_FAILURE;
                }
            }
        }
        if (d.ks_enabled) {
            if (strcmp(d.fw_backend, "nft") == 0 && geteuid() != 0) {
                fprintf(stderr,
                        "%s-daemon: the nft kill switch needs root (use"
                        " --fw-backend mock for a dry run)\n",
                        MW_PRODUCT_SLUG);
                startup_cleanup(&d, lock_fd, signal_fd, 0);
                return EXIT_FAILURE;
            }
            fw_rc = mw_ksctl_init(&d.ksctl, d.fw, &d.nft_cfg, &expected,
                                  d.auto_resume);
            if (fw_rc != MW_OK) {
                fprintf(stderr,
                        "%s-daemon: cannot set up the kill switch: %s\n",
                        MW_PRODUCT_SLUG, mw_strerror(fw_rc));
                startup_cleanup(&d, lock_fd, signal_fd, 0);
                return EXIT_FAILURE;
            }
        }
    }

    /* Optional offline geo is best-effort: a missing/corrupt database must
     * never abort a startup that may be arming the kill switch. Keep mode/path
     * so a later settings save does not erase the source; lookup stays off
     * until the path is fixed. */
    if (d.geo_mode == 2 && !d.geodb &&
        mw_geodb_open(d.geodb_path_text, &d.geodb) != MW_OK) {
        fprintf(stderr,
                "%s-daemon: cannot open geo database %s; offline geo disabled"
                " until the path is fixed\n",
                MW_PRODUCT_SLUG, d.geodb_path_text);
    }

    {
        int dns_modes = (d.dns_upstream != NULL) + (d.dns_doh != NULL) +
                        (d.dns_dot != NULL);

        if ((d.dns_listen == NULL && dns_modes != 0) ||
            (d.dns_listen != NULL && dns_modes != 1)) {
            fprintf(stderr,
                    "%s-daemon: --dns-listen needs exactly one of"
                    " --dns-upstream, --dns-doh or --dns-dot\n",
                    MW_PRODUCT_SLUG);
            startup_cleanup(&d, lock_fd, signal_fd, 0);
            return EXIT_FAILURE;
        }
    }
    if (d.dns_takeover && d.dns_listen == NULL) {
        fprintf(stderr,
                "%s-daemon: --dns-takeover needs --dns-listen and one"
                " DNS upstream option\n", MW_PRODUCT_SLUG);
        startup_cleanup(&d, lock_fd, signal_fd, 0);
        return EXIT_FAILURE;
    }
    if (d.resolvconf_path && !d.dns_takeover) {
        fprintf(stderr, "%s-daemon: --resolvconf needs --dns-takeover\n",
                MW_PRODUCT_SLUG);
        startup_cleanup(&d, lock_fd, signal_fd, 0);
        return EXIT_FAILURE;
    }
    if (d.nm_conf_path && !d.dns_takeover) {
        fprintf(stderr, "%s-daemon: --nm-conf needs --dns-takeover\n",
                MW_PRODUCT_SLUG);
        startup_cleanup(&d, lock_fd, signal_fd, 0);
        return EXIT_FAILURE;
    }
    /* Recover resolver state a crashed takeover left behind before DoT
     * hostname resolution, the server snapshot, or a new takeover reads it. */
    recover_early_resolvconf(&d);
    recover_pending_resolved(&d);
    /* A nameserver snapshot only belongs to an active/requested DNS
     * takeover; drop it when this start has no takeover configured. */
    if (!d.dns_takeover)
        mw_dns_query_remove_snapshot(d.runtime_dir_fd);
    else {
        char exclude[64];

        (void)mw_dns_query_save_snapshot(
            d.runtime_dir_fd,
            listen_host_text(&d, exclude, sizeof exclude) ? exclude : NULL);
    }
    /* The firewall/kill switch is initialized before DNS now, so a DNS
     * listener failure still fails closed with any boot-armed rules kept. */
    if (d.dns_listen) {
        mw_err dns_rc;

        /* The config loader may already have put these in the text buffers,
         * so never snprintf a buffer into itself. */
        if (d.dns_listen != d.dns_listen_text)
            (void)snprintf(d.dns_listen_text, sizeof d.dns_listen_text, "%s",
                           d.dns_listen);
        if (d.dns_doh) {
            d.dns_mode = 1;
            if (d.dns_doh != d.dns_doh_text)
                (void)snprintf(d.dns_doh_text, sizeof d.dns_doh_text, "%s",
                               d.dns_doh);
        } else if (d.dns_dot) {
            d.dns_mode = 2;
            if (d.dns_dot != d.dns_dot_text)
                (void)snprintf(d.dns_dot_text, sizeof d.dns_dot_text, "%s",
                               d.dns_dot);
        } else {
            if (d.dns_upstream != d.dns_upstream_text)
                (void)snprintf(d.dns_upstream_text,
                               sizeof d.dns_upstream_text, "%s",
                               d.dns_upstream);
        }
        dns_rc = open_dns(&d);

        if (dns_rc != MW_OK) {
            const char *mode_name =
                d.dns_mode == 1 ? "DoH (HTTPS)" :
                d.dns_mode == 2 ? "DoT (TLS)" : "plain DNS";
            const char *upstream_name =
                d.dns_mode == 1 ? d.dns_doh_text :
                d.dns_mode == 2 ? d.dns_dot_text : d.dns_upstream_text;

            fprintf(stderr,
                    "%s-daemon: cannot open %s upstream %s on %s: %s\n",
                    MW_PRODUCT_SLUG, mode_name, upstream_name,
                    d.dns_listen_text, mw_strerror(dns_rc));
            startup_cleanup(&d, lock_fd, signal_fd, 0);
            return EXIT_FAILURE;
        }
    }


    if (!log_path) {
        if (snprintf(default_log, sizeof default_log, "/var/log/%s/events.log",
                     MW_PRODUCT_SLUG) < 0) {
            fprintf(stderr, "%s-daemon: log path too long\n", MW_PRODUCT_SLUG);
            startup_cleanup(&d, lock_fd, signal_fd, 0);
            return EXIT_FAILURE;
        }
        log_path = default_log;
    }
    if (mw_eventlog_open(log_path, &d.events) != MW_OK) {
        fprintf(stderr, "%s-daemon: cannot open log %s\n", MW_PRODUCT_SLUG,
                log_path);
        startup_cleanup(&d, lock_fd, signal_fd, 0);
        return EXIT_FAILURE;
    }
    log_line(&d, MW_LOG_INFO,
             "privileges: no_new_privs set; capability reduction requested"
             " (net_admin, net_bind_service, chown)");
    if (d.ks_adopted)
        log_line(&d, MW_LOG_WARN,
                 "kill switch: adopting surviving firewall rules from a"
                 " previous run before READY");

    if (!profiles_path) {
        if (snprintf(default_profiles, sizeof default_profiles,
                     "/var/lib/%s/profiles.conf", MW_PRODUCT_SLUG) < 0) {
            fprintf(stderr, "%s-daemon: profile path too long\n",
                    MW_PRODUCT_SLUG);
            startup_cleanup(&d, lock_fd, signal_fd, 0);
            return EXIT_FAILURE;
        }
        profiles_path = default_profiles;
    }
    d.profiles_path = profiles_path;
    /* A broken profile file must not keep the daemon (and the kill switch) from
     * starting, but it is not silently ignored either. */
    rc = mw_profiles_load(profiles_path, &d.profiles);
    if (rc != MW_OK) {
        d.profiles.count = 0;
        log_line(&d, MW_LOG_ERROR,
                 "cannot load profiles from %s: %s; starting with none",
                 profiles_path, mw_strerror(rc));
    }

    if (!apps_path) {
        if (snprintf(default_apps, sizeof default_apps,
                     "/var/lib/%s/apps.conf", MW_PRODUCT_SLUG) < 0) {
            fprintf(stderr, "%s-daemon: app path too long\n",
                    MW_PRODUCT_SLUG);
            startup_cleanup(&d, lock_fd, signal_fd, 0);
            return EXIT_FAILURE;
        }
        apps_path = default_apps;
    }
    d.apps_path = apps_path;
    /* Same policy as profiles: a broken app list is logged, not fatal, so the
     * kill switch can still start. */
    rc = mw_apps_load(apps_path, &d.apps);
    if (rc != MW_OK) {
        d.apps.count = 0;
        log_line(&d, MW_LOG_ERROR,
                 "cannot load apps from %s: %s; starting with none",
                 apps_path, mw_strerror(rc));
    }

    if (!rules_path) {
        if (snprintf(default_rules, sizeof default_rules,
                     "/var/lib/%s/rules.conf", MW_PRODUCT_SLUG) < 0) {
            fprintf(stderr, "%s-daemon: rule path too long\n",
                    MW_PRODUCT_SLUG);
            startup_cleanup(&d, lock_fd, signal_fd, 0);
            return EXIT_FAILURE;
        }
        rules_path = default_rules;
    }
    d.rules_path = rules_path;
    /* Same policy as profiles: a broken rule file is logged, not fatal, so
     * the kill switch can still start. */
    rc = mw_rules_load(rules_path, &d.rules);
    if (rc != MW_OK) {
        d.rules.count = 0;
        log_line(&d, MW_LOG_ERROR,
                 "cannot load rules from %s: %s; starting with none",
                 rules_path, mw_strerror(rc));
    }
    if (!history_path) {
        if (snprintf(default_history, sizeof default_history,
                     "/var/lib/%s/history.bin", MW_PRODUCT_SLUG) < 0) {
            fprintf(stderr, "%s-daemon: history path too long\n",
                    MW_PRODUCT_SLUG);
            startup_cleanup(&d, lock_fd, signal_fd, 0);
            return EXIT_FAILURE;
        }
        history_path = default_history;
    }
    if (mw_history_open(&d.history, history_path) != MW_OK) {
        /* Fail closed: without a usable store site checks stay off. */
        d.history.locked = 1;
        log_line(&d, MW_LOG_ERROR, "history: cannot use %s", history_path);
    } else {
        mw_err hrc = mw_history_auto_unlock(&d.history);

        if (mw_err_committed(hrc)) {
            if (hrc == MW_ERR_DURABILITY)
                log_durability_warning(&d, "site history", hrc);
            log_line(&d, MW_LOG_INFO,
                     "site history at %s: auto-unlocked (%zu site(s))",
                     history_path, mw_history_count(&d.history));
        } else if (hrc == MW_ERR_NOTFOUND && d.history.exists) {
            log_line(&d, MW_LOG_INFO,
                     "site history at %s: locked, site checks off "
                     "(no auto-unlock key; unlock once to save one)",
                     history_path);
        } else {
            log_line(&d, MW_LOG_WARN,
                     "site history at %s: locked, site checks off "
                     "(auto-unlock failed: %s)",
                     history_path, mw_strerror(hrc));
        }
    }
    /* Timezone (M8.1/M8.2): first put back a zone a previous run left applied
     * (its shutdown revert failed or was turned off), then remember the zone
     * now in effect as this run's original. When the leftover cannot be
     * restored the current zone is the applied one, so capturing it as the
     * original would poison the undo: changing stays off until it is fixed. */
    mw_tz_state_init(&d.tz, strcmp(d.tz_backend, "mock") == 0
                                ? &mw_tz_backend_mock
                                : &mw_tz_backend_linux);
    {
        int restored = 1;

        if (d.tz_saved_applied[0] && d.tz_saved_original[0] &&
            strcmp(d.tz_saved_applied, d.tz_saved_original) != 0) {
            if (d.tz.backend->set(d.tz_saved_original) == MW_OK) {
                log_line(&d, MW_LOG_INFO,
                         "timezone: restored %s left over from a previous run",
                         d.tz_saved_original);
                d.tz_saved_applied[0] = '\0';
                (void)save_config(&d);
            } else {
                restored = 0;
                log_line(&d, MW_LOG_ERROR,
                         "timezone: cannot restore %s from a previous run; "
                         "changing the zone is off until it is restored",
                         d.tz_saved_original);
            }
        }
        if (restored) {
            if (mw_tz_capture(&d.tz) == MW_OK)
                log_line(&d, MW_LOG_INFO, "timezone: original zone is %s",
                         d.tz.original);
            else
                log_line(&d, MW_LOG_WARN,
                         "timezone: cannot read the current zone; "
                         "changing it is off");
        }
    }
    tz_follow_profile(&d, "startup");
    {
        char subtree[64];

        (void)snprintf(subtree, sizeof subtree, "%s-run", MW_PRODUCT_SLUG);
        if (ensure_cgroup_path(&d, subtree) == MW_OK)
            log_line(&d, MW_LOG_INFO, "cgroup: subtree %s ready under %s",
                     subtree, d.cgroup_root);
        else
            log_line(&d, MW_LOG_WARN,
                     "cgroup: cannot create %s under %s; per-app grouping "
                     "is off",
                     subtree, d.cgroup_root);
    }
    apply_rules(&d); /* rules and history loaded: push the resolver policy */
    sigemptyset(&stop_set);
    sigaddset(&stop_set, SIGINT);
    sigaddset(&stop_set, SIGTERM);
    if (sigprocmask(SIG_BLOCK, &stop_set, NULL) != 0) {
        log_line(&d, MW_LOG_ERROR, "failed to block stop signals");
        startup_cleanup(&d, lock_fd, signal_fd, 1);
        return EXIT_FAILURE;
    }
    signal_fd = signalfd(-1, &stop_set, SFD_CLOEXEC);
    if (signal_fd < 0) {
        log_line(&d, MW_LOG_ERROR, "failed to create signal fd");
        startup_cleanup(&d, lock_fd, signal_fd, 1);
        return EXIT_FAILURE;
    }

    {
        int opened;

        if (default_socket_used && d.runtime_dir_fd >= 0 &&
            strcmp(socket_path, default_socket) == 0)
            opened = mw_ipc_server_open_at(d.runtime_dir_fd, "daemon.sock",
                                           socket_path, &d.server) == MW_OK;
        else
            opened = mw_ipc_server_open(socket_path, &d.server) == MW_OK;
        if (!opened) {
            log_line(&d, MW_LOG_ERROR, "cannot open socket %s", socket_path);
            startup_cleanup(&d, lock_fd, signal_fd, 1);
            return EXIT_FAILURE;
        }
    }
    if (mw_netmon_open(&d.netmon) != MW_OK) {
        d.netmon = NULL; /* periodic checks still work */
        log_line(&d, MW_LOG_WARN, "netlink monitor unavailable");
    }

    log_line(&d, MW_LOG_INFO,
             "%s daemon %s starting (pid %ld, socket %s, endpoints %zu, "
             "checks %s, interval %lldms, geo %s)",
             MW_PRODUCT_NAME, mw_version(), (long)getpid(), socket_path,
             d.endpoint_count, d.endpoint_count ? "on" : "off",
             (long long)d.check_interval_ms,
              d.geo_mode == 2 ? "offline" : d.geo_mode == 1 ? "online" : "off");
    if (d.ks_enabled) {
        const char *expected_text = mw_ksctl_expected(&d.ksctl)->address;

        if (expected_text[0] == '\0')
            log_line(&d, MW_LOG_WARN,
                     "kill switch: starting blocked without an expected IP "
                     "(settings unreadable or empty); set one in Settings -> "
                     "Kill switch or pass --expect-ip");
        else
            log_line(&d, MW_LOG_INFO,
                     "kill switch on (backend %s, expected %s, pins %zu, lan"
                     " %s, auto-resume %us; blocked until the expected IP "
                     "is observed)",
                     d.fw_backend, expected_text, d.nft_cfg.pin_count,
                     d.nft_cfg.allow_lan ? "allowed" : "blocked",
                     d.auto_resume);
    }
    if (d.dns)
        log_line(&d, MW_LOG_INFO, "dns forwarder on %s -> %s",
                 d.dns_listen_text, d.dns_mode == 1 ? "DoH (HTTPS)" :
                                   d.dns_mode == 2 ? "DoT (TLS)" :
                                                    d.dns_upstream_text);

    /* Last step that can still change the system, and after everything that
     * can fail fatally. Policy: continue startup with explicit degraded/partial
     * state rather than exiting with fail-closed firewall rules but no control
     * plane. Immediately attempt rollback; if that fails, retain all retry
     * handles and expose the residual component states over IPC/selftest. */
    if (d.dns_takeover) {
        mw_err trc = start_takeover(&d);

        if (trc != MW_OK) {
            log_line(&d, MW_LOG_ERROR,
                     "dns takeover incomplete: %s; continuing with degraded"
                     " state", mw_strerror(trc));
            dns_set_error(&d, "startup takeover failed: %s", mw_strerror(trc));
            if (stop_takeover(&d) != MW_OK) {
                d.dns_rollback_failed = 1;
                log_line(&d, MW_LOG_ERROR,
                         "dns startup rollback incomplete; partial takeover"
                         " retained for retry");
            } else {
                log_line(&d, MW_LOG_WARN,
                         "dns startup takeover rolled back; forwarder stays up,"
                         " takeover remains not fully applied");
                d.dns_takeover_retry_at = mono_ms() + 1000;
                d.dns_takeover_retry_logged = 0;
            }
        }
    }

    /* The ruleset is in place (or deliberately off): let the boot continue. */
    mw_hb_tick();
    notify_ready();
    notify_watchdog();
    if (!watchdog_start(&watchdog))
        log_line(&d, MW_LOG_WARN,
                 "watchdog: cannot start keepalive thread");

    if (d.endpoint_count > 0) {
        mw_hb_tick();
        d.next_check = mono_ms(); /* first pass starts the startup worker */
    }

    for (;;) {
        mw_event_loop loop;
        int pending_index[MW_IPC_PENDING];
        int pending_fdi[MW_IPC_PENDING];
        size_t pending_nfds = 0;
        int timeout = -1;
        int signal_index = -1;
        int ipc_index = -1;
        int netmon_index = -1;
        int dns_index = -1;
        int dns_tcp_index = -1;
        int dns_event_index = -1;
        int check_index = -1;
        int check_fd_polled = -1;
        pid_t check_pid_polled = 0;
        unsigned ready_count = 0;
        mw_err wait_rc;
        size_t pi;
        int setup_failed = 0;

        /* Before waiting: the commands handled in the previous pass have
         * already changed the kill switch state, so each transition is
         * recorded at the time it happened, not when the next event wakes
         * the loop. Also records the startup state on the first pass. */
        track_unsafe(&d);
        mw_hb_tick();
        /* Deadlines are wall-clock, not event-driven: expire them on every
         * pass, including poll timeouts. */
        reap_pending(&d);
        retry_ks_pending(&d);
        retry_dns_takeover(&d);
        net_job_expire(&d);

        mw_event_loop_init(&loop);
        if (mw_event_loop_add_fd(&loop, signal_fd, MW_LOOP_READ,
                                 &signal_index) != MW_OK ||
            mw_event_loop_add_fd(&loop, mw_ipc_server_fd(d.server),
                                 MW_LOOP_READ, &ipc_index) != MW_OK) {
            log_line(&d, MW_LOG_ERROR, "event loop: cannot add source");
            exit_code = EXIT_FAILURE;
            break;
        }
        if (d.netmon) {
            if (mw_event_loop_add_fd(&loop, mw_netmon_fd(d.netmon),
                                     MW_LOOP_READ, &netmon_index) != MW_OK) {
                log_line(&d, MW_LOG_ERROR, "event loop: cannot add source");
                exit_code = EXIT_FAILURE;
                break;
            }
        } else {
            netmon_index = -1;
        }

        if (d.dns) {
            if (mw_event_loop_add_fd(&loop, mw_dns_fd(d.dns), MW_LOOP_READ,
                                     &dns_index) != MW_OK ||
                mw_event_loop_add_fd(&loop, mw_dns_tcp_fd(d.dns),
                                     MW_LOOP_READ, &dns_tcp_index) != MW_OK ||
                (mw_dns_event_fd(d.dns) >= 0 &&
                 mw_event_loop_add_fd(&loop, mw_dns_event_fd(d.dns),
                                      MW_LOOP_READ, &dns_event_index) !=
                     MW_OK)) {
                log_line(&d, MW_LOG_ERROR, "event loop: cannot add source");
                exit_code = EXIT_FAILURE;
                break;
            }
        }
        if (d.check_running && d.check_fd >= 0) {
            check_fd_polled = d.check_fd;
            check_pid_polled = d.check_pid;
            if (mw_event_loop_add_fd(&loop, d.check_fd, MW_LOOP_READ,
                                     &check_index) != MW_OK) {
                log_line(&d, MW_LOG_ERROR, "event loop: cannot add source");
                exit_code = EXIT_FAILURE;
                break;
            }
        }
        for (pi = 0; pi < MW_IPC_PENDING; pi++) {
            unsigned events;

            if (!d.pending[pi].conn)
                continue;
            events = mw_ipc_conn_has_pending_output(d.pending[pi].conn)
                         ? MW_LOOP_WRITE : MW_LOOP_READ;
            if (mw_event_loop_add_fd(&loop,
                                     mw_ipc_conn_fd(d.pending[pi].conn),
                                     events, &pending_fdi[pending_nfds]) !=
                MW_OK) {
                log_line(&d, MW_LOG_ERROR, "event loop: cannot add source");
                setup_failed = 1;
                break;
            }
            pending_index[pending_nfds] = (int)pi;
            pending_nfds++;
        }
        if (setup_failed) {
            exit_code = EXIT_FAILURE;
            break;
        }

        if (d.endpoint_count > 0 && !d.check_running) {
            int64_t now = mono_ms();

            if (d.next_check <= now) {
                timeout = 0;
            } else if (d.next_check - now > INT_MAX) {
                timeout = INT_MAX;
            } else {
                timeout = (int)(d.next_check - now);
            }
        }
        if (d.check_running && d.check_deadline > 0) {
            int64_t now = mono_ms();
            int64_t left = d.check_deadline > now ? d.check_deadline - now : 0;
            int job_timeout = left > INT_MAX ? INT_MAX : (int)left;

            if (timeout < 0 || job_timeout < timeout)
                timeout = job_timeout;
        }
        if (pending_nfds > 0 && (timeout < 0 || timeout > 100))
            timeout = 100;
        if (d.ks_enabled) {
            unsigned long long until = mw_ks_pause_until(&d.ksctl.ks);
            unsigned long long now = (unsigned long long)(mono_ms() / 1000);
            int pause_timeout;

            if (until == 0) {
                pause_timeout = -1;
            } else if (until <= now) {
                pause_timeout = 0;
            } else if (until - now > (unsigned long long)INT_MAX / 1000) {
                pause_timeout = INT_MAX;
            } else {
                pause_timeout = (int)((until - now) * 1000);
            }
            if (pause_timeout >= 0 &&
                (timeout < 0 || pause_timeout < timeout))
                timeout = pause_timeout;
        }
        if (d.ksctl.resync_pending && d.ksctl.fw &&
            d.ks_resync_retry_at != 0) {
            int64_t now = mono_ms();
            int64_t diff = d.ks_resync_retry_at > now
                               ? d.ks_resync_retry_at - now
                               : 0;
            int retry_timeout = diff > INT_MAX ? INT_MAX : (int)diff;

            if (timeout < 0 || retry_timeout < timeout)
                timeout = retry_timeout;
        }
        if (d.dns_takeover_retry_at != 0) {
            int64_t now = mono_ms();
            int64_t diff = d.dns_takeover_retry_at > now
                               ? d.dns_takeover_retry_at - now
                               : 0;
            int retry_timeout = diff > INT_MAX ? INT_MAX : (int)diff;

            if (timeout < 0 || retry_timeout < timeout)
                timeout = retry_timeout;
        }
        if (watchdog.started && watchdog.poll_cap_ms > 0 &&
            (timeout < 0 || timeout > (int)watchdog.poll_cap_ms))
            timeout = (int)watchdog.poll_cap_ms;

        wait_rc = mw_event_loop_wait(&loop, timeout, &ready_count);
        if (wait_rc == MW_ERR_BUSY)
            continue;
        if (wait_rc != MW_OK) {
            log_line(&d, MW_LOG_ERROR, "poll failed");
            exit_code = EXIT_FAILURE;
            break;
        }
        /* Honor a CLI local disarm before servicing any wakeup event, so a
         * status/rearm request or periodic check sees the disabled state and
         * no state-transition handler can reapply the rules first. */
        (void)honor_local_disarm(&d);
        if (ready_count == 0) {
            int64_t now = mono_ms();

            net_job_expire(&d);
            expire_pause(&d);
            if (d.endpoint_count > 0 && !d.check_running &&
                d.next_check <= now) {
                if (!ip_check_spawn(&d, "periodic")) {
                    log_line(&d, MW_LOG_WARN,
                             "ip check: cannot start worker");
                    d.next_check = now + d.check_interval_ms;
                }
            }
            continue;
        }

        if (mw_event_loop_revents(&loop, signal_index) & MW_LOOP_READ) {
            struct signalfd_siginfo si;
            ssize_t got = read(signal_fd, &si, sizeof si);

            if (got == (ssize_t)sizeof si) {
                log_line(&d, MW_LOG_INFO, "received signal %u, stopping",
                         (unsigned)si.ssi_signo);
                mw_daemon_core_request_stop(&d.core);
                break;
            }
        }

        if (mw_event_loop_revents(&loop, ipc_index) & MW_LOOP_READ) {
            mw_ipc_conn *conn = NULL;

            if (mw_ipc_server_accept(d.server, &conn) == MW_OK) {
                size_t slot;
                uid_t peer_uid = mw_ipc_conn_peer(conn)->uid;
                long peer_pid = (long)mw_ipc_conn_peer(conn)->pid;

                /* Reject unauthorized and flooding peers before reading any
                 * frame or consuming a pending slot (D3). */
                if (!peer_authorized(&d, peer_uid)) {
                    log_ipc_reject(&d, peer_uid, peer_pid, "not authorized");
                    mw_ipc_conn_close(conn);
                } else if (!ipc_rate_allow(&d, peer_uid, mono_ms())) {
                    log_ipc_reject(&d, peer_uid, peer_pid, "rate limited");
                    mw_ipc_conn_close(conn);
                } else if (pending_for_uid(&d, peer_uid) >=
                           MW_IPC_PENDING_PER_UID) {
                    log_ipc_reject(&d, peer_uid, peer_pid,
                                   "too many pending clients");
                    mw_ipc_conn_close(conn);
                } else if (mw_ipc_conn_set_nonblocking(conn) != MW_OK) {
                    mw_ipc_conn_close(conn);
                    log_line(&d, MW_LOG_WARN, "ipc: accept setup failed");
                } else {
                    for (slot = 0; slot < MW_IPC_PENDING; slot++)
                        if (!d.pending[slot].conn)
                            break;
                    if (slot == MW_IPC_PENDING) {
                        mw_ipc_conn_close(conn);
                        log_ipc_reject(&d, peer_uid, peer_pid,
                                       "too many pending clients");
                    } else {
                        d.pending[slot].conn = conn;
                        d.pending[slot].deadline = mono_ms() + 2000;
                        d.pending[slot].output_deadline = 0;
                        d.pending[slot].subscribed = 0;
                    }
                }
            } else {
                log_line(&d, MW_LOG_WARN, "ipc: accept failed");
            }
        }
        for (pi = 0; pi < pending_nfds; pi++) {
            int slot = pending_index[pi];
            mw_ipc_conn *conn = d.pending[slot].conn;
            const void *body = NULL;
            size_t len = 0;
            unsigned rev;
            mw_err er;

            if (!conn) /* reaped or closed earlier in this pass */
                continue;
            rev = mw_event_loop_revents(&loop, pending_fdi[pi]);
            if (rev & MW_LOOP_WRITE) {
                er = mw_ipc_conn_flush(conn);
                if (er == MW_OK && !mw_ipc_conn_has_pending_output(conn)) {
                    d.pending[slot].output_deadline = 0;
                    /* One request per connection: reply delivered, done. */
                    if (!d.pending[slot].subscribed) {
                        mw_ipc_conn_close(conn);
                        d.pending[slot].conn = NULL;
                        continue;
                    }
                }
                if (er != MW_OK && er != MW_ERR_TIMEOUT) {
                    mw_ipc_conn_close(conn);
                    d.pending[slot].conn = NULL;
                    d.pending[slot].subscribed = 0;
                    d.pending[slot].output_deadline = 0;
                    continue;
                }
            }
            if (rev & (MW_LOOP_READ | MW_LOOP_ERROR)) {
                if (d.pending[slot].subscribed) {
                    /* The subscribe command is the only request on this
                     * connection; never parse a second frame from it. */
                    if (rev & MW_LOOP_ERROR)
                        log_line(&d, MW_LOG_INFO, "ipc: subscriber closed");
                    else
                        log_line(&d, MW_LOG_WARN,
                                 "ipc: dropping subscriber: unexpected input");
                    mw_ipc_conn_close(conn);
                    d.pending[slot].conn = NULL;
                    d.pending[slot].subscribed = 0;
                    d.pending[slot].output_deadline = 0;
                    continue;
                }
                /* Never read another request while this connection's only
                 * reply is still queued: its one-frame output queue would
                 * reject it. Still drop a hung-up/failed connection. */
                if (mw_ipc_conn_has_pending_output(conn)) {
                    if (!(rev & MW_LOOP_ERROR))
                        continue;
                    mw_ipc_conn_close(conn);
                    d.pending[slot].conn = NULL;
                    d.pending[slot].subscribed = 0;
                    d.pending[slot].output_deadline = 0;
                    continue;
                }
                er = mw_ipc_conn_recv_nonblocking(conn, &body, &len);
                if (er == MW_OK) {
                    handle_conn(&d, conn, body, len);
                    if (!d.pending[slot].subscribed &&
                        !mw_ipc_conn_has_pending_output(conn)) {
                        mw_ipc_conn_close(conn);
                        d.pending[slot].conn = NULL;
                        d.pending[slot].subscribed = 0;
                        d.pending[slot].output_deadline = 0;
                    }
                } else if (er != MW_ERR_TIMEOUT) {
                    mw_ipc_conn_close(conn);
                    d.pending[slot].conn = NULL;
                    d.pending[slot].subscribed = 0;
                    d.pending[slot].output_deadline = 0;
                }
            }
        }

        if (mw_event_loop_revents(&loop, ipc_index) & MW_LOOP_ERROR) {
            log_line(&d, MW_LOG_ERROR, "ipc: listening socket failed");
            exit_code = EXIT_FAILURE;
            break;
        }

        if (netmon_index >= 0 &&
            (mw_event_loop_revents(&loop, netmon_index) & MW_LOOP_READ)) {
            unsigned events = 0;

            if (mw_netmon_poll(d.netmon, &events) != MW_OK) {
                log_line(&d, MW_LOG_WARN, "netlink monitor failed");
            } else {
                if ((events & (MW_NET_EVENT_LINK | MW_NET_EVENT_ROUTE)) != 0)
                    refresh_local_dns_gateway(&d);
                if ((events & (MW_NET_EVENT_LINK | MW_NET_EVENT_ROUTE)) != 0 &&
                    d.resolved && !d.resolved_restore_pending) {
                    if (apply_resolved(&d, "link change") == MW_OK) {
                        struct dns_status_view v;

                        dns_status_view(&d, &v);
                        if (v.complete)
                            d.dns_last_error[0] = '\0';
                    }
                }
                if (events != 0 && d.endpoint_count > 0) {
                    if (d.check_running)
                        d.check_reschedule = 1;
                    else
                        d.next_check = mono_ms() + MW_EVENT_DELAY_MS;
                }
            }
        }

        if (dns_index >= 0 &&
            (mw_event_loop_revents(&loop, dns_index) & MW_LOOP_READ)) {
            /* One datagram per wake-up keeps a DNS flood from starving the
             * rest of the loop; the socket stays readable, so poll returns. */
            if (mw_dns_handle(d.dns) != MW_OK) {
                if (!d.dns_failing)
                    log_line(&d, MW_LOG_WARN,
                             "dns: upstream did not answer");
                d.dns_failing = 1;
            } else {
                d.dns_failing = 0;
            }
        }

        if (dns_tcp_index >= 0 &&
            (mw_event_loop_revents(&loop, dns_tcp_index) & MW_LOOP_READ)) {
            if (mw_dns_handle_tcp(d.dns) != MW_OK) {
                if (!d.dns_failing)
                    log_line(&d, MW_LOG_WARN,
                             "dns: upstream did not answer");
                d.dns_failing = 1;
            } else {
                d.dns_failing = 0;
            }
        }

        if (dns_event_index >= 0 &&
            (mw_event_loop_revents(&loop, dns_event_index) & MW_LOOP_READ)) {
            if (mw_dns_async_poll(d.dns) != MW_OK) {
                if (!d.dns_failing)
                    log_line(&d, MW_LOG_WARN,
                             "dns: upstream did not answer");
                d.dns_failing = 1;
            } else {
                d.dns_failing = 0;
            }
        }

        if (check_index >= 0 && d.check_running &&
            d.check_fd == check_fd_polled &&
            d.check_pid == check_pid_polled &&
            (mw_event_loop_revents(&loop, check_index) &
             (MW_LOOP_READ | MW_LOOP_ERROR))) {
            net_job_finish(&d, 0);
        }

        if (mw_daemon_core_service_stop_requested(&d.core)) {
            int reply_pending = 0;

            for (pi = 0; pi < MW_IPC_PENDING; pi++)
                if (d.pending[pi].conn &&
                    mw_ipc_conn_has_pending_output(d.pending[pi].conn)) {
                    reply_pending = 1;
                    break;
                }
            if (mw_daemon_core_service_stop_due(&d.core, mono_ms(),
                                                reply_pending)) {
                mw_daemon_core_request_stop(&d.core);
                break;
            }
        }
    }

    net_job_cancel(&d);
    watchdog_stop(&watchdog);
    for (i = 0; i < MW_IPC_PENDING; i++) {
        if (d.pending[i].conn)
            mw_ipc_conn_close(d.pending[i].conn);
        d.pending[i].conn = NULL;
        d.pending[i].subscribed = 0;
        d.pending[i].output_deadline = 0;
    }
    if (d.netmon)
        mw_netmon_close(d.netmon);
    /* Reverse of startup: links first, then NetworkManager (its reload may
     * re-apply DNS), and the file last so a reload cannot overwrite it. A
     * failed step keeps its handles for the log; the process is exiting, so
     * free them after the attempt to stay leak-free (the backup stays on
     * disk). */
    if (stop_takeover(&d) != MW_OK)
        log_line(&d, MW_LOG_ERROR,
                 "dns: takeover not fully released at shutdown; a backup is"
                 " left for the next start or '%sctl dns-restore'",
                 MW_PRODUCT_SLUG);
    if (d.resolved) {
        mw_resolved_close(d.resolved);
        d.resolved = NULL;
    }
    mw_nm_free(&d.nm);
    mw_rc_free(&d.resolvconf);
    d.resolvconf_active = 0;
    /* Timezone auto-revert (M8.2): put the original zone back unless the
     * user turned that off; on failure the persisted keys retry next start. */
    if (d.tz_revert_on_exit)
        (void)tz_restore_logged(&d, "shutdown");
    else if (mw_tz_changed(&d.tz))
        log_line(&d, MW_LOG_WARN,
                 "timezone: %s stays applied (revert on exit is off); "
                 "restored at next start",
                 d.tz.applied);
    {
        /* Fatal internal exits fail closed: only a requested signal stop
         * applies the clean-stop disarm/restart policy. */
        int kept = mw_daemon_core_stop_requested(&d.core)
                       ? stop_firewall(&d) : 0;

        mw_dns_close(d.dns);
        dns_active_clear(&d);
        mw_ipc_server_close(d.server);
        mw_geodb_close(d.geodb);
        if (!kept)
            warn_firewall_left(&d);
    }
    if (d.fw)
        mw_fw_close(d.fw);
    close(signal_fd);
    (void)mw_history_lock(&d.history); /* wipe the key before the process ends */
    log_line(&d, MW_LOG_INFO, "stopped");
    mw_eventlog_close(d.events);
    if (d.runtime_dir_fd >= 0)
        (void)close(d.runtime_dir_fd);
    if (lock_fd >= 0)
        (void)close(lock_fd);
    return exit_code;
}
