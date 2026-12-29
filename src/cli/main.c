/* steadipiectl: small IPC client, plus local firewall commands. */
#define _POSIX_C_SOURCE 200809L

#include <mw/branding.h>
#include <mw/nm.h>
#include <mw/config.h>
#include <mw/diagnostics.h>
#include <mw/fw.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <mw/nft_rules.h>
#include <mw/resolved.h>
#include <mw/resolvconf.h>
#include <mw/tz.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../ui/daemon_client.h"
#include "../ui/ui.h"

#define MW_CTL_ID 1u

static int is_help(const char *arg)
{
    return strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0;
}

static void usage(void)
{
    fprintf(stderr,
            "usage: %sctl [--socket PATH] status\n"
            "       %sctl [--socket PATH] selftest [--drill]\n"
            "       %sctl [--socket PATH] panic\n"
            "       %sctl [--socket PATH] doctor\n"
            "       %sctl [--socket PATH] events-export [FILE]\n"
            "       %sctl fw dry-run [--pin IP:PORT]... [--allow-lan]"
            " [--dns-takeover] [--allow-ipv6-tunnel]\n"
            "       %sctl fw apply --dev-revert-after SEC"
            " [--pin IP:PORT]... [--allow-lan] [--dns-takeover]"
            " [--allow-ipv6-tunnel]\n"
            "       %sctl fw status\n"
            "       %sctl disarm\n"
            "       %sctl dns-restore [PATH]\n"
            "       %sctl tz-restore [--config PATH]\n"
            "  -h, --help  show this usage and exit.\n",
            MW_PRODUCT_SLUG, MW_PRODUCT_SLUG, MW_PRODUCT_SLUG,
            MW_PRODUCT_SLUG, MW_PRODUCT_SLUG, MW_PRODUCT_SLUG,
            MW_PRODUCT_SLUG, MW_PRODUCT_SLUG, MW_PRODUCT_SLUG,
            MW_PRODUCT_SLUG, MW_PRODUCT_SLUG);
}

static int require_root(void)
{
    if (geteuid() != 0) {
        fprintf(stderr, "%sctl: this command needs root (try sudo)\n",
                MW_PRODUCT_SLUG);
        return 1;
    }
    return 0;
}

/* Shared parsing for the fw subcommands. --dev-revert-after is accepted only
 * where allow_timer is set, so a dry-run can never carry an apply option. */
static int parse_fw_args(int argc, char **argv, mw_nft_config *cfg,
                         int allow_timer, long *timer)
{
    int i;

    memset(cfg, 0, sizeof *cfg);
    *timer = 0;
    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--allow-lan") == 0) {
            cfg->allow_lan = 1;
        } else if (strcmp(argv[i], "--allow-ipv6-tunnel") == 0) {
            cfg->ipv6_allow_tunnel = 1;
        } else if (strcmp(argv[i], "--dns-takeover") == 0) {
            cfg->dns_takeover = 1;
        } else if (strcmp(argv[i], "--pin") == 0) {
            if (i + 1 >= argc || cfg->pin_count == MW_NFT_MAX_PINS) {
                fprintf(stderr, "%sctl: --pin needs IP:PORT (max %d)\n",
                        MW_PRODUCT_SLUG, MW_NFT_MAX_PINS);
                return 2;
            }
            if (mw_nft_pin_parse(argv[++i], &cfg->pins[cfg->pin_count]) !=
                MW_OK) {
                fprintf(stderr,
                        "%sctl: bad --pin '%s' (need IP:PORT, IPv6 in"
                        " brackets)\n", MW_PRODUCT_SLUG, argv[i]);
                return 2;
            }
            cfg->pin_count++;
        } else if (allow_timer &&
                   (strcmp(argv[i], "--dev-revert-after") == 0 ||
                    strncmp(argv[i], "--dev-revert-after=", 19) == 0)) {
            const char *val;
            long secs;
            char *end;

            if (strncmp(argv[i], "--dev-revert-after=", 19) == 0) {
                val = argv[i] + 19;
            } else {
                if (i + 1 >= argc) {
                    usage();
                    return 2;
                }
                val = argv[++i];
            }
            errno = 0;
            secs = strtol(val, &end, 10);
            if (errno != 0 || *end != '\0' || secs < 1 || secs > 3600) {
                fprintf(stderr,
                        "%sctl: --dev-revert-after needs 1..3600 seconds\n",
                        MW_PRODUCT_SLUG);
                return 2;
            }
            *timer = secs;
        } else {
            usage();
            return 2;
        }
    }
    return 0;
}

/* The revert timer is a detached child: if this process is killed, the child
 * still removes the rules. Typing "keep" is the only way to retain them. */
static int run_revert_timer(mw_fw_backend *fw, long seconds)
{
    pid_t reverter;
    int status;
    int failed = 0;

    reverter = fork();
    if (reverter < 0) {
        mw_err clear_rc;

        /* Never leave rules behind because the safety timer failed to start. */
        fprintf(stderr, "%sctl: cannot start revert timer: %s\n",
                MW_PRODUCT_SLUG, strerror(errno));
        clear_rc = mw_fw_clear(fw);
        if (clear_rc == MW_OK) {
            fprintf(stderr, "%sctl: rules removed again\n", MW_PRODUCT_SLUG);
        } else {
            fprintf(stderr,
                    "%sctl: COULD NOT REMOVE rules: %s; run '%sctl disarm'\n",
                    MW_PRODUCT_SLUG, mw_strerror(clear_rc), MW_PRODUCT_SLUG);
        }
        mw_fw_close(fw);
        return 1;
    }
    if (reverter == 0) {
        setsid();
        signal(SIGINT, SIG_IGN);
        signal(SIGTERM, SIG_IGN);
        signal(SIGHUP, SIG_IGN);
        sleep((unsigned)seconds);
        _exit(mw_fw_clear(fw) == MW_OK ? 0 : 1);
    }

    fprintf(stderr,
            "%sctl: rules applied; removed in %lds unless you type 'keep'\n",
            MW_PRODUCT_SLUG, seconds);

    if (isatty(STDIN_FILENO)) {
        long left = seconds * 1000;
        struct pollfd p;

        p.fd = STDIN_FILENO;
        p.events = POLLIN;
        p.revents = 0;
        while (left > 0) {
            char line[32];
            ssize_t n;
            int timeout = left > 1000 ? 1000 : (int)left;
            int r = poll(&p, 1, timeout);

            if (r > 0) {
                n = read(STDIN_FILENO, line, sizeof line - 1);
                if (n > 0) {
                    line[n] = '\0';
                    if (strcmp(line, "keep\n") == 0 ||
                        strcmp(line, "keep") == 0) {
                        kill(reverter, SIGKILL);
                        waitpid(reverter, &status, 0);
                        fprintf(stderr,
                                "%sctl: kept; remove with '%sctl disarm'\n",
                                MW_PRODUCT_SLUG, MW_PRODUCT_SLUG);
                        mw_fw_close(fw);
                        return 0;
                    }
                } else if (n == 0) {
                    break;
                }
            } else if (r < 0 && errno != EINTR) {
                failed = 1;
                break;
            }
            left -= timeout;
        }
    }

    {
        pid_t waited;

        do {
            waited = waitpid(reverter, &status, 0);
        } while (waited < 0 && errno == EINTR);
        if (waited != reverter) {
            fprintf(stderr,
                    "%sctl: cannot wait for revert timer; run '%sctl disarm'"
                    " if rules remain\n", MW_PRODUCT_SLUG, MW_PRODUCT_SLUG);
            mw_fw_close(fw);
            return 1;
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr,
                "%sctl: COULD NOT REMOVE rules: revert timer failed; run"
                " '%sctl disarm'\n", MW_PRODUCT_SLUG, MW_PRODUCT_SLUG);
        mw_fw_close(fw);
        return 1;
    }
    if (failed)
        fprintf(stderr, "%sctl: wait failed; the timer still removes them\n",
                MW_PRODUCT_SLUG);
    else
        fprintf(stderr, "%sctl: timer expired, rules removed\n",
                MW_PRODUCT_SLUG);
    mw_fw_close(fw);
    return 0;
}

static int fw_dry_run_cmd(int argc, char **argv)
{
    mw_nft_config cfg;
    char rules[4096];
    long timer;
    mw_err rc;

    if (parse_fw_args(argc, argv, &cfg, 0, &timer) != 0)
        return 2;
    rc = mw_nft_ruleset(&cfg, rules, sizeof rules);
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: cannot render ruleset: %s\n", MW_PRODUCT_SLUG,
                mw_strerror(rc));
        return 2;
    }
    fputs(rules, stdout);
    return 0;
}

static int fw_apply_cmd(int argc, char **argv)
{
    mw_nft_config cfg;
    char rules[4096];
    mw_fw_backend *fw = NULL;
    long timer = 0;
    mw_err rc;

    if (require_root())
        return 1;
    if (parse_fw_args(argc, argv, &cfg, 1, &timer) != 0)
        return 2;
    if (timer == 0) {
        fprintf(stderr,
                "%sctl: fw apply needs --dev-revert-after=<seconds>\n",
                MW_PRODUCT_SLUG);
        return 2;
    }
    rc = mw_nft_ruleset(&cfg, rules, sizeof rules);
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: cannot render ruleset: %s\n", MW_PRODUCT_SLUG,
                mw_strerror(rc));
        return 2;
    }
    rc = mw_fw_open("nft", &fw);
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: cannot open nft backend: %s\n", MW_PRODUCT_SLUG,
                mw_strerror(rc));
        return 1;
    }
    rc = mw_fw_apply(fw, rules);
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: cannot apply rules: %s\n", MW_PRODUCT_SLUG,
                mw_strerror(rc));
        mw_fw_close(fw);
        return 1;
    }
    return run_revert_timer(fw, timer);
}

static int fw_status_cmd(int argc, char **argv)
{
    mw_fw_backend *fw = NULL;
    mw_err rc;
    int armed = 0;

    (void)argv;
    if (argc != 0) {
        usage();
        return 2;
    }
    if (require_root())
        return 1;
    rc = mw_fw_open("nft", &fw);
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: cannot open nft backend: %s\n", MW_PRODUCT_SLUG,
                mw_strerror(rc));
        return 1;
    }
    rc = mw_fw_is_armed(fw, &armed);
    mw_fw_close(fw);
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: cannot read firewall state: %s\n",
                MW_PRODUCT_SLUG, mw_strerror(rc));
        return 1;
    }
    printf("armed: %s\n", armed ? "yes" : "no");
    return 0;
}

static int fw_cmd(int argc, char **argv)
{
    int i;

    for (i = 0; i < argc; i++) {
        if (is_help(argv[i])) {
            usage();
            return 0;
        }
    }
    if (argc < 1) {
        usage();
        return 2;
    }
    if (strcmp(argv[0], "dry-run") == 0)
        return fw_dry_run_cmd(argc - 1, argv + 1);
    if (strcmp(argv[0], "apply") == 0)
        return fw_apply_cmd(argc - 1, argv + 1);
    if (strcmp(argv[0], "status") == 0)
        return fw_status_cmd(argc - 1, argv + 1);
    usage();
    return 2;
}

/* Restores any saved systemd-resolved per-link DNS lists. Returns 1 when a
 * state file was reverted, 0 when none existed, -1 on an error. */
static int dns_restore_resolved(void)
{
    char dir[128];
    struct stat st;
    mw_resolved *r = NULL;
    mw_err rc;
    size_t count;
    int dfd, n;

    n = snprintf(dir, sizeof dir, "/run/%s", MW_PRODUCT_SLUG);
    if (n < 0 || (size_t)n >= sizeof dir)
        return -1;
    dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dfd < 0)
        return errno == ENOENT ? 0 : -1;
    if (fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode) ||
        (st.st_uid != 0 && st.st_uid != geteuid()) ||
        (st.st_mode & 0022) != 0) {
        (void)close(dfd);
        return -1;
    }
    rc = mw_resolved_open("127.0.0.1", &r);
    if (rc == MW_OK)
        rc = mw_resolved_bind_state(r, dfd);
    (void)close(dfd);
    if (rc != MW_OK) {
        mw_resolved_close(r);
        return -1;
    }
    count = mw_resolved_link_count(r);
    if (count > 0 && mw_resolved_revert(r) != MW_OK) {
        mw_resolved_close(r);
        return -1;
    }
    mw_resolved_close(r);
    return count > 0 ? 1 : 0;
}

/* Emergency local path: never talks to the daemon, so it works when the
 * daemon is dead or was never started. */
/* Undoes a DNS takeover without the daemon: restores the resolv.conf backup
 * a crash left behind and, for the default invocation, also the product
 * NetworkManager drop-in/marker and any saved systemd-resolved per-link DNS,
 * or is a no-op when there is none. The fallback when the daemon cannot start
 * again or before package removal. */
static int dns_restore_cmd(int argc, char **argv)
{
    int explicit_path = argc == 1;
    const char *path = explicit_path ? argv[0] : MW_RC_DEFAULT_PATH;
    mw_err err;
    int recovered = 0, nm_recovered = 0, resolved_recovered = 0;
    int lock_fd = -1;

    if (argc == 1 && (strcmp(argv[0], "-h") == 0 ||
                      strcmp(argv[0], "--help") == 0)) {
        usage();
        return 0;
    }
    if (argc > 1) {
        usage();
        return 2;
    }
    if (require_root())
        return 1;
    err = mw_rc_lock_acquire(&lock_fd);
    if (err != MW_OK) {
        fprintf(stderr, "%sctl: cannot restore %s: %s\n", MW_PRODUCT_SLUG, path,
                mw_strerror(err));
        return 1;
    }
    err = mw_rc_recover_locked(path, &recovered);
    if (err != MW_OK) {
        mw_rc_lock_release(lock_fd);
        fprintf(stderr, "%sctl: cannot restore %s: %s\n", MW_PRODUCT_SLUG, path,
                mw_strerror(err));
        return 1;
    }
    if (!explicit_path) {
        resolved_recovered = dns_restore_resolved();
        if (resolved_recovered < 0) {
            mw_rc_lock_release(lock_fd);
            fprintf(stderr, "%sctl: cannot restore systemd-resolved "
                    "per-link DNS\n", MW_PRODUCT_SLUG);
            return 1;
        }
        err = mw_nm_recover_locked(NULL, &nm_recovered);
        if (err != MW_OK) {
            mw_rc_lock_release(lock_fd);
            fprintf(stderr, "%sctl: cannot restore NetworkManager DNS "
                    "settings: %s\n", MW_PRODUCT_SLUG, mw_strerror(err));
            return 1;
        }
    }
    mw_rc_lock_release(lock_fd);
    if (recovered)
        printf("%s restored\n", path);
    else
        printf("%s unchanged (no takeover backup)\n", path);
    if (resolved_recovered > 0)
        printf("systemd-resolved per-link DNS restored\n");
    if (nm_recovered)
        printf("NetworkManager DNS drop-in restored\n");
    return 0;
}

/* Restores the original timezone stored in settings.conf without the daemon
 * (package prerm, or recovery after an interrupted run). Uses the validated
 * Linux backend/timedatectl argv path; never a shell. */
static int tz_restore_cmd(int argc, char **argv)
{
    const char *cfg_path = "/var/lib/" MW_PRODUCT_SLUG "/settings.conf";
    mw_config *cfg = NULL;
    const char *original, *applied;
    mw_err rc;
    int i;

    if (argc == 1 && is_help(argv[0])) {
        usage();
        return 0;
    }
    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            cfg_path = argv[++i];
        } else {
            usage();
            return 2;
        }
    }
    if (require_root())
        return 1;
    rc = mw_config_load(cfg_path, &cfg);
    if (rc == MW_ERR_NOTFOUND) {
        printf("timezone unchanged (no saved settings)\n");
        return 0;
    }
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: cannot read settings %s: %s\n",
                MW_PRODUCT_SLUG, cfg_path, mw_strerror(rc));
        return 1;
    }
    original = mw_config_get(cfg, "tz_original");
    applied = mw_config_get(cfg, "tz_applied");
    if (!original || !original[0] || !applied || !applied[0]) {
        printf("timezone unchanged (no applied zone)\n");
        mw_config_free(cfg);
        return 0;
    }
    if (strcmp(original, applied) == 0) {
        printf("timezone unchanged (%s)\n", original);
        mw_config_free(cfg);
        return 0;
    }
    rc = mw_tz_validate(original);
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: saved original zone '%s' is not valid: %s\n",
                MW_PRODUCT_SLUG, original, mw_strerror(rc));
        mw_config_free(cfg);
        return 1;
    }
    rc = mw_tz_backend_linux.set(original);
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: cannot restore timezone %s: %s\n",
                MW_PRODUCT_SLUG, original, mw_strerror(rc));
        mw_config_free(cfg);
        return 1;
    }
    rc = mw_config_set(cfg, "tz_applied", "");
    if (rc == MW_OK)
        rc = mw_config_save(cfg_path, cfg);
    if (rc != MW_OK) {
        fprintf(stderr,
                "%sctl: timezone restored to %s but cannot update %s: %s\n",
                MW_PRODUCT_SLUG, original, cfg_path, mw_strerror(rc));
        mw_config_free(cfg);
        return 1;
    }
    printf("timezone restored to %s\n", original);
    mw_config_free(cfg);
    return 0;
}

/* Writes the daemon's whole event log to FILE (default ./<slug>-events.log
 * in the current directory), paging over IPC. Atomic and 0600; a failure
 * leaves no partial file behind. The socket comes from the global --socket
 * option before the subcommand, like `status`. */
static int events_export_cmd(int argc, char **argv, const char *sock_opt)
{
    char default_sock[128];
    char default_file[128];
    const char *path;
    const char *sock;

    if (argc > 1) {
        usage();
        return 2;
    }
    if (argc == 1) {
        path = argv[0];
    } else {
        (void)snprintf(default_file, sizeof default_file, "%s-events.log",
                       MW_PRODUCT_SLUG);
        path = default_file;
    }
    if (sock_opt) {
        sock = sock_opt;
    } else {
        if (mw_ipc_default_path(default_sock, sizeof default_sock) != MW_OK) {
            fprintf(stderr, "%sctl: socket path too long\n",
                    MW_PRODUCT_SLUG);
            return 1;
        }
        sock = default_sock;
    }
    if (!export_events(sock, path)) {
        fprintf(stderr,
                "%sctl: cannot export event log to %s (is the daemon"
                " running?)\n", MW_PRODUCT_SLUG, path);
        return 1;
    }
    printf("event log exported to %s\n", path);
    return 0;
}

/* BUG-161: tell a live daemon that this is a local disarm before clearing the
 * table, so its next state transition/settings sync does not re-lock the host.
 * Uses the same root-owned /run/<slug> contract as the daemon runtime lock.
 * The daemon removes stale markers on startup, so this is harmless when no
 * daemon is running. Returns 0 on success, -1 with errno set on failure. */
static int write_local_disarm_marker(void)
{
    int run_fd = -1;
    int dir_fd = -1;
    int fd = -1;
    int rc = -1;
    int saved = 0;
    struct stat st;
    static const char marker[] = "1\n";

    run_fd = open("/run", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (run_fd < 0)
        return -1;
    {
        mode_t old_mask = umask(0);
        int mrc = mkdirat(run_fd, MW_PRODUCT_SLUG, 0755);

        (void)umask(old_mask);
        if (mrc != 0 && errno != EEXIST)
            goto out;
    }
    dir_fd = openat(run_fd, MW_PRODUCT_SLUG,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd < 0)
        goto out;
    if (fstat(dir_fd, &st) != 0 || !S_ISDIR(st.st_mode) ||
        (st.st_uid != 0 && st.st_uid != geteuid()) ||
        (st.st_mode & 07777) != 0755) {
        errno = EPERM;
        goto out;
    }
    fd = openat(dir_fd, MW_LOCAL_DISARM_MARKER,
                O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        goto out;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (st.st_uid != 0 && st.st_uid != geteuid()) || st.st_nlink != 1) {
        errno = EPERM;
        goto out;
    }
    if (ftruncate(fd, 0) != 0)
        goto out;
    {
        size_t off = 0;

        while (off + 1 < sizeof marker) {
            ssize_t n = write(fd, marker + off,
                              (sizeof marker - 1) - off);

            if (n < 0) {
                if (errno == EINTR)
                    continue;
                goto out;
            }
            if (n == 0) {
                errno = EIO;
                goto out;
            }
            off += (size_t)n;
        }
    }
    rc = 0;

out:
    saved = errno;
    if (fd >= 0 && close(fd) != 0 && rc == 0) {
        rc = -1;
        saved = errno;
    }
    if (dir_fd >= 0)
        (void)close(dir_fd);
    if (run_fd >= 0)
        (void)close(run_fd);
    if (rc != 0)
        errno = saved;
    return rc;
}

static int disarm_cmd(int argc, char **argv)
{
    mw_fw_backend *fw = NULL;
    mw_err rc;
    int marker_rc;
    int marker_errno = 0;

    if (argc == 1 && is_help(argv[0])) {
        usage();
        return 0;
    }
    if (argc != 0) {
        usage();
        return 2;
    }
    if (require_root())
        return 1;
    rc = mw_fw_open("nft", &fw);
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: cannot open nft backend: %s\n", MW_PRODUCT_SLUG,
                mw_strerror(rc));
        return 1;
    }
    /* Write the marker first so a daemon transition racing this clear sees
     * it before reapplying; the daemon also checks after apply. */
    marker_rc = write_local_disarm_marker();
    marker_errno = marker_rc == 0 ? 0 : errno;
    rc = mw_fw_clear(fw);
    mw_fw_close(fw);
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: cannot remove rules: %s\n", MW_PRODUCT_SLUG,
                mw_strerror(rc));
        return 1;
    }
    if (marker_rc != 0)
        fprintf(stderr,
                "%sctl: warning: could not notify a running daemon of the"
                " local disarm: %s; stop the daemon if it re-applies rules\n",
                MW_PRODUCT_SLUG, strerror(marker_errno));
    printf("disarmed\n");
    return 0;
}

/* Leak self-test (F13, M11.1): the daemon answers one check per request to
 * stay inside the flat IPC JSON limits, so the CLI pages through them and
 * prints each explanation and fix step. Exit 1 only when a check fails; a
 * warning is a finding, not a leaked packet. --drill adds the safe simulated
 * drop (mock backend, real firewall untouched). */
static int selftest_fetch(const char *path, uint64_t index, int drill,
                          mw_json_obj *obj, uint64_t *count)
{
    char request[96];
    const void *body = NULL;
    size_t len = 0;
    mw_ipc_conn *conn = NULL;
    uint64_t id = 0, ok = 0;
    mw_err rc;
    int n;

    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":39,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SELFTEST "\",\"" MW_IPC_F_INDEX "\":%llu%s}",
                 (unsigned long long)index, drill ? ",\"" MW_IPC_F_DRILL "\":1" : "");
    if (n < 0 || (size_t)n >= sizeof request) {
        fprintf(stderr, "%sctl: request too large\n", MW_PRODUCT_SLUG);
        return 0;
    }
    rc = mw_ipc_client_connect(path, &conn);
    if (rc == MW_ERR_NOTFOUND) {
        fprintf(stderr,
                "%sctl: daemon socket %s not found (is the daemon running?)\n",
                MW_PRODUCT_SLUG, path);
        return 0;
    }
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: cannot connect to %s: %s\n", MW_PRODUCT_SLUG,
                path, mw_strerror(rc));
        return 0;
    }
    rc = mw_ipc_conn_send(conn, request, strlen(request));
    if (rc == MW_OK)
        rc = mw_ipc_conn_recv(conn, &body, &len);
    if (rc == MW_OK)
        rc = mw_json_parse(body, len, obj);
    mw_ipc_conn_close(conn);
    if (rc != MW_OK || !mw_json_uint(obj, MW_IPC_F_ID, &id) || id != 39 ||
        !mw_json_uint(obj, MW_IPC_F_OK, &ok) || ok != 1) {
        const char *error = mw_json_str(obj, MW_IPC_F_ERROR);

        fprintf(stderr, "%sctl: %s\n", MW_PRODUCT_SLUG,
                error ? error : "request failed");
        return 0;
    }
    if (!mw_json_uint(obj, MW_IPC_F_COUNT, count) || *count == 0 || *count > 32) {
        fprintf(stderr, "%sctl: unexpected reply from daemon\n",
                MW_PRODUCT_SLUG);
        return 0;
    }
    return 1;
}

static int panic_cmd(const char *sock_opt)
{
    char default_sock[128];
    const char *path;
    int rc;

    if (sock_opt) {
        path = sock_opt;
    } else {
        if (mw_ipc_default_path(default_sock, sizeof default_sock) != MW_OK) {
            fprintf(stderr, "%sctl: socket path too long\n",
                    MW_PRODUCT_SLUG);
            return 1;
        }
        path = default_sock;
    }
    rc = send_control(path, "{\"" MW_IPC_F_ID "\":38,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_PANIC "\"}", 38);
    if (rc == 1) {
        printf("panic sent: all traffic blocked until you resume\n");
        return 0;
    }
    fprintf(stderr, "%sctl: panic %s\n", MW_PRODUCT_SLUG,
            rc < 0 ? "refused by the daemon (kill switch off?)"
                   : "failed: daemon unreachable");
    return 1;
}

static int selftest_cmd(const char *sock_opt, int drill)
{
    char default_sock[128];
    const char *path;
    static mw_json_obj obj;
    uint64_t count = 0, passed = 0, failed = 0, warned = 0, skipped = 0;
    uint64_t i, index = 0;

    if (sock_opt) {
        path = sock_opt;
    } else {
        if (mw_ipc_default_path(default_sock, sizeof default_sock) != MW_OK) {
            fprintf(stderr, "%sctl: socket path too long\n",
                    MW_PRODUCT_SLUG);
            return 1;
        }
        path = default_sock;
    }

    for (i = 0; i == 0 || i < count; i++) {
        const char *status, *title, *detail, *fix;
        const char *label;

        if (!selftest_fetch(path, i, drill, &obj, &count))
            return 1;
        if (!mw_json_uint(&obj, MW_IPC_F_INDEX, &index) || index != i) {
            fprintf(stderr, "%sctl: unexpected reply from daemon\n",
                    MW_PRODUCT_SLUG);
            return 1;
        }
        if (i == 0) {
            printf("self-test: %llu check%s\n", (unsigned long long)count,
                   count == 1 ? "" : "s");
        }
        status = mw_json_str(&obj, MW_IPC_F_STATUS);
        title = mw_json_str(&obj, MW_IPC_F_TITLE);
        detail = mw_json_str(&obj, MW_IPC_F_DETAIL);
        fix = mw_json_str(&obj, MW_IPC_F_FIX);
        if (!status || !title)
            continue;
        if (strcmp(status, "pass") == 0) {
            label = "PASS";
            passed++;
        } else if (strcmp(status, "fail") == 0) {
            label = "FAIL";
            failed++;
        } else if (strcmp(status, "warn") == 0) {
            label = "WARN";
            warned++;
        } else {
            label = "SKIP";
            skipped++;
        }
        printf("\n%s  %s\n", label, title);
        if (detail && detail[0])
            printf("      %s\n", detail);
        if (fix && fix[0])
            printf("      fix: %s\n", fix);
    }

    printf("\nsummary: %llu passed, %llu failed, %llu warning%s, "
           "%llu skipped\n",
           (unsigned long long)passed, (unsigned long long)failed,
           (unsigned long long)warned, warned == 1 ? "" : "s",
           (unsigned long long)skipped);
    return failed == 0 ? 0 : 1;
}

static int doctor_cmd(const char *socket_path)
{
    mw_diag_report report;
    size_t i;

    if (!mw_diag_fetch_ipc(socket_path, &report))
        mw_diag_run_for(&report, socket_path);
    for (i = 0; i < report.count; i++) {
        const mw_diag_check *c = &report.checks[i];

        printf("%-4s %s: %s\n", mw_diag_status_name(c->status), c->name,
               c->detail);
        if (c->status != MW_DIAG_PASS && c->fix[0])
            printf("     fix: %s\n", c->fix);
    }
    printf("summary: %u passed, %u failed, %u warning%s\n",
           report.passed, report.failed, report.warned,
           report.warned == 1 ? "" : "s");
    return report.failed == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    const char *sock_opt = NULL;
    const char *cmd = NULL;
    const char *path;
    const char *request = "{\"" MW_IPC_F_ID "\":1,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_STATUS "\"}";
    char default_path[128];
    const void *body = NULL;
    size_t len = 0;
    mw_json_obj obj;
    mw_ipc_conn *conn = NULL;
    uint64_t id = 0;
    uint64_t ok = 0;
    uint64_t pid = 0;
    uint64_t tunnel = 0;
    uint64_t since = 0;
    const char *status;
    const char *version;
    const char *ip;
    const char *country;
    const char *region;
    const char *city;
    const char *timezone;
    const char *loc;
    const char *killswitch;
    const char *expected_ip;
    const char *error;
    mw_err rc;
    int i;

    if (argc >= 2) {
        const char *doc_sock = NULL;
        int ai = 1;

        while (ai + 1 < argc && strcmp(argv[ai], "--socket") == 0) {
            doc_sock = argv[ai + 1];
            ai += 2;
        }
        if (ai < argc && strcmp(argv[ai], "doctor") == 0) {
            int j;

            for (j = ai + 1; j < argc; j++) {
                if (is_help(argv[j])) {
                    usage();
                    return 0;
                }
                if (strcmp(argv[j], "--socket") == 0 && j + 1 < argc)
                    doc_sock = argv[++j];
                else {
                    usage();
                    return 2;
                }
            }
            return doctor_cmd(doc_sock);
        }
    }
    if (argc >= 2 && strcmp(argv[1], "fw") == 0)
        return fw_cmd(argc - 2, argv + 2);
    if (argc >= 2 && strcmp(argv[1], "disarm") == 0)
        return disarm_cmd(argc - 2, argv + 2);
    if (argc >= 2 && strcmp(argv[1], "dns-restore") == 0)
        return dns_restore_cmd(argc - 2, argv + 2);
    if (argc >= 2 && strcmp(argv[1], "tz-restore") == 0)
        return tz_restore_cmd(argc - 2, argv + 2);

    {
        const char *extra = NULL;
        int extra_count = 0;
        int drill = 0;

        for (i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--socket") == 0) {
                if (i + 1 >= argc) {
                    usage();
                    return 2;
                }
                sock_opt = argv[++i];
            } else if (strcmp(argv[i], "--drill") == 0) {
                drill = 1;
            } else if (is_help(argv[i])) {
                usage();
                return 0;
            } else if (!cmd) {
                cmd = argv[i];
            } else {
                extra = argv[i];
                extra_count++;
            }
        }
        if (!cmd) {
            usage();
            return 2;
        }
        if (strcmp(cmd, MW_IPC_CMD_EVENTS_EXPORT) == 0) {
            char *sub_argv[1] = { (char *)extra };

            if (extra_count > 1) {
                usage();
                return 2;
            }
            return events_export_cmd(extra_count, sub_argv, sock_opt);
        }
        if (strcmp(cmd, MW_IPC_CMD_SELFTEST) == 0) {
            if (extra_count) {
                usage();
                return 2;
            }
            return selftest_cmd(sock_opt, drill);
        }
        if (strcmp(cmd, MW_IPC_CMD_PANIC) == 0) {
            if (extra_count || drill) {
                usage();
                return 2;
            }
            return panic_cmd(sock_opt);
        }
        if (drill) {
            usage();
            return 2;
        }
        if (strcmp(cmd, MW_IPC_CMD_STATUS) != 0) {
            fprintf(stderr, "%sctl: unknown command '%s'\n",
                    MW_PRODUCT_SLUG, cmd);
            return 2;
        }
        if (extra_count) {
            usage();
            return 2;
        }
    }

    if (sock_opt) {
        path = sock_opt;
    } else {
        if (mw_ipc_default_path(default_path, sizeof default_path) != MW_OK) {
            fprintf(stderr, "%sctl: socket path too long\n", MW_PRODUCT_SLUG);
            return 2;
        }
        path = default_path;
    }

    rc = mw_ipc_client_connect(path, &conn);
    if (rc == MW_ERR_NOTFOUND) {
        fprintf(stderr,
                "%sctl: daemon socket %s not found (is the daemon running?)\n",
                MW_PRODUCT_SLUG, path);
        return 1;
    }
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: cannot connect to %s: %s\n", MW_PRODUCT_SLUG,
                path, mw_strerror(rc));
        return 1;
    }
    rc = mw_ipc_conn_send(conn, request, strlen(request));
    if (rc == MW_OK)
        rc = mw_ipc_conn_recv(conn, &body, &len);
    if (rc != MW_OK) {
        fprintf(stderr, "%sctl: daemon request failed: %s\n", MW_PRODUCT_SLUG,
                mw_strerror(rc));
        mw_ipc_conn_close(conn);
        return 1;
    }

    rc = mw_json_parse(body, len, &obj);
    mw_ipc_conn_close(conn); /* parsed values now live in obj */
    if (rc != MW_OK || !mw_json_uint(&obj, MW_IPC_F_ID, &id) || id != MW_CTL_ID) {
        fprintf(stderr, "%sctl: unexpected reply from daemon\n", MW_PRODUCT_SLUG);
        return 1;
    }

    if (!mw_json_uint(&obj, MW_IPC_F_OK, &ok) || ok != 1) {
        error = mw_json_str(&obj, MW_IPC_F_ERROR);
        fprintf(stderr, "%sctl: %s\n", MW_PRODUCT_SLUG,
                error ? error : "request failed");
        return 1;
    }

    status = mw_json_str(&obj, MW_IPC_F_STATUS);
    version = mw_json_str(&obj, MW_IPC_F_VERSION);
    if (!status || !version || !mw_json_uint(&obj, MW_IPC_F_PID, &pid)) {
        fprintf(stderr, "%sctl: incomplete reply from daemon\n", MW_PRODUCT_SLUG);
        return 1;
    }

    printf("status: %s\npid: %llu\nversion: %s\n", status,
           (unsigned long long)pid, version);

    ip = mw_json_str(&obj, MW_IPC_F_IP);
    (void)mw_json_uint(&obj, MW_IPC_F_TUNNEL, &tunnel);
    (void)mw_json_uint(&obj, MW_IPC_F_SINCE, &since);
    if (ip && ip[0] != '\0')
        printf("ip: %s\ntunnel: %s\nsince: %llu\n", ip,
               tunnel ? "yes" : "no", (unsigned long long)since);
    else
        printf("ip: unknown (no endpoints configured or no answer yet)\n");

    country = mw_json_str(&obj, MW_IPC_F_COUNTRY);
    region = mw_json_str(&obj, MW_IPC_F_REGION);
    city = mw_json_str(&obj, MW_IPC_F_CITY);
    timezone = mw_json_str(&obj, MW_IPC_F_TIMEZONE);
    loc = mw_json_str(&obj, MW_IPC_F_LOC);
    if ((country && country[0] != '\0') || (timezone && timezone[0] != '\0')) {
        if (country && country[0] != '\0')
            printf("country: %s\n", country);
        if (region && region[0] != '\0')
            printf("region: %s\n", region);
        if (city && city[0] != '\0')
            printf("city: %s\n", city);
        if (timezone && timezone[0] != '\0')
            printf("timezone: %s\n", timezone);
        if (loc && loc[0] != '\0')
            printf("location: %s\n", loc);
    }

    killswitch = mw_json_str(&obj, MW_IPC_F_KILLSWITCH);
    expected_ip = mw_json_str(&obj, MW_IPC_F_EXPECTED);
    if (killswitch && killswitch[0] != '\0') {
        if (expected_ip && expected_ip[0] != '\0')
            printf("kill switch: %s (expected %s)\n", killswitch,
                   expected_ip);
        else
            printf("kill switch: %s\n", killswitch);
    }
    return 0;
}
