/* steadipie-run: launch one command under a profile (Tier 2, F22, M9.1).
 *
 * The profile comes from the daemon over IPC (the daemon is the authority for
 * profiles and geo state); this program only turns it into environment
 * variables and joins the profile's cgroup group, which the daemon prepares
 * and hands to the calling user (M9.2, launch-prep). Nothing here needs
 * root: where the group cannot be prepared or joined the command still
 * launches with the profile environment and a warning says so. With --netns
 * (M9.3) the child additionally gets a private network namespace with only
 * loopback up — fully isolated, no external connectivity. The Apps screen
 * that drives this is M9.4. */
#define _GNU_SOURCE

#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <mw/profile.h>
#include <mw/tz.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define MW_RUN_CGROUP_ROOT "/sys/fs/cgroup"

/* One framed request, like the UI client's. Returns 1 on an ok reply, -1 on
 * a refusal, 0 when the daemon could not be reached or answered nonsense. */
static int call_daemon(const char *socket_path, const char *request,
                       uint64_t expected_id, mw_json_obj *reply)
{
    const void *body = NULL;
    size_t len = 0;
    mw_ipc_conn *conn = NULL;
    uint64_t id, ok;
    mw_err rc;

    rc = mw_ipc_client_connect(socket_path, &conn);
    if (rc != MW_OK)
        return 0;
    rc = mw_ipc_conn_send(conn, request, strlen(request));
    if (rc == MW_OK)
        rc = mw_ipc_conn_recv(conn, &body, &len);
    if (rc == MW_OK)
        rc = mw_json_parse(body, len, reply);
    mw_ipc_conn_close(conn);
    if (rc != MW_OK || !mw_json_uint(reply, MW_IPC_F_ID, &id) ||
        id != expected_id || !mw_json_uint(reply, MW_IPC_F_OK, &ok))
        return 0;
    return ok == 1 ? 1 : -1;
}

/* The TZ value for this profile, or an empty string when the system zone
 * should be inherited (unset in the child). custom uses the profile id,
 * follow-ip the geo timezone; an id that does not validate is treated as
 * system and *warned about by the caller* via the return of 0 with the bad
 * id copied out — simpler: this returns 1 only for a usable id. */
static int profile_tz(const mw_profile *profile, const char *geo_tz,
                      char *out, size_t cap)
{
    const char *id = NULL;

    if (!profile || !out || cap == 0)
        return 0;
    out[0] = '\0';
    if (profile->tz_mode == MW_TZ_CUSTOM)
        id = profile->tz;
    else if (profile->tz_mode == MW_TZ_FOLLOW_IP)
        id = geo_tz;
    if (!id || !id[0] || mw_tz_validate(id) != MW_OK)
        return 0;
    (void)snprintf(out, cap, "%s", id);
    return 1;
}

/* Browser kinds for --browser (M10.5). */
#define MW_BROWSER_NONE     0
#define MW_BROWSER_FIREFOX  1
#define MW_BROWSER_CHROMIUM 2

/* Parses [--socket PATH] [--cgroup-root PATH] [--netns]
 * [--browser firefox|chromium] [--browser-root PATH]
 * <profile> -- <cmd>... in any option order. On success the path options
 * are NULL when not given, netns_out is 0/1, browser_kind_out is
 * MW_BROWSER_*, profile_out the profile name and cmd_at the first command
 * argument (the rest of argv belongs to the command). With --browser the
 * `--` and the command are optional: cmd_at then points at the first extra
 * browser argument, or argc when there are none. 0 on error, -1 for help. */
static int parse_run_args(int argc, char **argv, const char **socket_path,
                          const char **cgroup_root, int *netns_out,
                          int *browser_kind_out,
                          const char **browser_root_out,
                          const char **profile, int *cmd_at)
{
    int i = 1;

    *socket_path = NULL;
    *cgroup_root = NULL;
    *netns_out = 0;
    *browser_kind_out = MW_BROWSER_NONE;
    *browser_root_out = NULL;
    *profile = NULL;
    *cmd_at = -1;
    while (i < argc) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0)
            return -1;
        if (strcmp(argv[i], "--socket") == 0 ||
            strcmp(argv[i], "--cgroup-root") == 0 ||
            strcmp(argv[i], "--browser-root") == 0) {
            if (i + 1 >= argc)
                return 0;
            if (strcmp(argv[i], "--socket") == 0)
                *socket_path = argv[i + 1];
            else if (strcmp(argv[i], "--cgroup-root") == 0)
                *cgroup_root = argv[i + 1];
            else
                *browser_root_out = argv[i + 1];
            i += 2;
        } else if (strcmp(argv[i], "--netns") == 0) {
            *netns_out = 1;
            i++;
        } else if (strcmp(argv[i], "--browser") == 0) {
            if (i + 1 >= argc)
                return 0;
            if (strcmp(argv[i + 1], "firefox") == 0)
                *browser_kind_out = MW_BROWSER_FIREFOX;
            else if (strcmp(argv[i + 1], "chromium") == 0)
                *browser_kind_out = MW_BROWSER_CHROMIUM;
            else
                return 0;
            i += 2;
        } else {
            break;
        }
    }
    if (i >= argc)
        return 0;
    if (*browser_root_out && *browser_kind_out == MW_BROWSER_NONE)
        return 0;
    *profile = argv[i++];
    if (*browser_kind_out != MW_BROWSER_NONE) {
        if (i < argc && strcmp(argv[i], "--") == 0)
            i++;
        *cmd_at = i;
        return 1;
    }
    if (i >= argc || strcmp(argv[i], "--") != 0)
        return 0;
    i++;
    if (i >= argc || !argv[i][0])
        return 0;
    *cmd_at = i;
    return 1;
}

/* Writes text to a proc file the child owns after unshare. */
static int write_proc(const char *path, const char *text)
{
    FILE *fp = fopen(path, "w");

    if (!fp)
        return -1;
    if (fputs(text, fp) == EOF) {
        (void)fclose(fp);
        return -1;
    }
    return fclose(fp) == 0 ? 0 : -1;
}

/* Creates a private user+network namespace and brings loopback up, so the
 * command has no route anywhere (M9.3). Runs in the child after fork, after
 * the cgroup join (which needs host credentials). 0 on success; on failure
 * the caller exits rather than launching connected behind the user's back. */
static int enter_netns(void)
{
    char text[64];
    uid_t uid = getuid(); /* before unshare: afterwards this reads 65534 */
    gid_t gid = getgid();
    int fd;

    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) {
        (void)dprintf(2, "%s-run: cannot create network namespace: %s\n",
                      MW_PRODUCT_SLUG, strerror(errno));
        return -1;
    }
    /* Map only our own uid/gid inside: the one mapping an unprivileged user
     * is allowed, and enough for the command to run as itself. */
    if (write_proc("/proc/self/setgroups", "deny") != 0 ||
        snprintf(text, sizeof text, "%d %d 1\n", (int)uid, (int)uid) >=
            (int)sizeof text ||
        write_proc("/proc/self/uid_map", text) != 0 ||
        snprintf(text, sizeof text, "%d %d 1\n", (int)gid, (int)gid) >=
            (int)sizeof text ||
        write_proc("/proc/self/gid_map", text) != 0) {
        (void)dprintf(2, "%s-run: cannot map ids in network namespace: %s\n",
                      MW_PRODUCT_SLUG, strerror(errno));
        return -1;
    }
    if (setgid(gid) != 0 || setuid(uid) != 0) {
        (void)dprintf(2, "%s-run: cannot drop to the calling user: %s\n",
                      MW_PRODUCT_SLUG, strerror(errno));
        return -1;
    }

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        (void)dprintf(2, "%s-run: cannot open socket for loopback: %s\n",
                      MW_PRODUCT_SLUG, strerror(errno));
        return -1;
    }
    {
        struct ifreq req;

        memset(&req, 0, sizeof req);
        (void)snprintf(req.ifr_name, sizeof req.ifr_name, "%s", "lo");
        req.ifr_flags = IFF_UP | IFF_RUNNING;
        if (ioctl(fd, SIOCSIFFLAGS, &req) != 0) {
            (void)dprintf(2, "%s-run: cannot bring loopback up: %s\n",
                          MW_PRODUCT_SLUG, strerror(errno));
            (void)close(fd);
            return -1;
        }
    }
    (void)close(fd);
    return 0;
}

static void usage(void)
{
    fprintf(stderr,
            "usage: %s-run [--socket PATH] [--cgroup-root PATH] [--netns]\n"
            "            [--browser firefox|chromium] [--browser-root PATH]\n"
            "            <profile> -- <command> [args...]\n"
            "  Runs the command with the profile's timezone and locale in its\n"
            "  environment, in the profile's cgroup group when the daemon\n"
            "  prepared one. --netns isolates it in a private network\n"
            "  namespace with loopback only (no external connectivity).\n"
            "  --browser launches that browser kind with a dedicated\n"
            "  per-profile profile directory and preset prefs/flags instead\n"
            "  of a command (extra args after -- go to the browser).\n"
            "  --browser-root overrides the browser profile directory and\n"
            "  requires --browser.\n"
            "  -h, --help  show this usage and exit.\n",
            MW_PRODUCT_SLUG);
}

/* Best-effort: puts the caller in the profile group just before exec. Runs
 * in the child; a failure only loses the grouping, never the launch, but it
 * is said out loud because the firewall rules key on this group. */
static void join_cgroup(const char *group_abs)
{
    char procs[640];
    char pid_text[32];
    int n, failed = 0, err = 0;
    FILE *fp;

    if (!group_abs[0])
        return;
    n = snprintf(procs, sizeof procs, "%s/cgroup.procs", group_abs);
    if (n < 0 || (size_t)n >= sizeof procs) {
        (void)dprintf(2, "%s-run: warning: cgroup path too long; "
                         "launching without grouping\n",
                      MW_PRODUCT_SLUG);
        return;
    }
    fp = fopen(procs, "w");
    if (!fp) {
        (void)dprintf(2, "%s-run: warning: cannot join cgroup %s (%s); "
                         "launching without grouping\n",
                      MW_PRODUCT_SLUG, group_abs, strerror(errno));
        return;
    }
    (void)snprintf(pid_text, sizeof pid_text, "%ld\n", (long)getpid());
    if (fputs(pid_text, fp) == EOF) {
        failed = 1;
        err = errno;
    }
    if (fclose(fp) != 0 && (!failed || err == 0)) {
        failed = 1;
        err = errno;
    }
    if (failed) {
        if (err == 0)
            err = EIO;
        (void)dprintf(2, "%s-run: warning: cannot join cgroup %s (%s); "
                         "launching without grouping\n",
                      MW_PRODUCT_SLUG, group_abs, strerror(err));
    }
}

/* mkdir -p with 0700: browser profile directories hold history and
 * cookies, so they are not world-readable. Existing non-directories are
 * rejected and the final directory is opened without following a symlink
 * and tightened to exact 0700; existing parent components stay as they are.
 * Returns the open validated dirfd for the caller to carry through use, or
 * -1 on failure. */
static int mkdir_p(const char *path)
{
    char tmp[PATH_MAX];
    struct stat st;
    size_t len = strlen(path);
    size_t i;
    int fd;

    if (len == 0 || len >= sizeof tmp)
        return -1;
    memcpy(tmp, path, len + 1);
    for (i = 1; i <= len; i++) {
        if (tmp[i] == '/' || tmp[i] == '\0') {
            char save = tmp[i];

            tmp[i] = '\0';
            if (mkdir(tmp, 0700) != 0) {
                if (errno != EEXIST)
                    return -1;
                if (stat(tmp, &st) != 0)
                    return -1;
                if (!S_ISDIR(st.st_mode)) {
                    errno = ENOTDIR;
                    return -1;
                }
            }
            tmp[i] = save;
        }
    }
    fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0) {
        int err = errno;

        (void)close(fd);
        errno = err;
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        (void)close(fd);
        errno = ENOTDIR;
        return -1;
    }
    if ((st.st_mode & 07777) != 0700 && fchmod(fd, 0700) != 0) {
        int err = errno;

        (void)close(fd);
        errno = err;
        return -1;
    }
    return fd;
}

/* The browser profile path is pinned to the validated directory fd, which
 * the child keeps inheritable across exec. A final-component path swap can
 * therefore never redirect the browser to another directory. */
static int browser_profile_path(int dirfd, char *out, size_t cap)
{
    int n;

    if (dirfd < 0 || !out || cap == 0) {
        errno = EINVAL;
        return -1;
    }
    n = snprintf(out, cap, "/proc/self/fd/%d", dirfd);
    if (n < 0 || (size_t)n >= cap) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

/* de_DE.UTF-8 -> de-DE (cuts the encoding/modifier suffix). 0 when the
 * locale is empty or has characters a browser language tag cannot. */
static int locale_bcp47(const char *locale, char *out, size_t cap)
{
    size_t i, o = 0;

    if (!locale || !locale[0])
        return 0;
    for (i = 0; locale[i] && locale[i] != '.' && locale[i] != '@'; i++) {
        char ch = locale[i];

        if (ch == '_')
            ch = '-';
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '-'))
            return 0;
        if (o + 1 >= cap)
            return 0;
        out[o++] = ch;
    }
    out[o] = '\0';
    return o > 0;
}

/* Firefox preset prefs for a hardened launch (M10.5), rewritten every
 * launch so locale changes in the profile take effect. Deliberately NOT
 * privacy.resistFingerprinting: it forces UTC and would break timezone
 * alignment (documented conflict). Unknown-to-a-version prefs are
 * harmless: Firefox ignores them. */
static int write_firefox_user_js(int dirfd, const char *lang)
{
    FILE *fp;
    int fd;

    fd = openat(dirfd, "user.js",
                O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    if (fchmod(fd, 0600) != 0) {
        int err = errno;

        (void)close(fd);
        errno = err;
        return -1;
    }
    fp = fdopen(fd, "w");
    if (!fp) {
        int err = errno;

        (void)close(fd);
        errno = err;
        return -1;
    }
    (void)fputs("/* Generated by " MW_PRODUCT_SLUG "-run (hardened browser"
                " launch); rewritten on every launch. */\n", fp);
    if (lang && lang[0]) {
        const char *dash = strchr(lang, '-');
        char base[16];
        size_t blen = dash ? (size_t)(dash - lang) : strlen(lang);

        if (blen >= sizeof base)
            blen = sizeof base - 1;
        memcpy(base, lang, blen);
        base[blen] = '\0';
        if (strcmp(base, lang) == 0)
            (void)fprintf(fp, "user_pref(\"intl.accept_languages\", "
                              "\"%s\");\n", lang);
        else
            (void)fprintf(fp, "user_pref(\"intl.accept_languages\", "
                              "\"%s,%s\");\n", lang, base);
    }
    (void)fputs("user_pref(\"privacy.trackingprotection.enabled\", true);\n"
                "user_pref(\"media.peerconnection.ice.no_host\", true);\n"
                "user_pref(\"media.peerconnection.ice.default_address_only\""
                ", true);\n", fp);
    return fclose(fp) == 0 ? 0 : -1;
}

static const char *const MW_BROWSER_FIREFOX_NAMES[] = { "firefox", NULL };
static const char *const MW_BROWSER_CHROMIUM_NAMES[] = {
    "chromium", "chromium-browser", "google-chrome", "brave-browser",
    "brave", NULL
};

int main(int argc, char **argv)
{
    const char *socket_opt, *cgroup_root_opt, *profile_name;
    const char *browser_root_opt;
    int browser_kind = MW_BROWSER_NONE;
    int browser_fd = -1;
    char browser_dir[PATH_MAX] = "";
    char browser_root[PATH_MAX] = "";
    char browser_path[48] = "";
    char lang_value[48] = "";
    char user_data_arg[PATH_MAX + 32] = "";
    char lang_arg[64] = "";
    char *bargv[64];
    int bargc = 0;
    const char *const *browser_names = NULL;
    char socket_path[256];
    char cgroup_root_buf[512];
    char group_rel[MW_PROFILE_NAME_MAX + 64] = "";
    char group_abs[640] = "";
    char tz_value[MW_TZ_ID_MAX];
    char geo_tz[MW_TZ_ID_MAX] = "";
    mw_profile_set profiles;
    mw_json_obj reply;
    const mw_profile *profile = NULL;
    const char *text;
    const char *cgroup_root;
    int cmd_at, have_tz, netns = 0, status = 0, parsed;
    size_t i;
    pid_t pid;

    parsed = parse_run_args(argc, argv, &socket_opt, &cgroup_root_opt,
                            &netns, &browser_kind, &browser_root_opt,
                            &profile_name, &cmd_at);
    if (parsed < 0) {
        usage();
        return 0;
    }
    if (!parsed) {
        usage();
        return 2;
    }
    if (socket_opt) {
        if (strlen(socket_opt) >= sizeof socket_path) {
            fprintf(stderr, "%s-run: socket path too long\n",
                    MW_PRODUCT_SLUG);
            return 2;
        }
        (void)snprintf(socket_path, sizeof socket_path, "%s", socket_opt);
    } else if (mw_ipc_default_path(socket_path, sizeof socket_path) !=
               MW_OK) {
        fprintf(stderr, "%s-run: socket path too long\n", MW_PRODUCT_SLUG);
        return 2;
    }

    if (call_daemon(socket_path, "{\"" MW_IPC_F_ID "\":27,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_PROFILES "\"}",
                    27, &reply) != 1) {
        fprintf(stderr,
                "%s-run: cannot read profiles from the daemon at %s "
                "(is it running?)\n",
                MW_PRODUCT_SLUG, socket_path);
        return 1;
    }
    text = mw_json_str(&reply, MW_IPC_F_PROFILES);
    if (!text ||
        mw_profiles_parse(&profiles, text, strlen(text)) != MW_OK) {
        fprintf(stderr, "%s-run: daemon sent an unusable profile list\n",
                MW_PRODUCT_SLUG);
        return 1;
    }
    for (i = 0; i < profiles.count; i++) {
        if (strcmp(profiles.items[i].name, profile_name) == 0)
            profile = &profiles.items[i];
    }
    if (!profile) {
        fprintf(stderr, "%s-run: no such profile '%s'\n", MW_PRODUCT_SLUG,
                profile_name);
        return 1;
    }

    /* Hardened browser launch (M10.5): a dedicated per-profile browser
     * directory with preset prefs/flags. Everything else (environment,
     * cgroup, netns) is the normal launcher path below. Failures here
     * refuse the launch: a hardened launch without its presets would be
     * a lie. */
    if (browser_kind != MW_BROWSER_NONE) {
        const char *home = getenv("HOME");
        const char *xdg = getenv("XDG_DATA_HOME");
        const char *kind_name =
            browser_kind == MW_BROWSER_FIREFOX ? "firefox" : "chromium";
        int extra = argc - cmd_at;
        int n;

        if (strchr(profile_name, '/') || strcmp(profile_name, ".") == 0 ||
            strcmp(profile_name, "..") == 0) {
            fprintf(stderr, "%s-run: profile names with '/' or '.'/'..' "
                            "cannot have a dedicated browser directory\n",
                    MW_PRODUCT_SLUG);
            return 1;
        }
        if (extra > 48) {
            fprintf(stderr, "%s-run: too many browser arguments\n",
                    MW_PRODUCT_SLUG);
            return 1;
        }
        if (browser_root_opt) {
            if (strlen(browser_root_opt) >= sizeof browser_root) {
                fprintf(stderr, "%s-run: browser root path too long\n",
                        MW_PRODUCT_SLUG);
                return 2;
            }
            (void)snprintf(browser_root, sizeof browser_root, "%s",
                           browser_root_opt);
        } else if (xdg && xdg[0]) {
            n = snprintf(browser_root, sizeof browser_root, "%s/%s/browsers",
                         xdg, MW_PRODUCT_SLUG);
            if (n < 0 || (size_t)n >= sizeof browser_root)
                return 2;
        } else if (home && home[0]) {
            n = snprintf(browser_root, sizeof browser_root,
                         "%s/.local/share/%s/browsers", home,
                         MW_PRODUCT_SLUG);
            if (n < 0 || (size_t)n >= sizeof browser_root)
                return 2;
        } else {
            fprintf(stderr, "%s-run: no HOME/XDG_DATA_HOME to put the "
                            "browser profile under (see --browser-root)\n",
                    MW_PRODUCT_SLUG);
            return 1;
        }
        n = snprintf(browser_dir, sizeof browser_dir, "%s/%s/%s",
                     browser_root, profile_name, kind_name);
        if (n < 0 || (size_t)n >= sizeof browser_dir) {
            fprintf(stderr, "%s-run: browser profile path too long\n",
                    MW_PRODUCT_SLUG);
            return 2;
        }
        browser_fd = mkdir_p(browser_dir);
        if (browser_fd < 0) {
            fprintf(stderr, "%s-run: cannot create browser profile dir "
                            "%s: %s\n",
                    MW_PRODUCT_SLUG, browser_dir, strerror(errno));
            return 1;
        }
        if (browser_profile_path(browser_fd, browser_path,
                                 sizeof browser_path) != 0) {
            fprintf(stderr, "%s-run: cannot pin browser profile dir %s: "
                            "%s\n",
                    MW_PRODUCT_SLUG, browser_dir, strerror(errno));
            (void)close(browser_fd);
            return 1;
        }
        (void)locale_bcp47(profile->locale, lang_value, sizeof lang_value);
        bargc = 1; /* slot 0 is reserved for the browser binary name */
        if (browser_kind == MW_BROWSER_FIREFOX) {
            if (write_firefox_user_js(browser_fd, lang_value) != 0) {
                fprintf(stderr, "%s-run: cannot write firefox prefs in "
                                "%s: %s\n",
                        MW_PRODUCT_SLUG, browser_dir, strerror(errno));
                (void)close(browser_fd);
                return 1;
            }
            browser_names = MW_BROWSER_FIREFOX_NAMES;
            bargv[bargc++] = (char *)"-profile";
            bargv[bargc++] = browser_path;
        } else {
            browser_names = MW_BROWSER_CHROMIUM_NAMES;
            (void)snprintf(user_data_arg, sizeof user_data_arg,
                           "--user-data-dir=%s", browser_path);
            bargv[bargc++] = user_data_arg;
            if (lang_value[0]) {
                (void)snprintf(lang_arg, sizeof lang_arg, "--lang=%s",
                               lang_value);
                bargv[bargc++] = lang_arg;
            }
        }
        while (cmd_at < argc)
            bargv[bargc++] = argv[cmd_at++];
        bargv[bargc] = NULL;
    }

    /* Geo timezone for follow-ip profiles; absence just means unset. */
    if (call_daemon(socket_path, "{\"" MW_IPC_F_ID "\":1,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_STATUS "\"}",
                    1, &reply) == 1) {
        text = mw_json_str(&reply, MW_IPC_F_TIMEZONE);
        if (text)
            (void)snprintf(geo_tz, sizeof geo_tz, "%s", text);
    }
    have_tz = profile_tz(profile, geo_tz, tz_value, sizeof tz_value);
    if (!have_tz && profile->tz_mode == MW_TZ_CUSTOM)
        fprintf(stderr, "%s-run: warning: profile timezone '%s' is not "
                        "usable here; inheriting the system zone\n",
                MW_PRODUCT_SLUG, profile->tz);
    if (!have_tz && profile->tz_mode == MW_TZ_FOLLOW_IP)
        fprintf(stderr, "%s-run: warning: no geo timezone known; "
                        "inheriting the system zone\n",
                MW_PRODUCT_SLUG);
    cgroup_root = MW_RUN_CGROUP_ROOT;
    if (cgroup_root_opt) {
        if (strlen(cgroup_root_opt) >= sizeof cgroup_root_buf) {
            fprintf(stderr, "%s-run: cgroup root path too long\n",
                    MW_PRODUCT_SLUG);
            if (browser_fd >= 0)
                (void)close(browser_fd);
            return 2;
        }
        (void)snprintf(cgroup_root_buf, sizeof cgroup_root_buf, "%s",
                       cgroup_root_opt);
        cgroup_root = cgroup_root_buf;
    } else {
        (void)snprintf(cgroup_root_buf, sizeof cgroup_root_buf, "%s",
                       MW_RUN_CGROUP_ROOT);
        cgroup_root = cgroup_root_buf;
    }

    /* Ask the daemon to prepare (and hand over) this profile's cgroup group.
     * Profile names cannot contain '"' or '\' (the profile format forbids
     * them), so the name embeds safely. Any failure degrades to environment
     * only, loudly. */
    {
        char prep[320];

        if (snprintf(prep, sizeof prep,
                     "{\"" MW_IPC_F_ID "\":29,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_LAUNCH_PREP "\",\"" MW_IPC_F_PROFILE "\":\"%s\"}",
                     profile_name) < (int)sizeof prep &&
            call_daemon(socket_path, prep, 29, &reply) == 1)
            text = mw_json_str(&reply, MW_IPC_F_GROUP);
        else
            text = NULL;
        if (text && text[0])
            (void)snprintf(group_rel, sizeof group_rel, "%s", text);
    }
    if (!group_rel[0]) {
        fprintf(stderr, "%s-run: warning: no cgroup group for profile "
                        "'%s'; launching with environment only\n",
                MW_PRODUCT_SLUG, profile_name);
    } else if (snprintf(group_abs, sizeof group_abs, "%s/%s", cgroup_root,
                        group_rel) >= (int)sizeof group_abs) {
        fprintf(stderr, "%s-run: warning: cgroup path too long; launching "
                        "with environment only\n",
                MW_PRODUCT_SLUG);
        group_abs[0] = '\0';
    }

    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "%s-run: fork failed: %s\n", MW_PRODUCT_SLUG,
                strerror(errno));
        if (browser_fd >= 0)
            (void)close(browser_fd);
        return 1;
    }
    if (pid == 0) {
        if (browser_fd >= 0 && fcntl(browser_fd, F_SETFD, 0) != 0) {
            (void)dprintf(2, "%s-run: cannot keep browser profile dir "
                             "open: %s\n",
                          MW_PRODUCT_SLUG, strerror(errno));
            _exit(1);
        }
        join_cgroup(group_abs);
        if (netns && enter_netns() != 0)
            _exit(125);
        if (have_tz)
            (void)setenv("TZ", tz_value, 1);
        else
            (void)unsetenv("TZ"); /* system mode: truly the system zone */
        if (profile->locale[0]) {
            (void)setenv("LANG", profile->locale, 1);
            (void)setenv("LC_ALL", profile->locale, 1);
        }
        if (browser_kind != MW_BROWSER_NONE) {
            const char *kind_name = browser_kind == MW_BROWSER_FIREFOX
                                        ? "firefox"
                                        : "chromium";
            size_t ci;

            for (ci = 0; browser_names[ci]; ci++) {
                bargv[0] = (char *)browser_names[ci];
                execvp(browser_names[ci], bargv);
            }
            (void)dprintf(2, "%s-run: no %s browser found on PATH\n",
                          MW_PRODUCT_SLUG, kind_name);
            _exit(127);
        }
        execvp(argv[cmd_at], &argv[cmd_at]);
        (void)dprintf(2, "%s-run: cannot run '%s': %s\n", MW_PRODUCT_SLUG,
                      argv[cmd_at], strerror(errno));
        _exit(127);
    }
    if (browser_fd >= 0) {
        (void)close(browser_fd);
        browser_fd = -1;
    }
    for (;;) {
        pid_t r = waitpid(pid, &status, 0);

        if (r == pid)
            break;
        if (r < 0 && errno == EINTR)
            continue;
        {
            int err = r < 0 ? errno : ECHILD;

            fprintf(stderr, "%s-run: cannot wait for child: %s\n",
                    MW_PRODUCT_SLUG, strerror(err));
        }
        return 1;
    }
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    if (WIFSIGNALED(status))
        return 128 + WTERMSIG(status);
    return 1;
}
