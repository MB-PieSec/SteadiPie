#define _POSIX_C_SOURCE 200809L

#include <mw/branding.h>
#include <mw/diagnostics.h>
#include <mw/exec.h>
#include <mw/ipc.h>
#include <dirent.h>
#include <mw/ipcheck.h>
#include <mw/version.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <sys/wait.h>
#endif
#include <unistd.h>

static const char *env_or(const char *name, const char *fallback)
{
    const char *v = getenv(name);

    return v && v[0] ? v : fallback;
}

static void set_check(mw_diag_report *r, const char *name,
                      mw_diag_status status, const char *detail,
                      const char *fix)
{
    mw_diag_check *c;

    if (!r || r->count >= MW_DIAG_MAX_CHECKS)
        return;
    c = &r->checks[r->count++];
    c->name = name;
    c->status = status;
    (void)snprintf(c->detail, sizeof c->detail, "%.191s",
                   detail ? detail : "");
    (void)snprintf(c->fix, sizeof c->fix, "%.191s", fix ? fix : "");
    if (status == MW_DIAG_PASS)
        r->passed++;
    else if (status == MW_DIAG_WARN)
        r->warned++;
    else
        r->failed++;
}

static int read_text(const char *path, char *out, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n;
    size_t used = 0;

    if (!out || cap == 0)
        return 0;
    out[0] = '\0';
    if (fd < 0)
        return -1;
    while (used + 1 < cap) {
        n = read(fd, out + used, cap - 1 - used);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        used += (size_t)n;
    }
    close(fd);
    out[used] = '\0';
    return (int)used;
}

static int find_in_path(const char *prog)
{
    const char *path = getenv("PATH");
    char buf[512];

    if (!path)
        path = "/usr/sbin:/usr/bin:/sbin:/bin";
    while (*path) {
        const char *end = strchr(path, ':');
        size_t n = end ? (size_t)(end - path) : strlen(path);

        if (n > 0 && n + strlen(prog) + 2 < sizeof buf) {
            memcpy(buf, path, n);
            buf[n] = '/';
            snprintf(buf + n + 1, sizeof buf - n - 1, "%s", prog);
            if (access(buf, X_OK) == 0)
                return 1;
        }
        if (!end)
            break;
        path = end + 1;
    }
    {
        static const char *const fixed[] = { "/usr/sbin/", "/sbin/",
                                             "/usr/bin/", "/bin/" };
        size_t i;

        for (i = 0; i < sizeof fixed / sizeof fixed[0]; i++) {
            int n = snprintf(buf, sizeof buf, "%s%s", fixed[i], prog);

            if (n > 0 && (size_t)n < sizeof buf &&
                access(buf, X_OK) == 0)
                return 1;
        }
    }
    return 0;
}

#ifndef _WIN32
/* Read-only `nft list tables` capture for doctor's firewall triage check. */
static int nft_tables_capture(const char *prog, char *out, size_t cap)
{
    int pfd[2];
    pid_t pid;
    int status = 0;
    int overflow = 0;
    char *argv[4];

    if (!out || cap == 0 || !prog || !prog[0])
        return -1;
    out[0] = '\0';
    if (pipe(pfd) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        (void)close(pfd[0]);
        (void)close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        int nul;

        (void)close(pfd[0]);
        nul = open("/dev/null", O_WRONLY);
        if (dup2(pfd[1], STDOUT_FILENO) < 0 ||
            (nul >= 0 && dup2(nul, STDERR_FILENO) < 0)) {
            if (nul >= 0)
                (void)close(nul);
            _exit(126);
        }
        (void)close(pfd[1]);
        if (nul >= 0)
            (void)close(nul);
        argv[0] = (char *)prog;
        argv[1] = (char *)"list";
        argv[2] = (char *)"tables";
        argv[3] = NULL;
        execvp(prog, argv);
        _exit(127);
    }
    (void)close(pfd[1]);
    if (mw_exec_finish(pid, pfd[0], out, cap, &overflow,
                       MW_EXEC_DEFAULT_TIMEOUT_MS, &status) != MW_OK ||
        overflow || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return -1;
    return 0;
}

static void nft_tables_check(mw_diag_report *r, const char *prog)
{
    char out[4096];
    char names[512];
    char detail[512];
    const char *p;
    size_t ni = 0;
    int count = 0;
    int product = 0;
    int malformed = 0;

    names[0] = '\0';
    if (nft_tables_capture(prog, out, sizeof out) != 0) {
        set_check(r, "nft tables", MW_DIAG_WARN,
                  "cannot read nftables tables (needs root/CAP_NET_ADMIN?)",
                  "Run as root: sudo " MW_PRODUCT_SLUG "ctl doctor");
        return;
    }
    p = out;
    while (*p != '\0') {
        const char *line = p;
        const char *end = strchr(p, '\n');
        const char *q;
        char tok[3][64];
        int ntok = 0;

        if (!end)
            end = p + strlen(p);
        p = *end == '\n' ? end + 1 : end;
        while (line < end && (*line == ' ' || *line == '\t'))
            line++;
        while (end > line &&
               (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r'))
            end--;
        if (line == end)
            continue;
        q = line;
        while (q < end) {
            const char *t;

            while (q < end && (*q == ' ' || *q == '\t'))
                q++;
            if (q == end)
                break;
            t = q;
            while (q < end && *q != ' ' && *q != '\t')
                q++;
            if (ntok >= 3 || (size_t)(q - t) >= sizeof tok[0]) {
                malformed = 1;
                break;
            }
            memcpy(tok[ntok], t, (size_t)(q - t));
            tok[ntok][q - t] = '\0';
            ntok++;
        }
        if (malformed)
            break;
        if (ntok != 3 || strcmp(tok[0], "table") != 0) {
            malformed = 1;
            break;
        }
        count++;
        if (strcmp(tok[1], "inet") == 0 &&
            strcmp(tok[2], MW_PRODUCT_SLUG) == 0)
            product = 1;
        if (ni + 1 < sizeof names) {
            int n = snprintf(names + ni, sizeof names - ni, "%s%s %s",
                             ni ? ", " : "", tok[1], tok[2]);

            if (n > 0 && (size_t)n < sizeof names - ni)
                ni += (size_t)n;
        }
    }
    if (malformed) {
        set_check(r, "nft tables", MW_DIAG_FAIL,
                  "unexpected output from 'nft list tables'",
                  "Check the nftables package/version and rerun doctor");
        return;
    }
    if (product) {
        (void)snprintf(detail, sizeof detail,
                       "product table present; tables: %.440s",
                       names[0] ? names : "none");
        set_check(r, "nft tables", MW_DIAG_PASS, detail, "");
    } else if (count > 0) {
        (void)snprintf(detail, sizeof detail,
                       "product table absent; tables: %.460s", names);
        set_check(r, "nft tables", MW_DIAG_WARN, detail,
                  "If still offline, see docs/RECOVERY.md: a stopped VPN can"
                  " leave its own table (e.g. inet sing-box); delete only that"
                  " table, never flush ruleset");
    } else {
        set_check(r, "nft tables", MW_DIAG_PASS,
                  "no nftables tables installed", "");
    }
}
#endif

static int manifest_info(const char *path, char *detail, size_t cap,
                         int *id_ok)
{
    char buf[4096];
    const char *p;
    char host[512];
    size_t n = 0;

    if (id_ok)
        *id_ok = 0;
    if (read_text(path, buf, sizeof buf) <= 0)
        return 0;
    if (id_ok) {
        static const char *const keys[2] = { "allowed_origins",
                                             "allowed_extensions" };
        size_t ki;

        for (ki = 0; ki < 2 && !*id_ok; ki++) {
            const char *k = strstr(buf, keys[ki]);
            const char *open, *close, *q, *v, *e;
            size_t n2, vi;
            int placeholder = 0;

            if (!k)
                continue;
            open = strchr(k, '[');
            if (!open)
                continue;
            q = strchr(k, '"');
            if (!q)
                continue;
            close = strchr(open, ']');
            if (!close)
                continue;
            /* For '"key": "..."' skip the key's own quoted name and find
             * the opening quote after the colon/bracket. */
            if (q < open)
                q = strchr(open, '"');
            if (!q || q > close)
                continue;
            v = q + 1;
            e = strchr(v, '"');
            if (!e || e > close)
                continue;
            n2 = (size_t)(e - v);
            if (n2 == 0 || v[0] == '@')
                continue;
            for (vi = 0; vi + 4 <= n2; vi++)
                if (memcmp(v + vi, "@MW_", 4) == 0)
                    placeholder = 1;
            if (placeholder)
                continue;
            if (ki == 0) {
                if (n2 > 19 && strncmp(v, "chrome-extension://", 19) == 0 &&
                    n2 - 19 >= 16)
                    *id_ok = 1;
            } else if (n2 >= 8) {
                *id_ok = 1;
            }
        }
    }
    p = strstr(buf, "\"path\"");
    if (p) {
        p = strchr(p + 6, '"');
        if (p) {
            p++;
            while (*p && *p != '"' && n + 1 < sizeof host)
                host[n++] = *p++;
            host[n] = '\0';
        }
    }
    if (n == 0 || access(host, X_OK) != 0) {
        (void)snprintf(detail, cap, "%.240s points at a missing helper", path);
        return -1;
    }
    (void)snprintf(detail, cap, "%.240s -> %.200s", path, host);
    return 1;
}

enum allow_list_result {
    ALLOW_LIST_OK = 0,
    ALLOW_LIST_NOT_LISTED,
    ALLOW_LIST_MALFORMED,
    ALLOW_LIST_TOO_MANY,
    ALLOW_LIST_UNREADABLE
};

/* Mirrors the daemon's users.conf grammar (leading/trailing whitespace,
 * blank/# lines, decimal uid + optional trailing comment, 128-byte line
 * limit, at most 256 unique uids) so doctor cannot pass a file the daemon
 * refuses or reject one the daemon accepts. */
static enum allow_list_result allow_list_check(const char *path,
                                               unsigned long want,
                                               int *listed)
{
    FILE *fp;
    char line[128];
    unsigned long seen[256];
    size_t count = 0;

    *listed = 0;
    fp = fopen(path, "r");
    if (!fp)
        return ALLOW_LIST_UNREADABLE;
    while (fgets(line, sizeof line, fp)) {
        char *p = line;
        char *end;
        unsigned long v;

        if (!strchr(line, '\n') && !feof(fp)) {
            (void)fclose(fp);
            return ALLOW_LIST_MALFORMED;
        }
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '\0' || *p == '\n' || *p == '\r' || *p == '#')
            continue;
        errno = 0;
        v = strtoul(p, &end, 10);
        if (errno != 0 || end == p || v > 4294967294UL) {
            (void)fclose(fp);
            return ALLOW_LIST_MALFORMED;
        }
        while (*end == ' ' || *end == '\t' || *end == '\r' ||
               *end == '\n')
            end++;
        if (*end != '\0' && *end != '#') {
            (void)fclose(fp);
            return ALLOW_LIST_MALFORMED;
        }
        if (count >= 256) {
            (void)fclose(fp);
            return ALLOW_LIST_TOO_MANY;
        }
        {
            size_t i;

            for (i = 0; i < count; i++) {
                if (seen[i] == v) {
                    (void)fclose(fp);
                    return ALLOW_LIST_MALFORMED;
                }
            }
        }
        seen[count++] = v;
        if (v == want)
            *listed = 1;
    }
    if (ferror(fp)) {
        (void)fclose(fp);
        return ALLOW_LIST_UNREADABLE;
    }
    (void)fclose(fp);
    return *listed ? ALLOW_LIST_OK : ALLOW_LIST_NOT_LISTED;
}

const char *mw_diag_status_name(mw_diag_status status)
{
    return status == MW_DIAG_PASS ? "PASS"
           : status == MW_DIAG_WARN ? "WARN" : "FAIL";
}

void mw_diag_run(mw_diag_report *r)
{
    mw_diag_run_for(r, NULL);
}

void mw_diag_run_for(mw_diag_report *r, const char *socket_path)
{
    char sock[512], users[512], resolv[512], config[512], detail[512];
    char buf[4096];
    char resolvedir[256];
    char data_default[256];
    const char *man_override = getenv("MW_DIAG_MANIFEST");
    const char *nft_ok;
    struct stat st;
    int rc, found = 0, broken = 0, readable = 0, existing = 0;
    mw_ipc_conn *conn = NULL;

    if (!r)
        return;
    memset(r, 0, sizeof *r);
    if (socket_path && socket_path[0])
        (void)snprintf(sock, sizeof sock, "%s", socket_path);
    else
        (void)snprintf(sock, sizeof sock, "%s", env_or("MW_DIAG_SOCKET",
            "/run/" MW_PRODUCT_SLUG "/daemon.sock"));
    (void)snprintf(users, sizeof users, "%s", env_or("MW_DIAG_USERS",
        "/etc/" MW_PRODUCT_SLUG "/users.conf"));
    (void)snprintf(resolv, sizeof resolv, "%s",
                   env_or("MW_DIAG_RESOLV", "/etc/resolv.conf"));
    (void)snprintf(data_default, sizeof data_default, "/var/lib/%s",
                   MW_PRODUCT_SLUG);
    (void)snprintf(config, sizeof config, "%s", env_or("MW_DIAG_CONFIG",
        "/var/lib/" MW_PRODUCT_SLUG "/settings.conf"));

    rc = mw_ipc_client_connect_timeout(sock, 150, &conn);
    if (rc == MW_OK) {
        mw_ipc_conn_close(conn);
        set_check(r, "Service active", MW_DIAG_PASS,
                  "daemon socket accepts connections", "");
    } else {
        (void)snprintf(detail, sizeof detail, "daemon socket %.180s: %.180s",
                       sock, mw_strerror(rc));
        set_check(r, "Service active", MW_DIAG_FAIL, detail,
                  "Start the daemon: sudo systemctl start " MW_PRODUCT_SLUG
                  ".service (or run the packaged daemon)");
    }

    if (lstat(sock, &st) == 0 && S_ISSOCK(st.st_mode) &&
        (st.st_mode & 07777) == 0666) {
        (void)snprintf(detail, sizeof detail, "%.200s mode %04o", sock,
                       (unsigned)(st.st_mode & 07777));
        set_check(r, "Socket permissions", MW_DIAG_PASS, detail, "");
    } else if (lstat(sock, &st) == 0) {
        (void)snprintf(detail, sizeof detail,
                       "%.180s mode %04o (expected socket 0666)", sock,
                       (unsigned)(st.st_mode & 07777));
        set_check(r, "Socket permissions", MW_DIAG_FAIL, detail,
                  "Reinstall the service unit: runtime directory 0755 and "
                  "daemon socket 0666 owned by root");
    } else {
        set_check(r, "Socket permissions", MW_DIAG_FAIL,
                  "socket does not exist", "Start the daemon service first");
    }

    {
        const char *u = getenv("MW_DIAG_UID");
        unsigned long uid = (unsigned long)geteuid();
        const char *dev_uid = getenv("MW_DIAG_DAEMON_UID");
        uid_t allowed_owner = dev_uid && dev_uid[0] ?
                              (uid_t)strtoul(dev_uid, NULL, 10) : 0;
        int listed = 0;

        if (u && u[0])
            uid = strtoul(u, NULL, 10);
        if (stat(users, &st) != 0) {
            set_check(r, "Allow-list", MW_DIAG_WARN,
                      "no users.conf; only root and the daemon uid may connect",
                      "Create /etc/" MW_PRODUCT_SLUG "/users.conf with your "
                      "uid and restart the daemon");
        } else if (!S_ISREG(st.st_mode) || (st.st_mode & 0022) != 0 ||
                   (st.st_uid != 0 && st.st_uid != allowed_owner)) {
            set_check(r, "Allow-list", MW_DIAG_FAIL,
                      "users.conf must be a regular root/daemon-owned file, "
                      "not group/world writable",
                      "chown root:root and chmod 0644 the allow-list file");
        } else {
            enum allow_list_result ar = allow_list_check(users, uid, &listed);

            if (ar == ALLOW_LIST_OK || (uid == 0 && listed == 0 &&
                                        ar == ALLOW_LIST_NOT_LISTED))
                set_check(r, "Allow-list", MW_DIAG_PASS,
                          "current uid is allowed", "");
            else if (ar == ALLOW_LIST_NOT_LISTED)
                set_check(r, "Allow-list", MW_DIAG_FAIL,
                          "current uid is not listed",
                          "Add your numeric uid to /etc/" MW_PRODUCT_SLUG
                          "/users.conf and restart the daemon");
            else if (ar == ALLOW_LIST_TOO_MANY)
                set_check(r, "Allow-list", MW_DIAG_FAIL,
                          "users.conf has more than 256 uids",
                          "Remove extra uids from /etc/" MW_PRODUCT_SLUG
                          "/users.conf and restart the daemon");
            else if (ar == ALLOW_LIST_MALFORMED)
                set_check(r, "Allow-list", MW_DIAG_FAIL,
                          "users.conf contains invalid or duplicate uids",
                          "Fix malformed, overlong or duplicate lines in "
                          "/etc/" MW_PRODUCT_SLUG "/users.conf");
            else
                set_check(r, "Allow-list", MW_DIAG_FAIL,
                          "users.conf is unreadable",
                          "Check file permissions on the allow-list file");
        }
    }

    nft_ok = getenv("MW_DIAG_NFT");
    if ((nft_ok && nft_ok[0]) || find_in_path("nft")) {
        const char *prog = nft_ok && nft_ok[0] ? nft_ok : "nft";

        set_check(r, "nft present", MW_DIAG_PASS,
                  nft_ok && nft_ok[0] ? nft_ok : "nft found on PATH", "");
#ifndef _WIN32
        nft_tables_check(r, prog);
#else
        (void)prog;
        set_check(r, "nft tables", MW_DIAG_WARN, "not checked on Windows",
                  "Inspect Windows Filtering Platform rules with netsh or the"
                  " app");
#endif
    } else {
        set_check(r, "nft present", MW_DIAG_FAIL,
                  "nft executable not found",
                  "Install nftables (sudo apt install nftables)");
#ifndef _WIN32
        set_check(r, "nft tables", MW_DIAG_WARN, "not checked: nft not found",
                  "Install nftables (sudo apt install nftables)");
#else
        set_check(r, "nft tables", MW_DIAG_WARN, "not checked on Windows",
                  "Inspect Windows Filtering Platform rules with netsh or the"
                  " app");
#endif
    }

    rc = read_text(resolv, buf, sizeof buf);
    if (rc < 0) {
        set_check(r, "resolv.conf mode", MW_DIAG_FAIL,
                  "cannot read resolv.conf",
                  "Check /etc/resolv.conf exists and is readable");
    } else {
        int have = 0;
        int local = 1;
        char external[128] = "";
        const char *line = buf;

        while (*line) {
            const char *eol = strchr(line, '\n');
            size_t llen = eol ? (size_t)(eol - line) : strlen(line);

            if (llen > 10 && strncmp(line, "nameserver", 10) == 0 &&
                (line[10] == ' ' || line[10] == '\t')) {
                char tok[128];
                size_t n2 = 0;
                const char *q = line + 10;
                const char *qend = line + llen;
                mw_public_ip ip;

                while (q < qend && (*q == ' ' || *q == '\t'))
                    q++;
                while (q < qend && *q != ' ' && *q != '\t' && *q != '#' &&
                       n2 + 1 < sizeof tok)
                    tok[n2++] = *q++;
                tok[n2] = '\0';
                {
                    char *colon = strchr(tok, ':');

                    if (colon && strchr(colon + 1, ':') == NULL) {
                        char *endp = NULL;
                        long v;

                        errno = 0;
                        v = strtol(colon + 1, &endp, 10);
                        if (errno == 0 && endp && *endp == '\0' &&
                            v > 0 && v < 65536)
                            *colon = '\0';
                    }
                }
                if (mw_ip_parse(tok, strlen(tok), &ip) == MW_OK) {
                    int is_local =
                        (ip.family == MW_IP_V4 &&
                         (strcmp(ip.address, "127.0.0.1") == 0 ||
                          strcmp(ip.address, "127.0.0.53") == 0)) ||
                        (ip.family == MW_IP_V6 &&
                         strcmp(ip.address, "::1") == 0);

                    have = 1;
                    if (!is_local) {
                        local = 0;
                        if (!external[0])
                            (void)snprintf(external, sizeof external, "%s",
                                           tok[0] ? tok : "invalid");
                    }
                }
            }
            if (!eol)
                break;
            line = eol + 1;
        }
        if (have && local)
            set_check(r, "resolv.conf mode", MW_DIAG_PASS,
                      "points at a loopback/local DNS forwarder", "");
        else if (have) {
            char dline[192];

            (void)snprintf(dline, sizeof dline,
                           "includes non-local nameserver %.100s",
                           external[0] ? external : "unknown");
            set_check(r, "resolv.conf mode", MW_DIAG_WARN, dline,
                      "Remove external nameservers or enable DNS takeover in "
                      "Settings -> DNS");
        }
        else
            set_check(r, "resolv.conf mode", MW_DIAG_WARN,
                      "not using a loopback/local forwarder",
                      "Enable DNS takeover in Settings -> DNS if you want "
                      "enforced DNS; otherwise keep the system resolver");
    }

    (void)snprintf(resolvedir, sizeof resolvedir, "%s",
                   env_or("MW_DIAG_NET_DIR", "/run/NetworkManager"));
    if (stat(resolvedir, &st) == 0 && S_ISDIR(st.st_mode))
        set_check(r, "NetworkManager/resolved", MW_DIAG_PASS,
                  "NetworkManager detected", "");
    else if (stat(env_or("MW_DIAG_RESOLVED_DIR", "/run/systemd/resolve"),
                  &st) == 0 && S_ISDIR(st.st_mode))
        set_check(r, "NetworkManager/resolved", MW_DIAG_PASS,
                  "systemd-resolved detected", "");
    else
        set_check(r, "NetworkManager/resolved", MW_DIAG_WARN,
                  "neither detected",
                  "Keep resolv.conf writable for DNS takeover or enable your "
                  "network manager's resolver integration");

    if (stat(env_or("MW_DIAG_DBUS", "/run/dbus/system_bus_socket"),
             &st) == 0) {
        set_check(r, "Timezone backend", MW_DIAG_PASS,
                  "D-Bus system bus available for timedated", "");
    } else {
        set_check(r, "Timezone backend", MW_DIAG_FAIL,
                  "D-Bus system bus socket missing",
                  "Start dbus/timedated; per-app TZ environment still works");
    }

    {
        char manifests[10][600];
        size_t n = 0, i;
        int id_any = 0;

        if (man_override && man_override[0]) {
            (void)snprintf(manifests[n++], sizeof manifests[0], "%s",
                           man_override);
        } else {
            const char *lib_override = getenv("MW_DIAG_LIB_PARENT");

            if (lib_override && lib_override[0]) {
                (void)snprintf(manifests[n++], sizeof manifests[0],
                               "%.200s/mozilla/native-messaging-hosts/"
                               MW_PRODUCT_SLUG "_native_host.json",
                               lib_override);
            } else {
                const char *base[5] = {
                    "/etc/opt/chrome/native-messaging-hosts/" MW_PRODUCT_SLUG
                    "_native_host.json",
                    "/etc/chromium/native-messaging-hosts/" MW_PRODUCT_SLUG
                    "_native_host.json",
                    "/usr/lib/mozilla/native-messaging-hosts/" MW_PRODUCT_SLUG
                    "_native_host.json",
                    "/usr/lib64/mozilla/native-messaging-hosts/" MW_PRODUCT_SLUG
                    "_native_host.json",
                    "/usr/local/lib/mozilla/native-messaging-hosts/"
                    MW_PRODUCT_SLUG "_native_host.json"
                };

                for (i = 0; i < sizeof base / sizeof base[0] && n < 9; i++)
                    (void)snprintf(manifests[n++], sizeof manifests[0], "%s",
                                   base[i]);
            }
        }
        (void)snprintf(detail, sizeof detail, "%s", "no native-messaging "
                       "manifests installed");
        for (i = 0; i < n; i++) {
            const char *m = manifests[i];
            int id_ok = 0;

            if (access(m, F_OK) != 0)
                continue;
            existing++;
            rc = manifest_info(m, detail, sizeof detail, &id_ok);
            if (id_ok)
                id_any = 1;
            if (rc < 0)
                broken++;
            else if (rc > 0)
                found++;
        }
        if (broken)
            set_check(r, "Native messaging manifests", MW_DIAG_FAIL,
                      "a manifest points at a missing helper",
                      "Reinstall the package so the helper and manifests match");
        else if (!existing)
            set_check(r, "Native messaging manifests", MW_DIAG_WARN,
                      "not installed (source build)",
                      "Install the package or copy the native host manifests "
                      "and helper into the browser locations");
        else if (found)
            set_check(r, "Native messaging manifests", MW_DIAG_PASS,
                      "manifests point at the installed helper", "");
        else
            set_check(r, "Native messaging manifests", MW_DIAG_FAIL,
                      "manifests are unreadable or malformed",
                      "Reinstall the package so manifests point at "
                      MW_PRODUCT_SLUG "-native-host");
        if (id_any)
            set_check(r, "Extension id set", MW_DIAG_PASS,
                      "browser extension id/origin is configured", "");
        else
            set_check(r, "Extension id set", MW_DIAG_WARN,
                      "no manifest with an extension id found",
                      "Install the package; unpacked builds must load the "
                      "generated manifests with the extension id");
    }

    {
        char paths[4][512];
        const char *names[4] = { "settings.conf", "profiles.conf",
                                 "rules.conf", "apps.conf" };
        size_t i;
        int denied = 0;

        existing = 0;
        readable = 0;
        (void)snprintf(paths[0], sizeof paths[0], "%s", config);
        for (i = 1; i < 4; i++) {
            char dir[512];

            (void)snprintf(dir, sizeof dir, "%s", config);
            {
                char *slash = strrchr(dir, '/');

                if (slash)
                    *slash = '\0';
            }
            (void)snprintf(paths[i], sizeof paths[i], "%.460s/%s", dir,
                           names[i]);
        }
        for (i = 0; i < 4; i++) {
            struct stat cst;

            if (stat(paths[i], &cst) != 0) {
                if (errno == EACCES || errno == EPERM)
                    denied = 1;
                continue;
            }
            existing = 1;
            if (S_ISREG(cst.st_mode))
                readable++;
        }
        if (readable > 0)
            set_check(r, "Config files readable", MW_DIAG_PASS,
                      "config/data files exist and are regular files", "");
        else if (existing)
            set_check(r, "Config files readable", MW_DIAG_FAIL,
                      "config/data paths exist but are not regular files",
                      "Check ownership/permissions under the daemon data dir");
        else if (denied)
            set_check(r, "Config files readable", MW_DIAG_WARN,
                      "state dir is root-only; cannot inspect config files "
                      "as this user",
                      "Run with sudo to inspect config/data files, or use "
                      "the app Health panel");
        else
            set_check(r, "Config files readable", MW_DIAG_WARN,
                      "no config files yet",
                      "Start the daemon and save settings to create them");
    }
}

static int match_v4(const char *s, size_t *len)
{
    size_t i = 0, groups = 0;
    mw_public_ip ip;

    while (groups < 4) {
        size_t digits = 0;

        while (s[i] >= '0' && s[i] <= '9' && digits < 3) {
            i++;
            digits++;
        }
        if (digits == 0)
            return 0;
        if (s[i] >= '0' && s[i] <= '9')
            return 0;
        groups++;
        if (groups < 4) {
            if (s[i] != '.')
                return 0;
            i++;
        }
    }
    if (mw_ip_parse(s, i, &ip) != MW_OK || ip.family != MW_IP_V4)
        return 0;
    *len = i;
    return 1;
}

static int hexish(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static int match_v6(const char *s, size_t *len)
{
    size_t max = 0, n;
    mw_public_ip ip;

    while (max < 45 &&
           (hexish(s[max]) || s[max] == ':' || s[max] == '.'))
        max++;
    for (n = max; n >= 2; n--) {
        char tmp[64];

        memcpy(tmp, s, n);
        tmp[n] = '\0';
        while (n > 2 && tmp[n - 1] == '.')
            tmp[--n] = '\0';
        if (strchr(tmp, ':') != NULL &&
            mw_ip_parse(tmp, strlen(tmp), &ip) == MW_OK &&
            ip.family == MW_IP_V6) {
            *len = strlen(tmp);
            return *len > 0;
        }
    }
    return 0;
}

void mw_diag_redact_ips(const char *in, char *out, size_t cap)
{
    size_t oi = 0;
    const char *p = in ? in : "";

    if (!out || cap == 0)
        return;
    while (*p && oi + 1 < cap) {
        size_t len = 0;

        if (*p >= '0' && *p <= '9' && match_v4(p, &len)) {
            const char *rep = "<redacted-ip>";

            while (*rep && oi + 1 < cap)
                out[oi++] = *rep++;
            p += len;
            continue;
        }
        if ((hexish(*p) || *p == ':') && match_v6(p, &len)) {
            const char *rep = "<redacted-ip>";

            while (*rep && oi + 1 < cap)
                out[oi++] = *rep++;
            p += len;
            continue;
        }
        out[oi++] = *p++;
    }
    out[oi] = '\0';
}

static void filter_log_tail(const char *in, char *out, size_t cap)
{
    size_t oi = 0;
    const char *p = in ? in : "";

    if (!out || cap == 0)
        return;
    while (*p) {
        const char *end = strchr(p, '\n');
        size_t len = end ? (size_t)(end - p + 1) : strlen(p);
        char line[2048];
        size_t cp = len < sizeof line - 1 ? len : sizeof line - 1;

        memcpy(line, p, cp);
        line[cp] = '\0';
        if (len < sizeof line && strstr(line, "site check:") == NULL &&
            strstr(line, "site history") == NULL && oi + len + 1 < cap) {
            memcpy(out + oi, line, len);
            oi += len;
        }
        if (!end)
            break;
        p = end + 1;
    }
    out[oi] = '\0';
}

int mw_diag_bundle_format(const mw_diag_bundle_input *in, char *out,
                          size_t cap)
{
    char state[2048], ifaces[2048], rules[1024], logs[MW_DIAG_BUNDLE_MAX];
    char filtered[MW_DIAG_BUNDLE_MAX];
    int n;

    if (!in || !out || cap == 0)
        return 0;
    filter_log_tail(in->log_tail ? in->log_tail : "", filtered,
                    sizeof filtered);
    if (in->include_ips) {
        (void)snprintf(state, sizeof state, "%s",
                       in->state_summary ? in->state_summary : "");
        (void)snprintf(ifaces, sizeof ifaces, "%s",
                       in->interfaces ? in->interfaces : "");
        (void)snprintf(rules, sizeof rules, "%s",
                       in->ruleset_summary ? in->ruleset_summary : "");
        (void)snprintf(logs, sizeof logs, "%s", filtered);
    } else {
        mw_diag_redact_ips(in->state_summary ? in->state_summary : "", state,
                           sizeof state);
        mw_diag_redact_ips(in->interfaces ? in->interfaces : "", ifaces,
                           sizeof ifaces);
        mw_diag_redact_ips(in->ruleset_summary ? in->ruleset_summary : "",
                           rules, sizeof rules);
        mw_diag_redact_ips(filtered, logs, sizeof logs);
    }
    n = snprintf(out, cap,
        "%s diagnostics (redacted%s)\n"
        "ui_version=%s\ndaemon_version=%s\n"
        "--- state ---\n%s\n"
        "--- interfaces ---\n%s\n"
        "--- ruleset summary ---\n%s\n"
        "--- last log lines ---\n%s\n",
        MW_PRODUCT_NAME, in->include_ips ? ", IPs included by user choice" :
        ", IPs removed", in->ui_version ? in->ui_version : mw_version(),
        in->daemon_version && in->daemon_version[0] ? in->daemon_version :
        "unknown", state,
        ifaces[0] ? ifaces : "(none)",
        rules[0] ? rules : "(unknown)", logs);
    if (n < 0)
        return 0;
    if ((size_t)n >= cap) {
        if (cap > 4)
            memcpy(out + cap - 4, "...", 4);
        return 0;
    }
    return 1;
}
