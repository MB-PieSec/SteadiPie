/* systemd-resolved takeover through resolvectl (M4.2b). Two pieces: a parser
 * for the kernel's default-route tables and a fork/exec of one documented CLI
 * verb per link. Nothing is parsed out of resolvectl's output: exit status is
 * the interface, because its human-readable text is not one. */

#define _GNU_SOURCE

#include <mw/resolved.h>
#include <mw/mem.h>
#include <mw/mono.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define MW_ROUTE_BUF     8192
#define MW_NS_MAX        64
#define MW_RESOLVECTL    "resolvectl"
#define MW_POLICY_TIMEOUT_MS 500
#define MW_POLICY_MAX_READS 64
#define MW_RESOLVED_STATE_MAGIC "MWRS1"
#define MW_RESOLVED_STATE_MAX   16384

struct resolved_link {
    char name[MW_IFNAME_MAX];
    char prior[MW_RESOLVED_MAX_PRIOR][MW_RESOLVED_SERVER_MAX];
    size_t prior_count;
};

struct mw_resolved {
    char nameserver[MW_NS_MAX];
    struct resolved_link links[MW_RESOLVED_MAX_LINKS];
    size_t count;
    int state_fd;
};

/* Runs argv without a shell, like the nft backend. A missing resolvectl shows
 * up as exit 127 from the child.
 * shortcut: no timeout — a wedged resolved blocks the daemon until it answers;
 * add a reap timer if that is ever observed in the field. */
static mw_err run(const char *const argv[])
{
    pid_t pid;
    int status;

    pid = fork();
    if (pid < 0)
        return MW_ERR_IO;
    if (pid == 0) {
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return MW_ERR_IO;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? MW_OK : MW_ERR_IO;
}

static int write_all_fd(int fd, const char *p, size_t len)
{
    while (len > 0) {
        ssize_t w = write(fd, p, len);

        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return 0;
        p += (size_t)w;
        len -= (size_t)w;
    }
    return 1;
}

static int valid_state_field(const char *s, size_t len, size_t max,
                             int is_name)
{
    size_t i;

    if (len == 0 || len >= max || len > 255)
        return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];

        if (c <= 0x20 || c >= 0x7f || c == '/')
            return 0;
        if (is_name && c == '\t')
            return 0;
    }
    return 1;
}

static int state_temp_name(char *out, size_t cap, unsigned attempt)
{
    unsigned char rnd[8];
    unsigned long long v = 0;
    ssize_t got;
    int n;

    do {
        got = getrandom(rnd, sizeof rnd, 0);
    } while (got < 0 && errno == EINTR);
    if (got == (ssize_t)sizeof rnd)
        memcpy(&v, rnd, sizeof v);
    else
        v = ((unsigned long long)getpid() << 32) ^
            (unsigned long long)(size_t)out;
    v ^= (unsigned long long)attempt * 0x9e3779b97f4a7c15ULL;
    n = snprintf(out, cap, ".%s.tmp.%016llx", MW_RESOLVED_STATE_FILE, v);
    return n > 0 && (size_t)n < cap;
}

static mw_err state_remove(mw_resolved *r)
{
    if (!r || r->state_fd < 0)
        return MW_OK;
    if (unlinkat(r->state_fd, MW_RESOLVED_STATE_FILE, 0) != 0 &&
        errno != ENOENT)
        return MW_ERR_IO;
    return fsync(r->state_fd) == 0 ? MW_OK : MW_ERR_IO;
}

static mw_err state_save(mw_resolved *r)
{
    char buf[MW_RESOLVED_STATE_MAX];
    char tmp[96];
    size_t used;
    size_t i;
    size_t j;
    int n;
    int fd = -1;
    unsigned attempt;

    if (!r || r->state_fd < 0)
        return MW_OK;
    if (r->count == 0)
        return state_remove(r);
    if (r->count > MW_RESOLVED_MAX_LINKS)
        return MW_ERR_RANGE;
    n = snprintf(buf, sizeof buf, "%s\n", MW_RESOLVED_STATE_MAGIC);
    if (n < 0 || (size_t)n >= sizeof buf)
        return MW_ERR_RANGE;
    used = (size_t)n;
    for (i = 0; i < r->count; i++) {
        const struct resolved_link *l = &r->links[i];
        size_t nlen = strlen(l->name);

        if (!valid_state_field(l->name, nlen, MW_IFNAME_MAX, 1) ||
            l->prior_count > MW_RESOLVED_MAX_PRIOR || nlen >= sizeof buf - used)
            return MW_ERR_INVALID;
        memcpy(buf + used, l->name, nlen);
        used += nlen;
        for (j = 0; j < l->prior_count; j++) {
            size_t slen = strlen(l->prior[j]);

            if (!valid_state_field(l->prior[j], slen,
                                   MW_RESOLVED_SERVER_MAX, 0) ||
                used + 1 + slen + 1 > sizeof buf)
                return MW_ERR_INVALID;
            buf[used++] = '\t';
            memcpy(buf + used, l->prior[j], slen);
            used += slen;
        }
        if (used + 1 > sizeof buf)
            return MW_ERR_RANGE;
        buf[used++] = '\n';
    }
    for (attempt = 0; attempt < 64; attempt++) {
        if (!state_temp_name(tmp, sizeof tmp, attempt))
            return MW_ERR_RANGE;
        fd = openat(r->state_fd, tmp,
                    O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                    0600);
        if (fd >= 0)
            break;
        if (errno != EEXIST)
            return MW_ERR_IO;
    }
    if (fd < 0)
        return MW_ERR_IO;
    {
        struct stat st;
        int ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                 (st.st_uid == 0 || st.st_uid == geteuid()) &&
                 st.st_nlink == 1 && write_all_fd(fd, buf, used) &&
                 fchmod(fd, 0600) == 0 && fsync(fd) == 0;

        if (close(fd) != 0)
            ok = 0;
        if (!ok) {
            (void)unlinkat(r->state_fd, tmp, 0);
            return MW_ERR_IO;
        }
    }
    if (renameat(r->state_fd, tmp, r->state_fd, MW_RESOLVED_STATE_FILE) != 0) {
        (void)unlinkat(r->state_fd, tmp, 0);
        return MW_ERR_IO;
    }
    return fsync(r->state_fd) == 0 ? MW_OK : MW_ERR_DURABILITY;
}

static mw_err state_load(mw_resolved *r)
{
    char buf[MW_RESOLVED_STATE_MAX];
    struct stat st;
    size_t need;
    size_t got = 0;
    size_t magic_len = strlen(MW_RESOLVED_STATE_MAGIC);
    const char *p;
    const char *end;
    int fd;

    fd = openat(r->state_fd, MW_RESOLVED_STATE_FILE,
                O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return errno == ENOENT ? MW_OK : MW_ERR_IO;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (st.st_uid != 0 && st.st_uid != geteuid()) || st.st_nlink != 1 ||
        (st.st_mode & 0777) != 0600 || st.st_size < 0 ||
        (unsigned long long)st.st_size > sizeof buf) {
        (void)close(fd);
        return MW_ERR_INVALID;
    }
    need = (size_t)st.st_size;
    while (got < need) {
        ssize_t n = read(fd, buf + got, need - got);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        got += (size_t)n;
    }
    if (close(fd) != 0 || got != need)
        return MW_ERR_IO;
    if (need < magic_len + 1 || memcmp(buf, MW_RESOLVED_STATE_MAGIC,
                                       magic_len) != 0 ||
        buf[magic_len] != '\n')
        return MW_ERR_PARSE;
    p = buf + magic_len + 1;
    end = buf + need;
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        const char *line_end;
        const char *tab;
        struct resolved_link tmp;

        if (!nl)
            return MW_ERR_PARSE;
        line_end = nl;
        tab = memchr(p, '\t', (size_t)(line_end - p));
        {
            size_t nlen = (size_t)((tab ? tab : line_end) - p);

            if (!valid_state_field(p, nlen, MW_IFNAME_MAX, 1) ||
                r->count >= MW_RESOLVED_MAX_LINKS)
                return MW_ERR_PARSE;
        }
        memset(&tmp, 0, sizeof tmp);
        memcpy(tmp.name, p, (size_t)((tab ? tab : line_end) - p));
        p = tab ? tab + 1 : line_end;
        while (p < line_end) {
            const char *next = memchr(p, '\t', (size_t)(line_end - p));
            const char *tok_end = next ? next : line_end;
            size_t tlen = (size_t)(tok_end - p);

            if (tmp.prior_count >= MW_RESOLVED_MAX_PRIOR ||
                !valid_state_field(p, tlen, MW_RESOLVED_SERVER_MAX, 0))
                return MW_ERR_PARSE;
            memcpy(tmp.prior[tmp.prior_count], p, tlen);
            tmp.prior[tmp.prior_count][tlen] = '\0';
            tmp.prior_count++;
            p = next ? next + 1 : line_end;
        }
        r->links[r->count] = tmp;
        r->count++;
        p = nl + 1;
    }
    return MW_OK;
}

/* Reads `resolvectl dns <link>` on a pipe to remember the link's current DNS
 * list before overriding it. Only the stable header/token shape printed by
 * status_print_strv_ifindex() is accepted; anything unexpected makes apply
 * skip the link instead of risking an unrestorable change. */
static mw_err read_link_dns(const char *name, struct resolved_link *out)
{
    const char *argv[] = { MW_RESOLVECTL, "dns", NULL, NULL };
    int fds[2];
    pid_t pid;
    int status = 0;
    char buf[1024];
    size_t got = 0;
    int overflow = 0;
    const char *p;
    const char *rparen;

    if (!name || !out || !valid_state_field(name, strlen(name),
                                            MW_IFNAME_MAX, 1))
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);
    (void)snprintf(out->name, sizeof out->name, "%s", name);
    if (pipe2(fds, O_CLOEXEC) != 0)
        return MW_ERR_IO;
    argv[2] = name;
    pid = fork();
    if (pid < 0) {
        (void)close(fds[0]);
        (void)close(fds[1]);
        return MW_ERR_IO;
    }
    if (pid == 0) {
        (void)close(fds[0]);
        if (dup2(fds[1], STDOUT_FILENO) < 0)
            _exit(127);
        (void)close(fds[1]);
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    (void)close(fds[1]);
    for (;;) {
        char tmp[256];
        ssize_t r = read(fds[0], tmp, sizeof tmp);

        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        if (got + (size_t)r >= sizeof buf) {
            overflow = 1;
            continue;
        }
        memcpy(buf + got, tmp, (size_t)r);
        got += (size_t)r;
    }
    (void)close(fds[0]);
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return MW_ERR_IO;
    }
    if (overflow || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return MW_ERR_IO;
    buf[got] = '\0';
    p = buf;
    if (strncmp(p, "Link ", 5) != 0)
        return MW_ERR_PARSE;
    p += 5;
    if (*p < '0' || *p > '9')
        return MW_ERR_PARSE;
    while (*p >= '0' && *p <= '9')
        p++;
    if (*p != ' ' || p[1] != '(')
        return MW_ERR_PARSE;
    p += 2;
    rparen = strchr(p, ')');
    if (!rparen || (size_t)(rparen - p) != strlen(name) ||
        memcmp(p, name, (size_t)(rparen - p)) != 0 || rparen[1] != ':')
        return MW_ERR_PARSE;
    p = rparen + 2;
    while (*p != '\0') {
        const char *start;
        size_t len;

        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            p++;
        if (*p == '\0')
            break;
        start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' &&
               *p != '\n')
            p++;
        len = (size_t)(p - start);
        if (out->prior_count >= MW_RESOLVED_MAX_PRIOR ||
            !valid_state_field(start, len, MW_RESOLVED_SERVER_MAX, 0))
            return MW_ERR_PARSE;
        memcpy(out->prior[out->prior_count], start, len);
        out->prior[out->prior_count][len] = '\0';
        out->prior_count++;
    }
    return MW_OK;
}

/* Copies the next line of *text into buf and advances *text. 0 at the end. */
static int next_line(const char **text, char *buf, size_t cap)
{
    const char *nl;
    size_t len;

    if (!text || !*text || **text == '\0')
        return 0;
    nl = strchr(*text, '\n');
    len = nl ? (size_t)(nl - *text) : strlen(*text);
    if (len >= cap)
        len = cap - 1;
    memcpy(buf, *text, len);
    buf[len] = '\0';
    *text = nl ? nl + 1 : *text + strlen(*text);
    return 1;
}

static size_t add_link(char names[][MW_IFNAME_MAX], size_t max, size_t count,
                       const char *name)
{
    size_t i;

    if (name[0] == '\0')
        return count;
    for (i = 0; i < count; i++) {
        if (strcmp(names[i], name) == 0)
            return count;
    }
    if (count == max)
        return count; /* full: the extra link keeps its own DNS */
    (void)snprintf(names[count], MW_IFNAME_MAX, "%s", name);
    return count + 1;
}

/* /proc/net/route: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
 * The default route is destination 0 with mask 0; the UP flag and a real
 * interface keep out unreachable/throw routes. */
static size_t scan_v4(const char *text, char names[][MW_IFNAME_MAX], size_t max,
                      size_t count)
{
    char line[256];
    const char *p = text;

    while (next_line(&p, line, sizeof line)) {
        char iface[MW_IFNAME_MAX];
        unsigned long dest, flags, mask;

        if (sscanf(line, "%15s %lx %*x %lx %*x %*x %*x %lx", iface, &dest,
                   &flags, &mask) == 4 &&
            dest == 0 && mask == 0 && (flags & 0x1u) != 0 &&
            strcmp(iface, "lo") != 0)
            count = add_link(names, max, count, iface);
    }
    return count;
}

/* /proc/net/ipv6_route: Dest DestLen Src SrcLen Gateway Metric RefCnt Use Flags
 * Iface. The default route has destination :: and a zero prefix length; the
 * UP flag filters out the throw routes some managers install for ::/0. */
static size_t scan_v6(const char *text, char names[][MW_IFNAME_MAX], size_t max,
                      size_t count)
{
    char line[256];
    const char *p = text;

    while (next_line(&p, line, sizeof line)) {
        char dest[33];
        char iface[MW_IFNAME_MAX];
        unsigned len, flags;

        if (sscanf(line, "%32s %x %*32s %*x %*32s %*x %*x %*x %x %15s", dest,
                   &len, &flags, iface) == 4 &&
            len == 0 && strspn(dest, "0") == 32 && (flags & 0x1u) != 0 &&
            strcmp(iface, "lo") != 0)
            count = add_link(names, max, count, iface);
    }
    return count;
}

size_t mw_resolved_scan(const char *v4, const char *v6,
                        char names[][MW_IFNAME_MAX], size_t max)
{
    size_t count = 0;

    if (!names || max == 0)
        return 0;
    if (v4)
        count = scan_v4(v4, names, max, count);
    if (v6)
        count = scan_v6(v6, names, max, count);
    return count;
}

size_t mw_resolved_scan_routes(const void *buf, size_t len,
                               char names[][MW_IFNAME_MAX], size_t max,
                               size_t count)
{
    const struct nlmsghdr *nh;
    unsigned int rem;

    if (!buf || !names || max == 0)
        return count;
    if (len > 0xffffffffu)
        return count;
    if (count > max)
        count = max;
    rem = (unsigned int)len;
    for (nh = (const struct nlmsghdr *)buf; NLMSG_OK(nh, rem);
         nh = NLMSG_NEXT(nh, rem)) {
        const struct rtmsg *rtm;
        const struct rtattr *rta;
        unsigned int rta_len;
        unsigned int table;
        unsigned int oif = 0;
        int found_oif = 0;
        char ifname[IF_NAMESIZE];

        if (nh->nlmsg_type != RTM_NEWROUTE)
            continue;
        if (nh->nlmsg_len < NLMSG_LENGTH(sizeof *rtm))
            continue;
        rtm = (const struct rtmsg *)NLMSG_DATA(nh);
        if ((rtm->rtm_family != AF_INET && rtm->rtm_family != AF_INET6) ||
            rtm->rtm_type != RTN_UNICAST ||
            (rtm->rtm_scope != RT_SCOPE_UNIVERSE &&
             rtm->rtm_scope != RT_SCOPE_LINK) ||
            (rtm->rtm_flags & RTM_F_CLONED) != 0)
            continue;
        table = rtm->rtm_table;
        rta = (const struct rtattr *)RTM_RTA(rtm);
        rta_len = (unsigned int)((const char *)nh + nh->nlmsg_len -
                                 (const char *)rta);
        for (; RTA_OK(rta, rta_len); rta = RTA_NEXT(rta, rta_len)) {
            if (rta->rta_type == RTA_TABLE &&
                RTA_PAYLOAD(rta) == sizeof(unsigned int)) {
                memcpy(&table, RTA_DATA(rta), sizeof table);
            } else if (rta->rta_type == RTA_OIF &&
                       RTA_PAYLOAD(rta) == sizeof(unsigned int)) {
                memcpy(&oif, RTA_DATA(rta), sizeof oif);
                found_oif = 1;
            }
        }
        if (!found_oif || oif == 0 || table == RT_TABLE_UNSPEC ||
            table == RT_TABLE_MAIN || table == RT_TABLE_LOCAL ||
            table == RT_TABLE_DEFAULT)
            continue;
        if (!if_indextoname(oif, ifname) || strcmp(ifname, "lo") == 0)
            continue;
        count = add_link(names, max, count, ifname);
    }
    return count;
}

/* Reads non-main policy-route interfaces from rtnetlink. This supplements the
 * main-table /proc scan for policy-routed VPNs (e.g. Throne's split routes in
 * table 2022), which /proc/net/route does not expose. Failure is reported so
 * the daemon marks resolved state partial instead of claiming success. */
static mw_err scan_policy_routes(char names[][MW_IFNAME_MAX], size_t max,
                                 size_t *count)
{
    struct {
        struct nlmsghdr nlh;
        struct rtmsg rtm;
    } req;
    struct sockaddr_nl sa;
    char buf[MW_ROUTE_BUF];
    uint64_t deadline;
    uint64_t now;
    int fd;
    int reads;
    int done = 0;
    int interrupted = 0;

    if (!names || !count || *count > max || max == 0)
        return MW_ERR_INVALID;
    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return MW_ERR_IO;
    memset(&sa, 0, sizeof sa);
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        close(fd);
        return MW_ERR_IO;
    }
    memset(&req, 0, sizeof req);
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof req.rtm);
    req.nlh.nlmsg_type = RTM_GETROUTE;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = (unsigned int)getpid();
    req.rtm.rtm_family = AF_UNSPEC;
    if (sendto(fd, &req, req.nlh.nlmsg_len, 0, (struct sockaddr *)&sa,
               sizeof sa) != (ssize_t)req.nlh.nlmsg_len) {
        close(fd);
        return MW_ERR_IO;
    }
    deadline = mw_mono_ms() + MW_POLICY_TIMEOUT_MS;
    for (reads = 0; reads < MW_POLICY_MAX_READS && !done; reads++) {
        struct pollfd pfd;
        int wait_ms;
        int pr;
        ssize_t got;

        now = mw_mono_ms();
        if (now >= deadline) {
            close(fd);
            return MW_ERR_TIMEOUT;
        }
        wait_ms = (int)(deadline - now);
        if (wait_ms < 1)
            wait_ms = 1;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                reads--;
                continue;
            }
            close(fd);
            return MW_ERR_IO;
        }
        if (pr == 0) {
            close(fd);
            return MW_ERR_TIMEOUT;
        }
        got = recv(fd, buf, sizeof buf, MSG_TRUNC);
        if (got < 0) {
            if (errno == EINTR) {
                reads--;
                continue;
            }
            close(fd);
            return MW_ERR_IO;
        }
        if (got == 0 || (size_t)got > sizeof buf) {
            close(fd);
            return MW_ERR_IO;
        }
        {
            const struct nlmsghdr *nh;
            unsigned int rem = (unsigned int)got;

            for (nh = (const struct nlmsghdr *)buf; NLMSG_OK(nh, rem);
                 nh = NLMSG_NEXT(nh, rem)) {
                if ((nh->nlmsg_flags & NLM_F_DUMP_INTR) != 0)
                    interrupted = 1;
                if (nh->nlmsg_type == NLMSG_DONE)
                    done = 1;
                else if (nh->nlmsg_type == NLMSG_ERROR) {
                    struct nlmsgerr err;

                    if (nh->nlmsg_len >= NLMSG_LENGTH(sizeof err)) {
                        memcpy(&err, NLMSG_DATA(nh), sizeof err);
                        if (err.error != 0) {
                            close(fd);
                            return MW_ERR_IO;
                        }
                    }
                    done = 1;
                }
            }
        }
        *count = mw_resolved_scan_routes(buf, (size_t)got, names, max,
                                         *count);
    }
    close(fd);
    if (interrupted)
        return MW_ERR_IO;
    return done ? MW_OK : MW_ERR_TIMEOUT;
}

static mw_err read_proc(const char *path, char **out)
{
    char *buf;
    size_t n;
    FILE *f;

    *out = NULL;
    f = fopen(path, "r");
    if (!f)
        return MW_ERR_IO;
    buf = mw_calloc(1, MW_ROUTE_BUF);
    if (!buf) {
        fclose(f);
        return MW_ERR_NOMEM;
    }
    n = fread(buf, 1, MW_ROUTE_BUF - 1, f);
    fclose(f);
    buf[n] = '\0';
    *out = buf;
    return MW_OK;
}

mw_err mw_resolved_open(const char *nameserver, mw_resolved **out)
{
    mw_resolved *r;

    if (!nameserver || nameserver[0] == '\0' || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (strlen(nameserver) >= MW_NS_MAX)
        return MW_ERR_RANGE;
    r = mw_calloc(1, sizeof *r);
    if (!r)
        return MW_ERR_NOMEM;
    r->state_fd = -1;
    (void)snprintf(r->nameserver, sizeof r->nameserver, "%s", nameserver);
    *out = r;
    return MW_OK;
}

mw_err mw_resolved_bind_state(mw_resolved *r, int dir_fd)
{
    mw_err rc;
    int fd;

    if (!r || dir_fd < 0)
        return MW_ERR_INVALID;
    if (r->state_fd >= 0 || r->count != 0)
        return MW_ERR_INVALID;
    fd = fcntl(dir_fd, F_DUPFD_CLOEXEC, 0);
    if (fd < 0)
        return MW_ERR_IO;
    r->state_fd = fd;
    rc = state_load(r);
    if (rc != MW_OK) {
        r->count = 0;
        (void)close(r->state_fd);
        r->state_fd = -1;
    }
    return rc;
}

static mw_err run_restore_link(const struct resolved_link *l)
{
    const char *argv[MW_RESOLVED_MAX_PRIOR + 4];
    size_t argc = 0;
    size_t j;

    argv[argc++] = MW_RESOLVECTL;
    argv[argc++] = "dns";
    argv[argc++] = l->name;
    if (l->prior_count == 0)
        argv[argc++] = "";
    else {
        for (j = 0; j < l->prior_count; j++)
            argv[argc++] = l->prior[j];
    }
    argv[argc] = NULL;
    return run(argv);
}

static mw_err apply_links(mw_resolved *r, char names[][MW_IFNAME_MAX],
                          size_t found, unsigned *changed)
{
    size_t i;
    size_t j;
    mw_err err = MW_OK;
    unsigned n = 0;

    if (changed)
        *changed = 0;
    if (!r)
        return MW_ERR_INVALID;
    for (i = 0; i < found; i++) {
        const char *argv[5];
        int known = 0;
        struct resolved_link entry;
        mw_err rc;

        for (j = 0; j < r->count; j++) {
            if (strcmp(r->links[j].name, names[i]) == 0)
                known = 1;
        }
        /* Do not touch an unknown link we cannot record: revert must be able
         * to restore every link this call changes. */
        if (!known && r->count >= MW_RESOLVED_MAX_LINKS)
            continue;
        if (!known) {
            rc = read_link_dns(names[i], &entry);
            if (rc != MW_OK) {
                if (err == MW_OK)
                    err = rc;
                continue;
            }
            r->links[r->count] = entry;
            r->count++;
            rc = state_save(r);
            if (!mw_err_committed(rc)) {
                r->count--;
                if (err == MW_OK)
                    err = rc;
                continue;
            }
        }
        /* Known links are set again on every call, not just new ones: DHCP or
         * NetworkManager can replace a link's DNS after we set it. */
        argv[0] = MW_RESOLVECTL;
        argv[1] = "dns";
        argv[2] = names[i];
        argv[3] = r->nameserver;
        argv[4] = NULL;
        if (run(argv) != MW_OK) {
            if (!known) {
                /* If the override may have landed before failing, restore the
                 * saved list. If that also fails, keep the recorded link and
                 * persisted prior list so a later revert retries it. */
                if (run_restore_link(&entry) == MW_OK) {
                    r->count--;
                    rc = state_save(r);
                    if (!mw_err_committed(rc) && err == MW_OK)
                        err = rc;
                }
            }
            if (err == MW_OK)
                err = MW_ERR_IO;
            continue;
        }
        if (!known)
            n++;
    }
    if (changed)
        *changed = n;
    return err;
}

mw_err mw_resolved_apply_tables(mw_resolved *r, const char *v4_text,
                                const char *v6_text, unsigned *changed)
{
    char names[MW_RESOLVED_MAX_LINKS][MW_IFNAME_MAX];
    size_t found;

    if (changed)
        *changed = 0;
    if (!r)
        return MW_ERR_INVALID;
    found = mw_resolved_scan(v4_text, v6_text, names, MW_RESOLVED_MAX_LINKS);
    return apply_links(r, names, found, changed);
}

mw_err mw_resolved_apply(mw_resolved *r, unsigned *changed)
{
    char names[MW_RESOLVED_MAX_LINKS][MW_IFNAME_MAX];
    char *v4 = NULL;
    char *v6 = NULL;
    size_t count;
    size_t indexed;
    mw_err policy_rc;
    mw_err err;

    if (!r)
        return MW_ERR_INVALID;
    if (changed)
        *changed = 0;
    if (read_proc("/proc/net/route", &v4) != MW_OK)
        return MW_ERR_IO;
    (void)read_proc("/proc/net/ipv6_route", &v6); /* absent without IPv6 */
    count = mw_resolved_scan(
        v4, v6, names, MW_RESOLVED_MAX_LINKS);
    free(v4);
    free(v6);
    /* Supplement with policy-table routes; if this fails the caller sees an
     * error/partial state rather than an assumed complete takeover. */
    indexed = count;
    policy_rc = scan_policy_routes(names, MW_RESOLVED_MAX_LINKS, &indexed);
    count = indexed;
    err = apply_links(r, names, count, changed);
    if (err != MW_OK)
        return err;
    return policy_rc;
}

mw_err mw_resolved_revert(mw_resolved *r)
{
    mw_err err = MW_OK;
    size_t kept = 0;
    size_t i;

    if (!r)
        return MW_ERR_INVALID;
    for (i = 0; i < r->count; i++) {
        const struct resolved_link *l = &r->links[i];

        if (run_restore_link(l) != MW_OK) {
            /* A vanished interface has no transient DNS left to restore;
             * treating it as done prevents a deleted VPN link from wedging
             * every later stop/disable retry. Existing links stay tracked. */
            if (if_nametoindex(l->name) == 0)
                continue;
            /* Keep the link so a later revert can retry it. */
            if (kept != i)
                r->links[kept] = *l;
            kept++;
            err = MW_ERR_IO;
        }
    }
    r->count = kept;
    if (r->state_fd >= 0) {
        mw_err src = kept == 0 ? state_remove(r) : state_save(r);

        if (!mw_err_committed(src) && err == MW_OK)
            err = src;
    }
    return err;
}

size_t mw_resolved_link_count(const mw_resolved *r)
{
    return r ? r->count : 0;
}

void mw_resolved_close(mw_resolved *r)
{
    if (!r)
        return;
    if (r->state_fd >= 0)
        (void)close(r->state_fd);
    r->state_fd = -1;
    mw_memzero(r, sizeof *r);
    free(r);
}
