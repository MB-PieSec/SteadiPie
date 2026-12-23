/* Minimal DNS client used only to resolve the user's HTTPS endpoints while the
 * kill switch is applied. A normal getaddrinfo() opens an unmarked socket that
 * the blocked ruleset drops, so the daemon could never check its own IP again.
 * This speaks TCP to the system nameservers with the same mark the curl
 * callback sets. It is not a resolver for user traffic: no caching, no search
 * domains, no /etc/hosts. User traffic goes to the forwarder in src/net/dns.c
 * once the system resolver is pointed at it (M4.2). */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE /* SO_MARK and getrandom are behind __USE_MISC */

#include <mw/branding.h>
#include <mw/heartbeat.h>
#include <mw/dnsquery.h>
#include <mw/mono.h>
#include <mw/nft_rules.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MW_DNS_NS_MAX       3
#define MW_DNS_CONNECT_MS   800
#define MW_DNS_IO_MS        1500
#define MW_DNS_QUERY_BUDGET_MS 2000
#define MW_DNS_QUERY_MAX    512
#define MW_DNS_ANSWER_MAX   1400
#define MW_DNS_TYPE_A       1
#define MW_DNS_TYPE_AAAA    28
#define MW_DNS_SNAPSHOT_MAX 512

static mw_err wait_fd(int fd, short events, int timeout_ms, uint64_t deadline)
{
    struct pollfd pfd;
    int r, rem;

    pfd.fd = fd;
    pfd.events = events;
    for (;;) {
        if (!mw_mono_remaining_ms(deadline, &rem))
            return MW_ERR_TIMEOUT;
        if (timeout_ms < rem)
            rem = timeout_ms;
        pfd.revents = 0;
        mw_hb_tick();
        r = poll(&pfd, 1, rem);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            return MW_ERR_IO;
        if (r == 0)
            return MW_ERR_TIMEOUT;
        mw_hb_tick();
        return MW_OK;
    }
}

static mw_err write_full(int fd, const void *buf, size_t len, uint64_t deadline)
{
    const unsigned char *p = buf;

    while (len > 0) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);

        if (n > 0) {
            p += n;
            len -= (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            mw_err rc = wait_fd(fd, POLLOUT, MW_DNS_IO_MS, deadline);

            if (rc != MW_OK)
                return rc;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        return MW_ERR_IO;
    }
    return MW_OK;
}

static mw_err read_full(int fd, unsigned char *buf, size_t len, uint64_t deadline)
{
    size_t got = 0;

    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);

        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            mw_err rc = wait_fd(fd, POLLIN, MW_DNS_IO_MS, deadline);

            if (rc != MW_OK)
                return rc;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        return MW_ERR_IO; /* includes the peer closing early */
    }
    return MW_OK;
}

static mw_err connect_marked(int fd, const struct sockaddr *sa, socklen_t len,
                             uint64_t deadline)
{
    int flags = fcntl(fd, F_GETFL, 0);
    int err = 0;
    socklen_t elen = sizeof err;
    mw_err rc;

    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return MW_ERR_IO;
    if (connect(fd, sa, len) != 0) {
        if (errno != EINPROGRESS)
            return MW_ERR_IO;
        rc = wait_fd(fd, POLLOUT, MW_DNS_CONNECT_MS, deadline);
        if (rc != MW_OK)
            return rc;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0)
            return MW_ERR_IO;
    }
    return MW_OK;
}

static const unsigned char *skip_name(const unsigned char *p,
                                      const unsigned char *end)
{
    for (;;) {
        unsigned char c;

        if (p >= end)
            return NULL;
        c = *p++;
        if (c == 0)
            return p;
        if ((c & 0xc0) == 0xc0)
            return (size_t)(end - p) >= 1 ? p + 1 : NULL; /* pointer */
        if ((c & 0xc0) != 0 || (size_t)(end - p) < c)
            return NULL; /* reserved label type or truncated label */
        p += c;
    }
}

size_t mw_dns_answer_addrs(const unsigned char *pkt, size_t len,
                           char addrs[][MW_DNS_ADDR_MAX], size_t max)
{
    const unsigned char *p;
    const unsigned char *end;
    size_t qd, an, i, count = 0;

    if (!pkt || !addrs || max == 0 || len < 12)
        return 0;
    if (!(pkt[2] & 0x80) || (pkt[3] & 0x0f) != 0)
        return 0; /* not a response, or an error code */
    qd = (size_t)(pkt[4] << 8 | pkt[5]);
    an = (size_t)(pkt[6] << 8 | pkt[7]);
    p = pkt + 12;
    end = pkt + len;

    for (i = 0; i < qd; i++) {
        p = skip_name(p, end);
        if (!p || (size_t)(end - p) < 4)
            return 0;
        p += 4;
    }
    for (i = 0; i < an && count < max; i++) {
        unsigned type, rclass, rdlen;

        p = skip_name(p, end);
        if (!p || (size_t)(end - p) < 10)
            break;
        type = (unsigned)(p[0] << 8 | p[1]);
        rclass = (unsigned)(p[2] << 8 | p[3]);
        rdlen = (unsigned)(p[8] << 8 | p[9]);
        p += 10;
        if ((size_t)(end - p) < rdlen)
            break;
        if (rclass == 1 && rdlen == 4 && type == MW_DNS_TYPE_A) {
            if (inet_ntop(AF_INET, p, addrs[count], MW_DNS_ADDR_MAX))
                count++;
        } else if (rclass == 1 && rdlen == 16 && type == MW_DNS_TYPE_AAAA) {
            if (inet_ntop(AF_INET6, p, addrs[count], MW_DNS_ADDR_MAX))
                count++;
        }
        p += rdlen;
    }
    return count;
}

static size_t build_query(unsigned char *buf, size_t cap, uint16_t id,
                          const char *host, unsigned qtype)
{
    const char *label = host;
    size_t n = 12;

    if (cap < 12)
        return 0;
    buf[0] = (unsigned char)(id >> 8);
    buf[1] = (unsigned char)(id & 0xff);
    buf[2] = 0x01; /* recursion desired */
    buf[3] = 0x00;
    buf[4] = 0x00;
    buf[5] = 0x01; /* one question */
    memset(buf + 6, 0, 6);

    while (*label) {
        const char *dot = strchr(label, '.');
        size_t l = dot ? (size_t)(dot - label) : strlen(label);

        if (l == 0 || l > 63 || n + 1 + l >= cap)
            return 0;
        buf[n++] = (unsigned char)l;
        memcpy(buf + n, label, l);
        n += l;
        if (!dot)
            break;
        label = dot + 1;
    }
    if (n + 5 > cap)
        return 0;
    buf[n++] = 0;
    buf[n++] = (unsigned char)(qtype >> 8);
    buf[n++] = (unsigned char)(qtype & 0xff);
    buf[n++] = 0x00;
    buf[n++] = 0x01; /* IN */
    return n;
}

static int same_server(const struct sockaddr_storage *a,
                       const struct sockaddr_storage *b)
{
    if (a->ss_family != b->ss_family)
        return 0;
    if (a->ss_family == AF_INET)
        return memcmp(&((const struct sockaddr_in *)a)->sin_addr,
                      &((const struct sockaddr_in *)b)->sin_addr,
                      sizeof(struct in_addr)) == 0;
    if (a->ss_family == AF_INET6)
        return memcmp(&((const struct sockaddr_in6 *)a)->sin6_addr,
                      &((const struct sockaddr_in6 *)b)->sin6_addr,
                      sizeof(struct in6_addr)) == 0;
    return 0;
}

static size_t read_servers_text(const char *text, struct sockaddr_storage *ss,
                                socklen_t *lens, size_t max, size_t n)
{
    struct sockaddr_in *v4;
    struct sockaddr_in6 *v6;
    const char *p = text;
    size_t i;

    while (p && *p && n < max) {
        const char *eol = strchr(p, '\n');
        char line[256];
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char *q;

        if (len >= sizeof line)
            len = sizeof line - 1;
        memcpy(line, p, len);
        line[len] = '\0';
        p = eol ? eol + 1 : p + len;
        q = line;
        while (*q == ' ' || *q == '\t')
            q++;
        if (strncmp(q, "nameserver", 10) != 0)
            continue;
        q += 10;
        while (*q == ' ' || *q == '\t')
            q++;
        q[strcspn(q, " \t\r\n#")] = '\0';
        if (q[0] == '\0')
            continue;
        memset(&ss[n], 0, sizeof ss[n]);
        v4 = (struct sockaddr_in *)&ss[n];
        if (inet_pton(AF_INET, q, &v4->sin_addr) == 1) {
            v4->sin_family = AF_INET;
            v4->sin_port = htons(53);
            lens[n] = sizeof *v4;
        } else {
            v6 = (struct sockaddr_in6 *)&ss[n];
            if (inet_pton(AF_INET6, q, &v6->sin6_addr) != 1)
                continue;
            v6->sin6_family = AF_INET6;
            v6->sin6_port = htons(53);
            lens[n] = sizeof *v6;
        }
        for (i = 0; i < n; i++) {
            if (same_server(&ss[i], &ss[n]))
                break;
        }
        if (i == n)
            n++;
    }
    return n;
}

static size_t read_servers(const char *path, struct sockaddr_storage *ss,
                           socklen_t *lens, size_t max, size_t n)
{
    char buf[4096];
    size_t got = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        return n;
    while (got + 1 < sizeof buf) {
        ssize_t r = read(fd, buf + got, sizeof buf - 1 - got);

        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        got += (size_t)r;
    }
    (void)close(fd);
    buf[got] = '\0';
    return read_servers_text(buf, ss, lens, max, n);
}

/* Validated open of the runtime snapshot: directory fd opened without
 * following a symlink, then openat(O_NOFOLLOW) and fstat on the same fd
 * (owner, regular type, single link, 0600, bounded size) before trusting
 * any bytes. */
static size_t read_snapshot_servers(struct sockaddr_storage *ss,
                                    socklen_t *lens, size_t max)
{
    char dirpath[128];
    char buf[MW_DNS_SNAPSHOT_MAX];
    struct stat st;
    size_t need;
    size_t got = 0;
    int dfd;
    int fd;
    int n;

    n = snprintf(dirpath, sizeof dirpath, "/run/%s", MW_PRODUCT_SLUG);
    if (n <= 0 || (size_t)n >= sizeof dirpath)
        return 0;
    dfd = open(dirpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dfd < 0)
        return 0;
    if (fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode) ||
        (st.st_uid != 0 && st.st_uid != geteuid()) ||
        (st.st_mode & 0022) != 0) {
        (void)close(dfd);
        return 0;
    }
    fd = openat(dfd, MW_DNS_SNAPSHOT_FILE,
                O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    (void)close(dfd);
    if (fd < 0)
        return 0;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (st.st_uid != 0 && st.st_uid != geteuid()) || st.st_nlink != 1 ||
        (st.st_mode & 0777) != 0600 || st.st_size <= 0 ||
        (unsigned long long)st.st_size >= sizeof buf) {
        (void)close(fd);
        return 0;
    }
    need = (size_t)st.st_size;
    while (got < need) {
        ssize_t r = read(fd, buf + got, need - got);

        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        got += (size_t)r;
    }
    (void)close(fd);
    if (got != need)
        return 0;
    buf[got] = '\0';
    return read_servers_text(buf, ss, lens, max, 0);
}

static size_t system_servers(struct sockaddr_storage *ss, socklen_t *lens,
                             size_t max)
{
    size_t n;

    /* With systemd-resolved, /etc/resolv.conf points at the 127.0.0.53 stub.
     * The stub itself is reachable, but it forwards through the host's own
     * upstreams, which our ruleset drops. Its upstream list is in this file
     * and those servers are the ones a marked query can reach while blocked.
     * Without systemd it does not exist and /etc/resolv.conf is used. */
    n = read_servers("/run/systemd/resolve/resolv.conf", ss, lens, max, 0);
    return read_servers("/etc/resolv.conf", ss, lens, max, n);
}

static size_t resolv_servers(struct sockaddr_storage *ss, socklen_t *lens,
                             size_t max)
{
    size_t n;

    /* Prefer the pre-takeover snapshot: while takeover is active the system
     * files can contain only our own UDP-only 127.0.0.1 listener, which this
     * TCP client must never query (it would deadlock the single-threaded
     * main loop). */
    n = read_snapshot_servers(ss, lens, max);
    if (n > 0)
        return n;
    return system_servers(ss, lens, max);
}

static int same_addr_text(const struct sockaddr_storage *ss,
                          const char *text)
{
    if (!text || text[0] == '\0')
        return 0;
    if (ss->ss_family == AF_INET) {
        struct in_addr a;

        return inet_pton(AF_INET, text, &a) == 1 &&
               memcmp(&a, &((const struct sockaddr_in *)ss)->sin_addr,
                      sizeof a) == 0;
    }
    if (ss->ss_family == AF_INET6) {
        struct in6_addr a;

        return inet_pton(AF_INET6, text, &a) == 1 &&
               memcmp(&a, &((const struct sockaddr_in6 *)ss)->sin6_addr,
                      sizeof a) == 0;
    }
    return 0;
}

mw_err mw_dns_query_save_snapshot(int dir_fd, const char *exclude_addr)
{
    struct sockaddr_storage ss[MW_DNS_NS_MAX];
    socklen_t lens[MW_DNS_NS_MAX];
    char buf[MW_DNS_SNAPSHOT_MAX];
    char tmp[96];
    struct stat st;
    size_t n;
    size_t i;
    size_t used = 0;
    int fd = -1;
    int existing;
    unsigned attempt;
    int saved;

    if (dir_fd < 0)
        return MW_ERR_INVALID;
    existing = openat(dir_fd, MW_DNS_SNAPSHOT_FILE,
                      O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (existing >= 0) {
        char have[MW_DNS_SNAPSHOT_MAX];
        size_t got = 0;

        if (fstat(existing, &st) == 0 && S_ISREG(st.st_mode) &&
            (st.st_uid == 0 || st.st_uid == geteuid()) &&
            st.st_nlink == 1 && (st.st_mode & 0777) == 0600 &&
            st.st_size > 0 &&
            (unsigned long long)st.st_size < sizeof have) {
            size_t need = (size_t)st.st_size;

            while (got < need) {
                ssize_t r = read(existing, have + got, need - got);

                if (r < 0 && errno == EINTR)
                    continue;
                if (r <= 0)
                    break;
                got += (size_t)r;
            }
            if (got == need) {
                size_t have_n;
                size_t usable = 0;
                size_t k;
                int excluded = 0;

                have[got] = '\0';
                have_n = read_servers_text(have, ss, lens, MW_DNS_NS_MAX, 0);
                for (k = 0; k < have_n; k++) {
                    if (same_addr_text(&ss[k], exclude_addr))
                        excluded = 1;
                    else
                        usable++;
                }
                if (usable > 0 && !excluded) {
                    (void)close(existing);
                    return MW_OK;
                }
            }
        }
        (void)close(existing);
    }
    n = system_servers(ss, lens, MW_DNS_NS_MAX);
    if (n == 0)
        return MW_ERR_NOTFOUND;
    for (i = 0; i < n; i++) {
        char addr[MW_DNS_ADDR_MAX];
        void *src;
        int af;
        int w;

        if (same_addr_text(&ss[i], exclude_addr))
            continue;
        if (ss[i].ss_family == AF_INET) {
            struct sockaddr_in *v4 = (struct sockaddr_in *)&ss[i];

            src = &v4->sin_addr;
            af = AF_INET;
        } else if (ss[i].ss_family == AF_INET6) {
            struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&ss[i];

            src = &v6->sin6_addr;
            af = AF_INET6;
        } else {
            continue;
        }
        if (!inet_ntop(af, src, addr, sizeof addr))
            continue;
        w = snprintf(buf + used, sizeof buf - used, "nameserver %s\n", addr);
        if (w < 0 || (size_t)w >= sizeof buf - used)
            return MW_ERR_RANGE;
        used += (size_t)w;
    }
    if (used == 0)
        return MW_ERR_NOTFOUND;
    for (attempt = 0; attempt < 64; attempt++) {
        unsigned long long nonce = 0;
        ssize_t got = getrandom(&nonce, sizeof nonce, 0);
        int ntmp;

        if (got != (ssize_t)sizeof nonce)
            nonce = ((unsigned long long)getpid() << 32) ^
                    (unsigned long long)attempt ^ (unsigned long long)(size_t)buf;
        nonce ^= (unsigned long long)attempt * 0x9e3779b97f4a7c15ULL;
        ntmp = snprintf(tmp, sizeof tmp, ".%s.tmp.%016llx",
                        MW_DNS_SNAPSHOT_FILE, nonce);
        if (ntmp < 0 || (size_t)ntmp >= sizeof tmp)
            return MW_ERR_RANGE;
        fd = openat(dir_fd, tmp,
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
        int ok = 1;
        size_t off = 0;

        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
            (st.st_uid != 0 && st.st_uid != geteuid()) || st.st_nlink != 1)
            ok = 0;
        while (ok && off < used) {
            ssize_t w = write(fd, buf + off, used - off);

            if (w < 0 && errno == EINTR)
                continue;
            if (w <= 0)
                ok = 0;
            else
                off += (size_t)w;
        }
        if (ok && fchmod(fd, 0600) != 0)
            ok = 0;
        if (ok && fsync(fd) != 0)
            ok = 0;
        saved = errno;
        if (close(fd) != 0) {
            if (ok)
                saved = errno;
            ok = 0;
        }
        if (!ok) {
            (void)unlinkat(dir_fd, tmp, 0);
            errno = saved;
            return MW_ERR_IO;
        }
    }
    if (renameat(dir_fd, tmp, dir_fd, MW_DNS_SNAPSHOT_FILE) != 0) {
        (void)unlinkat(dir_fd, tmp, 0);
        return MW_ERR_IO;
    }
    return fsync(dir_fd) == 0 ? MW_OK : MW_ERR_DURABILITY;
}

void mw_dns_query_remove_snapshot(int dir_fd)
{
    if (dir_fd >= 0)
        (void)unlinkat(dir_fd, MW_DNS_SNAPSHOT_FILE, 0);
}

static mw_err query_one(const struct sockaddr *ns, socklen_t nslen,
                        const unsigned char *q, size_t qlen,
                        unsigned char *ans, size_t ans_cap, size_t *alen,
                        uint64_t deadline)
{
    unsigned char frame[2 + MW_DNS_QUERY_MAX];
    unsigned char head[2];
    size_t len;
    mw_err rc;
    int fd;

    if (qlen + 2 > sizeof frame)
        return MW_ERR_RANGE;
    fd = socket(ns->sa_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return MW_ERR_IO;
    mw_nft_mark_socket(fd);

    rc = connect_marked(fd, ns, nslen, deadline);
    if (rc != MW_OK)
        goto out;
    frame[0] = (unsigned char)(qlen >> 8);
    frame[1] = (unsigned char)(qlen & 0xff);
    memcpy(frame + 2, q, qlen);
    rc = write_full(fd, frame, qlen + 2, deadline);
    if (rc != MW_OK)
        goto out;
    rc = read_full(fd, head, sizeof head, deadline);
    if (rc != MW_OK)
        goto out;
    len = (size_t)(head[0] << 8 | head[1]);
    if (len < 12 || len > ans_cap) {
        rc = MW_ERR_RANGE;
        goto out;
    }
    rc = read_full(fd, ans, len, deadline);
    if (rc != MW_OK)
        goto out;
    /* A reply for a different transaction is not ours to trust. */
    if (ans[0] != q[0] || ans[1] != q[1]) {
        rc = MW_ERR_PARSE;
        goto out;
    }
    *alen = len;

out:
    close(fd);
    return rc;
}

static uint16_t random_id(void)
{
    unsigned char b[2];

    if (getrandom(b, sizeof b, 0) != (ssize_t)sizeof b)
        return (uint16_t)((unsigned long)time(NULL) ^ (unsigned long)getpid());
    return (uint16_t)(b[0] << 8 | b[1]);
}

mw_err mw_dns_query(const char *host, char addrs[][MW_DNS_ADDR_MAX],
                    size_t max, size_t *count)
{
    static const unsigned types[2] = { MW_DNS_TYPE_A, MW_DNS_TYPE_AAAA };
    struct sockaddr_storage ns[MW_DNS_NS_MAX];
    socklen_t lens[MW_DNS_NS_MAX];
    unsigned char q[MW_DNS_QUERY_MAX];
    unsigned char ans[MW_DNS_ANSWER_MAX];
    size_t nns, i, t, got = 0;
    uint16_t id;
    uint64_t deadline;

    if (!host || !addrs || max == 0 || !count)
        return MW_ERR_INVALID;
    *count = 0;
    if (max > MW_DNS_MAX_ADDRS)
        max = MW_DNS_MAX_ADDRS;

    nns = resolv_servers(ns, lens, MW_DNS_NS_MAX);
    if (nns == 0)
        return MW_ERR_IO;
    mw_hb_tick();
    id = random_id();
    deadline = mw_mono_ms() + MW_DNS_QUERY_BUDGET_MS;

    /* IPv4 first: it is what most endpoints use. AAAA is the fallback for a
     * v6-only name. */
    for (t = 0; t < 2 && got == 0; t++) {
        size_t qlen = build_query(q, sizeof q, id, host, types[t]);

        if (qlen == 0)
            return MW_ERR_INVALID;
        for (i = 0; i < nns && got == 0; i++) {
            size_t alen = 0;

            if (mw_mono_ms() >= deadline)
                break;
            if (query_one((const struct sockaddr *)&ns[i], lens[i], q, qlen,
                          ans, sizeof ans, &alen, deadline) != MW_OK)
                continue;
            got = mw_dns_answer_addrs(ans, alen, addrs, max);
        }
    }
    *count = got;
    return got > 0 ? MW_OK : MW_ERR_IO;
}
