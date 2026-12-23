#define _GNU_SOURCE

#include "mw_test.h"
#include <mw/dnsquery.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MW_TEST_TMP_DIR
#error "MW_TEST_TMP_DIR must be defined by CMake"
#endif

/* Handcrafted DNS responses. The parser is the security-sensitive half here
 * (replies come from the network), so every case below is byte-exact. */

static size_t put_header(unsigned char *b, unsigned ancount, unsigned rcode)
{
    memset(b, 0, 12);
    b[0] = 0x12;
    b[1] = 0x34;
    b[2] = 0x81; /* QR, recursion desired + available */
    b[3] = (unsigned char)(0x80 | rcode);
    b[5] = 1; /* one question */
    b[7] = (unsigned char)ancount;
    return 12;
}

static size_t put_question(unsigned char *b, size_t n)
{
    b[n++] = 1;
    b[n++] = 'a';
    b[n++] = 4;
    memcpy(b + n, "test", 4);
    n += 4;
    b[n++] = 0;
    b[n++] = 0; /* A */
    b[n++] = 1;
    b[n++] = 0; /* IN */
    b[n++] = 1;
    return n;
}

static size_t put_answer(unsigned char *b, size_t n, unsigned type,
                         unsigned rclass, const void *rdata, size_t rdlen)
{
    b[n++] = 0xc0; /* name: pointer to the question */
    b[n++] = 0x0c;
    b[n++] = (unsigned char)(type >> 8);
    b[n++] = (unsigned char)(type & 0xff);
    b[n++] = (unsigned char)(rclass >> 8);
    b[n++] = (unsigned char)(rclass & 0xff);
    memset(b + n, 0, 4); /* ttl */
    n += 4;
    b[n++] = (unsigned char)(rdlen >> 8);
    b[n++] = (unsigned char)(rdlen & 0xff);
    memcpy(b + n, rdata, rdlen);
    return n + rdlen;
}

static unsigned char answer[512];
static char addrs[MW_DNS_MAX_ADDRS][MW_DNS_ADDR_MAX];

static int write_proc_text(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    size_t len = strlen(text), off = 0;

    if (fd < 0)
        return 0;
    while (off < len) {
        ssize_t n = write(fd, text + off, len - off);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            (void)close(fd);
            return 0;
        }
        off += (size_t)n;
    }
    return close(fd) == 0;
}

static int write_text_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    size_t len = strlen(text), off = 0;

    if (fd < 0)
        return 0;
    while (off < len) {
        ssize_t n = write(fd, text + off, len - off);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            (void)close(fd);
            return 0;
        }
        off += (size_t)n;
    }
    return close(fd) == 0;
}

static void wait_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static int tcp_dns_server(int slow, const char *bind_addr)
{
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in sa;
    int one = 1;
    int c;
    unsigned char q[512], resp[512];
    unsigned char hdr[2];
    size_t got = 0;
    size_t qlen;
    size_t rlen;
    ssize_t n;

    if (s < 0)
        return 1;
    (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    if (inet_pton(AF_INET, bind_addr, &sa.sin_addr) != 1)
        return 1;
    sa.sin_port = htons(53);
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(s, 4) != 0)
        return 1;
    c = accept(s, NULL, NULL);
    if (c < 0)
        return 1;
    while (got < 2) {
        n = recv(c, hdr + got, 2 - got, 0);
        if (n <= 0)
            return 1;
        got += (size_t)n;
    }
    qlen = (size_t)(hdr[0] << 8 | hdr[1]);
    if (qlen < 12 || qlen > sizeof q)
        return 1;
    got = 0;
    while (got < qlen) {
        n = recv(c, q + got, qlen - got, 0);
        if (n <= 0)
            return 1;
        got += (size_t)n;
    }
    memcpy(resp, q, qlen);
    resp[2] |= 0x80;
    resp[6] = 0;
    resp[7] = 1;
    memcpy(resp + qlen, "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c"
                        "\x00\x04\xc0\x00\x02\x07", 16);
    rlen = qlen + 16;
    resp[0] = q[0];
    resp[1] = q[1];
    hdr[0] = (unsigned char)(rlen >> 8);
    hdr[1] = (unsigned char)rlen;
    if (slow) {
        if (send(c, &hdr[0], 1, 0) != 1)
            return 1;
        wait_ms(1200);
        if (send(c, &hdr[1], 1, 0) != 1)
            return 1;
        wait_ms(1200);
    } else if (send(c, hdr, 2, 0) != 2) {
        return 1;
    }
    if (send(c, resp, rlen, 0) != (ssize_t)rlen)
        return 1;
    (void)close(c);
    (void)close(s);
    return 0;
}

/* Runs mw_dns_query against a loopback TCP DNS server in a private user,
 * mount and network namespace with a temporary /etc/resolv.conf. 77 = skip. */
static unsigned long long mono_ms(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000ULL +
           (unsigned long long)ts.tv_nsec / 1000000ULL;
}

static int query_child(const char *fakeetc, const char *fakerun, int mode)
{
    char map[64];
    uid_t uid = getuid();
    gid_t gid = getgid();
    int snapshot = mode == 2;
    int n;
    int s;
    struct ifreq req;
    pid_t pid;
    mw_err rc;
    size_t count = 99;
    int status = 0;
    unsigned long long start, elapsed;

    if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET) != 0) {
        if (errno == EPERM || errno == EINVAL || errno == ENOSYS)
            return 77;
        return 1;
    }
    if (!write_proc_text("/proc/self/setgroups", "deny") &&
        errno != ENOENT)
        return 1;
    n = snprintf(map, sizeof map, "%lu %lu 1\n", (unsigned long)uid,
                 (unsigned long)uid);
    if (n < 0 || (size_t)n >= sizeof map ||
        !write_proc_text("/proc/self/uid_map", map))
        return 1;
    n = snprintf(map, sizeof map, "%lu %lu 1\n", (unsigned long)gid,
                 (unsigned long)gid);
    if (n < 0 || (size_t)n >= sizeof map ||
        !write_proc_text("/proc/self/gid_map", map))
        return 1;
    if (mount(NULL, "/", "none", MS_REC | MS_PRIVATE, NULL) != 0 ||
        mount(fakeetc, "/etc", "none", MS_BIND | MS_REC, NULL) != 0 ||
        mount(fakerun, "/run", "none", MS_BIND | MS_REC, NULL) != 0)
        return 1;
    s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0)
        return 1;
    memset(&req, 0, sizeof req);
    (void)snprintf(req.ifr_name, sizeof req.ifr_name, "%s", "lo");
    req.ifr_flags = IFF_UP | IFF_RUNNING;
    if (ioctl(s, SIOCSIFFLAGS, &req) != 0) {
        (void)close(s);
        return 1;
    }
    (void)close(s);
    if (snapshot) {
        int dfd = open("/run/steadipie",
                       O_RDONLY | O_DIRECTORY | O_CLOEXEC);

        if (dfd < 0) {
            fprintf(stderr, "dnsquery: open /run/steadipie failed\n");
            return 1;
        }
        rc = mw_dns_query_save_snapshot(dfd, "127.0.0.1");
        (void)close(dfd);
        if (rc != MW_OK ||
            access("/run/steadipie/dns-upstreams", F_OK) != 0) {
            fprintf(stderr, "dnsquery: snapshot save failed rc=%d\n",
                    (int)rc);
            return 1;
        }
        {
            char snap[512];
            int sfd = open("/run/steadipie/dns-upstreams", O_RDONLY);
            ssize_t slen;

            if (sfd < 0)
                return 1;
            slen = read(sfd, snap, sizeof snap - 1);
            (void)close(sfd);
            if (slen <= 0)
                return 1;
            snap[slen] = '\0';
            /* The forwarder's own address is excluded; the real upstream is
             * kept even though the later system files point at dead servers. */
            if (strstr(snap, "nameserver 127.0.0.1\n") != NULL ||
                strstr(snap, "nameserver 127.0.0.2\n") == NULL) {
                fprintf(stderr, "dnsquery: snapshot content wrong: %s\n",
                        snap);
                return 1;
            }
        }
        /* Point both live files at an unreachable server; the query must
         * still use the saved snapshot. */
        if (!write_text_file("/etc/resolv.conf",
                             "nameserver 192.0.2.53\n") ||
            !write_text_file("/run/systemd/resolve/resolv.conf",
                             "nameserver 192.0.2.53\n"))
            return 1;
    }
    if (mode == 3) {
        char snap[512];
        int dfd;
        int sfd;
        ssize_t slen;

        dfd = open("/run/steadipie", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd < 0)
            return 1;
        if (!write_text_file("/run/systemd/resolve/resolv.conf",
                             "nameserver 198.51.100.53\n") ||
            !write_text_file("/etc/resolv.conf",
                             "nameserver 192.0.2.53\n"))
            return 1;
        if (mw_dns_query_save_snapshot(dfd, NULL) != MW_OK)
            return 1;
        if (!write_text_file("/run/systemd/resolve/resolv.conf",
                             "nameserver 203.0.113.53\n") ||
            !write_text_file("/etc/resolv.conf",
                             "nameserver 203.0.113.53\n"))
            return 1;
        /* Existing valid snapshot is kept, even against changed system files. */
        if (mw_dns_query_save_snapshot(dfd, "203.0.113.53") != MW_OK)
            return 1;
        sfd = open("/run/steadipie/dns-upstreams", O_RDONLY);
        if (sfd < 0)
            return 1;
        slen = read(sfd, snap, sizeof snap - 1);
        (void)close(sfd);
        if (slen <= 0)
            return 1;
        snap[slen] = '\0';
        if (strstr(snap, "192.0.2.53") == NULL ||
            strstr(snap, "203.0.113.53") != NULL)
            return 1;
        /* No usable server once the forwarder's address is excluded. */
        if (unlink("/run/steadipie/dns-upstreams") != 0 ||
            !write_text_file("/run/systemd/resolve/resolv.conf",
                             "nameserver 127.0.0.1\n") ||
            !write_text_file("/etc/resolv.conf",
                             "nameserver 127.0.0.1\n"))
            return 1;
        if (mw_dns_query_save_snapshot(dfd, "127.0.0.1") !=
                MW_ERR_NOTFOUND ||
            access("/run/steadipie/dns-upstreams", F_OK) == 0)
            return 1;
        /* A malformed existing snapshot is replaced, not trusted forever. */
        if (!write_text_file("/run/steadipie/dns-upstreams", "junk\n") ||
            !write_text_file("/run/systemd/resolve/resolv.conf",
                             "nameserver 192.0.2.53\n") ||
            !write_text_file("/etc/resolv.conf",
                             "nameserver 192.0.2.53\n"))
            return 1;
        if (mw_dns_query_save_snapshot(dfd, NULL) != MW_OK)
            return 1;
        sfd = open("/run/steadipie/dns-upstreams", O_RDONLY);
        if (sfd < 0)
            return 1;
        slen = read(sfd, snap, sizeof snap - 1);
        (void)close(sfd);
        if (slen <= 0)
            return 1;
        snap[slen] = '\0';
        if (strstr(snap, "192.0.2.53") == NULL ||
            strstr(snap, "junk") != NULL)
            return 1;
        /* An oversized existing snapshot is replaced rather than trusted by
         * its first bytes. */
        if (unlink("/run/steadipie/dns-upstreams") != 0)
            return 1;
        {
            char big[600];
            FILE *bf;

            memset(big, 'x', sizeof big);
            memcpy(big, "nameserver 127.0.0.2\n", 22);
            big[sizeof big - 1] = '\n';
            bf = fopen("/run/steadipie/dns-upstreams", "w");
            if (!bf)
                return 1;
            if (fwrite(big, 1, sizeof big, bf) != sizeof big ||
                fclose(bf) != 0 ||
                chmod("/run/steadipie/dns-upstreams", 0600) != 0)
                return 1;
        }
        if (mw_dns_query_save_snapshot(dfd, NULL) != MW_OK)
            return 1;
        sfd = open("/run/steadipie/dns-upstreams", O_RDONLY);
        if (sfd < 0)
            return 1;
        slen = read(sfd, snap, sizeof snap - 1);
        (void)close(sfd);
        if (slen <= 0)
            return 1;
        snap[slen] = '\0';
        if (strstr(snap, "192.0.2.53") == NULL ||
            strstr(snap, "127.0.0.2") != NULL)
            return 1;
        (void)unlink("/run/steadipie/dns-upstreams");
        (void)close(dfd);
        return 0;
    }
    if (mode >= 4 && mode <= 6) {
        const char *snap = "/run/steadipie/dns-upstreams";
        const char *target = "/run/steadipie/target";

        (void)unlink(snap);
        (void)unlink(target);
        if (mode == 4) {
            if (!write_text_file(target, "nameserver 127.0.0.2\n") ||
                chmod(target, 0600) != 0 || symlink(target, snap) != 0)
                return 1;
        } else if (mode == 5) {
            char big[640];
            FILE *bf;

            memset(big, 'x', sizeof big);
            memcpy(big, "nameserver 127.0.0.2\n", 22);
            big[sizeof big - 1] = '\n';
            bf = fopen(snap, "w");
            if (!bf)
                return 1;
            if (fwrite(big, 1, sizeof big, bf) != sizeof big ||
                fclose(bf) != 0 || chmod(snap, 0600) != 0)
                return 1;
        } else {
            /* Valid content but wrong (0644) permissions. */
            if (!write_text_file(snap, "nameserver 127.0.0.2\n") ||
                chmod(snap, 0644) != 0)
                return 1;
        }
    }
    pid = fork();
    if (pid == 0)
        _exit(tcp_dns_server(mode == 1,
                             mode == 2 ? "127.0.0.2" : "127.0.0.1"));
    if (pid < 0)
        return 1;
    wait_ms(150);
    wait_ms(150);
    start = mono_ms();
    rc = mw_dns_query("a.test", addrs, MW_DNS_MAX_ADDRS, &count);
    elapsed = mono_ms() - start;
    (void)kill(pid, SIGTERM);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (mode == 1) {
        if (rc == MW_OK || elapsed >= 5000) {
            fprintf(stderr, "dnsquery: slow tcp query rc=%d elapsed=%llu\n",
                    (int)rc, elapsed);
            return 1;
        }
        return 0;
    }
    if (rc != MW_OK || count != 1 || strcmp(addrs[0], "192.0.2.7") != 0) {
        fprintf(stderr, "dnsquery: tcp query rc=%d count=%zu addr=%s\n",
                (int)rc, count, count ? addrs[0] : "(none)");
        return 1;
    }
    if (mode >= 4 && mode <= 6) {
        (void)unlink("/run/steadipie/dns-upstreams");
        (void)unlink("/run/steadipie/target");
    }
    return 0;
}

static void test_tcp_query(int mode)
{
    char tmpl[] = MW_TEST_TMP_DIR "/dnsquery-XXXXXX";
    char fakeetc[PATH_MAX], fakerun[PATH_MAX], resolv[PATH_MAX + 64];
    char snapdir[PATH_MAX + 64], sysdir[PATH_MAX + 64];
    char sysdir2[PATH_MAX + 64], sysresolv[PATH_MAX + 96];
    pid_t pid;
    int status = 0;
    const char *label = mode == 1 ? "slow timeout" :
                        mode == 2 ? "snapshot override" :
                        mode == 3 ? "snapshot lifecycle" :
                        mode == 4 ? "symlink snapshot rejected" :
                        mode == 5 ? "oversized snapshot rejected" :
                        mode == 6 ? "wrong-mode snapshot rejected" :
                                    "success";

    if (!mkdtemp(tmpl)) {
        fprintf(stderr, "dnsquery: cannot create temp dir\n");
        mw_test_failures++;
        return;
    }
    (void)snprintf(fakeetc, sizeof fakeetc, "%s/etc", tmpl);
    (void)snprintf(fakerun, sizeof fakerun, "%s/run", tmpl);
    (void)snprintf(resolv, sizeof resolv, "%s/resolv.conf", fakeetc);
    if (mkdir(fakeetc, 0700) != 0 || mkdir(fakerun, 0700) != 0) {
        fprintf(stderr, "dnsquery: cannot prepare temp dirs\n");
        mw_test_failures++;
        return;
    }
    if (mode >= 2) {
        (void)snprintf(snapdir, sizeof snapdir, "%s/steadipie", fakerun);
        (void)snprintf(sysdir, sizeof sysdir, "%s/systemd", fakerun);
        (void)snprintf(sysdir2, sizeof sysdir2, "%s/systemd/resolve",
                       fakerun);
        (void)snprintf(sysresolv, sizeof sysresolv,
                       "%s/systemd/resolve/resolv.conf", fakerun);
        if (mkdir(snapdir, 0700) != 0 || mkdir(sysdir, 0700) != 0 ||
            mkdir(sysdir2, 0700) != 0) {
            fprintf(stderr, "dnsquery: cannot prepare snapshot dirs\n");
            mw_test_failures++;
            return;
        }
        if (mode == 2) {
            if (!write_text_file(sysresolv,
                                 "nameserver 127.0.0.1\nnameserver 127.0.0.2\n") ||
                !write_text_file(resolv, "nameserver 127.0.0.3\n")) {
                fprintf(stderr, "dnsquery: cannot prepare snapshot input\n");
                mw_test_failures++;
                return;
            }
        } else if (!write_text_file(sysresolv,
                                    "nameserver 127.0.0.1\n") ||
                   !write_text_file(resolv,
                                    "nameserver 127.0.0.1\n")) {
            fprintf(stderr, "dnsquery: cannot prepare fallback input\n");
            mw_test_failures++;
            return;
        }
    } else if (!write_text_file(resolv, "nameserver 127.0.0.1\n")) {
        fprintf(stderr, "dnsquery: cannot prepare temp resolv.conf\n");
        mw_test_failures++;
        return;
    }
    pid = fork();
    if (pid == 0)
        _exit(query_child(fakeetc, fakerun, mode));
    MW_CHECK(pid > 0);
    if (pid > 0) {
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
            ;
        if (WIFEXITED(status) && WEXITSTATUS(status) == 77)
            printf("dnsquery: SKIP TCP %s path (private namespace unavailable)\n",
                   label);
        else
            MW_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    (void)unlink(resolv);
    if (mode >= 2) {
        (void)unlink(sysresolv);
        (void)rmdir(sysdir2);
        (void)rmdir(sysdir);
        (void)rmdir(snapdir);
    }
    (void)rmdir(fakeetc);
    (void)rmdir(fakerun);
    (void)rmdir(tmpl);
}

int main(void)
{
    const unsigned char v4[4] = { 192, 0, 2, 7 };
    const unsigned char v4b[4] = { 192, 0, 2, 8 };
    unsigned char v6[16] = { 0x20, 0x01, 0x0d, 0xb8 };
    size_t n, count;
    unsigned char cname[8] = { 1, 'b', 4, 't', 'e', 's', 't', 0 };

    /* One A record. */
    memset(addrs, 0, sizeof addrs);
    n = put_header(answer, 1, 0);
    n = put_question(answer, n);
    n = put_answer(answer, n, 1, 1, v4, sizeof v4);
    count = mw_dns_answer_addrs(answer, n, addrs, MW_DNS_MAX_ADDRS);
    MW_CHECK(count == 1);
    MW_CHECK_STR(addrs[0], "192.0.2.7");

    /* AAAA. */
    memset(addrs, 0, sizeof addrs);
    n = put_header(answer, 1, 0);
    n = put_question(answer, n);
    n = put_answer(answer, n, 28, 1, v6, sizeof v6);
    count = mw_dns_answer_addrs(answer, n, addrs, MW_DNS_MAX_ADDRS);
    MW_CHECK(count == 1);
    MW_CHECK_STR(addrs[0], "2001:db8::");

    /* CNAME first, then the A the server recursed to. */
    memset(addrs, 0, sizeof addrs);
    n = put_header(answer, 2, 0);
    n = put_question(answer, n);
    n = put_answer(answer, n, 5, 1, cname, sizeof cname);
    n = put_answer(answer, n, 1, 1, v4, sizeof v4);
    count = mw_dns_answer_addrs(answer, n, addrs, MW_DNS_MAX_ADDRS);
    MW_CHECK(count == 1 && strcmp(addrs[0], "192.0.2.7") == 0);

    /* Two records but room for one. */
    memset(addrs, 0, sizeof addrs);
    n = put_header(answer, 2, 0);
    n = put_question(answer, n);
    n = put_answer(answer, n, 1, 1, v4, sizeof v4);
    n = put_answer(answer, n, 1, 1, v4b, sizeof v4b);
    MW_CHECK(mw_dns_answer_addrs(answer, n, addrs, 1) == 1);

    /* Class CH and a wrong-size A are ignored. */
    memset(addrs, 0, sizeof addrs);
    n = put_header(answer, 2, 0);
    n = put_question(answer, n);
    n = put_answer(answer, n, 1, 3, v4, sizeof v4);
    n = put_answer(answer, n, 1, 1, v4, 3);
    MW_CHECK(mw_dns_answer_addrs(answer, n, addrs, MW_DNS_MAX_ADDRS) == 0);

    /* NXDOMAIN, a query instead of a response, and a short header. */
    n = put_header(answer, 0, 3);
    MW_CHECK(mw_dns_answer_addrs(answer, n, addrs, MW_DNS_MAX_ADDRS) == 0);
    n = put_header(answer, 1, 0);
    answer[2] = 0x01; /* clear QR */
    MW_CHECK(mw_dns_answer_addrs(answer, n, addrs, MW_DNS_MAX_ADDRS) == 0);
    MW_CHECK(mw_dns_answer_addrs(answer, 11, addrs, MW_DNS_MAX_ADDRS) == 0);

    /* Claims one answer but ends after the question: no read past the end. */
    n = put_header(answer, 1, 0);
    n = put_question(answer, n);
    MW_CHECK(mw_dns_answer_addrs(answer, n, addrs, MW_DNS_MAX_ADDRS) == 0);

    /* Truncated label in the answer name. */
    n = put_header(answer, 1, 0);
    n = put_question(answer, n);
    answer[n++] = 40; /* label longer than what follows */
    answer[n++] = 'x';
    MW_CHECK(mw_dns_answer_addrs(answer, n, addrs, MW_DNS_MAX_ADDRS) == 0);

    /* Answer name ends in a compression pointer with no second byte. */
    n = put_header(answer, 1, 0);
    n = put_question(answer, n);
    answer[n++] = 0xc0;
    MW_CHECK(mw_dns_answer_addrs(answer, n, addrs, MW_DNS_MAX_ADDRS) == 0);

    /* RDATA length larger than the packet. */
    n = put_header(answer, 1, 0);
    n = put_question(answer, n);
    answer[n++] = 0xc0;
    answer[n++] = 0x0c;
    answer[n++] = 0;
    answer[n++] = 1;
    answer[n++] = 0;
    answer[n++] = 1;
    memset(answer + n, 0, 4);
    n += 4;
    answer[n++] = 0;
    answer[n++] = 99; /* rdlen */
    MW_CHECK(mw_dns_answer_addrs(answer, n, addrs, MW_DNS_MAX_ADDRS) == 0);

    /* Argument checks. */
    MW_CHECK(mw_dns_answer_addrs(NULL, 12, addrs, 1) == 0);
    MW_CHECK(mw_dns_answer_addrs(answer, n, NULL, 1) == 0);
    MW_CHECK(mw_dns_answer_addrs(answer, n, addrs, 0) == 0);
    MW_CHECK(mw_dns_query(NULL, addrs, 1, &count) == MW_ERR_INVALID);
    MW_CHECK(mw_dns_query("a.test", NULL, 1, &count) == MW_ERR_INVALID);
    MW_CHECK(mw_dns_query("a.test", addrs, 0, &count) == MW_ERR_INVALID);
    MW_CHECK(mw_dns_query("a.test", addrs, 1, NULL) == MW_ERR_INVALID);

    test_tcp_query(0);
    test_tcp_query(1);
    test_tcp_query(2);
    test_tcp_query(3);
    test_tcp_query(4);
    test_tcp_query(5);
    test_tcp_query(6);
    return mw_test_failures ? 1 : 0;
}
