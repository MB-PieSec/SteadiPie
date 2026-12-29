/* HTTPS GET/POST TLS verification tests against a loopback Python server and
 * temporary CA files. No external network or host trust store is touched. */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include <mw/dns.h>
#include <mw/http.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef MW_TEST_TMP_DIR
#error "MW_TEST_TMP_DIR must be defined by CMake"
#endif
#ifndef MW_PYTHON3_EXECUTABLE
#define MW_PYTHON3_EXECUTABLE ""
#endif
#ifndef MW_OPENSSL_EXECUTABLE
#define MW_OPENSSL_EXECUTABLE ""
#endif
#ifndef MW_STRACE_EXECUTABLE
#define MW_STRACE_EXECUTABLE ""
#endif
#ifndef MW_STRACE_SYSCALLS
#define MW_STRACE_SYSCALLS "open,openat,openat2,stat,lstat,newfstatat,statx"
#endif

static char dir[512];
static pid_t server_pid = -1;

static const unsigned char dot_query[] = {
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x05, 'c', 'h', 'e', 'c', 'k',
    0x04, 't', 'e', 's', 't', 0x00,
    0x00, 0x01, 0x00, 0x01
};

static const unsigned char dot_answer[] = {
    0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x3c, 0x00, 0x04, 0x0a, 0x09, 0x00, 0x02
};

static int read_port(const char *path, unsigned *port)
{
    FILE *f = fopen(path, "r");
    long p = -1;
    int ok;

    if (!f)
        return 0;
    ok = fscanf(f, "%ld", &p) == 1 && p > 0 && p < 65536;
    fclose(f);
    if (ok)
        *port = (unsigned)p;
    return ok;
}

static void wait_ms(long ms)
{
    struct timespec ts;

    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static void path_of(char *out, size_t cap, const char *name)
{
    size_t dlen = strlen(dir);
    size_t nlen = strlen(name);

    if (!out || cap == 0)
        return;
    if (dlen + 1 + nlen >= cap) {
        fprintf(stderr, "test_http: path too long: %s/%s\n", dir, name);
        exit(1);
    }
    memcpy(out, dir, dlen);
    out[dlen] = '/';
    memcpy(out + dlen + 1, name, nlen + 1);
}

static int run_cmd(char *const argv[])
{
    pid_t pid = fork();
    int status = 0;
    pid_t r;

    if (pid < 0)
        return 0;
    if (pid == 0) {
        int fd = open("/dev/null", O_WRONLY);

        if (fd >= 0) {
            (void)dup2(fd, STDOUT_FILENO);
            (void)dup2(fd, STDERR_FILENO);
            (void)close(fd);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    do {
        r = waitpid(pid, &status, 0);
    } while (r < 0 && errno == EINTR);
    return r == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int make_ca(const char *key, const char *cert)
{
    char *argv[] = {
        (char *)MW_OPENSSL_EXECUTABLE, "req", "-x509", "-newkey",
        "rsa:2048", "-nodes", "-keyout", (char *)key, "-out", (char *)cert,
        "-days", "2", "-subj", "/CN=SteadiPieTestCA", "-addext",
        "basicConstraints=critical,CA:TRUE", "-addext",
        "keyUsage=critical,keyCertSign,cRLSign", NULL
    };

    return run_cmd(argv);
}

static int sign_cert(const char *csr, const char *ca, const char *cakey,
                     const char *extfile, const char *out)
{
    char *argv[] = {
        (char *)MW_OPENSSL_EXECUTABLE, "x509", "-req", "-in",
        (char *)csr, "-CA", (char *)ca, "-CAkey", (char *)cakey,
        "-CAcreateserial", "-out", (char *)out, "-days", "2", "-extfile",
        (char *)extfile, NULL
    };

    return run_cmd(argv);
}

static int tool_usable(const char *path)
{
    return path && path[0] != '\0' && access(path, X_OK) == 0;
}

static int write_text(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");

    if (!f)
        return 0;
    if (fputs(text, f) < 0 || fclose(f) != 0)
        return 0;
    return 1;
}

static int copy_file(const char *src, const char *dst)
{
    FILE *in = fopen(src, "rb");
    FILE *out;
    char chunk[4096];
    size_t n;

    if (!in)
        return 0;
    out = fopen(dst, "wb");
    if (!out) {
        fclose(in);
        return 0;
    }
    while ((n = fread(chunk, 1, sizeof chunk, in)) > 0) {
        if (fwrite(chunk, 1, n, out) != n) {
            fclose(in);
            fclose(out);
            return 0;
        }
    }
    if (ferror(in)) {
        fclose(in);
        fclose(out);
        return 0;
    }
    fclose(in);
    if (fclose(out) != 0)
        return 0;
    return 1;
}

static void cleanup_dir(void)
{
    DIR *d;
    struct dirent *e;

    if (dir[0] == '\0')
        return;
    d = opendir(dir);
    if (d) {
        while ((e = readdir(d)) != NULL) {
            char p[700];

            if (strcmp(e->d_name, ".") == 0 ||
                strcmp(e->d_name, "..") == 0)
                continue;
            path_of(p, sizeof p, e->d_name);
            (void)unlink(p);
        }
        (void)closedir(d);
    }
    (void)rmdir(dir);
    dir[0] = '\0';
}

static void stop_server(void)
{
    if (server_pid > 0) {
        (void)kill(server_pid, SIGTERM);
        (void)waitpid(server_pid, NULL, 0);
        server_pid = -1;
    }
}

static int start_server(const char *cert, const char *key, unsigned *port,
                        unsigned *dot_port)
{
    char portfile[600], dotfile[600];
    int i;

    path_of(portfile, sizeof portfile, "port.txt");
    (void)unlink(portfile);
    if (dot_port) {
        path_of(dotfile, sizeof dotfile, "dotport.txt");
        (void)unlink(dotfile);
    }
    stop_server();
    server_pid = fork();
    if (server_pid == 0) {
        int fd = open("/dev/null", O_WRONLY);

        if (fd >= 0) {
            (void)dup2(fd, STDERR_FILENO);
            (void)close(fd);
        }
        if (dot_port)
            execlp(MW_PYTHON3_EXECUTABLE, MW_PYTHON3_EXECUTABLE,
                   MW_TEST_SOURCE_DIR "/test_http_server.py", cert, key,
                   portfile, dotfile, (char *)NULL);
        else
            execlp(MW_PYTHON3_EXECUTABLE, MW_PYTHON3_EXECUTABLE,
                   MW_TEST_SOURCE_DIR "/test_http_server.py", cert, key,
                   portfile, (char *)NULL);
        _exit(127);
    }
    if (server_pid <= 0)
        return 0;
    for (i = 0; i < 200; i++) {
        if (read_port(portfile, port) &&
            (!dot_port || read_port(dotfile, dot_port)))
            return 1;
        wait_ms(10);
    }
    stop_server();
    return 0;
}

static int check_trusted(unsigned port, const char *url_path,
                         unsigned char *buf, size_t cap, size_t *len)
{
    char url[128];
    int n = snprintf(url, sizeof url, "https://127.0.0.1:%u%s", port,
                     url_path);

    if (n < 0 || (size_t)n >= sizeof url)
        return 0;
    MW_CHECK(mw_http_get(url, (char *)buf, cap, len) == MW_OK);
    return 1;
}

static void expect_fail_get_post(unsigned port, const unsigned char *post_body,
                                 size_t post_len, unsigned char *buf,
                                 size_t cap)
{
    char url[128];
    size_t len = 99;

    (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/ip", port);
    MW_CHECK(mw_http_get(url, (char *)buf, cap, &len) == MW_ERR_IO);
    MW_CHECK(len == 0);
    (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/dns-query", port);
    len = 99;
    MW_CHECK(mw_http_post(url, "application/dns-message", post_body, post_len,
                          buf, cap, &len) == MW_ERR_IO);
    MW_CHECK(len == 0);
}

static void expect_dns_startup_fail(void)
{
    mw_dns *dns = NULL;

    MW_CHECK(mw_dns_open_doh("127.0.0.1:0", "https://127.0.0.1:1/ip",
                             &dns) == MW_ERR_IO);
    MW_CHECK(dns == NULL);
    dns = NULL;
    MW_CHECK(mw_dns_open_dot("127.0.0.1:0", "127.0.0.1:853", &dns) ==
             MW_ERR_IO);
    MW_CHECK(dns == NULL);
}

static int send_dns_query(mw_dns *dns, const unsigned char *query,
                          size_t qlen, int *out_fd)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in to;
    struct timeval tv;
    unsigned port = mw_dns_port(dns);

    if (fd < 0)
        return 0;
    tv.tv_sec = 3;
    tv.tv_usec = 0;
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    to.sin_port = htons((uint16_t)port);
    if (port == 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0 ||
        connect(fd, (struct sockaddr *)&to, sizeof to) != 0 ||
        send(fd, query, qlen, 0) != (ssize_t)qlen) {
        close(fd);
        return 0;
    }
    *out_fd = fd;
    return 1;
}

static int dot_send_query(mw_dns *dns, int *out_fd)
{
    return send_dns_query(dns, dot_query, sizeof dot_query, out_fd);
}

static void make_slow_dot_query(unsigned char *q)
{
    memcpy(q, dot_query, sizeof dot_query);
    memcpy(q + 13, "slows", 5);
}

static unsigned long long mono_ms(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000ULL +
           (unsigned long long)ts.tv_nsec / 1000000ULL;
}

static void expect_dns_reply(const unsigned char *resp, ssize_t n)
{
    MW_CHECK(n == (ssize_t)(sizeof dot_query + sizeof dot_answer));
    if (n != (ssize_t)(sizeof dot_query + sizeof dot_answer))
        return;
    MW_CHECK(resp[0] == dot_query[0] && resp[1] == dot_query[1]);
    MW_CHECK(resp[2] == (unsigned char)(dot_query[2] | 0x80));
    MW_CHECK(resp[3] == dot_query[3] && resp[4] == dot_query[4] &&
             resp[5] == dot_query[5]);
    MW_CHECK(resp[6] == 0 && resp[7] == 1);
    MW_CHECK(memcmp(resp + 8, dot_query + 8, 4) == 0);
    MW_CHECK(memcmp(resp + 12, dot_query + 12,
                    sizeof dot_query - 12) == 0);
    MW_CHECK(memcmp(resp + sizeof dot_query, dot_answer,
                    sizeof dot_answer) == 0);
}

static void expect_dot_ok(const char *ca, unsigned dotport)
{
    char spec[64];
    mw_dns *dns = NULL;
    int fd = -1;
    unsigned char resp[256];
    ssize_t n;
    mw_err rc;

    MW_CHECK(setenv("SSL_CERT_FILE", ca, 1) == 0);
    (void)snprintf(spec, sizeof spec, "127.0.0.1:%u", dotport);
    MW_CHECK(mw_dns_open_dot("127.0.0.1:0", spec, &dns) == MW_OK);
    MW_CHECK(dns != NULL);
    if (!dns)
        return;
    MW_CHECK(dot_send_query(dns, &fd) == 1);
    if (fd >= 0) {
        rc = mw_dns_handle(dns);
        MW_CHECK(rc == MW_OK);
        if (rc == MW_OK) {
            n = recv(fd, resp, sizeof resp, 0);
            expect_dns_reply(resp, n);
        }
        close(fd);
    }
    mw_dns_close(dns);
}

/* DoH query path through the local forwarder and the fake HTTPS endpoint. */
static void expect_doh_ok(const char *ca, unsigned httpport)
{
    char url[128];
    mw_dns *dns = NULL;
    int fd = -1;
    unsigned char resp[256];
    ssize_t n;
    mw_err rc;

    MW_CHECK(setenv("SSL_CERT_FILE", ca, 1) == 0);
    (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/doh-query",
                   httpport);
    MW_CHECK(mw_dns_open_doh("127.0.0.1:0", url, &dns) == MW_OK);
    MW_CHECK(dns != NULL);
    if (!dns)
        return;
    MW_CHECK(dot_send_query(dns, &fd) == 1);
    if (fd >= 0) {
        rc = mw_dns_handle(dns);
        MW_CHECK(rc == MW_OK);
        if (rc == MW_OK) {
            n = recv(fd, resp, sizeof resp, 0);
            expect_dns_reply(resp, n);
        }
        close(fd);
    }
    mw_dns_close(dns);
}

static void expect_doh_big(const char *ca, unsigned httpport)
{
    unsigned char q[5000], resp[6000], hdr[2];
    char url[128];
    struct sockaddr_in sa;
    struct timeval tv = { 3, 0 };
    mw_dns *dns = NULL;
    int fd, got;
    size_t off, need;

    memset(q, 0, sizeof q);
    memcpy(q, dot_query, sizeof dot_query);
    q[0] = 0x7b;
    q[1] = 0x7b;
    MW_CHECK(setenv("SSL_CERT_FILE", ca, 1) == 0);
    (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/doh-query",
                   httpport);
    MW_CHECK(mw_dns_open_doh("127.0.0.1:0", url, &dns) == MW_OK);
    MW_CHECK(dns != NULL);
    if (!dns)
        return;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    MW_CHECK(fd >= 0);
    if (fd >= 0) {
        MW_CHECK(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0);
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = htons((uint16_t)mw_dns_port(dns));
        MW_CHECK(connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0);
        hdr[0] = (unsigned char)((sizeof q) >> 8);
        hdr[1] = (unsigned char)(sizeof q);
        MW_CHECK(send(fd, hdr, 2, MSG_NOSIGNAL) == 2);
        off = 0;
        while (off < sizeof q) {
            ssize_t w = send(fd, q + off, sizeof q - off, MSG_NOSIGNAL);

            if (w <= 0)
                break;
            off += (size_t)w;
        }
        MW_CHECK(off == sizeof q);
        MW_CHECK(mw_dns_handle_tcp(dns) == MW_OK);
        off = 0;
        while (off < 2) {
            ssize_t r = recv(fd, hdr + off, 2 - off, 0);

            if (r <= 0)
                break;
            off += (size_t)r;
        }
        need = off == 2 ? (size_t)(hdr[0] << 8 | hdr[1]) : 0;
        MW_CHECK(need == sizeof q + sizeof dot_answer);
        off = 0;
        while (need > 0 && off < need) {
            ssize_t r = recv(fd, resp + off, need - off, 0);

            if (r <= 0)
                break;
            off += (size_t)r;
        }
        got = off == need ? 1 : 0;
        MW_CHECK(got);
        if (got && need == sizeof q + sizeof dot_answer) {
            MW_CHECK(resp[0] == 0x7b && resp[1] == 0x7b);
            MW_CHECK((resp[2] & 0x80) != 0);
            MW_CHECK(memcmp(resp + sizeof q, dot_answer,
                            sizeof dot_answer) == 0);
        }
        close(fd);
    }
    mw_dns_close(dns);
}

static void expect_doh_fail(const char *ca, unsigned httpport)
{
    char url[128];
    mw_dns *dns = NULL;
    int fd = -1;
    unsigned char resp[256];
    struct pollfd pfd;
    mw_err rc;
    int pr;

    MW_CHECK(setenv("SSL_CERT_FILE", ca, 1) == 0);
    (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/doh-query",
                   httpport);
    MW_CHECK(mw_dns_open_doh("127.0.0.1:0", url, &dns) == MW_OK);
    MW_CHECK(dns != NULL);
    if (!dns)
        return;
    MW_CHECK(dot_send_query(dns, &fd) == 1);
    if (fd >= 0) {
        rc = mw_dns_handle(dns);
        MW_CHECK(rc != MW_OK);
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, 200);
        MW_CHECK(pr == 0);
        if (pr > 0)
            (void)recv(fd, resp, sizeof resp, MSG_DONTWAIT);
        close(fd);
    }
    mw_dns_close(dns);
}

static void expect_doh_reject(const char *ca, unsigned httpport,
                              const char *path, mw_err expected)
{
    char url[160];
    mw_dns *dns = NULL;
    int fd = -1;
    unsigned char resp[256];
    struct pollfd pfd;
    mw_err rc;
    int pr;

    MW_CHECK(setenv("SSL_CERT_FILE", ca, 1) == 0);
    (void)snprintf(url, sizeof url, "https://127.0.0.1:%u%s", httpport,
                   path);
    MW_CHECK(mw_dns_open_doh("127.0.0.1:0", url, &dns) == MW_OK);
    MW_CHECK(dns != NULL);
    if (!dns)
        return;
    MW_CHECK(dot_send_query(dns, &fd) == 1);
    if (fd >= 0) {
        rc = mw_dns_handle(dns);
        MW_CHECK(rc == expected);
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, 200);
        MW_CHECK(pr == 0);
        if (pr > 0)
            (void)recv(fd, resp, sizeof resp, MSG_DONTWAIT);
        close(fd);
    }
    mw_dns_close(dns);
}

static void expect_doh_timeout(const char *ca, unsigned httpport)
{
    char url[160];
    mw_dns *dns = NULL;
    int fd = -1;
    unsigned char resp[256];
    struct pollfd pfd;
    unsigned long long start, elapsed;
    mw_err rc;
    int pr;

    MW_CHECK(setenv("SSL_CERT_FILE", ca, 1) == 0);
    (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/slow", httpport);
    MW_CHECK(mw_dns_open_doh("127.0.0.1:0", url, &dns) == MW_OK);
    MW_CHECK(dns != NULL);
    if (!dns)
        return;
    MW_CHECK(dot_send_query(dns, &fd) == 1);
    if (fd >= 0) {
        start = mono_ms();
        rc = mw_dns_handle(dns);
        elapsed = mono_ms() - start;
        MW_CHECK(rc == MW_ERR_TIMEOUT);
        MW_CHECK(elapsed < 5000);
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, 200);
        MW_CHECK(pr == 0);
        if (pr > 0)
            (void)recv(fd, resp, sizeof resp, MSG_DONTWAIT);
        close(fd);
    }
    mw_dns_close(dns);
}

static void expect_dot_slow(const char *ca, unsigned dotport)
{
    char spec[64];
    unsigned char slow_query[sizeof dot_query];
    mw_dns *dns = NULL;
    int fd = -1;
    unsigned char resp[256];
    struct pollfd pfd;
    unsigned long long start, elapsed;
    mw_err rc;
    int pr;

    make_slow_dot_query(slow_query);
    MW_CHECK(setenv("SSL_CERT_FILE", ca, 1) == 0);
    (void)snprintf(spec, sizeof spec, "127.0.0.1:%u", dotport);
    MW_CHECK(mw_dns_open_dot("127.0.0.1:0", spec, &dns) == MW_OK);
    MW_CHECK(dns != NULL);
    if (!dns)
        return;
    MW_CHECK(send_dns_query(dns, slow_query, sizeof slow_query, &fd) == 1);
    if (fd >= 0) {
        start = mono_ms();
        rc = mw_dns_handle(dns);
        elapsed = mono_ms() - start;
        MW_CHECK(rc == MW_ERR_TIMEOUT);
        MW_CHECK(elapsed < 5000);
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, 200);
        MW_CHECK(pr == 0);
        if (pr > 0)
            (void)recv(fd, resp, sizeof resp, MSG_DONTWAIT);
        close(fd);
    }
    mw_dns_close(dns);
}

static void expect_http_errors(unsigned port)
{
    char url[128];
    unsigned char small[64];
    size_t len = 99;

    (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/status500", port);
    MW_CHECK(mw_http_get(url, (char *)small, sizeof small, &len) ==
             MW_ERR_HTTP);
    MW_CHECK(len == 0);
    len = 99;
    MW_CHECK(mw_http_post(url, "application/dns-message",
                          dot_query, sizeof dot_query, small, sizeof small,
                          &len) == MW_ERR_HTTP);
    MW_CHECK(len == 0);
    (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/oversize", port);
    len = 99;
    MW_CHECK(mw_http_get(url, (char *)small, sizeof small, &len) ==
             MW_ERR_RANGE);
    MW_CHECK(len == 0);
    (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/slow", port);
    len = 99;
    MW_CHECK(mw_http_get(url, (char *)small, sizeof small, &len) ==
             MW_ERR_TIMEOUT);
    MW_CHECK(len == 0);
}

static const char *strace_path(void)
{
    if (MW_STRACE_EXECUTABLE[0] != '\0' &&
        access(MW_STRACE_EXECUTABLE, X_OK) == 0)
        return MW_STRACE_EXECUTABLE;
    return NULL;
}

static int file_contains(const char *path, const char *needle, int *read_ok)
{
    FILE *f;
    char buf[4096 + 64];
    size_t nlen = strlen(needle);
    size_t have = 0;
    int found = 0;

    *read_ok = 0;
    if (nlen == 0 || nlen > 64)
        return 0;
    f = fopen(path, "rb");
    if (!f)
        return 0;
    for (;;) {
        size_t n = fread(buf + have, 1, sizeof buf - have, f);
        size_t i;

        if (n == 0)
            break;
        have += n;
        for (i = 0; i + nlen <= have; i++) {
            if (memcmp(buf + i, needle, nlen) == 0) {
                found = 1;
                break;
            }
        }
        if (found)
            break;
        if (have >= nlen)
            memmove(buf, buf + have - (nlen - 1), nlen - 1);
        have = nlen - 1;
    }
    if (!ferror(f))
        *read_ok = 1;
    fclose(f);
    return found;
}

/* Verify libcurl does not fall back to any compiled system CA directory when
 * SSL_CERT_FILE overrides the trust store. Skipped when strace is missing or
 * unable to trace (for example ptrace denied), or when no common system CA
 * directory exists on the test host. */
static const char *const system_ca_dirs[] = {
    "/etc/ssl/certs",
    "/usr/lib/ssl/certs",
    "/etc/pki/tls/certs",
    "/usr/local/share/ca-certificates"
};

static int strace_preflight(const char *strace_bin)
{
    char *argv[] = {
        (char *)strace_bin, "-o", "/dev/null", "true", NULL
    };

    return run_cmd(argv);
}

static void expect_no_system_capath(unsigned port)
{
    const char *strace_bin = strace_path();
    const char *existing[sizeof system_ca_dirs / sizeof system_ca_dirs[0]];
    struct stat st;
    char tracefile[600], exe[600], url[128];
    char *targv[10];
    pid_t pid;
    int status = 0, read_ok = 0, contains;
    ssize_t exe_len;
    size_t ne = 0, i;
    pid_t r;

    if (!strace_bin)
        return;
    for (i = 0; i < sizeof system_ca_dirs / sizeof system_ca_dirs[0]; i++) {
        if (stat(system_ca_dirs[i], &st) == 0 && S_ISDIR(st.st_mode))
            existing[ne++] = system_ca_dirs[i];
    }
    if (ne == 0)
        return;
    if (!strace_preflight(strace_bin))
        return;
    exe_len = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (exe_len <= 0 || (size_t)exe_len >= sizeof exe - 1)
        return;
    exe[exe_len] = '\0';
    path_of(tracefile, sizeof tracefile, "strace.txt");
    (void)unlink(tracefile);
    if (snprintf(url, sizeof url, "https://127.0.0.1:%u/ip", port) < 0)
        return;
    targv[0] = (char *)strace_bin;
    targv[1] = (char *)"-f";
    targv[2] = (char *)"-e";
    targv[3] = (char *)"trace=" MW_STRACE_SYSCALLS;
    targv[4] = (char *)"-o";
    targv[5] = tracefile;
    targv[6] = exe;
    targv[7] = (char *)"--http-probe";
    targv[8] = url;
    targv[9] = NULL;

    pid = fork();
    MW_CHECK(pid >= 0);
    if (pid < 0)
        return;
    if (pid == 0) {
        int fd = open("/dev/null", O_WRONLY);

        if (fd >= 0) {
            (void)dup2(fd, STDOUT_FILENO);
            (void)dup2(fd, STDERR_FILENO);
            (void)close(fd);
        }
        (void)setenv("LSAN_OPTIONS", "detect_leaks=0", 1);
        execvp(strace_bin, targv);
        _exit(127);
    }
    do {
        r = waitpid(pid, &status, 0);
    } while (r < 0 && errno == EINTR);
    MW_CHECK(r == pid);
    if (r != pid)
        return;
    /* Missing or empty trace means strace could not trace the child (ptrace
     * denied or runtime conflict): skip silently rather than fail. */
    if (stat(tracefile, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0)
        return;
    MW_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0))
        return;
    for (i = 0; i < ne; i++) {
        contains = file_contains(tracefile, existing[i], &read_ok);
        MW_CHECK(read_ok);
        MW_CHECK(!contains);
    }
}

static void expect_dot_fail(const char *ca, unsigned dotport)
{
    char spec[64];
    mw_dns *dns = NULL;
    int fd = -1;
    unsigned char resp[256];
    struct pollfd pfd;
    mw_err rc;
    int pr;

    MW_CHECK(setenv("SSL_CERT_FILE", ca, 1) == 0);
    (void)snprintf(spec, sizeof spec, "127.0.0.1:%u", dotport);
    MW_CHECK(mw_dns_open_dot("127.0.0.1:0", spec, &dns) == MW_OK);
    MW_CHECK(dns != NULL);
    if (!dns)
        return;
    MW_CHECK(dot_send_query(dns, &fd) == 1);
    if (fd >= 0) {
        rc = mw_dns_handle(dns);
        MW_CHECK(rc != MW_OK);
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, 200);
        MW_CHECK(pr == 0);
        if (pr > 0)
            (void)recv(fd, resp, sizeof resp, MSG_DONTWAIT);
        close(fd);
    }
    mw_dns_close(dns);
}

int main(int argc, char **argv)
{
    static const unsigned char post_body[] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };
    char tmpl[] = MW_TEST_TMP_DIR "/http-XXXXXX";
    char ca_key[600], ca_cert[600], ca2_key[600], ca2_cert[600];
    char srv_key[600], srv_csr[600], srv_cert[600], bad_cert[600];
    char ext_ip[600], ext_bad[600], portfile[600];
    char missing_cert[600], link_cert[600], link_target[600], fifo_path[600];
    char empty_cert[600], owner_cert[600];
    char url[128];
    unsigned char buf[256];
    size_t len = 0;
    unsigned port = 0, dotport = 0;
    const char *old_ca = getenv("SSL_CERT_FILE");
    const char *old_dir = getenv("SSL_CERT_DIR");
    char *saved_ca = old_ca ? strdup(old_ca) : NULL;
    char *saved_dir = old_dir ? strdup(old_dir) : NULL;
    int owner_chowned = 0;
    int have_tools;

    if (argc == 3 && strcmp(argv[1], "--http-probe") == 0) {
        char b[256];
        size_t l = 0;

        return mw_http_get(argv[2], b, sizeof b, &l) == MW_OK ? 0 : 1;
    }
    if (!mkdtemp(tmpl)) {
        perror("mkdtemp");
        free(saved_ca);
        free(saved_dir);
        return 1;
    }
    (void)unsetenv("SSL_CERT_DIR");
    (void)unsetenv("SSL_CERT_FILE");
    /* Malformed explicit ports must be rejected before any DNS lookup. */
    {
        const char *bad_urls[] = {
            "https://invalid.invalid:443junk/",
            "https://invalid.invalid:443x",
            /* Numeric hosts must also validate the port strictly (BUG-123). */
            "https://127.0.0.1: 443/",
            "https://127.0.0.1:+443/",
            "https://127.0.0.1:/",
            "https://[::1]:junk/",
            "https://[::1]junk/",
            "https://[::1]:+443/",
            "https://[::1]:/",
            "https://user@[::1]: 443/",
            "https://:443/"
        };
        size_t i;

        for (i = 0; i < sizeof bad_urls / sizeof bad_urls[0]; i++) {
            len = 99;
            MW_CHECK(mw_http_get(bad_urls[i], (char *)buf, sizeof buf, &len) ==
                     MW_ERR_INVALID);
            MW_CHECK(len == 0);
        }
        {
            static const char tiny_body[1] = { 0 };

            len = 99;
            MW_CHECK(mw_http_post("https://invalid.invalid/dns-query",
                                  "application/dns-message", tiny_body,
                                  (size_t)LONG_MAX + 1, buf, sizeof buf,
                                  &len) == MW_ERR_RANGE);
            MW_CHECK(len == 0);
        }
    }
    (void)snprintf(dir, sizeof dir, "%s", tmpl);
    path_of(ca_key, sizeof ca_key, "ca.key");
    path_of(ca_cert, sizeof ca_cert, "ca.pem");
    path_of(ca2_key, sizeof ca2_key, "ca2.key");
    path_of(ca2_cert, sizeof ca2_cert, "ca2.pem");
    path_of(srv_key, sizeof srv_key, "srv.key");
    path_of(srv_csr, sizeof srv_csr, "srv.csr");
    path_of(srv_cert, sizeof srv_cert, "srv.pem");
    path_of(bad_cert, sizeof bad_cert, "bad.pem");
    path_of(ext_ip, sizeof ext_ip, "san_ip.cnf");
    path_of(ext_bad, sizeof ext_bad, "san_bad.cnf");
    path_of(portfile, sizeof portfile, "port.txt");
    path_of(missing_cert, sizeof missing_cert, "missing.pem");
    path_of(link_cert, sizeof link_cert, "link.pem");
    path_of(link_target, sizeof link_target, "link_target.pem");
    path_of(fifo_path, sizeof fifo_path, "ca.fifo");
    path_of(empty_cert, sizeof empty_cert, "empty.pem");
    path_of(owner_cert, sizeof owner_cert, "owner.pem");

    MW_CHECK(mkfifo(fifo_path, 0600) == 0);
    {
        int fd = open(empty_cert, O_WRONLY | O_CREAT | O_EXCL, 0600);

        MW_CHECK(fd >= 0);
        if (fd >= 0)
            MW_CHECK(close(fd) == 0);
    }
    have_tools = tool_usable(MW_PYTHON3_EXECUTABLE) &&
                 tool_usable(MW_OPENSSL_EXECUTABLE);
    if (!have_tools) {
        /* Tools unavailable: still exercise pure validation paths that need
         * neither openssl-generated certs nor the Python TLS server. */
        MW_CHECK(write_text(link_target, "dummy trust anchor\n"));
        MW_CHECK(chmod(link_target, 0600) == 0);
        MW_CHECK(symlink(link_target, link_cert) == 0);
        {
            const char *bad[] = {
                "", "ca.pem", missing_cert, link_cert, dir, fifo_path,
                empty_cert
            };
            size_t i;

            for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
                MW_CHECK(setenv("SSL_CERT_FILE", bad[i], 1) == 0);
                expect_fail_get_post(1, post_body, sizeof post_body, buf,
                                     sizeof buf);
                expect_dns_startup_fail();
            }
        }
        MW_CHECK(unsetenv("SSL_CERT_FILE") == 0);
        {
            const char *bad_dirs[] = { "", dir, "/nonexistent" };
            size_t i;

            for (i = 0; i < sizeof bad_dirs / sizeof bad_dirs[0]; i++) {
                MW_CHECK(setenv("SSL_CERT_DIR", bad_dirs[i], 1) == 0);
                expect_fail_get_post(1, post_body, sizeof post_body, buf,
                                     sizeof buf);
                expect_dns_startup_fail();
            }
        }
        MW_CHECK(unsetenv("SSL_CERT_DIR") == 0);
        goto finish;
    }

    MW_CHECK(make_ca(ca_key, ca_cert));
    MW_CHECK(make_ca(ca2_key, ca2_cert));
    MW_CHECK(chmod(ca_cert, 0600) == 0);
    MW_CHECK(chmod(ca2_cert, 0600) == 0);
    {
        char *req[] = {
            (char *)MW_OPENSSL_EXECUTABLE, "req", "-newkey", "rsa:2048",
            "-nodes", "-keyout", srv_key, "-out", srv_csr, "-subj",
            "/CN=127.0.0.1", NULL
        };

        MW_CHECK(run_cmd(req));
    }
    MW_CHECK(write_text(ext_ip,
                        "subjectAltName=IP:127.0.0.1\n"
                        "extendedKeyUsage=serverAuth\n"));
    MW_CHECK(write_text(ext_bad,
                        "subjectAltName=DNS:wrong.example\n"
                        "extendedKeyUsage=serverAuth\n"));
    MW_CHECK(sign_cert(srv_csr, ca_cert, ca_key, ext_ip, srv_cert));
    MW_CHECK(sign_cert(srv_csr, ca_cert, ca_key, ext_bad, bad_cert));
    MW_CHECK(copy_file(ca_cert, owner_cert));
    MW_CHECK(chmod(owner_cert, 0600) == 0);
    owner_chowned = chown(owner_cert, 65534, (gid_t)-1) == 0;
    MW_CHECK(symlink(ca_cert, link_cert) == 0);

    /* Trusted CA: GET and POST both succeed and preserve bodies. */
    {
        int started = start_server(srv_cert, srv_key, &port, NULL);

        MW_CHECK(started);
        if (started) {
            mw_dns *dns = NULL;

        MW_CHECK(setenv("SSL_CERT_FILE", ca_cert, 1) == 0);
        MW_CHECK(mw_dns_open_doh("127.0.0.1:0",
                                 "https://127.0.0.1/dns-query", &dns) ==
                 MW_OK);
        MW_CHECK(dns != NULL);
        if (dns)
            mw_dns_close(dns);
        dns = NULL;
        MW_CHECK(mw_dns_open_dot("127.0.0.1:0", "127.0.0.1:853", &dns) ==
                 MW_OK);
        MW_CHECK(dns != NULL);
        if (dns)
            mw_dns_close(dns);

        if (check_trusted(port, "/ip", buf, sizeof buf, &len)) {
            MW_CHECK(len == strlen("203.0.113.10\n"));
            MW_CHECK(memcmp(buf, "203.0.113.10\n", len) == 0);
        }
        /* Userinfo URLs resolve the host after '@' and still work (BUG-123). */
        {
            char uurl[160];

            (void)snprintf(uurl, sizeof uurl,
                           "https://user@127.0.0.1:%u/ip", port);
            len = 99;
            MW_CHECK(mw_http_get(uurl, (char *)buf, sizeof buf, &len) ==
                     MW_OK);
            MW_CHECK(len == strlen("203.0.113.10\n"));
            MW_CHECK(memcmp(buf, "203.0.113.10\n", len) == 0);
        }
        (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/dns-query", port);
        MW_CHECK(mw_http_post(url, "application/dns-message", post_body,
                              sizeof post_body, buf, sizeof buf, &len) ==
                 MW_OK);
        MW_CHECK(len == sizeof post_body &&
                 memcmp(buf, post_body, sizeof post_body) == 0);

        expect_no_system_capath(port);

        /* Untrusted CA: the override replaces the system CApath (present on
         * this host), so a certificate signed only by ca2 is not trusted for
         * GET or POST. */
        MW_CHECK(setenv("SSL_CERT_FILE", ca2_cert, 1) == 0);
        expect_fail_get_post(port, post_body, sizeof post_body, buf,
                             sizeof buf);
        expect_doh_fail(ca2_cert, port);

        /* Invalid overrides fail closed for HTTP and at DoH/DoT startup. */
        {
            const char *bad[] = {
                "", "ca.pem", missing_cert, link_cert, dir, fifo_path,
                empty_cert
            };
            size_t i;

            for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
                MW_CHECK(setenv("SSL_CERT_FILE", bad[i], 1) == 0);
                expect_fail_get_post(port, post_body, sizeof post_body, buf,
                                     sizeof buf);
                expect_dns_startup_fail();
            }
        }
        if (owner_chowned) {
            MW_CHECK(setenv("SSL_CERT_FILE", owner_cert, 1) == 0);
            expect_fail_get_post(port, post_body, sizeof post_body, buf,
                                 sizeof buf);
            expect_dns_startup_fail();
        }

        /* Invalid override metadata fails closed for both methods. */
        MW_CHECK(chmod(ca_cert, 0620) == 0);
        MW_CHECK(setenv("SSL_CERT_FILE", ca_cert, 1) == 0);
        expect_fail_get_post(port, post_body, sizeof post_body, buf,
                             sizeof buf);
        expect_dns_startup_fail();
        MW_CHECK(chmod(ca_cert, 0602) == 0);
        expect_fail_get_post(port, post_body, sizeof post_body, buf,
                             sizeof buf);
        expect_dns_startup_fail();
        MW_CHECK(chmod(ca_cert, 0600) == 0);
        MW_CHECK(check_trusted(port, "/ip", buf, sizeof buf, &len));
        (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/dns-query", port);
        MW_CHECK(mw_http_post(url, "application/dns-message", post_body,
                              sizeof post_body, buf, sizeof buf, &len) ==
                 MW_OK);

        /* SSL_CERT_DIR is never honoured: any value fails closed. */
        {
            const char *bad_dirs[] = { "", dir, "/nonexistent" };
            size_t i;

            for (i = 0; i < sizeof bad_dirs / sizeof bad_dirs[0]; i++) {
                MW_CHECK(setenv("SSL_CERT_DIR", bad_dirs[i], 1) == 0);
                expect_fail_get_post(port, post_body, sizeof post_body, buf,
                                     sizeof buf);
                expect_dns_startup_fail();
            }
        }
        MW_CHECK(unsetenv("SSL_CERT_DIR") == 0);
        MW_CHECK(check_trusted(port, "/ip", buf, sizeof buf, &len));
        expect_doh_ok(ca_cert, port);
        expect_doh_big(ca_cert, port);
        expect_doh_reject(ca_cert, port, "/doh-wrong-id", MW_ERR_PARSE);
        expect_doh_reject(ca_cert, port, "/doh-no-qr", MW_ERR_PARSE);
        expect_doh_reject(ca_cert, port, "/doh-bad-opcode", MW_ERR_PARSE);
        expect_doh_reject(ca_cert, port, "/doh-short", MW_ERR_PARSE);
        expect_doh_reject(ca_cert, port, "/doh-empty", MW_ERR_PARSE);
        expect_doh_reject(ca_cert, port, "/doh-oversize", MW_ERR_RANGE);
        MW_CHECK(setenv("SSL_CERT_FILE", ca2_cert, 1) == 0);
        expect_doh_fail(ca2_cert, port);
        MW_CHECK(setenv("SSL_CERT_FILE", ca_cert, 1) == 0);
        expect_http_errors(port);
        stop_server();
        }
    }

    /* Hostname mismatch: trusted CA but SAN does not match 127.0.0.1. */
    {
        int started = start_server(bad_cert, srv_key, &port, NULL);

        MW_CHECK(started);
        if (started) {
        MW_CHECK(setenv("SSL_CERT_FILE", ca_cert, 1) == 0);
        (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/ip", port);
        len = 99;
        MW_CHECK(mw_http_get(url, (char *)buf, sizeof buf, &len) == MW_ERR_IO);
        MW_CHECK(len == 0);
        (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/dns-query", port);
        len = 99;
        MW_CHECK(mw_http_post(url, "application/dns-message", post_body,
                              sizeof post_body, buf, sizeof buf, &len) ==
                 MW_ERR_IO);
        MW_CHECK(len == 0);
        expect_doh_fail(ca_cert, port);
        stop_server();
        }
    }

    /* Real DoT over TLS: trusted CA answers through the local forwarder. */
    {
        int started = start_server(srv_cert, srv_key, &port, &dotport);

        MW_CHECK(started);
        if (started) {
            expect_dot_ok(ca_cert, dotport);
            stop_server();
        }
    }

    /* Untrusted CA: DoT handshake trust fails closed, no answer. */
    {
        int started = start_server(srv_cert, srv_key, &port, &dotport);

        MW_CHECK(started);
        if (started) {
            expect_dot_fail(ca2_cert, dotport);
            stop_server();
        }
    }

    /* SAN mismatch with trusted CA: DoT fails closed, no answer. */
    {
        int started = start_server(bad_cert, srv_key, &port, &dotport);

        MW_CHECK(started);
        if (started) {
            expect_dot_fail(ca_cert, dotport);
            stop_server();
        }
    }

    /* Slow DoH POST and slow-drip DoT are bounded by the forwarder deadline. */
    {
        int started = start_server(srv_cert, srv_key, &port, &dotport);

        MW_CHECK(started);
        if (started) {
            expect_doh_timeout(ca_cert, port);
            expect_dot_slow(ca_cert, dotport);
            stop_server();
        }
    }

finish:
    stop_server();
    cleanup_dir();
    if (saved_ca) {
        (void)setenv("SSL_CERT_FILE", saved_ca, 1);
        free(saved_ca);
    } else {
        (void)unsetenv("SSL_CERT_FILE");
    }
    if (saved_dir) {
        (void)setenv("SSL_CERT_DIR", saved_dir, 1);
        free(saved_dir);
    } else {
        (void)unsetenv("SSL_CERT_DIR");
    }
    return mw_test_failures ? 1 : 0;
}
