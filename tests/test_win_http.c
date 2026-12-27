#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include "mw_test.h"
#include <mw/atomic_file.h>
#include <mw/dns.h>
#include <mw/geo.h>
#include <mw/geodb.h>
#include <mw/http.h>
#include <mw/ipcheck.h>
#include <mw/random.h>
#include <mw/reputation.h>
#include <mw/tls.h>
#include <mw/win_path.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static int set_env(const char *name, const char *value)
{
    char buf[1400];
    int n = snprintf(buf, sizeof buf, "%s=%s", name, value);

    if (n < 0 || (size_t)n >= sizeof buf)
        return 0;
    return _putenv(buf) == 0;
}

static int unset_env(const char *name)
{
    char buf[128];
    int n = snprintf(buf, sizeof buf, "%s=", name);

    if (n < 0 || (size_t)n >= sizeof buf)
        return 0;
    return _putenv(buf) == 0;
}

static int to_wide(const char *path, wchar_t *wide, size_t cap)
{
    return mw_win_utf8_to_wide(path, wide, cap) == MW_OK;
}

static void remove_file(const char *path)
{
    wchar_t wide[1024];

    if (to_wide(path, wide, 1024))
        (void)DeleteFileW(wide);
}

static void remove_dir(const char *path)
{
    wchar_t wide[1024];

    if (to_wide(path, wide, 1024))
        (void)RemoveDirectoryW(wide);
}

static int copy_private_ca(const char *src, const char *dst)
{
    FILE *f = fopen(src, "rb");
    unsigned char buf[65536];
    size_t n;

    if (!f)
        return 0;
    n = fread(buf, 1, sizeof buf, f);
    if (ferror(f) || !feof(f)) {
        fclose(f);
        return 0;
    }
    fclose(f);
    if (n == 0)
        return 0;
    return mw_atomic_write(dst, buf, n) == MW_OK;
}

static const char *trap_base_url(void)
{
    const char *value = getenv("MW_TEST_TRAP_URL");

    return (value && value[0] != '\0') ? value : "https://127.0.0.1:1";
}

static int override_rejected(void)
{
    int fd = -99;
    char path[MW_TLS_PATH_MAX];

    return mw_tls_ca_override_open(&fd, path, sizeof path) != MW_OK &&
           fd == -1;
}

static void expect_http_fail(const char *base,
                             const unsigned char *post, size_t post_len,
                             char *buf, size_t cap)
{
    char url[256];
    size_t len = 99;

    MW_CHECK(snprintf(url, sizeof url, "%s/ip", base) < (int)sizeof url);
    MW_CHECK(mw_http_get(url, buf, cap, &len) == MW_ERR_IO);
    MW_CHECK(snprintf(url, sizeof url, "%s/echo", base) < (int)sizeof url);
    len = 99;
    MW_CHECK(mw_http_post(url, "application/dns-message", post, post_len,
                          (unsigned char *)buf, cap, &len) == MW_ERR_IO);
}

static void test_pure_and_invalid(const char *root, const char *empty_path)
{
    mw_geo geo;
    mw_reputation_result rep;
    mw_public_ip ip;
    mw_geodb *db = NULL;
    const char *ipf =
        "<div class=\"ipl-score-num good\">90%</div>"
        "<table><tr><th>Threat blacklist</th>"
        "<td><span class=\"ipl-badge ok\">Clean</span></td></tr></table>";
    const char *sca =
        "<div class=\"panel_title\">Medium Risk</div>"
        "<div>Fraud Score: 50</div>";
    const char *geo_json =
        "{\"country\":\"DE\",\"city\":\"Berlin\","
        "\"loc\":\"52.52,13.405\","
        "\"timezone\":\"Europe/Berlin\"}";
    char buf[128];
    size_t len = 0;

    MW_CHECK(mw_geo_parse(geo_json, strlen(geo_json), &geo) == MW_OK);
    MW_CHECK_STR(geo.country, "DE");
    MW_CHECK_STR(geo.city, "Berlin");
    MW_CHECK(geo.has_coords == 1);
    MW_CHECK(mw_geo_parse("{}", 2, &geo) == MW_ERR_NOTFOUND);
    MW_CHECK(mw_reputation_parse(ipf, strlen(ipf), &rep) == MW_OK);
    MW_CHECK(rep.state == MW_REPUTATION_CLEAN);
    MW_CHECK_STR(rep.detail, "IPFighter 90%");
    MW_CHECK(mw_reputation_parse(sca, strlen(sca), &rep) == MW_OK);
    MW_CHECK(rep.state == MW_REPUTATION_FLAGGED);
    MW_CHECK_STR(rep.detail, "Scamalytics fraud 50 (Medium Risk)");
    MW_CHECK(mw_reputation_parse("clean\n", 6, &rep) == MW_OK);
    MW_CHECK(rep.state == MW_REPUTATION_CLEAN);
    MW_CHECK(mw_reputation_url_valid("https://example.org/{ip}") == 1);
    MW_CHECK(mw_reputation_url_valid("http://example.org/{ip}") == 0);
    MW_CHECK(mw_ip_parse("2001:DB8::1", 11, &ip) == MW_OK);
    MW_CHECK_STR(ip.address, "2001:db8::1");

    MW_CHECK(mw_http_get(NULL, buf, sizeof buf, &len) == MW_ERR_INVALID);
    MW_CHECK(mw_http_get("http://127.0.0.1/", buf, sizeof buf, &len) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_http_get("https://invalid.invalid:443junk/", buf,
                         sizeof buf, &len) == MW_ERR_INVALID);
    MW_CHECK(mw_http_get("https://127.0.0.1: 443/", buf, sizeof buf,
                         &len) == MW_ERR_INVALID);
    MW_CHECK(mw_http_get("https://[::1]:junk/", buf, sizeof buf, &len) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_http_get("https://[junk]/", buf, sizeof buf, &len) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_http_get("https://[127.0.0.1]/", buf, sizeof buf, &len) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_http_get("https://[::1]junk/", buf, sizeof buf, &len) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_http_get("https://a\\b/", buf, sizeof buf, &len) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_http_get("https://127.0.0.1:0/", buf, sizeof buf, &len) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_http_get("https://:443/", buf, sizeof buf, &len) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_http_post("https://127.0.0.1:1/", "application/dns-message",
                          "x", (size_t)LONG_MAX + 1,
                          (unsigned char *)buf, sizeof buf, &len) ==
             MW_ERR_RANGE);
    MW_CHECK(mw_geo_fetch("https://x/{ip}", "1.2.3.4/evil", &geo) ==
             MW_ERR_INVALID);
    {
        const char *bad[] = { "http://x/{ip}" };

        MW_CHECK(mw_geo_fetch("http://x/{ip}", "1.2.3.4", &geo) ==
                 MW_ERR_INVALID);
        MW_CHECK(mw_reputation_check(bad, 1, "1.2.3.4", &rep) ==
                 MW_ERR_INVALID);
    }

    /* Invalid SSL_CERT_FILE/DIR overrides fail closed before network I/O.
     * MW_TEST_TRAP_URL points at a host listener whose accept count must stay
     * zero, so a skipped check cannot hide behind a transport failure. */
    {
        const char *bad[] = {
            "ca.pem", "..\\ca.pem", "C:ca.pem", "Z:\\no-such-wp4-ca.pem",
            root, empty_path
        };
        const char *trap = trap_base_url();
        int fd = -99;
        char path[MW_TLS_PATH_MAX];
        size_t i;

        MW_CHECK(unset_env("SSL_CERT_DIR"));
        MW_CHECK(unset_env("SSL_CERT_FILE"));
        MW_CHECK(mw_tls_ca_override_open(&fd, path, sizeof path) == MW_OK);
        MW_CHECK(fd == -1);
        for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            MW_CHECK(set_env("SSL_CERT_FILE", bad[i]));
            MW_CHECK(override_rejected());
            expect_http_fail(trap, (const unsigned char *)"x", 1, buf,
                             sizeof buf);
        }
        MW_CHECK(unset_env("SSL_CERT_FILE"));
        MW_CHECK(set_env("SSL_CERT_DIR", "Z:\\"));
        MW_CHECK(override_rejected());
        expect_http_fail(trap, (const unsigned char *)"x", 1, buf, sizeof buf);
        MW_CHECK(unset_env("SSL_CERT_DIR"));
    }

    /* Offline GeoIP database fixture copied into the build directory. */
    MW_CHECK(mw_geodb_open("GeoLite2-City-Test.mmdb", &db) == MW_OK);
    MW_CHECK(mw_geodb_lookup(db, "2.125.160.216", &geo) == MW_OK);
    MW_CHECK_STR(geo.country, "GB");
    MW_CHECK_STR(geo.city, "Boxford");
    mw_geodb_close(db);
    db = NULL;
    MW_CHECK(mw_geodb_open("no-such-wp4.mmdb", &db) == MW_ERR_IO);
    MW_CHECK(db == NULL);
}

static const unsigned char dns_query_wire[] = {
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x05, 'c', 'h', 'e', 'c', 'k',
    0x04, 't', 'e', 's', 't', 0x00,
    0x00, 0x01, 0x00, 0x01
};

static const unsigned char dns_answer_wire[] = {
    0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x3c, 0x00, 0x04, 0x0a, 0x09, 0x00, 0x02
};

static int dns_query_through(mw_dns *dns)
{
    SOCKET s;
    struct sockaddr_in to;
    DWORD timeout = 3000;
    unsigned char resp[256];
    int n;

    s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET)
        return 0;
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    to.sin_port = htons((u_short)mw_dns_port(dns));
    if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout,
                   sizeof timeout) != 0 ||
        sendto(s, (const char *)dns_query_wire,
               (int)sizeof dns_query_wire, 0, (struct sockaddr *)&to,
               sizeof to) != (int)sizeof dns_query_wire ||
        mw_dns_handle(dns) != MW_OK) {
        closesocket(s);
        return 0;
    }
    n = recv(s, (char *)resp, sizeof resp, 0);
    closesocket(s);
    if (n != (int)(sizeof dns_query_wire + sizeof dns_answer_wire))
        return 0;
    if (resp[0] != 0x12 || resp[1] != 0x34 || !(resp[2] & 0x80) ||
        resp[7] != 1)
        return 0;
    return memcmp(resp + sizeof dns_query_wire, dns_answer_wire,
                  sizeof dns_answer_wire) == 0;
}

static void expect_dns_dot_doh(unsigned dot_port, unsigned http_port)
{
    mw_dns *dns = NULL;
    char spec[64], url[160];

    if (dot_port == 0 || http_port == 0)
        return;
    (void)snprintf(spec, sizeof spec, "127.0.0.1:%u", dot_port);
    MW_CHECK(mw_dns_open_dot("127.0.0.1:0", spec, &dns) == MW_OK);
    if (dns) {
        MW_CHECK(dns_query_through(dns));
        mw_dns_close(dns);
        dns = NULL;
    }
    (void)snprintf(url, sizeof url, "https://127.0.0.1:%u/doh-query",
                   http_port);
    MW_CHECK(mw_dns_open_doh("127.0.0.1:0", url, &dns) == MW_OK);
    if (dns) {
        MW_CHECK(dns_query_through(dns));
        mw_dns_close(dns);
    }
    MW_CHECK(mw_dns_open_dot("127.0.0.1:0", "127.0.0.1:1", &dns) ==
             MW_OK);
    if (dns) {
        MW_CHECK(!dns_query_through(dns));
        mw_dns_close(dns);
    }
}

static void test_local_server(const char *root, const char *ca_file,
                              const char *ca2_file)
{
    char ca_dst[1200], ca2_dst[1200], buf[2048];
    char url[256];
    char template[512];
    const char *port_s = getenv("MW_TEST_HTTP_PORT");
    const char *dot_s = getenv("MW_TEST_DOT_PORT");
    char *end = NULL;
    char *dot_end = NULL;
    long port = port_s ? strtol(port_s, &end, 10) : 0;
    long dot_port = dot_s ? strtol(dot_s, &dot_end, 10) : 0;
    size_t len = 0;
    mw_public_ip ip;
    mw_geo geo;
    mw_reputation_result rep;
    const char *urls[1];

    if (port <= 0 || port > 65535 || !ca_file || !ca2_file)
        return;
    if (snprintf(ca_dst, sizeof ca_dst, "%s\\ca.pem", root) >=
            (int)sizeof ca_dst ||
        snprintf(ca2_dst, sizeof ca2_dst, "%s\\ca2.pem", root) >=
            (int)sizeof ca2_dst)
        return;
    MW_CHECK(copy_private_ca(ca_file, ca_dst));
    MW_CHECK(copy_private_ca(ca2_file, ca2_dst));

    MW_CHECK(unset_env("SSL_CERT_DIR"));
    MW_CHECK(set_env("SSL_CERT_FILE", ca_dst));
    if (dot_port > 0 && dot_port < 65536)
        expect_dns_dot_doh((unsigned)dot_port, (unsigned)port);
    (void)snprintf(url, sizeof url, "https://127.0.0.1:%ld/ip", port);
    MW_CHECK(mw_http_get(url, buf, sizeof buf, &len) == MW_OK);
    MW_CHECK(len == strlen("203.0.113.10\n") &&
             memcmp(buf, "203.0.113.10\n", len) == 0);

    (void)snprintf(url, sizeof url, "https://127.0.0.1:%ld/echo", port);
    MW_CHECK(mw_http_post(url, "application/dns-message", "hello", 5,
                          (unsigned char *)buf, sizeof buf, &len) == MW_OK);
    MW_CHECK(len == 5 && memcmp(buf, "hello", 5) == 0);

    (void)snprintf(url, sizeof url, "https://127.0.0.1:%ld/status500", port);
    MW_CHECK(mw_http_get(url, buf, sizeof buf, &len) == MW_ERR_HTTP);
    (void)snprintf(url, sizeof url, "https://127.0.0.1:%ld/oversize", port);
    MW_CHECK(mw_http_get(url, buf, 64, &len) == MW_ERR_RANGE);

    MW_CHECK(set_env("SSL_CERT_FILE", ca2_dst));
    (void)snprintf(url, sizeof url, "https://127.0.0.1:%ld/ip", port);
    MW_CHECK(mw_http_get(url, buf, sizeof buf, &len) == MW_ERR_IO);
    MW_CHECK(set_env("SSL_CERT_FILE", ca_dst));

    (void)snprintf(url, sizeof url, "https://127.0.0.1:%ld/ip", port);
    urls[0] = url;
    memset(&ip, 0, sizeof ip);
    MW_CHECK(mw_ipcheck_fetch(urls, 1, &ip) == MW_OK);
    MW_CHECK_STR(ip.address, "203.0.113.10");
    MW_CHECK(ip.family == MW_IP_V4);

    (void)snprintf(template, sizeof template,
                   "https://127.0.0.1:%ld/geo?ip={ip}", port);
    MW_CHECK(mw_geo_fetch(template, "203.0.113.10", &geo) == MW_OK);
    MW_CHECK_STR(geo.country, "DE");
    MW_CHECK_STR(geo.city, "Berlin");
    MW_CHECK(geo.has_coords == 1);

    (void)snprintf(template, sizeof template,
                   "https://127.0.0.1:%ld/rep?ip={ip}", port);
    urls[0] = template;
    MW_CHECK(mw_reputation_check(urls, 1, "203.0.113.10", &rep) == MW_OK);
    MW_CHECK(rep.state == MW_REPUTATION_CLEAN);
    MW_CHECK_STR(rep.detail, "clean");

    MW_CHECK(set_env("SSL_CERT_DIR", "Z:\\"));
    (void)snprintf(url, sizeof url, "https://127.0.0.1:%ld/ip", port);
    MW_CHECK(mw_http_get(url, buf, sizeof buf, &len) == MW_ERR_IO);
    MW_CHECK(unset_env("SSL_CERT_DIR"));
    MW_CHECK(unset_env("SSL_CERT_FILE"));
    remove_file(ca_dst);
    remove_file(ca2_dst);
}

int main(void)
{
    WSADATA wsa;
    char tmp[1024], leaf[128], root[1200], empty[1200];
    uint64_t nonce = 0;
    const char *ca_file = getenv("MW_TEST_CA_FILE");
    const char *ca2_file = getenv("MW_TEST_CA2_FILE");
    char ca_file_copy[512], ca2_file_copy[512];

    if (snprintf(ca_file_copy, sizeof ca_file_copy, "%s",
                 ca_file ? ca_file : "") >= (int)sizeof ca_file_copy ||
        snprintf(ca2_file_copy, sizeof ca2_file_copy, "%s",
                 ca2_file ? ca2_file : "") >= (int)sizeof ca2_file_copy)
        return 1;

    MW_CHECK(mw_win_paths_temp(tmp, sizeof tmp) == MW_OK);
    MW_CHECK(mw_random_bytes(&nonce, sizeof nonce) == MW_OK);
    if (snprintf(leaf, sizeof leaf, "steadipie-wp4-%lu-%016llx",
                 (unsigned long)GetCurrentProcessId(),
                 (unsigned long long)nonce) >= (int)sizeof leaf)
        return 1;
    MW_CHECK(mw_win_path_join(tmp, leaf, root, sizeof root) == MW_OK);
    MW_CHECK(mw_win_path_mkdir_private(root) == MW_OK);
    if (snprintf(empty, sizeof empty, "%s\\empty.pem", root) >=
        (int)sizeof empty)
        return 1;
    MW_CHECK(mw_atomic_write(empty, "", 0) == MW_OK);

    MW_CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    test_pure_and_invalid(root, empty);
    if (ca_file_copy[0] != '\0' && ca2_file_copy[0] != '\0')
        test_local_server(root, ca_file_copy, ca2_file_copy);

    WSACleanup();
    remove_file(empty);
    remove_dir(root);
    return mw_test_failures ? 1 : 0;
}
