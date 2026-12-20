/* Replays fuzz corpus seeds and fixed hostile parser inputs through the same
 * C2 harness entry points and input transformations the fuzzers use. Saved
 * crash artifacts placed under tests/fuzz/corpus/regressions/<area>-<name> are
 * replayed too, and missing/empty corpus directories or unknown regression
 * prefixes fail the test. Built with MW_FUZZ_NO_ENTRY so the harness sources
 * provide named one-input functions instead of duplicate libFuzzer symbols. */
#define _POSIX_C_SOURCE 200809L

#include "mw_test.h"
#include <mw/apps.h>
#include <mw/config.h>
#include <mw/dns.h>
#include <mw/dnsquery.h>
#include <mw/err.h>
#include <mw/geo.h>
#include <mw/history.h>
#include <mw/ipcheck.h>
#include <mw/profile.h>
#include <mw/reputation.h>
#include <mw/rules.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef MW_FUZZ_CORPUS_DIR
#error "MW_FUZZ_CORPUS_DIR must name tests/fuzz/corpus"
#endif
#ifndef MW_TEST_TMP_DIR
#error "MW_TEST_TMP_DIR must name a writable test directory"
#endif

int mw_fuzz_ipc_recv_one_input(const uint8_t *data, size_t size);
int mw_fuzz_json_one_input(const uint8_t *data, size_t size);
int mw_fuzz_dns_wire_one_input(const uint8_t *data, size_t size);
int mw_fuzz_profiles_one_input(const uint8_t *data, size_t size);
int mw_fuzz_rules_one_input(const uint8_t *data, size_t size);
int mw_fuzz_apps_one_input(const uint8_t *data, size_t size);
int mw_fuzz_config_one_input(const uint8_t *data, size_t size);
int mw_fuzz_history_one_input(const uint8_t *data, size_t size);
int mw_fuzz_native_host_one_input(const uint8_t *data, size_t size);
int mw_fuzz_responses_one_input(const uint8_t *data, size_t size);
int mw_fuzz_http_response_one_input(const uint8_t *data, size_t size);
mw_err mw_fuzz_dns_wire_self_check(const unsigned char *data, size_t size,
                                  int *is_q, int *name_ok, char *name,
                                  size_t name_cap);

static int replay(const char *area, const unsigned char *data, size_t len)
{
    if (strcmp(area, "profiles") == 0)
        (void)mw_fuzz_profiles_one_input(data, len);
    else if (strcmp(area, "rules") == 0)
        (void)mw_fuzz_rules_one_input(data, len);
    else if (strcmp(area, "apps") == 0)
        (void)mw_fuzz_apps_one_input(data, len);
    else if (strcmp(area, "config") == 0)
        (void)mw_fuzz_config_one_input(data, len);
    else if (strcmp(area, "responses") == 0)
        (void)mw_fuzz_responses_one_input(data, len);
    else if (strcmp(area, "dns") == 0 || strcmp(area, "dns_wire") == 0)
        (void)mw_fuzz_dns_wire_one_input(data, len);
    else if (strcmp(area, "history") == 0)
        (void)mw_fuzz_history_one_input(data, len);
    else if (strcmp(area, "native") == 0 ||
             strcmp(area, "native_host") == 0)
        (void)mw_fuzz_native_host_one_input(data, len);
    else if (strcmp(area, "http") == 0 ||
             strcmp(area, "http_response") == 0)
        (void)mw_fuzz_http_response_one_input(data, len);
    else if (strcmp(area, "ipc") == 0)
        (void)mw_fuzz_ipc_recv_one_input(data, len);
    else if (strcmp(area, "json") == 0)
        (void)mw_fuzz_json_one_input(data, len);
    else
        return 0;
    return 1;
}

static size_t replay_dir(const char *area)
{
    char dirpath[512];
    DIR *d;
    struct dirent *ent;
    size_t count = 0;

    if (snprintf(dirpath, sizeof dirpath, "%s/%s", MW_FUZZ_CORPUS_DIR, area) <
        0) {
        MW_CHECK(0);
        return 0;
    }
    d = opendir(dirpath);
    MW_CHECK(d != NULL);
    if (!d)
        return 0;
    while ((ent = readdir(d)) != NULL) {
        char path[1024];
        FILE *f;
        unsigned char *buf = NULL;
        long sz;
        size_t got;

        if (ent->d_name[0] == '.')
            continue;
        if (snprintf(path, sizeof path, "%s/%s", dirpath, ent->d_name) < 0) {
            MW_CHECK(0);
            continue;
        }
        f = fopen(path, "rb");
        MW_CHECK(f != NULL);
        if (!f)
            continue;
        MW_CHECK(fseek(f, 0, SEEK_END) == 0);
        sz = ftell(f);
        rewind(f);
        MW_CHECK(sz >= 0 && sz <= 1024 * 1024);
        if (sz < 0 || sz > 1024 * 1024) {
            (void)fclose(f);
            continue;
        }
        buf = malloc((size_t)sz ? (size_t)sz : 1);
        MW_CHECK(buf != NULL);
        if (!buf) {
            (void)fclose(f);
            continue;
        }
        got = fread(buf, 1, (size_t)sz, f);
        (void)fclose(f);
        MW_CHECK(got == (size_t)sz);
        if (strcmp(area, "regressions") == 0) {
            char sub[64];
            const char *dash = strchr(ent->d_name, '-');
            size_t n = dash ? (size_t)(dash - ent->d_name) : 0;

            MW_CHECK(n > 0 && n < sizeof sub);
            if (n > 0 && n < sizeof sub) {
                memcpy(sub, ent->d_name, n);
                sub[n] = '\0';
                if (replay(sub, buf, got))
                    count++;
                else {
                    fprintf(stderr, "unknown regression area: %s\n", sub);
                    MW_CHECK(0);
                }
            }
        } else {
            if (replay(area, buf, got))
                count++;
            else {
                fprintf(stderr, "unknown corpus area: %s\n", area);
                MW_CHECK(0);
            }
        }
        free(buf);
    }
    (void)closedir(d);
    return count;
}

int main(void)
{
    unsigned char dns_reply[] = {
        0x12, 0x34, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 0xcb,
        0x00, 0x71, 0x09
    };
    const char *areas[] = { "profiles", "rules", "apps", "config",
                            "responses", "dns", "history", "native",
                            "http", "ipc", "json", "regressions" };
    size_t i;

    /* Fixed parser regression cases, including malformed hostile inputs. */
    {
        mw_profile_set ps;
        mw_rule_set rs;
        mw_app_set as;
        mw_config *cfg = NULL;
        mw_geo geo;
        mw_public_ip ip;
        mw_reputation_result rep;
        mw_history h;
        char path[512];
        FILE *f;
        FILE *cf;

        memset(&ps, 0, sizeof ps);
        {
            static const char pvalid[] = "p1||US|follow-ip||\n";
            static const char pdup[] = "p1||US|follow-ip||\n"
                                       "p1||US|follow-ip||\n";
            static const char rvalid[] = "site|example.org|block|\n";
            static const char rbad[] = "bogus\n";
            static const char avalid[] = "browser|/bin/true||p1|0\n";
            static const char abad[] = "broken\n";

            MW_CHECK(mw_profiles_parse(&ps, pvalid, strlen(pvalid)) == MW_OK);
            MW_CHECK(mw_profiles_parse(&ps, pdup, strlen(pdup)) != MW_OK);
            memset(&rs, 0, sizeof rs);
            MW_CHECK(mw_rules_parse(&rs, rvalid, strlen(rvalid)) == MW_OK);
            MW_CHECK(mw_rules_parse(&rs, rbad, strlen(rbad)) != MW_OK);
            memset(&as, 0, sizeof as);
            MW_CHECK(mw_apps_parse(&as, avalid, strlen(avalid)) == MW_OK);
            MW_CHECK(mw_apps_parse(&as, abad, strlen(abad)) != MW_OK);
        }
        MW_CHECK(snprintf(path, sizeof path,
                          "%s/fuzz-reg-fixed-%ld.conf", MW_TEST_TMP_DIR,
                          (long)getpid()) > 0);
        cf = fopen(path, "wb");
        MW_CHECK(cf != NULL);
        if (cf) {
            MW_CHECK(fputs("interval = 33\n", cf) >= 0);
            MW_CHECK(fclose(cf) == 0);
        }
        MW_CHECK(mw_config_load(path, &cfg) == MW_OK && cfg != NULL);
        if (cfg) {
            MW_CHECK_STR(mw_config_get(cfg, "interval"), "33");
            mw_config_free(cfg);
        }
        {
            static const char gj[] = "{\"country_code\":\"US\"}";
            static const char ipv[] = "203.0.113.9\n";
            static const char reptxt[] = "clean\n";

            MW_CHECK(mw_geo_parse(gj, strlen(gj), &geo) == MW_OK);
            MW_CHECK_STR(geo.country, "US");
            MW_CHECK(mw_geo_parse("[]", 2, &geo) != MW_OK);
            MW_CHECK(mw_ip_parse(ipv, strlen(ipv), &ip) == MW_OK);
            MW_CHECK(mw_ip_parse("not-an-ip", 9, &ip) != MW_OK);
            MW_CHECK(mw_reputation_parse(reptxt, strlen(reptxt), &rep) ==
                     MW_OK);
        }
        {
            static const unsigned char dns_ptr[] = {
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c, 0x00, 0x01,
                0x00, 0x01
            };
            static const unsigned char dns_query[] = {
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x07, 'e', 'x', 'a',
                'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
                0x00, 0x01, 0x00, 0x01
            };
            char name[MW_DNS_HOST_MAX];
            char addrs[MW_DNS_MAX_ADDRS][MW_DNS_ADDR_MAX];
            size_t n = mw_dns_answer_addrs(dns_reply, sizeof dns_reply,
                                           addrs, MW_DNS_MAX_ADDRS);
            int is_q = -1;
            int name_ok = -1;

            MW_CHECK(n == 1);
            MW_CHECK_STR(addrs[0], "203.0.113.9");
            MW_CHECK(mw_fuzz_dns_wire_self_check(
                         dns_ptr, sizeof dns_ptr, &is_q, &name_ok, name,
                         sizeof name) == MW_ERR_PARSE);
            MW_CHECK(is_q == 1);
            MW_CHECK(name_ok == 0);
            MW_CHECK_STR(name, "");
            is_q = -1;
            name_ok = -1;
            MW_CHECK(mw_fuzz_dns_wire_self_check(
                         dns_query, sizeof dns_query, &is_q, &name_ok, name,
                         sizeof name) == MW_ERR_PARSE);
            MW_CHECK(is_q == 1);
            MW_CHECK(name_ok == 1);
            MW_CHECK_STR(name, "example.com");
            is_q = -1;
            name_ok = -1;
            MW_CHECK(mw_fuzz_dns_wire_self_check(
                         dns_reply, sizeof dns_reply, &is_q, &name_ok, name,
                         sizeof name) == MW_OK);
            MW_CHECK(is_q == 0);
            MW_CHECK(name_ok == 0);
        }
        /* Saved raw bad-history fixture fails cleanly. */
        f = fopen(path, "wb");
        MW_CHECK(f != NULL);
        if (f) {
            MW_CHECK(fputs("not a history file\n", f) >= 0);
            MW_CHECK(fclose(f) == 0);
        }
        MW_CHECK(mw_history_open(&h, path) == MW_OK);
        MW_CHECK(mw_history_unlock(&h, "fuzzpass") != MW_OK);
        MW_CHECK(mw_history_lock(&h) == MW_OK);
        (void)unlink(path);
    }

    for (i = 0; i < sizeof areas / sizeof areas[0]; i++) {
        size_t n = replay_dir(areas[i]);

        MW_CHECK(n > 0);
    }
    return mw_test_failures ? 1 : 0;
}
