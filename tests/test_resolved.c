/* Default-route discovery for the resolved takeover: real /proc layouts, a
 * dedupe between v4 and v6, the UP-flag filter and the cap. No root, no
 * network, no resolvectl. */

#define _POSIX_C_SOURCE 200809L

#include "mw_test.h"
#include <mw/resolved.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef MW_TEST_TMP_DIR
#error "MW_TEST_TMP_DIR must be defined by CMake"
#endif

/* /proc/net/route as the kernel prints it: hex, destination 0 + mask 0 is the
 * default route. The header, a subnet route and a down default must be ignored. */
static const char v4[] =
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU"
    "\tWindow\tIRTT\n"
    "eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    "eth0\t0002A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
    "eth0\t00000000\t00000000\t0000\t0\t0\t200\t00000000\t0\t0\t0\n"
    "tun0\t00000000\t00000000\t0003\t0\t0\t50\t00000000\t0\t0\t0\n";

/* /proc/net/ipv6_route: destination :: with prefix length 00 is the v6 default.
 * The last line is the throw route systemd-networkd installs for ::/0 (not UP,
 * on lo): the daemon must not treat it as a default route. */
static const char v6[] =
    "00000000000000000000000000000000 00 00000000000000000000000000000000"
    " 00 20010db8000000000000000000000002 00000400 00000001 00000000"
    " 00000003     eth0\n"
    "20010db8000000000000000000000000 40 00000000000000000000000000000000"
    " 00 00000000000000000000000000000000 00000400 00000001 00000000"
    " 00010000     eth0\n"
    "00000000000000000000000000000000 00 00000000000000000000000000000000"
    " 00 00000000000000000000000000000000 00000400 00000001 00000000"
    " 00000001     tun0\n"
    "00000000000000000000000000000000 00 00000000000000000000000000000000"
    " 00 00000000000000000000000000000000 ffffffff 00000001 00000000"
    " 00200200       lo\n";

static void test_both_families(void)
{
    char names[8][MW_IFNAME_MAX];
    size_t n = mw_resolved_scan(v4, v6, names, 8);

    /* eth0 (v4 default) and tun0 (v6 default); eth0 again from v6 is a dupe. */
    MW_CHECK(n == 2);
    MW_CHECK_STR(names[0], "eth0");
    MW_CHECK_STR(names[1], "tun0");
}

static void test_v4_only(void)
{
    char names[8][MW_IFNAME_MAX];
    size_t n = mw_resolved_scan(v4, NULL, names, 8);

    MW_CHECK(n == 2);
    MW_CHECK_STR(names[0], "eth0");
    MW_CHECK_STR(names[1], "tun0");
}

static void test_no_default_route(void)
{
    char names[8][MW_IFNAME_MAX];

    MW_CHECK(mw_resolved_scan("", "", names, 8) == 0);
    MW_CHECK(mw_resolved_scan(NULL, NULL, names, 8) == 0);
    MW_CHECK(mw_resolved_scan("bad\n\nnonsense 1 2\n", NULL, names, 8) == 0);
    /* The throw route on its own is not a default route. */
    MW_CHECK(mw_resolved_scan(NULL, v6, names, 8) == 2);
}

static void test_cap(void)
{
    char names[1][MW_IFNAME_MAX];
    size_t n = mw_resolved_scan(v4, v6, names, 1);

    MW_CHECK(n == 1);
    MW_CHECK_STR(names[0], "eth0");
}

/* Build one rtnetlink RTM_NEWROUTE message in buf; returns next aligned
 * offset. dst_len is unused by the policy-route parser but keeps the fixture
 * shape realistic. */
static size_t add_nl_route(unsigned char *buf, size_t off, unsigned ifindex,
                           unsigned table, int family, unsigned char type,
                           unsigned char scope, int loopback)
{
    struct nlmsghdr *nh = (struct nlmsghdr *)(buf + off);
    struct rtmsg *rtm;
    struct rtattr *rta;
    size_t len = NLMSG_LENGTH(sizeof *rtm);

    memset(buf + off, 0, NLMSG_ALIGN(len) + RTA_SPACE(sizeof(unsigned)) * 2);
    nh->nlmsg_len = (unsigned int)len;
    nh->nlmsg_type = RTM_NEWROUTE;
    rtm = (struct rtmsg *)NLMSG_DATA(nh);
    rtm->rtm_family = (unsigned char)family;
    rtm->rtm_type = type;
    rtm->rtm_scope = scope;
    rtm->rtm_table = (unsigned char)(table > 255 ? RT_TABLE_UNSPEC : table);
    rtm->rtm_dst_len = loopback ? 32 : 2;
    rta = (struct rtattr *)(buf + off + NLMSG_ALIGN(len));
    if (table > 255) {
        rta->rta_type = RTA_TABLE;
        rta->rta_len = (unsigned short)RTA_LENGTH(sizeof(unsigned));
        memcpy(RTA_DATA(rta), &table, sizeof table);
        len = NLMSG_ALIGN(len) + RTA_ALIGN(rta->rta_len);
        rta = (struct rtattr *)(buf + off + len);
    }
    rta->rta_type = RTA_OIF;
    rta->rta_len = (unsigned short)RTA_LENGTH(sizeof(unsigned));
    memcpy(RTA_DATA(rta), &ifindex, sizeof ifindex);
    len += RTA_ALIGN(rta->rta_len);
    nh->nlmsg_len = (unsigned int)len;
    return off + NLMSG_ALIGN(len);
}

static void test_policy_routes(void)
{
    unsigned char buf[1024];
    char names[8][MW_IFNAME_MAX];
    struct if_nameindex *ifs;
    struct if_nameindex *it;
    unsigned ifindex = 0;
    const char *ifname = NULL;
    size_t len = 0;
    size_t n;

    ifs = if_nameindex();
    MW_CHECK(ifs != NULL);
    if (!ifs)
        return;
    for (it = ifs; it->if_index != 0; it++) {
        if (strcmp(it->if_name, "lo") != 0) {
            ifindex = it->if_index;
            ifname = it->if_name;
            break;
        }
    }
    if (!ifindex) {
        if_freenameindex(ifs);
        printf("resolved: SKIP policy-route parser (no non-loopback iface)\n");
        return;
    }
    memset(buf, 0, sizeof buf);
    len = add_nl_route(buf, len, ifindex, 2022, AF_INET, RTN_UNICAST,
                       RT_SCOPE_UNIVERSE, 0);
    len = add_nl_route(buf, len, ifindex, 2022, AF_INET, RTN_UNICAST,
                       RT_SCOPE_LINK, 0);
    len = add_nl_route(buf, len, ifindex, 2022, AF_INET, RTN_UNICAST,
                       RT_SCOPE_UNIVERSE, 0);
    len = add_nl_route(buf, len, ifindex, 2022, AF_INET, RTN_UNICAST,
                       RT_SCOPE_HOST, 0);
    len = add_nl_route(buf, len, ifindex, RT_TABLE_MAIN, AF_INET,
                       RTN_UNICAST, RT_SCOPE_UNIVERSE, 0);
    len = add_nl_route(buf, len, ifindex, RT_TABLE_DEFAULT, AF_INET,
                       RTN_UNICAST, RT_SCOPE_UNIVERSE, 0);
    len = add_nl_route(buf, len, ifindex, RT_TABLE_LOCAL, AF_INET,
                       RTN_UNICAST, RT_SCOPE_UNIVERSE, 0);
    len = add_nl_route(buf, len, ifindex, RT_TABLE_UNSPEC, AF_INET,
                       RTN_UNICAST, RT_SCOPE_UNIVERSE, 0);
    len = add_nl_route(buf, len, ifindex, 1175180380u, AF_INET, RTN_LOCAL,
                       RT_SCOPE_UNIVERSE, 0);
    len = add_nl_route(buf, len, 1, 2022, AF_INET, RTN_UNICAST,
                       RT_SCOPE_UNIVERSE, 1);
    n = mw_resolved_scan_routes(buf, len, names, 8, 0);
    MW_CHECK(n == 1);
    if (n == 1)
        MW_CHECK_STR(names[0], ifname);
    /* Truncated/malformed messages and invalid arguments are ignored. */
    MW_CHECK(mw_resolved_scan_routes(buf, 3, names, 8, 0) == 0);
    MW_CHECK(mw_resolved_scan_routes(NULL, len, names, 8, 0) == 0);
    MW_CHECK(mw_resolved_scan_routes(buf, len, NULL, 8, 0) == 0);
    MW_CHECK(mw_resolved_scan_routes(buf, len, names, 1, 1) == 1);
    if_freenameindex(ifs);
}

static void test_open_checks(void)
{
    mw_resolved *r = NULL;

    MW_CHECK(mw_resolved_open(NULL, &r) == MW_ERR_INVALID);
    MW_CHECK(r == NULL);
    MW_CHECK(mw_resolved_open("", &r) == MW_ERR_INVALID);
    MW_CHECK(mw_resolved_open("127.0.0.1", &r) == MW_OK);
    MW_CHECK(r != NULL);
    /* No link was applied, so reverting is a no-op, not an error. */
    MW_CHECK(mw_resolved_revert(r) == MW_OK);
    MW_CHECK(mw_resolved_apply(NULL, NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_resolved_revert(NULL) == MW_ERR_INVALID);
    mw_resolved_close(r);
    mw_resolved_close(NULL);
}

/* The real /proc tables on the machine running the tests: a wrong column or
 * width would produce a hex string instead of an interface name, so every
 * parsed name must resolve to a live interface. Skipped where /proc is absent. */
static void test_live_tables(void)
{
    char v4buf[8192] = "";
    char v6buf[8192] = "";
    char names[MW_RESOLVED_MAX_LINKS][MW_IFNAME_MAX];
    size_t n;
    size_t i;
    FILE *f = fopen("/proc/net/route", "r");

    if (!f) {
        printf("resolved: SKIP live /proc route tables (not readable here)\n");
        return;
    }
    if (fread(v4buf, 1, sizeof v4buf - 1, f) == 0) {
        printf("resolved: SKIP live /proc/net/route (empty or unreadable)\n");
    }
    fclose(f);
    f = fopen("/proc/net/ipv6_route", "r");
    if (f) {
        if (fread(v6buf, 1, sizeof v6buf - 1, f) == 0) {
            /* IPv6 may be absent or quiet; fixture tests cover the parser. */
        }
        fclose(f);
    }
    if (v4buf[0] == '\0' && v6buf[0] == '\0') {
        printf("resolved: SKIP live /proc route scan (no live tables)\n");
        return;
    }
    n = mw_resolved_scan(v4buf, v6buf, names, MW_RESOLVED_MAX_LINKS);
    if (n == 0)
        printf("resolved: SKIP live default-route check (no default routes in live tables)\n");
    for (i = 0; i < n; i++)
        MW_CHECK(if_nametoindex(names[i]) != 0);
}

/* Apply at the link cap (BUG-042): a full handle presented with a disjoint
 * set of default-route links must not write past links[MW_RESOLVED_MAX].
 * Uses a fake resolvectl (exit 0) and crafted tables. */
static void build_table(char *buf, size_t cap, const char *prefix)
{
    size_t used = 0;
    int i, n;

    n = snprintf(buf, cap, "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse"
                           "\tMetric\tMask\tMTU\tWindow\tIRTT\n");
    if (n < 0)
        return;
    used = (size_t)n;
    for (i = 0; i < MW_RESOLVED_MAX_LINKS; i++) {
        n = snprintf(buf + used, cap - used,
                     "%s%02d\t00000000\t0101A8C0\t0003\t0\t0\t100\t"
                     "00000000\t0\t0\t0\n",
                     prefix, i);
        if (n < 0 || (size_t)n >= cap - used)
            return;
        used += (size_t)n;
    }
}

static void test_apply_at_cap(void)
{
    char tmpl[PATH_MAX];
    char script[512];
    char calls[512];
    char newpath[1024];
    char v4a[8192], v4b[8192];
    const char *old_path = getenv("PATH");
    char *saved_path = NULL;
    mw_resolved *r = NULL;
    unsigned changed = 99;
    FILE *f;
    int n;

    if (old_path) {
        size_t len = strlen(old_path) + 1;

        saved_path = malloc(len);
        MW_CHECK(saved_path != NULL);
        if (saved_path)
            memcpy(saved_path, old_path, len);
    }
    n = snprintf(tmpl, sizeof tmpl, "%s/resolved-test-XXXXXX",
                 MW_TEST_TMP_DIR);
    MW_CHECK(n > 0 && (size_t)n < sizeof tmpl);
    MW_CHECK(mkdtemp(tmpl) != NULL);
    n = snprintf(script, sizeof script, "%s/resolvectl", tmpl);
    MW_CHECK(n > 0 && (size_t)n < sizeof script);
    n = snprintf(calls, sizeof calls, "%s/calls.log", tmpl);
    MW_CHECK(n > 0 && (size_t)n < sizeof calls);
    f = fopen(script, "w");
    MW_CHECK(f != NULL);
    if (f) {
        MW_CHECK(fprintf(f,
                         "#!/bin/sh\n"
                         "if [ \"$1\" = dns ] && [ \"$#\" -eq 2 ]; then "
                         "printf 'Link 1 (%%s):\\n' \"$2\"; exit 0; fi\n"
                         "printf '%%s\\n' \"$*\" >> '%s'\nexit 0\n",
                         calls) > 0);
        MW_CHECK(fclose(f) == 0);
    }
    MW_CHECK(chmod(script, 0755) == 0);
    n = snprintf(newpath, sizeof newpath, "%s:%s", tmpl,
                 saved_path ? saved_path : "/usr/bin:/bin");
    MW_CHECK(n > 0 && (size_t)n < sizeof newpath);
    MW_CHECK(setenv("PATH", newpath, 1) == 0);

    build_table(v4a, sizeof v4a, "eth");
    build_table(v4b, sizeof v4b, "wlan");
    MW_CHECK(mw_resolved_open("127.0.0.1", &r) == MW_OK);
    MW_CHECK(r != NULL);
    if (r) {
        MW_CHECK(mw_resolved_apply_tables(r, v4a, NULL, &changed) == MW_OK);
        MW_CHECK(changed == MW_RESOLVED_MAX_LINKS);
        changed = 99;
        MW_CHECK(mw_resolved_apply_tables(r, v4b, NULL, &changed) == MW_OK);
        MW_CHECK(changed == 0);
        MW_CHECK(mw_resolved_revert(r) == MW_OK);
        {
            char line[256];
            int wlan_dns = 0;
            int eth_revert = 0;
            FILE *logf = fopen(calls, "r");

            MW_CHECK(logf != NULL);
            if (logf) {
                while (fgets(line, sizeof line, logf) != NULL) {
                    if (strncmp(line, "dns wlan", 8) == 0)
                        wlan_dns++;
                    if (strncmp(line, "dns eth", 7) == 0 &&
                        strstr(line, "127.0.0.1") == NULL)
                        eth_revert++;
                }
                MW_CHECK(fclose(logf) == 0);
            }
            MW_CHECK(wlan_dns == 0);
            MW_CHECK(eth_revert == MW_RESOLVED_MAX_LINKS);
        }
        mw_resolved_close(r);
    }
    if (saved_path) {
        MW_CHECK(setenv("PATH", saved_path, 1) == 0);
        free(saved_path);
    }
    (void)unlink(script);
    (void)rmdir(tmpl);
}

/* Counts the log lines that start with prefix. */
static int count_calls(const char *path, const char *prefix)
{
    char line[256];
    int found = 0;
    FILE *f = fopen(path, "r");

    if (!f)
        return 0;
    while (fgets(line, sizeof line, f) != NULL) {
        if (strncmp(line, prefix, strlen(prefix)) == 0)
            found++;
    }
    fclose(f);
    return found;
}

/* A failed "resolvectl revert" must not be forgotten: the link stays in the
 * handle and the next revert retries it. */
static void test_revert_retry(void)
{
    /* A live non-loopback interface makes a fake revert failure retryable;
     * ghost0 is a vanished link and is dropped without wedging the retry. */
    struct if_nameindex *ifs;
    struct if_nameindex *it;
    char fail_if[IF_NAMESIZE];
    char table[512];
    char script[512];
    char calls[512];
    char tmpl[PATH_MAX];
    char newpath[1024];
    const char *old_path = getenv("PATH");
    char *saved_path = NULL;
    mw_resolved *r = NULL;
    unsigned changed = 99;
    FILE *f;
    int n;

    fail_if[0] = '\0';
    ifs = if_nameindex();
    MW_CHECK(ifs != NULL);
    if (ifs) {
        for (it = ifs; it->if_index != 0; it++) {
            if (strcmp(it->if_name, "lo") != 0) {
                (void)snprintf(fail_if, sizeof fail_if, "%s", it->if_name);
                break;
            }
        }
    }
    if (fail_if[0] == '\0') {
        if (ifs)
            if_freenameindex(ifs);
        printf("resolved: SKIP revert-retry (no non-loopback interface)\n");
        return;
    }
    n = snprintf(table, sizeof table,
                 "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric"
                 "\tMask\tMTU\tWindow\tIRTT\n"
                 "app0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
                 "%s\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
                 "ghost0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
                 fail_if);
    if_freenameindex(ifs);
    MW_CHECK(n > 0 && (size_t)n < sizeof table);
    if (old_path) {
        size_t len = strlen(old_path) + 1;

        saved_path = malloc(len);
        MW_CHECK(saved_path != NULL);
        if (saved_path)
            memcpy(saved_path, old_path, len);
    }
    n = snprintf(tmpl, sizeof tmpl, "%s/resolved-retry-XXXXXX",
                 MW_TEST_TMP_DIR);
    MW_CHECK(n > 0 && (size_t)n < sizeof tmpl);
    MW_CHECK(mkdtemp(tmpl) != NULL);
    n = snprintf(script, sizeof script, "%s/resolvectl", tmpl);
    MW_CHECK(n > 0 && (size_t)n < sizeof script);
    n = snprintf(calls, sizeof calls, "%s/calls.log", tmpl);
    MW_CHECK(n > 0 && (size_t)n < sizeof calls);
    f = fopen(script, "w");
    MW_CHECK(f != NULL);
    if (f) {
        MW_CHECK(fprintf(f,
                         "#!/bin/sh\n"
                         "if [ \"$1\" = dns ] && [ \"$#\" -eq 2 ]; then "
                         "printf 'Link 1 (%%s):\\n' \"$2\"; exit 0; fi\n"
                         "if [ \"$1\" = dns ] && [ \"$#\" -eq 3 ] && "
                         "[ -z \"$3\" ]; then\n"
                         "  printf 'restore %%s\\n' \"$2\" >> '%s'\n"
                         "  if [ \"$2\" = ghost0 ]; then exit 1; fi\n"
                         "  if [ \"$2\" = %s ] && [ -n \"$MW_RESOLVECTL_FAIL\" ]; then exit 1; fi\n"
                         "  exit 0\n"
                         "fi\n"
                         "printf '%%s\\n' \"$*\" >> '%s'\nexit 0\n",
                         calls, fail_if, calls) > 0);
        MW_CHECK(fclose(f) == 0);
    }
    MW_CHECK(chmod(script, 0755) == 0);
    n = snprintf(newpath, sizeof newpath, "%s:%s", tmpl,
                 saved_path ? saved_path : "/usr/bin:/bin");
    MW_CHECK(n > 0 && (size_t)n < sizeof newpath);
    MW_CHECK(setenv("PATH", newpath, 1) == 0);
    MW_CHECK(unsetenv("MW_RESOLVECTL_FAIL") == 0);

    MW_CHECK(mw_resolved_open("127.0.0.1", &r) == MW_OK);
    MW_CHECK(r != NULL);
    if (r) {
        MW_CHECK(mw_resolved_apply_tables(r, table, NULL, &changed) == MW_OK);
        MW_CHECK(changed == 3);

        MW_CHECK(mw_resolved_link_count(r) == 3);
        MW_CHECK(setenv("MW_RESOLVECTL_FAIL", "1", 1) == 0);
        MW_CHECK(mw_resolved_revert(r) == MW_ERR_IO);
        MW_CHECK(mw_resolved_link_count(r) == 1);
        MW_CHECK(count_calls(calls, "restore app0") == 1);
        MW_CHECK(count_calls(calls, "restore ghost0") == 1);

        /* Failure removed: the retry covers the link that was kept. */
        MW_CHECK(unsetenv("MW_RESOLVECTL_FAIL") == 0);
        MW_CHECK(mw_resolved_revert(r) == MW_OK);
        MW_CHECK(mw_resolved_link_count(r) == 0);
        MW_CHECK(count_calls(calls, "restore app0") == 1);

        /* Nothing is left to revert, so a third call runs nothing. */
        MW_CHECK(mw_resolved_revert(r) == MW_OK);
        MW_CHECK(count_calls(calls, "restore app0") == 1);
        mw_resolved_close(r);
    }
    if (saved_path) {
        MW_CHECK(setenv("PATH", saved_path, 1) == 0);
        free(saved_path);
    }
    (void)unlink(script);
    (void)unlink(calls);
    (void)rmdir(tmpl);
}

/* Captures a link's prior DNS list, persists it before overriding, and
 * restores that exact list from a fresh handle after an unclean close. */
static void test_prior_restore_and_state(void)
{
    struct if_nameindex *ifs;
    struct if_nameindex *it;
    char ifname[IF_NAMESIZE];
    char tmpl[PATH_MAX];
    char script[512];
    char calls[512];
    char state[PATH_MAX + 64];
    char newpath[1024];
    char table[512];
    const char *old_path = getenv("PATH");
    char *saved_path = NULL;
    mw_resolved *r = NULL;
    unsigned changed = 99;
    FILE *f;
    int dfd = -1;
    int n;

    ifname[0] = '\0';
    ifs = if_nameindex();
    MW_CHECK(ifs != NULL);
    if (ifs) {
        for (it = ifs; it->if_index != 0; it++) {
            if (strcmp(it->if_name, "lo") != 0) {
                (void)snprintf(ifname, sizeof ifname, "%s", it->if_name);
                break;
            }
        }
    }
    if (ifname[0] == '\0') {
        if (ifs)
            if_freenameindex(ifs);
        printf("resolved: SKIP prior-restore test (no non-loopback interface)\n");
        return;
    }
    if_freenameindex(ifs);
    if (old_path) {
        size_t len = strlen(old_path) + 1;

        saved_path = malloc(len);
        MW_CHECK(saved_path != NULL);
        if (saved_path)
            memcpy(saved_path, old_path, len);
    }
    n = snprintf(tmpl, sizeof tmpl, "%s/resolved-prior-XXXXXX",
                 MW_TEST_TMP_DIR);
    MW_CHECK(n > 0 && (size_t)n < sizeof tmpl);
    MW_CHECK(mkdtemp(tmpl) != NULL);
    n = snprintf(script, sizeof script, "%s/resolvectl", tmpl);
    MW_CHECK(n > 0 && (size_t)n < sizeof script);
    n = snprintf(calls, sizeof calls, "%s/calls.log", tmpl);
    MW_CHECK(n > 0 && (size_t)n < sizeof calls);
    n = snprintf(state, sizeof state, "%s/%s", tmpl,
                 MW_RESOLVED_STATE_FILE);
    MW_CHECK(n > 0 && (size_t)n < sizeof state);
    f = fopen(script, "w");
    MW_CHECK(f != NULL);
    if (f) {
        MW_CHECK(fprintf(f,
                         "#!/bin/sh\n"
                         "if [ \"$1\" = dns ] && [ \"$#\" -eq 2 ]; then\n"
                         "  printf 'Link 1 (%%s): 192.0.2.53 2001:db8::53\\n' \"$2\"\n"
                         "  exit 0\n"
                         "fi\n"
                         "printf '%%s\\n' \"$*\" >> '%s'\nexit 0\n", calls) > 0);
        MW_CHECK(fclose(f) == 0);
    }
    MW_CHECK(chmod(script, 0755) == 0);
    n = snprintf(newpath, sizeof newpath, "%s:%s", tmpl,
                 saved_path ? saved_path : "/usr/bin:/bin");
    MW_CHECK(n > 0 && (size_t)n < sizeof newpath);
    MW_CHECK(setenv("PATH", newpath, 1) == 0);
    n = snprintf(table, sizeof table,
                 "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric"
                 "\tMask\tMTU\tWindow\tIRTT\n"
                 "%s\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
                 ifname);
    MW_CHECK(n > 0 && (size_t)n < sizeof table);
    dfd = open(tmpl, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    MW_CHECK(dfd >= 0);
    MW_CHECK(mw_resolved_open("127.0.0.1", &r) == MW_OK);
    if (r && dfd >= 0) {
        MW_CHECK(mw_resolved_bind_state(r, dfd) == MW_OK);
        MW_CHECK(mw_resolved_apply_tables(r, table, NULL, &changed) == MW_OK);
        MW_CHECK(changed == 1);
        MW_CHECK(access(state, F_OK) == 0);
        {
            char namecall[128];

            (void)snprintf(namecall, sizeof namecall, "dns %s 127.0.0.1",
                           ifname);
            MW_CHECK(count_calls(calls, namecall) == 1);
        }
        mw_resolved_close(r);
        r = NULL;
        /* State survives the handle (simulating a daemon crash). */
        MW_CHECK(access(state, F_OK) == 0);
        MW_CHECK(mw_resolved_open("127.0.0.1", &r) == MW_OK);
        if (r) {
            char restorecall[256];

            MW_CHECK(mw_resolved_bind_state(r, dfd) == MW_OK);
            MW_CHECK(mw_resolved_link_count(r) == 1);
            MW_CHECK(mw_resolved_revert(r) == MW_OK);
            MW_CHECK(mw_resolved_link_count(r) == 0);
            (void)snprintf(restorecall, sizeof restorecall,
                           "dns %s 192.0.2.53 2001:db8::53", ifname);
            MW_CHECK(count_calls(calls, restorecall) == 1);
            MW_CHECK(access(state, F_OK) != 0);
            mw_resolved_close(r);
        }
    }
    if (dfd >= 0)
        (void)close(dfd);
    if (saved_path) {
        MW_CHECK(setenv("PATH", saved_path, 1) == 0);
        free(saved_path);
    }
    (void)unlink(script);
    (void)unlink(calls);
    (void)rmdir(tmpl);
}

/* Unexpected resolvectl query output skips the link rather than clobbering
 * it, and malformed / wrong-mode / symlinked / oversized state files are
 * rejected before any restore action. */
static void test_bad_query_and_state_files(void)
{
    char tmpl[PATH_MAX], script[512], calls[512], state[PATH_MAX + 64];
    char target[PATH_MAX + 64], newpath[1024], table[512];
    const char *old_path = getenv("PATH");
    char *saved_path = NULL;
    mw_resolved *r = NULL;
    unsigned changed = 99;
    FILE *f;
    int dfd = -1;
    int n;
    size_t i;

    if (old_path) {
        size_t len = strlen(old_path) + 1;

        saved_path = malloc(len);
        MW_CHECK(saved_path != NULL);
        if (saved_path)
            memcpy(saved_path, old_path, len);
    }
    n = snprintf(tmpl, sizeof tmpl, "%s/resolved-bad-XXXXXX",
                 MW_TEST_TMP_DIR);
    MW_CHECK(n > 0 && (size_t)n < sizeof tmpl);
    MW_CHECK(mkdtemp(tmpl) != NULL);
    n = snprintf(script, sizeof script, "%s/resolvectl", tmpl);
    MW_CHECK(n > 0 && (size_t)n < sizeof script);
    n = snprintf(calls, sizeof calls, "%s/calls.log", tmpl);
    MW_CHECK(n > 0 && (size_t)n < sizeof calls);
    n = snprintf(state, sizeof state, "%s/%s", tmpl,
                 MW_RESOLVED_STATE_FILE);
    MW_CHECK(n > 0 && (size_t)n < sizeof state);
    n = snprintf(target, sizeof target, "%s/target", tmpl);
    MW_CHECK(n > 0 && (size_t)n < sizeof target);
    f = fopen(script, "w");
    MW_CHECK(f != NULL);
    if (f) {
        MW_CHECK(fprintf(f,
                         "#!/bin/sh\n"
                         "if [ \"$1\" = dns ] && [ \"$#\" -eq 2 ]; then\n"
                         "  printf 'not a link header\\n'\n"
                         "  exit 0\n"
                         "fi\n"
                         "printf '%%s\\n' \"$*\" >> '%s'\nexit 0\n",
                         calls) > 0);
        MW_CHECK(fclose(f) == 0);
    }
    MW_CHECK(chmod(script, 0755) == 0);
    n = snprintf(newpath, sizeof newpath, "%s:%s", tmpl,
                 saved_path ? saved_path : "/usr/bin:/bin");
    MW_CHECK(n > 0 && (size_t)n < sizeof newpath);
    MW_CHECK(setenv("PATH", newpath, 1) == 0);
    n = snprintf(table, sizeof table,
                 "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric"
                 "\tMask\tMTU\tWindow\tIRTT\n"
                 "app0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n");
    MW_CHECK(n > 0 && (size_t)n < sizeof table);
    MW_CHECK(mw_resolved_open("127.0.0.1", &r) == MW_OK);
    if (r) {
        MW_CHECK(mw_resolved_apply_tables(r, table, NULL, &changed) ==
                 MW_ERR_PARSE);
        MW_CHECK(changed == 0);
        MW_CHECK(mw_resolved_link_count(r) == 0);
        MW_CHECK(count_calls(calls, "dns app0 127.0.0.1") == 0);
        mw_resolved_close(r);
        r = NULL;
    }
    dfd = open(tmpl, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    MW_CHECK(dfd >= 0);
    if (dfd >= 0) {
        /* Malformed magic/payload. */
        f = fopen(state, "w");
        MW_CHECK(f != NULL);
        if (f) {
            MW_CHECK(fputs("not a state file\n", f) >= 0);
            MW_CHECK(fclose(f) == 0);
        }
        MW_CHECK(chmod(state, 0600) == 0);
        MW_CHECK(mw_resolved_open("127.0.0.1", &r) == MW_OK);
        if (r) {
            MW_CHECK(mw_resolved_bind_state(r, dfd) == MW_ERR_PARSE);
            MW_CHECK(mw_resolved_link_count(r) == 0);
            mw_resolved_close(r);
            r = NULL;
        }
        /* Valid payload but wrong permissions. */
        (void)unlink(state);
        f = fopen(state, "w");
        MW_CHECK(f != NULL);
        if (f) {
            MW_CHECK(fputs("MWRS1\napp0\t192.0.2.53\n", f) >= 0);
            MW_CHECK(fclose(f) == 0);
        }
        MW_CHECK(chmod(state, 0644) == 0);
        MW_CHECK(mw_resolved_open("127.0.0.1", &r) == MW_OK);
        if (r) {
            MW_CHECK(mw_resolved_bind_state(r, dfd) == MW_ERR_INVALID);
            MW_CHECK(mw_resolved_link_count(r) == 0);
            mw_resolved_close(r);
            r = NULL;
        }
        /* Symlinked state is never followed. */
        (void)unlink(state);
        f = fopen(target, "w");
        MW_CHECK(f != NULL);
        if (f) {
            MW_CHECK(fputs("MWRS1\napp0\t192.0.2.53\n", f) >= 0);
            MW_CHECK(fclose(f) == 0);
        }
        MW_CHECK(chmod(target, 0600) == 0);
        MW_CHECK(symlink(target, state) == 0);
        MW_CHECK(mw_resolved_open("127.0.0.1", &r) == MW_OK);
        if (r) {
            MW_CHECK(mw_resolved_bind_state(r, dfd) != MW_OK);
            MW_CHECK(mw_resolved_link_count(r) == 0);
            mw_resolved_close(r);
            r = NULL;
        }
        /* Oversized state file. */
        (void)unlink(state);
        f = fopen(state, "w");
        MW_CHECK(f != NULL);
        if (f) {
            for (i = 0; i < 20000; i++)
                MW_CHECK(fputc('x', f) != EOF);
            MW_CHECK(fclose(f) == 0);
        }
        MW_CHECK(chmod(state, 0600) == 0);
        MW_CHECK(mw_resolved_open("127.0.0.1", &r) == MW_OK);
        if (r) {
            MW_CHECK(mw_resolved_bind_state(r, dfd) == MW_ERR_INVALID);
            MW_CHECK(mw_resolved_link_count(r) == 0);
            mw_resolved_close(r);
            r = NULL;
        }
        (void)unlink(state);
        (void)unlink(target);
    }
    if (dfd >= 0)
        (void)close(dfd);
    if (saved_path) {
        MW_CHECK(setenv("PATH", saved_path, 1) == 0);
        free(saved_path);
    }
    (void)unlink(script);
    (void)unlink(calls);
    (void)rmdir(tmpl);
}

/* A failed override restores the captured prior DNS when possible; if even
 * that restore fails, the persisted link stays recorded for a retry. */
static void test_apply_failure_restores_prior(void)
{
    struct if_nameindex *ifs;
    struct if_nameindex *it;
    char ifname[IF_NAMESIZE];
    char tmpl[PATH_MAX], script[512], calls[512], state[PATH_MAX + 64];
    char newpath[1024], table[512], setcall[128], restorecall[128];
    const char *old_path = getenv("PATH");
    char *saved_path = NULL;
    mw_resolved *r = NULL;
    unsigned changed = 99;
    FILE *f;
    int dfd = -1;
    int n;

    ifname[0] = '\0';
    ifs = if_nameindex();
    MW_CHECK(ifs != NULL);
    if (ifs) {
        for (it = ifs; it->if_index != 0; it++) {
            if (strcmp(it->if_name, "lo") != 0) {
                (void)snprintf(ifname, sizeof ifname, "%s", it->if_name);
                break;
            }
        }
    }
    if (ifname[0] == '\0') {
        if (ifs)
            if_freenameindex(ifs);
        printf("resolved: SKIP apply-failure test (no non-loopback iface)\n");
        return;
    }
    if_freenameindex(ifs);
    if (old_path) {
        size_t len = strlen(old_path) + 1;

        saved_path = malloc(len);
        MW_CHECK(saved_path != NULL);
        if (saved_path)
            memcpy(saved_path, old_path, len);
    }
    n = snprintf(tmpl, sizeof tmpl, "%s/resolved-fail-XXXXXX",
                 MW_TEST_TMP_DIR);
    MW_CHECK(n > 0 && (size_t)n < sizeof tmpl);
    MW_CHECK(mkdtemp(tmpl) != NULL);
    n = snprintf(script, sizeof script, "%s/resolvectl", tmpl);
    MW_CHECK(n > 0 && (size_t)n < sizeof script);
    n = snprintf(calls, sizeof calls, "%s/calls.log", tmpl);
    MW_CHECK(n > 0 && (size_t)n < sizeof calls);
    n = snprintf(state, sizeof state, "%s/%s", tmpl,
                 MW_RESOLVED_STATE_FILE);
    MW_CHECK(n > 0 && (size_t)n < sizeof state);
    f = fopen(script, "w");
    MW_CHECK(f != NULL);
    if (f) {
        MW_CHECK(fprintf(f,
                         "#!/bin/sh\n"
                         "if [ \"$1\" = dns ] && [ \"$#\" -eq 2 ]; then\n"
                         "  printf 'Link 1 (%%s): 192.0.2.53\\n' \"$2\"\n"
                         "  exit 0\n"
                         "fi\n"
                         "printf '%%s\\n' \"$*\" >> '%s'\n"
                         "if [ \"$1\" = dns ] && [ \"$3\" = 127.0.0.1 ]; then exit 1; fi\n"
                         "if [ -n \"$MW_FAIL_RESTORE\" ] && [ \"$1\" = dns ] && "
                         "[ \"$3\" = 192.0.2.53 ]; then exit 1; fi\n"
                         "exit 0\n",
                         calls) > 0);
        MW_CHECK(fclose(f) == 0);
    }
    MW_CHECK(chmod(script, 0755) == 0);
    n = snprintf(newpath, sizeof newpath, "%s:%s", tmpl,
                 saved_path ? saved_path : "/usr/bin:/bin");
    MW_CHECK(n > 0 && (size_t)n < sizeof newpath);
    MW_CHECK(setenv("PATH", newpath, 1) == 0);
    MW_CHECK(unsetenv("MW_FAIL_RESTORE") == 0);
    n = snprintf(setcall, sizeof setcall, "dns %s 127.0.0.1", ifname);
    MW_CHECK(n > 0 && (size_t)n < sizeof setcall);
    n = snprintf(restorecall, sizeof restorecall, "dns %s 192.0.2.53",
                 ifname);
    MW_CHECK(n > 0 && (size_t)n < sizeof restorecall);
    n = snprintf(table, sizeof table,
                 "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric"
                 "\tMask\tMTU\tWindow\tIRTT\n"
                 "%s\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
                 ifname);
    MW_CHECK(n > 0 && (size_t)n < sizeof table);
    dfd = open(tmpl, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    MW_CHECK(dfd >= 0);
    MW_CHECK(mw_resolved_open("127.0.0.1", &r) == MW_OK);
    if (r && dfd >= 0) {
        MW_CHECK(mw_resolved_bind_state(r, dfd) == MW_OK);
        MW_CHECK(mw_resolved_apply_tables(r, table, NULL, &changed) ==
                 MW_ERR_IO);
        MW_CHECK(changed == 0);
        MW_CHECK(mw_resolved_link_count(r) == 0);
        MW_CHECK(count_calls(calls, setcall) == 1);
        MW_CHECK(count_calls(calls, restorecall) == 1);
        MW_CHECK(access(state, F_OK) != 0);

        MW_CHECK(setenv("MW_FAIL_RESTORE", "1", 1) == 0);
        MW_CHECK(mw_resolved_apply_tables(r, table, NULL, &changed) ==
                 MW_ERR_IO);
        MW_CHECK(changed == 0);
        MW_CHECK(mw_resolved_link_count(r) == 1);
        MW_CHECK(access(state, F_OK) == 0);
        MW_CHECK(unsetenv("MW_FAIL_RESTORE") == 0);
        MW_CHECK(mw_resolved_revert(r) == MW_OK);
        MW_CHECK(mw_resolved_link_count(r) == 0);
        MW_CHECK(access(state, F_OK) != 0);
        MW_CHECK(count_calls(calls, restorecall) == 3);
        mw_resolved_close(r);
    }
    if (dfd >= 0)
        (void)close(dfd);
    if (saved_path) {
        MW_CHECK(setenv("PATH", saved_path, 1) == 0);
        free(saved_path);
    }
    (void)unlink(script);
    (void)unlink(calls);
    (void)rmdir(tmpl);
}

int main(void)
{
    test_both_families();
    test_v4_only();
    test_no_default_route();
    test_cap();
    test_policy_routes();
    test_open_checks();
    test_live_tables();
    test_apply_at_cap();
    test_revert_retry();
    test_prior_restore_and_state();
    test_bad_query_and_state_files();
    test_apply_failure_restores_prior();
    printf("resolved: %d failure(s)\n", mw_test_failures);
    return mw_test_failures == 0 ? 0 : 1;
}
