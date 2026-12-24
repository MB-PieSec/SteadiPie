#include "mw_test.h"
#include <mw/leakcheck.h>
#include <mw/netmon.h>
#include <string.h>

static mw_leak_check *find(mw_leak_check *checks, size_t count,
                           const char *name)
{
    size_t i;

    for (i = 0; i < count; i++) {
        if (strcmp(checks[i].name, name) == 0)
            return &checks[i];
    }
    return NULL;
}

static void healthy_input(mw_leak_input *in)
{
    memset(in, 0, sizeof *in);
    in->ip_known = 1;
    (void)snprintf(in->ip, sizeof in->ip, "203.0.113.9");
    in->ip_family = MW_IP_V4;
    in->via_tunnel = 1;
    (void)snprintf(in->expected, sizeof in->expected, "203.0.113.9");
    in->ks_enabled = 1;
    in->ks_state = "armed-ok";
    in->fw_armed = 1;
    in->dns_up = 1;
    in->dns_takeover_active = 1;
    (void)snprintf(in->dns_upstream, sizeof in->dns_upstream, "10.0.0.1:53");
    (void)snprintf(in->tz_current, sizeof in->tz_current, "Europe/Berlin");
    (void)snprintf(in->tz_expected, sizeof in->tz_expected, "Europe/Berlin");
    (void)snprintf(in->profile_name, sizeof in->profile_name, "berlin");
    (void)snprintf(in->profile_locale, sizeof in->profile_locale,
                   "de_DE.UTF-8");
    in->browser_mode = 3;
    in->ext_last_seen = 1000;
    in->now = 1060;
}

int main(void)
{
    mw_leak_check checks[MW_LEAK_MAX + 1];
    mw_leak_input in;
    mw_leak_check *c;
    size_t count = 0;

    /* Everything healthy: the browser-only facts are skips, not fake passes. */
    healthy_input(&in);
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    MW_CHECK(count == 7);
    MW_CHECK_STR(checks[0].name, "public-ip");
    MW_CHECK(checks[0].status == MW_LEAK_PASS);
    MW_CHECK(checks[1].status == MW_LEAK_PASS); /* no IPv6 */
    MW_CHECK(checks[2].status == MW_LEAK_PASS); /* DNS */
    MW_CHECK(checks[3].status == MW_LEAK_PASS); /* timezone */
    MW_CHECK(checks[4].status == MW_LEAK_PASS); /* kill switch */
    MW_CHECK(strstr(checks[4].detail, "has rules installed") != NULL);
    MW_CHECK(checks[5].status == MW_LEAK_SKIP); /* WebRTC */
    MW_CHECK(checks[6].status == MW_LEAK_SKIP); /* locale */
    MW_CHECK(strstr(checks[5].detail, "ICE candidates") != NULL);

    /* Expected-IP mismatch is a failure with both addresses in the text. */
    (void)snprintf(in.expected, sizeof in.expected, "198.51.100.7");
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "public-ip");
    MW_CHECK(c && c->status == MW_LEAK_FAIL);
    MW_CHECK(c && strstr(c->detail, "203.0.113.9") != NULL);
    MW_CHECK(c && strstr(c->detail, "198.51.100.7") != NULL);
    healthy_input(&in);

    /* A physical global IPv6 passes while the armed baseline table is
     * installed; without the table (paused/disabled/unarmed) it warns. */
    in.ipv6_found = 1;
    (void)snprintf(in.ipv6_addr, sizeof in.ipv6_addr, "2001:db8::9");
    (void)snprintf(in.ipv6_iface, sizeof in.ipv6_iface, "eth0");
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "ipv6");
    MW_CHECK(c && c->status == MW_LEAK_PASS);
    in.fw_armed = 0;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "ipv6");
    MW_CHECK(c && c->status == MW_LEAK_WARN);
    in.fw_armed = 1;
    in.ipv6_tunnel = 1;
    (void)snprintf(in.ipv6_iface, sizeof in.ipv6_iface, "wg0");
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "ipv6");
    MW_CHECK(c && c->status == MW_LEAK_PASS);
    healthy_input(&in);

    /* DNS: requested but not active fails; requested with no listener also
     * fails instead of hiding behind SKIP; off is a skip. */
    in.dns_takeover_requested = 1;
    in.dns_takeover_active = 0;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "dns");
    MW_CHECK(c && c->status == MW_LEAK_FAIL);
    in.dns_up = 0;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "dns");
    MW_CHECK(c && c->status == MW_LEAK_FAIL);
    MW_CHECK(c && strstr(c->detail, "not listening") != NULL);
    in.dns_takeover_requested = 0;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "dns");
    MW_CHECK(c && c->status == MW_LEAK_SKIP);
    healthy_input(&in);

    /* Degraded/partial takeover reports FAIL with the state detail, even if
     * one component is active. */
    in.dns_degraded = 1;
    (void)snprintf(in.dns_state, sizeof in.dns_state,
                   "resolv.conf=2 NetworkManager=3 resolved=0");
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "dns");
    MW_CHECK(c && c->status == MW_LEAK_FAIL);
    MW_CHECK(c && strstr(c->detail, "resolv.conf=2") != NULL);
    healthy_input(&in);

    /* Timezone: a profile expectation that does not hold fails. */
    (void)snprintf(in.tz_expected, sizeof in.tz_expected, "UTC");
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "timezone");
    MW_CHECK(c && c->status == MW_LEAK_FAIL);
    in.tz_expected[0] = '\0';
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "timezone");
    MW_CHECK(c && c->status == MW_LEAK_PASS); /* no expectation */
    healthy_input(&in);

    /* Unknown IP warning, empty current zone skip, and init +/- armed. */
    in.ip_known = 0;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "public-ip");
    MW_CHECK(c && c->status == MW_LEAK_WARN);
    healthy_input(&in);
    in.tz_current[0] = '\0';
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "timezone");
    MW_CHECK(c && c->status == MW_LEAK_SKIP);
    MW_CHECK(c && c->detail[0] != '\0');
    healthy_input(&in);
    in.ks_state = "init";
    in.fw_armed = 0;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "kill-switch");
    MW_CHECK(c && c->status == MW_LEAK_FAIL);
    in.fw_armed = 1;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "kill-switch");
    MW_CHECK(c && c->status == MW_LEAK_WARN);
    healthy_input(&in);

    /* BUG-140/141: ARMED_OK always owns a persistent baseline table, so an
     * armed-ok state with no backend rules is a real failure, not idle PASS. */
    in.fw_armed = 0;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "kill-switch");
    MW_CHECK(c && c->status == MW_LEAK_FAIL);
    MW_CHECK(c && strstr(c->detail, "no persistent baseline rules") != NULL);
    healthy_input(&in);

    /* BUG-133: a firewall probe error is reported as unverifiable, not as
     * unarmed/blocked-without-rules. */
    in.fw_probe_error = 1;
    in.fw_armed = 0;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "kill-switch");
    MW_CHECK(c && c->status == MW_LEAK_WARN);
    MW_CHECK(c && strstr(c->detail, "could not be read") != NULL);
    in.ks_state = "blocked-ip-changed";
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "kill-switch");
    MW_CHECK(c && c->status == MW_LEAK_WARN);
    MW_CHECK(c && strstr(c->detail, "could not be read") != NULL);
    healthy_input(&in);

    /* Kill switch: off, paused, and blocked-without-rules. */
    in.ks_enabled = 0;
    in.ks_state = "";
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "kill-switch");
    MW_CHECK(c && c->status == MW_LEAK_WARN);
    in.ks_enabled = 1;
    in.ks_state = "paused-by-user";
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "kill-switch");
    MW_CHECK(c && c->status == MW_LEAK_WARN);
    in.ks_state = "blocked-ip-changed";
    in.fw_armed = 0;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "kill-switch");
    MW_CHECK(c && c->status == MW_LEAK_FAIL);
    in.fw_armed = 1;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "kill-switch");
    MW_CHECK(c && c->status == MW_LEAK_WARN);
    healthy_input(&in);

    /* Browser: mode off, never seen, and stale all warn. */
    in.browser_mode = 0;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "webrtc");
    MW_CHECK(c && c->status == MW_LEAK_WARN);
    in.browser_mode = 3;
    in.ext_last_seen = 0;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "webrtc");
    MW_CHECK(c && c->status == MW_LEAK_WARN);
    in.ext_last_seen = 1000;
    in.now = 1000 + 7200;
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "webrtc");
    MW_CHECK(c && c->status == MW_LEAK_WARN);
    healthy_input(&in);

    /* Locale with no profile locale is a skip pointing at the profile. */
    in.profile_locale[0] = '\0';
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    c = find(checks, count, "locale");
    MW_CHECK(c && c->status == MW_LEAK_SKIP);
    MW_CHECK(c && c->fix[0] != '\0');
    healthy_input(&in);

    /* Drill: IPv4, IPv6, missing expectation, and a broken family. */
    {
        mw_nft_config cfg;
        mw_public_ip expected;
        mw_leak_check drill;

        memset(&cfg, 0, sizeof cfg);
        memset(&expected, 0, sizeof expected);
        (void)snprintf(expected.address, sizeof expected.address,
                       "198.51.100.7");
        expected.family = MW_IP_V4;
        mw_leakcheck_drill(&cfg, &expected, &drill);
        MW_CHECK(drill.status == MW_LEAK_PASS);
        MW_CHECK(strstr(drill.detail, "real firewall was not touched") != NULL);

        expected.family = MW_IP_V6;
        (void)snprintf(expected.address, sizeof expected.address,
                       "2001:db8::7");
        mw_leakcheck_drill(&cfg, &expected, &drill);
        MW_CHECK(drill.status == MW_LEAK_PASS);

        expected.address[0] = '\0';
        mw_leakcheck_drill(&cfg, &expected, &drill);
        MW_CHECK(drill.status == MW_LEAK_SKIP);

        expected.family = (mw_ip_family)0;
        (void)snprintf(expected.address, sizeof expected.address, "1.2.3.4");
        mw_leakcheck_drill(&cfg, &expected, &drill);
        MW_CHECK(drill.status == MW_LEAK_FAIL);

        /* BUG-188: a configured pin must not fail the simulated restore; the
         * throwaway controller has no live route data, so the drill models
         * pins as the explicit policy-routed allowlist. */
        cfg.pin_count = 2;
        MW_CHECK(mw_nft_pin_parse("198.51.100.9:51820", &cfg.pins[0]) ==
                 MW_OK);
        MW_CHECK(mw_nft_pin_parse("[2001:db8::9]:51820", &cfg.pins[1]) ==
                 MW_OK);
        expected.family = MW_IP_V4;
        (void)snprintf(expected.address, sizeof expected.address,
                       "198.51.100.7");
        memset(&drill, 0, sizeof drill);
        mw_leakcheck_drill(&cfg, &expected, &drill);
        MW_CHECK(drill.status == MW_LEAK_PASS);
        MW_CHECK(strstr(drill.detail, "real firewall was not touched") != NULL);
        cfg.pin_count = 0;

        /* Invalid configuration, bad literal and NULL arguments. */
        expected.family = MW_IP_V4;
        (void)snprintf(expected.address, sizeof expected.address,
                       "203.0.113.9");
        cfg.pin_count = MW_NFT_MAX_PINS + 1;
        mw_leakcheck_drill(&cfg, &expected, &drill);
        MW_CHECK(drill.status == MW_LEAK_FAIL);
        cfg.pin_count = 0;
        (void)snprintf(expected.address, sizeof expected.address, "bad ip");
        mw_leakcheck_drill(&cfg, &expected, &drill);
        MW_CHECK(drill.status == MW_LEAK_FAIL);
        memset(&drill, 0, sizeof drill);
        mw_leakcheck_drill(NULL, &expected, &drill);
        mw_leakcheck_drill(&cfg, NULL, &drill);
        mw_leakcheck_drill(&cfg, &expected, NULL);
        MW_CHECK(drill.name[0] == '\0'); /* untouched by NULL calls */
    }

    /* Run bounds and NULL outputs. */
    MW_CHECK_STR(mw_leak_status_name((mw_leak_status)99), "skip");
    healthy_input(&in);
    count = 77;
    mw_leakcheck_run(NULL, checks, MW_LEAK_MAX, &count);
    MW_CHECK(count == 77);
    mw_leakcheck_run(&in, NULL, MW_LEAK_MAX, &count);
    MW_CHECK(count == 77);
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, NULL);
    count = 77;
    mw_leakcheck_run(&in, checks, 0, &count);
    MW_CHECK(count == 0);
    mw_leakcheck_run(&in, checks, 3, &count);
    MW_CHECK(count == 3);
    mw_leakcheck_run(&in, checks, MW_LEAK_MAX, &count);
    MW_CHECK(count == 7);

    /* /proc/net/if_inet6 parsing: loopback, link-local, global, malformed. */
    {
        const char *sample =
            "00000000000000000000000000000001 01 80 10 80       lo\n"
            "fe800000000000000000000000000001 03 40 20 80   wlp2s0\n"
            "not a line\n"
            "20010db8000000000000000000000009 02 40 00 00     eth0\n";
        char ifname[MW_IFNAME_MAX];
        char addr[MW_IP_TEXT_MAX];

        MW_CHECK(mw_iface_ipv6_scan(sample, ifname, sizeof ifname, addr,
                                    sizeof addr) == 1);
        MW_CHECK_STR(ifname, "eth0");
        MW_CHECK_STR(addr, "2001:db8::9");
        MW_CHECK(mw_iface_ipv6_scan("fe800000000000000000000000000001 03"
                                    " 40 20 80 wlan0\n",
                                    ifname, sizeof ifname, addr,
                                    sizeof addr) == 0);
        MW_CHECK(mw_iface_ipv6_scan("", ifname, sizeof ifname, addr,
                                    sizeof addr) == 0);
    }

    if (mw_test_failures) {
        fprintf(stderr, "leakcheck: %d check(s) failed\n", mw_test_failures);
        return 1;
    }
    printf("leakcheck: all checks passed\n");
    return 0;
}
