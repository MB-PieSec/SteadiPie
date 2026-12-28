/* Portable text-only WFP ruleset test: pin parsing, render and parse. It
 * makes no Windows or WFP API calls and runs on Linux and under Wine. The
 * Windows backend link/open smoke is test_win_wfp_backend.c. */
#include "mw_test.h"
#include <mw/fw_policy.h>
#include <mw/wfp_plan.h>
#include <mw/wfp_rules.h>
#include <stdio.h>
#include <string.h>

/* The shared render buffer must hold all 32 longest valid app rules plus the
 * NUL terminator: "block-app " / "allow-app " (10) + 259 path bytes + '\n'. */
typedef char mw_wfp_ruleset_max_check[
    MW_WFP_RULESET_MAX >=
            128 + MW_WFP_MAX_PINS * (MW_WFP_ADDR_MAX + 32) +
                MW_WFP_MAX_EXEMPT * (MW_WFP_IFNAME_MAX + 16) +
                MW_WFP_MAX_APPS * (MW_WFP_APP_MAX + 16)
        ? 1
        : -1];

static const mw_wfp_plan_entry *find_key(const mw_wfp_plan *plan,
                                         unsigned key)
{
    size_t i;

    for (i = 0; i < plan->count; i++) {
        if (plan->entries[i].key == key)
            return &plan->entries[i];
    }
    return NULL;
}

static int key_luid_is(const mw_wfp_plan *plan, unsigned key, uint64_t luid)
{
    const mw_wfp_plan_entry *e = find_key(plan, key);

    return e && e->luid == luid;
}

int main(void)
{
    mw_wfp_config cfg;
    mw_wfp_pin pin;
    mw_wfp_rules parsed;
    char out[MW_WFP_RULESET_MAX];
    char small[8];

    /* Pin parsing/formatting mirrors the Linux ruleset format. */
    MW_CHECK(mw_wfp_pin_parse("1.2.3.4:51820", &pin) == MW_OK);
    MW_CHECK_STR(pin.addr, "1.2.3.4");
    MW_CHECK(pin.port == 51820);
    MW_CHECK(mw_wfp_pin_parse("[2001:db8::1]:443", &pin) == MW_OK);
    MW_CHECK(pin.port == 443);
    MW_CHECK(mw_wfp_pin_format(&pin, out, sizeof out) == MW_OK);
    MW_CHECK_STR(out, "[2001:db8::1]:443");
    MW_CHECK(mw_wfp_pin_parse("example.com:443", &pin) == MW_ERR_INVALID);
    MW_CHECK(mw_wfp_pin_parse("1.2.3.4:0", &pin) == MW_ERR_INVALID);
    MW_CHECK(mw_wfp_pin_parse("1.2.3.4:65536", &pin) == MW_ERR_INVALID);
    MW_CHECK(mw_wfp_pin_parse("1.2.3.4", &pin) == MW_ERR_INVALID);
    memset(&pin, 'a', sizeof pin);
    pin.port = 443;
    MW_CHECK(mw_wfp_pin_format(&pin, out, sizeof out) == MW_ERR_INVALID);

    memset(&cfg, 0, sizeof cfg);
    MW_CHECK(mw_wfp_ruleset(&cfg, out, sizeof out) == MW_OK);
    MW_CHECK_STR(out, "block\nallow loopback\n");
    MW_CHECK(mw_wfp_rules_parse(out, &parsed) == MW_OK);
    MW_CHECK(parsed.count == 2);
    MW_CHECK(parsed.rules[0].type == MW_WFP_RULE_BLOCK);
    MW_CHECK(parsed.rules[1].type == MW_WFP_RULE_LOOPBACK);

    cfg.allow_lan = 1;
    MW_CHECK(mw_wfp_pin_parse("203.0.113.5:51820", &cfg.pins[0]) == MW_OK);
    cfg.pin_count = 1;
    MW_CHECK(mw_wfp_pin_parse("[2001:db8::2]:1194", &cfg.pins[1]) == MW_OK);
    cfg.pin_count = 2;
    memcpy(cfg.exempt[0], "Ethernet 2", sizeof "Ethernet 2");
    cfg.exempt_count = 1;
    MW_CHECK(mw_wfp_ruleset(&cfg, out, sizeof out) == MW_OK);
    MW_CHECK_STR(out,
                 "block\nallow loopback\nallow lan\n"
                 "allow 203.0.113.5:51820\nallow [2001:db8::2]:1194\n"
                 "allow-if Ethernet 2\n");
    MW_CHECK(mw_wfp_rules_parse(out, &parsed) == MW_OK);
    MW_CHECK(parsed.count == 6);
    MW_CHECK(parsed.rules[3].type == MW_WFP_RULE_PIN &&
             parsed.rules[3].port == 51820 && !parsed.rules[3].ipv6);
    MW_CHECK(parsed.rules[4].type == MW_WFP_RULE_PIN &&
             parsed.rules[4].ipv6);
    MW_CHECK(parsed.rules[5].type == MW_WFP_RULE_IF);
    MW_CHECK_STR(parsed.rules[5].ifname, "Ethernet 2");

    /* Bounds are errors, never silent truncation. */
    MW_CHECK(mw_wfp_ruleset(&cfg, small, sizeof small) == MW_ERR_RANGE);
    cfg.pin_count = MW_WFP_MAX_PINS + 1;
    MW_CHECK(mw_wfp_ruleset(&cfg, out, sizeof out) == MW_ERR_INVALID);
    cfg.pin_count = 0;
    memcpy(cfg.exempt[0], "bad\nname", sizeof "bad\nname");
    MW_CHECK(mw_wfp_ruleset(&cfg, out, sizeof out) == MW_ERR_INVALID);
    cfg.exempt_count = 0;

    /* Fail-closed grammar: block is required and may appear only once. */
    MW_CHECK(mw_wfp_rules_parse("allow loopback\n", &parsed) == MW_ERR_INVALID);
    MW_CHECK(mw_wfp_rules_parse("block\nblock\n", &parsed) == MW_ERR_INVALID);
    MW_CHECK(mw_wfp_rules_parse("block\nbogus\n", &parsed) == MW_ERR_INVALID);
    MW_CHECK(mw_wfp_rules_parse("block\nallow 1.2.3.4:0\n", &parsed) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_wfp_rules_parse("block\nallow-if \n", &parsed) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_wfp_rules_parse("  # comment\nblock\r\n\r\nallow lan\n",
                                &parsed) == MW_OK);
    MW_CHECK(parsed.count == 2);

    /* App rules are a separate fail-closed ruleset, never an exception to the
     * kill switch. The parser preserves their order for WFP weights. */
    memset(&cfg, 0, sizeof cfg);
    cfg.no_block = 1;
    cfg.app_count = 2;
    cfg.apps[0].allow = 0;
    memcpy(cfg.apps[0].path, "C:\\\\Apps\\\\blocked.exe", 22);
    cfg.apps[1].allow = 1;
    memcpy(cfg.apps[1].path, "\\\\server\\\\tool.exe", 19);
    MW_CHECK(mw_wfp_app_path_valid(cfg.apps[0].path));
    MW_CHECK(mw_wfp_app_path_valid(cfg.apps[1].path));
    MW_CHECK(!mw_wfp_app_path_valid("tool.exe"));
    MW_CHECK(mw_wfp_ruleset(&cfg, out, sizeof out) == MW_OK);
    MW_CHECK_STR(out, "block-app C:\\\\Apps\\\\blocked.exe\n"
                      "allow-app \\\\server\\\\tool.exe\n");
    MW_CHECK(mw_wfp_rules_parse(out, &parsed) == MW_OK);
    MW_CHECK(parsed.count == 2);
    MW_CHECK(parsed.rules[0].type == MW_WFP_RULE_APP_BLOCK);
    MW_CHECK(parsed.rules[1].type == MW_WFP_RULE_APP_ALLOW);
    MW_CHECK(mw_wfp_rules_parse("block\nblock-app C:\\\\x.exe\n", &parsed) ==
             MW_OK);
    MW_CHECK(parsed.count == 2 && parsed.rules[0].type == MW_WFP_RULE_BLOCK &&
             parsed.rules[1].type == MW_WFP_RULE_APP_BLOCK);
    MW_CHECK(mw_wfp_rules_parse("block-app C:\\\\x.exe\nallow loopback\n",
                                &parsed) == MW_ERR_INVALID);
    MW_CHECK(mw_wfp_rules_parse("allow loopback\nblock-app C:\\\\x.exe\n",
                                &parsed) == MW_ERR_INVALID);
    /* Kill-switch form may carry app rules layered after its exceptions. */
    cfg.no_block = 0;
    MW_CHECK(mw_wfp_ruleset(&cfg, out, sizeof out) == MW_OK);
    MW_CHECK_STR(out, "block\nallow loopback\nblock-app C:\\\\Apps\\\\blocked.exe\n"
                      "allow-app \\\\server\\\\tool.exe\n");
    MW_CHECK(mw_wfp_rules_parse(out, &parsed) == MW_OK);
    MW_CHECK(parsed.count == 4 && parsed.rules[0].type == MW_WFP_RULE_BLOCK &&
             parsed.rules[2].type == MW_WFP_RULE_APP_BLOCK &&
             parsed.rules[3].type == MW_WFP_RULE_APP_ALLOW);
    cfg.no_block = 1;
    cfg.app_count = 0;
    MW_CHECK(mw_wfp_ruleset(&cfg, out, sizeof out) == MW_ERR_INVALID);

    /* Baseline flags round-trip without changing the legacy default output. */
    memset(&cfg, 0, sizeof cfg);
    cfg.armed = 1;
    cfg.dns_takeover = 1;
    cfg.ipv6_allow_tunnel = 1;
    cfg.allow_lan = 1;
    MW_CHECK(mw_wfp_ruleset(&cfg, out, sizeof out) == MW_OK);
    MW_CHECK_STR(out,
                 "block\nallow loopback\narmed\ndns-takeover\n"
                 "allow-ipv6-tunnel\nallow lan\n");
    MW_CHECK(mw_wfp_rules_parse(out, &parsed) == MW_OK);
    MW_CHECK(parsed.count == 6 &&
             parsed.rules[2].type == MW_WFP_RULE_ARMED &&
             parsed.rules[3].type == MW_WFP_RULE_DNS_TAKEOVER &&
             parsed.rules[4].type == MW_WFP_RULE_IPV6_ALLOW_TUNNEL);
    cfg.no_block = 1;
    MW_CHECK(mw_wfp_ruleset(&cfg, out, sizeof out) == MW_ERR_INVALID);

    /* Documented maximum: 32 app rules at the longest valid path render into
     * the fw_main buffer size and parse back in order (BUG-084). */
    memset(&cfg, 0, sizeof cfg);
    cfg.no_block = 1;
    for (size_t i = 0; i < MW_WFP_MAX_APPS; i++) {
        char *path = cfg.apps[i].path;

        path[0] = 'C';
        path[1] = ':';
        path[2] = '\\';
        memset(path + 3, (int)('a' + (i % 26)),
               (MW_WFP_APP_MAX - 1) - 3);
        path[MW_WFP_APP_MAX - 1] = '\0';
        cfg.apps[i].allow = (int)(i & 1u);
    }
    cfg.app_count = MW_WFP_MAX_APPS;
    MW_CHECK(strlen(cfg.apps[0].path) == MW_WFP_APP_MAX - 1);
    MW_CHECK(mw_wfp_app_path_valid(cfg.apps[0].path));
    MW_CHECK(mw_wfp_ruleset(&cfg, out, sizeof out) == MW_OK);
    MW_CHECK(strlen(out) ==
             (size_t)MW_WFP_MAX_APPS *
                 (10 + (MW_WFP_APP_MAX - 1) + 1));
    MW_CHECK(mw_wfp_rules_parse(out, &parsed) == MW_OK);
    MW_CHECK(parsed.count == MW_WFP_MAX_APPS);
    MW_CHECK(parsed.rules[0].type == MW_WFP_RULE_APP_BLOCK);
    MW_CHECK(parsed.rules[MW_WFP_MAX_APPS - 1].type ==
             MW_WFP_RULE_APP_ALLOW);
    MW_CHECK_STR(parsed.rules[0].app, cfg.apps[0].path);
    MW_CHECK_STR(parsed.rules[MW_WFP_MAX_APPS - 1].app,
                 cfg.apps[MW_WFP_MAX_APPS - 1].path);

    /* One past the documented maximum, and a too-long path, are rejected. */
    cfg.app_count = MW_WFP_MAX_APPS + 1;
    MW_CHECK(mw_wfp_ruleset(&cfg, out, sizeof out) == MW_ERR_INVALID);
    cfg.app_count = 1;
    {
        char too_long[MW_WFP_APP_MAX + 1];

        too_long[0] = 'C';
        too_long[1] = ':';
        too_long[2] = '\\';
        memset(too_long + 3, 'a', MW_WFP_APP_MAX - 3);
        too_long[MW_WFP_APP_MAX] = '\0';
        MW_CHECK(strlen(too_long) == MW_WFP_APP_MAX);
        MW_CHECK(!mw_wfp_app_path_valid(too_long));
    }

    /* Maximum mixed kill-switch + app form must fit the shared buffer and
     * round-trip through the parser. */
    {
        mw_wfp_config big;
        size_t i;

        memset(&big, 0, sizeof big);
        big.allow_lan = 1;
        big.armed = 1;
        big.dns_takeover = 1;
        big.ipv6_allow_tunnel = 1;
        for (i = 0; i < MW_WFP_MAX_PINS; i++) {
            MW_CHECK(mw_wfp_pin_parse(i % 2 ? "[2001:db8::1]:65535"
                                           : "203.0.113.9:51820",
                                      &big.pins[i]) == MW_OK);
        }
        big.pin_count = MW_WFP_MAX_PINS;
        big.exempt_count = MW_WFP_MAX_EXEMPT;
        for (i = 0; i < MW_WFP_MAX_EXEMPT; i++) {
            memset(big.exempt[i], 'a' + (int)(i % 26),
                   MW_WFP_IFNAME_MAX - 1);
            big.exempt[i][MW_WFP_IFNAME_MAX - 1] = '\0';
            MW_CHECK(mw_wfp_ifname_valid(big.exempt[i]));
        }
        big.app_count = MW_WFP_MAX_APPS;
        for (i = 0; i < MW_WFP_MAX_APPS; i++) {
            big.apps[i].allow = (int)(i & 1u);
            big.apps[i].path[0] = 'C';
            big.apps[i].path[1] = ':';
            big.apps[i].path[2] = '\\';
            memset(big.apps[i].path + 3, 'a' + (int)(i % 26),
                   (MW_WFP_APP_MAX - 1) - 3);
            big.apps[i].path[MW_WFP_APP_MAX - 1] = '\0';
            MW_CHECK(mw_wfp_app_path_valid(big.apps[i].path));
        }
        MW_CHECK(mw_wfp_ruleset(&big, out, sizeof out) == MW_OK);
        MW_CHECK(strlen(out) > 12000);
        MW_CHECK(mw_wfp_rules_parse(out, &parsed) == MW_OK);
        MW_CHECK(parsed.count ==
                 6 + MW_WFP_MAX_PINS + MW_WFP_MAX_EXEMPT +
                     MW_WFP_MAX_APPS);
    }

    /* WP9b portable WFP plan: armed/blocked baselines, DNS/Tunnel/LAN/pin
     * ordering, persistent base vs dynamic LUID permits, app layering. */
    {
        static mw_wfp_plan armed_plan, blocked_plan, app_plan, scratch;
        mw_fw_policy pol;
        mw_wfp_iface_luid ifs[3];
        mw_wfp_rules app_rules;
        const mw_wfp_plan_entry *e_block, *e_loop, *e_daemon, *e_pin,
            *e_dns, *e_exempt, *e_tun4, *e_tun6, *e_lan, *e_v6drop,
            *e_locked;
        const mw_wfp_plan_entry *a_block, *a_allow;
        const char *daemon = "C:\\SteadiPie\\steadipie-win-svc.exe";

        memset(&pol, 0, sizeof pol);
        pol.allow_lan = 1;
        pol.dns_takeover = 1;
        pol.ipv6_allow_tunnel = 1;
        MW_CHECK(mw_fw_pin_parse("203.0.113.9:51820", &pol.pins[0]) ==
                 MW_OK);
        MW_CHECK(mw_fw_pin_parse("[2001:db8::1]:443", &pol.pins[1]) ==
                 MW_OK);
        pol.pin_count = 2;
        strcpy(pol.exempt[0], "Ethernet 2");
        pol.exempt_count = 1;

        memset(ifs, 0, sizeof ifs);
        strcpy(ifs[0].alias, "Ethernet 2");
        ifs[0].luid = 11;
        strcpy(ifs[1].alias, "wg0");
        ifs[1].luid = 22;
        ifs[1].tunnel = 1;
        strcpy(ifs[2].alias, "eth0");
        ifs[2].luid = 33;

        MW_CHECK(mw_wfp_plan_policy(&pol, 1, daemon, ifs, 3, &armed_plan) ==
                 MW_OK);
        MW_CHECK(strstr(armed_plan.metadata, "armed=1") != NULL);
        MW_CHECK_STR(armed_plan.daemon_path, daemon);
        e_block = find_key(&armed_plan, MW_WFP_PLAN_KEY_BASE_BLOCK);
        e_loop = find_key(&armed_plan, MW_WFP_PLAN_KEY_LOOPBACK);
        e_daemon = find_key(&armed_plan, MW_WFP_PLAN_KEY_DAEMON);
        e_pin = find_key(&armed_plan, MW_WFP_PLAN_KEY_PIN);
        e_dns = find_key(&armed_plan, MW_WFP_PLAN_KEY_DNS);
        e_exempt = find_key(&armed_plan, MW_WFP_PLAN_KEY_EXEMPT);
        e_tun4 = find_key(&armed_plan, MW_WFP_PLAN_KEY_TUNNEL);
        e_tun6 = find_key(&armed_plan, MW_WFP_PLAN_KEY_TUNNEL + 2);
        e_lan = find_key(&armed_plan, MW_WFP_PLAN_KEY_LAN);
        e_v6drop = find_key(&armed_plan, MW_WFP_PLAN_KEY_IPV6_DROP);
        MW_CHECK(e_block && e_loop && e_daemon && e_pin && e_dns &&
                 e_exempt && e_tun4 && e_tun6 && e_lan && e_v6drop);
        if (e_block && e_loop && e_daemon && e_pin && e_dns && e_exempt &&
            e_tun4 && e_tun6 && e_lan && e_v6drop) {
            MW_CHECK(e_block->block && e_block->persistent);
            MW_CHECK(!e_loop->block && e_loop->persistent);
            MW_CHECK(e_daemon->kind == MW_WFP_PLAN_DAEMON &&
                     !e_daemon->block && !e_daemon->persistent);
            MW_CHECK(!e_pin->block && e_pin->persistent);
            MW_CHECK(e_pin->port == 51820 && e_pin->proto == 6);
            MW_CHECK(find_key(&armed_plan, MW_WFP_PLAN_KEY_PIN + 2) ==
                     NULL); /* v6 slot unused for v4 pin */
            MW_CHECK(e_dns->block && e_dns->persistent &&
                     e_dns->port == 53 && e_dns->proto == 17);
            {
                const mw_wfp_plan_entry *d2 =
                    find_key(&armed_plan, MW_WFP_PLAN_KEY_DNS + 2);
                const mw_wfp_plan_entry *d4 =
                    find_key(&armed_plan, MW_WFP_PLAN_KEY_DNS + 4);
                const mw_wfp_plan_entry *d7 =
                    find_key(&armed_plan, MW_WFP_PLAN_KEY_DNS + 7);

                MW_CHECK(d2 && d4 && d7);
                if (d2 && d4 && d7)
                    MW_CHECK(d2->port == 53 && d2->proto == 6 &&
                             d4->port == 853 && d7->port == 853);
            }
            MW_CHECK(e_exempt->luid == 11 && !e_exempt->persistent &&
                     e_exempt->kind == MW_WFP_PLAN_EXEMPT_IF);
            MW_CHECK(e_tun4->luid == 22 && !e_tun4->persistent);
            MW_CHECK(e_tun6->luid == 22 && !e_tun6->persistent);
            MW_CHECK(e_lan->persistent && !e_lan->block);
            MW_CHECK(e_v6drop->block && e_v6drop->persistent);
            MW_CHECK(find_key(&armed_plan,
                              MW_WFP_PLAN_KEY_BLOCKED_BLOCK) == NULL);
            MW_CHECK(e_loop->weight > e_daemon->weight &&
                     e_daemon->weight > e_exempt->weight &&
                     e_exempt->weight > e_pin->weight &&
                     e_pin->weight > e_dns->weight &&
                     e_dns->weight > e_tun4->weight &&
                     e_tun4->weight > e_v6drop->weight &&
                     e_v6drop->weight > e_block->weight);
        }

        MW_CHECK(mw_wfp_plan_policy(&pol, 0, daemon, ifs, 3,
                                    &blocked_plan) == MW_OK);
        MW_CHECK(strstr(blocked_plan.metadata, "armed=0") != NULL);
        e_locked = find_key(&blocked_plan, MW_WFP_PLAN_KEY_BLOCKED_BLOCK);
        e_tun4 = find_key(&blocked_plan, MW_WFP_PLAN_KEY_TUNNEL);
        e_tun6 = find_key(&blocked_plan, MW_WFP_PLAN_KEY_TUNNEL + 2);
        e_dns = find_key(&blocked_plan, MW_WFP_PLAN_KEY_DNS);
        e_lan = find_key(&blocked_plan, MW_WFP_PLAN_KEY_LAN);
        e_block = find_key(&blocked_plan, MW_WFP_PLAN_KEY_BASE_BLOCK);
        MW_CHECK(e_locked && !e_tun4 && e_tun6 && e_dns && e_lan && e_block);
        if (e_locked && e_tun6 && e_dns && e_lan && e_block) {
            MW_CHECK(e_locked->block && e_locked->persistent);
            MW_CHECK(e_tun6->luid == 22 && !e_tun6->persistent);
            MW_CHECK(e_dns->weight > e_tun6->weight &&
                     e_tun6->weight > e_locked->weight &&
                     e_locked->weight > e_block->weight);
            MW_CHECK(e_lan->weight > e_locked->weight);
        }

        MW_CHECK(mw_wfp_plan_policy(NULL, 0, daemon, ifs, 3,
                                    &scratch) == MW_ERR_INVALID);
        MW_CHECK(mw_wfp_plan_policy(&pol, 2, daemon, ifs, 3,
                                    &scratch) == MW_ERR_INVALID);
        MW_CHECK(mw_wfp_plan_policy(&pol, 0, "relative.exe", ifs, 3,
                                    &scratch) == MW_ERR_INVALID);
        /* Alias matching is case-insensitive; duplicates and absent aliases
         * are skipped rather than aborting the fail-closed policy. */
        strcpy(pol.exempt[0], "ethernet 2");
        pol.exempt_count = 1;
        MW_CHECK(mw_wfp_plan_policy(&pol, 0, daemon, ifs, 3,
                                    &scratch) == MW_OK);
        MW_CHECK(key_luid_is(&scratch, MW_WFP_PLAN_KEY_EXEMPT, 11));
        MW_CHECK(find_key(&scratch, MW_WFP_PLAN_KEY_EXEMPT + 4) == NULL);
        strcpy(pol.exempt[0], "ETHERNET 2");
        strcpy(pol.exempt[1], "Missing NIC");
        pol.exempt_count = 2;
        MW_CHECK(mw_wfp_plan_policy(&pol, 0, daemon, ifs, 3,
                                    &scratch) == MW_OK);
        MW_CHECK(key_luid_is(&scratch, MW_WFP_PLAN_KEY_EXEMPT, 11));
        MW_CHECK(find_key(&scratch, MW_WFP_PLAN_KEY_EXEMPT + 4) == NULL);
        strcpy(pol.exempt[0], "Ethernet 2");
        strcpy(pol.exempt[1], "ethernet 2");
        MW_CHECK(mw_wfp_plan_policy(&pol, 0, daemon, ifs, 3,
                                    &scratch) == MW_OK);
        MW_CHECK(key_luid_is(&scratch, MW_WFP_PLAN_KEY_EXEMPT, 11));
        MW_CHECK(find_key(&scratch, MW_WFP_PLAN_KEY_EXEMPT + 4) == NULL);
        strcpy(pol.exempt[0], "Ethernet 2");
        pol.exempt_count = 1;
        pol.pin_count = MW_FW_MAX_PINS + 1;
        MW_CHECK(mw_wfp_plan_policy(&pol, 0, daemon, ifs, 3,
                                    &scratch) == MW_ERR_RANGE);
        pol.pin_count = 2;

        MW_CHECK(mw_wfp_rules_parse(
                     "block\nallow loopback\n"
                     "block-app C:\\\\Apps\\\\blocked.exe\n"
                     "allow-app C:\\\\Apps\\\\ok.exe\n",
                     &app_rules) == MW_OK);
        MW_CHECK(mw_wfp_plan_apps(&app_rules, &app_plan) == MW_OK);
        MW_CHECK(app_plan.app_count == 2 && app_plan.count == 3);
        a_block = find_key(&app_plan, MW_WFP_PLAN_KEY_APP);
        a_allow = find_key(&app_plan, MW_WFP_PLAN_KEY_APP + 2);
        MW_CHECK(a_block && a_allow);
        if (a_block && a_allow && e_locked) {
            MW_CHECK(a_block->block && a_block->persistent);
            MW_CHECK(!a_allow->block && !a_allow->persistent);
            MW_CHECK(a_block->layer == MW_WFP_LAYER_V4_CONNECT);
            MW_CHECK(find_key(&app_plan, MW_WFP_PLAN_KEY_APP + 1) != NULL);
            MW_CHECK(find_key(&app_plan, MW_WFP_PLAN_KEY_APP + 3) == NULL);
            MW_CHECK(a_block->weight > a_allow->weight);
            MW_CHECK(e_locked->weight > a_block->weight);
            MW_CHECK(e_dns->weight > a_block->weight);
        }
        app_rules.count = 0;
        MW_CHECK(mw_wfp_plan_apps(&app_rules, &app_plan) == MW_ERR_INVALID);
        /* WP15: neutral user rules (stored Windows paths using '/') map to
         * the same app-id plan; direct is a v4-only runtime allow. */
        {
            mw_fw_user_rules ur;
            mw_wfp_plan up;
            const mw_wfp_plan_entry *ub, *ua;

            MW_CHECK(mw_fw_win_exec_path_valid(
                "C:/Program Files/App/blocked.exe"));
            MW_CHECK(mw_fw_win_exec_path_valid(
                "//server/share/tool.exe"));
            MW_CHECK(!mw_fw_win_exec_path_valid("tool.exe"));
            MW_CHECK(!mw_fw_win_exec_path_valid("C:/a/../b.exe"));
            MW_CHECK(!mw_fw_win_exec_path_valid("C:/bad<.exe"));
            memset(&ur, 0, sizeof ur);
            ur.count = 2;
            strcpy(ur.items[0].cgroup,
                   "C:/Program Files/App/blocked.exe");
            ur.items[0].direct = 0;
            strcpy(ur.items[1].cgroup, "//server/share/tool.exe");
            ur.items[1].direct = 1;
#ifdef _WIN32
            MW_CHECK(mw_fw_user_rules_valid(&ur));
#endif
            MW_CHECK(mw_wfp_plan_user_apps(&ur, &up) == MW_OK);
            MW_CHECK(up.app_count == 2 && up.count == 3);
            MW_CHECK_STR(up.apps[0],
                         "C:\\Program Files\\App\\blocked.exe");
            MW_CHECK_STR(up.apps[1], "\\\\server\\share\\tool.exe");
            ub = find_key(&up, MW_WFP_PLAN_KEY_APP);
            ua = find_key(&up, MW_WFP_PLAN_KEY_APP + 2);
            MW_CHECK(ub && ua && find_key(&up, MW_WFP_PLAN_KEY_APP + 3) ==
                                    NULL);
            if (ub && ua) {
                MW_CHECK(ub->block && ub->persistent &&
                         ub->layer == MW_WFP_LAYER_V4_CONNECT);
                MW_CHECK(find_key(&up, MW_WFP_PLAN_KEY_APP + 1) != NULL);
                MW_CHECK(!ua->block && !ua->persistent &&
                         ua->layer == MW_WFP_LAYER_V4_CONNECT);
                MW_CHECK(ub->weight > ua->weight);
            }
            ur.items[0].cgroup[0] = '/';
            MW_CHECK(mw_wfp_plan_user_apps(&ur, &up) == MW_ERR_INVALID);
            MW_CHECK(mw_wfp_plan_user_apps(NULL, &up) == MW_ERR_INVALID);
        }
        {
            size_t i;

            for (i = 0; i < MW_WFP_MAX_APPS + 1; i++) {
                app_rules.rules[i].type = MW_WFP_RULE_APP_BLOCK;
                strcpy(app_rules.rules[i].app, "C:\\x.exe");
            }
            app_rules.count = MW_WFP_MAX_APPS + 1;
            MW_CHECK(mw_wfp_plan_apps(&app_rules, &app_plan) ==
                     MW_ERR_RANGE);
        }
        /* More than 16 tunnel interfaces: only the 16 lowest LUIDs are
         * permitted, sorted deterministically. */
        {
            static mw_wfp_iface_luid many[20];
            size_t i;

            memset(many, 0, sizeof many);
            memset(&pol, 0, sizeof pol);
            for (i = 0; i < 20; i++) {
                (void)snprintf(many[i].alias, sizeof many[i].alias,
                               "tun-%02llu",
                               (unsigned long long)(19 - i));
                many[i].luid = (uint64_t)(100 - i);
                many[i].tunnel = 1;
            }
            MW_CHECK(mw_wfp_plan_policy(&pol, 1, daemon, many, 20,
                                        &scratch) == MW_OK);
            MW_CHECK(key_luid_is(&scratch, MW_WFP_PLAN_KEY_TUNNEL, 81));
            MW_CHECK(key_luid_is(&scratch,
                                 MW_WFP_PLAN_KEY_TUNNEL + 15 * 4, 96));
            MW_CHECK(find_key(&scratch,
                              MW_WFP_PLAN_KEY_TUNNEL + 16 * 4) == NULL);
        }
    }

    return mw_test_failures ? 1 : 0;
}
