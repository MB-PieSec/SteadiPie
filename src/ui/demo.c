/* Fixed UI states for screenshots (task R2). Active only when the environment
 * variable MW_UI_DEMO_STATE names one of the states below; the app then reads
 * no daemon socket at all. scripts/ui_shots.sh renders them into
 * docs/screenshots/. */
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <mw/branding.h>
#include <mw/ipcheck.h>
#include <mw/json.h>
#include <mw/profile.h>

#include "ui.h"

#ifndef NDEBUG

#define DEMO_HEAD \
    "\"" MW_IPC_F_PID "\":4242,\"" MW_IPC_F_OK "\":1,\"" MW_IPC_F_STATUS "\":\"running\",\"" MW_IPC_F_VERSION "\":\"" MW_VERSION_STRING "\""

/* Documentation ranges only (RFC 5737 / RFC 3849): never a real address. */
static char status_protected[384];

static void fill_status_protected(void)
{
    long long since = (long long)time(NULL) - 2 * 86400;

    (void)snprintf(status_protected, sizeof status_protected,
                   "{" DEMO_HEAD ",\"" MW_IPC_F_IP "\":\"203.0.113.42\","
                   "\"" MW_IPC_F_COUNTRY "\":\"Netherlands\","
                   "\"" MW_IPC_F_REGION "\":\"North Holland\","
                   "\"" MW_IPC_F_CITY "\":\"Amsterdam\",\"" MW_IPC_F_TUNNEL "\":1,"
                   "\"" MW_IPC_F_TIMEZONE "\":\"Europe/Amsterdam\","
                   "\"" MW_IPC_F_SINCE "\":%lld,"
                   "\"" MW_IPC_F_KILLSWITCH "\":\"armed-ok\","
                   "\"" MW_IPC_F_EXPECTED "\":\"203.0.113.42\"}", since);
}
static const char status_paused[] =
    "{" DEMO_HEAD ",\"" MW_IPC_F_IP "\":\"203.0.113.42\",\"" MW_IPC_F_COUNTRY "\":\"Netherlands\","
    "\"" MW_IPC_F_REGION "\":\"North Holland\",\"" MW_IPC_F_CITY "\":\"Amsterdam\",\"" MW_IPC_F_TUNNEL "\":1,"
    "\"" MW_IPC_F_KILLSWITCH "\":\"paused-by-user\",\"" MW_IPC_F_PAUSE_SECONDS "\":287}";
static const char status_blocked_ip[] =
    "{" DEMO_HEAD ",\"" MW_IPC_F_IP "\":\"198.51.100.7\",\"" MW_IPC_F_COUNTRY "\":\"Germany\","
    "\"" MW_IPC_F_REGION "\":\"Hesse\",\"" MW_IPC_F_CITY "\":\"Frankfurt\",\"" MW_IPC_F_TUNNEL "\":0,"
    "\"" MW_IPC_F_KILLSWITCH "\":\"blocked-ip-changed\"}";
static const char status_blocked_no_connection[] =
    "{" DEMO_HEAD ",\"" MW_IPC_F_IP "\":\"\",\"" MW_IPC_F_TUNNEL "\":0,"
    "\"" MW_IPC_F_KILLSWITCH "\":\"blocked-no-connection\"}";
static const char status_inactive[] =
    "{" DEMO_HEAD ",\"" MW_IPC_F_IP "\":\"\",\"" MW_IPC_F_TUNNEL "\":0,\"" MW_IPC_F_KILLSWITCH "\":\"init\"}";
static const char status_reputation_flagged[] =
    "{" DEMO_HEAD ",\"" MW_IPC_F_IP "\":\"203.0.113.42\",\"" MW_IPC_F_COUNTRY "\":\"Netherlands\","
    "\"" MW_IPC_F_REGION "\":\"North Holland\",\"" MW_IPC_F_CITY "\":\"Amsterdam\",\"" MW_IPC_F_TUNNEL "\":1,"
    "\"" MW_IPC_F_TIMEZONE "\":\"Europe/Amsterdam\",\"" MW_IPC_F_KILLSWITCH "\":\"armed-ok\","
    "\"" MW_IPC_F_EXPECTED "\":\"203.0.113.42\",\"" MW_IPC_F_REPUTATION "\":\"flagged\","
    "\"" MW_IPC_F_REPUTATION_DETAIL "\":\"IPFighter 35%; Scamalytics fraud 62 (High Risk)\"}";

static const char events_text[] =
    "2026-03-14T09:12:04Z INFO  daemon started, expected IP 203.0.113.42\n"
    "2026-03-14T09:12:05Z INFO  kill switch armed, 2 interfaces protected\n"
    "2026-03-14T09:12:09Z INFO  public IP is 203.0.113.42 via tun0\n"
    "2026-03-14T09:18:31Z WARN  public IP changed to 198.51.100.7, "
    "all traffic blocked\n"
    "2026-03-14T09:19:02Z INFO  resumed by user, expected IP 203.0.113.42\n"
    "2026-03-14T09:19:02Z INFO  public IP is 203.0.113.42 via tun0\n";

static int parse_status(dashboard_state *d, const char *json)
{
    return mw_json_parse(json, strlen(json), &d->status) == MW_OK;
}

static void fill_settings(dashboard_state *d)
{
    d->settings.ok = 1;
    d->settings.loaded = 1;
    d->settings.interval = 30;
    d->settings.endpoint_count = 1;
    (void)snprintf(d->settings.endpoints[0], sizeof d->settings.endpoints[0],
                   "%s", "https://check.example.org/ip/{ip}");
    (void)snprintf(d->settings.interfaces, sizeof d->settings.interfaces,
                   "%s", "wlan0 1\ntun0 2");

    d->kill_switch.ok = 1;
    d->kill_switch.loaded = 1;
    d->kill_switch.enabled = 1;
    (void)snprintf(d->kill_switch.expected, sizeof d->kill_switch.expected,
                   "%s", "203.0.113.42");
    (void)snprintf(d->kill_switch.pins[0], sizeof d->kill_switch.pins[0],
                   "%s", "198.51.100.9:51820");
    d->kill_switch.pin_count = 1;
    d->kill_switch.allow_lan = 1;
    d->kill_switch.auto_resume = 30;

    d->dns.ok = 1;
    d->dns.loaded = 1;
    d->dns.enabled = 1;
    d->dns.mode = 2; /* DoT */
    d->dns.takeover = 1;
    d->dns.requested_takeover = 1;
    d->dns.listening = 1;
    d->dns.resolvconf_state = 1;
    d->dns.nm_state = 1;
    d->dns.resolved_state = 1;
    d->dns.takeover_active = 1;
    (void)snprintf(d->dns.takeover_state, sizeof d->dns.takeover_state, "%s",
                   "ok");
    (void)snprintf(d->dns.active_config, sizeof d->dns.active_config, "%s",
                   "2\n127.0.0.1:53\n9.9.9.9:53\n\ndns.quad9.net:853");
    d->dns.last_error[0] = '\0';
    (void)snprintf(d->dns.listen, sizeof d->dns.listen, "%s", "127.0.0.1:53");
    (void)snprintf(d->dns.upstream, sizeof d->dns.upstream, "%s",
                   "9.9.9.9:53");
    (void)snprintf(d->dns.dot, sizeof d->dns.dot, "%s", "dns.quad9.net:853");

    d->geo.ok = 1;
    d->geo.loaded = 1;
    d->geo.mode = 2; /* offline database */
    (void)snprintf(d->geo.path, sizeof d->geo.path, "%s",
                   "/usr/share/GeoIP/GeoLite2-City.mmdb");

    d->reputation.ok = 1;
    d->reputation.loaded = 1;
    d->reputation.enabled = 1;
    (void)snprintf(d->reputation.sources, sizeof d->reputation.sources, "%s",
                   "https://ipfighter.com/ip-lookup/{ip}\n"
                   "https://scamalytics.com/ip/{ip}");
    d->reputation.result = MW_REPUTATION_FLAGGED;
    (void)snprintf(d->reputation.detail, sizeof d->reputation.detail, "%s",
                   "IPFighter 35%; Scamalytics fraud 62 (High Risk)");
    (void)snprintf(d->reputation.ip, sizeof d->reputation.ip, "%s",
                   "203.0.113.42");
    d->reputation.checked = 1;
    d->reputation.last_age = 300;
    /* In flight: at equals check_from_at, so the spinner shows and no
     * completion toast fires over the screenshot. */
    d->reputation.at = 424242;
    d->reputation.check_from_at = 424242;
    d->reputation.checking = 1;
    d->reputation.running = 1;

    d->appearance.ok = 1;
    d->appearance.loaded = 1;
    d->appearance.theme = 1; /* dark */

    d->reconnect.ok = 1;
    d->reconnect.loaded = 1;
    d->reconnect.enabled = 1;
    (void)snprintf(d->reconnect.command, sizeof d->reconnect.command, "%s",
                   "/usr/bin/wg-quick\nup\nwg0");
    d->reconnect.attempts = 2;
    d->reconnect.last_ok = 1;
    d->reconnect.last_age = 42;
}

static void fill_profiles(dashboard_state *d, int count)
{
    mw_profile *p;
    unsigned i;

    d->profiles.ok = 1;
    d->profiles.loaded = 1;
    /* Set before the early return: the caller already filled two cards. */
    d->profiles.set.count = (size_t)count;
    d->profiles.next_id = (unsigned)count;
    for (i = 0; i < (unsigned)count; i++)
        d->profiles.row_id[i] = i;
    if (count < 1)
        return;
    p = &d->profiles.set.items[0];
    (void)snprintf(p->name, sizeof p->name, "%s", "netherlands");
    (void)snprintf(p->expect_ip, sizeof p->expect_ip, "%s", "203.0.113.42");
    (void)snprintf(p->country, sizeof p->country, "%s", "NL");
    p->tz_mode = MW_TZ_CUSTOM;
    (void)snprintf(p->tz, sizeof p->tz, "%s", "Europe/Amsterdam");
    (void)snprintf(p->locale, sizeof p->locale, "%s", "nl-NL,en");

    if (count < 2)
        return;
    p = &d->profiles.set.items[1];
    (void)snprintf(p->name, sizeof p->name, "%s", "united-states");
    (void)snprintf(p->expect_ip, sizeof p->expect_ip, "%s", "198.51.100.7");
    (void)snprintf(p->country, sizeof p->country, "%s", "US");
    p->tz_mode = MW_TZ_FOLLOW_IP;
    (void)snprintf(p->locale, sizeof p->locale, "%s", "en-US");
}

static void fill_rules(dashboard_state *d, int count)
{
    mw_rule *r;
    unsigned i;

    d->rules.ok = 1;
    d->rules.loaded = 1;
    d->rules.set.count = (size_t)count;
    d->rules.next_id = (unsigned)count;
    for (i = 0; i < (unsigned)count; i++)
        d->rules.row_id[i] = i;
    if (count < 1)
        return;
    r = &d->rules.set.items[0];
    r->match = MW_RULE_SITE;
    (void)snprintf(r->pattern, sizeof r->pattern, "%s", "bank.example");
    r->action = MW_RULE_REQUIRE_PROFILE;
    (void)snprintf(r->target, sizeof r->target, "%s", "netherlands");

    if (count < 2)
        return;
    r = &d->rules.set.items[1];
    r->match = MW_RULE_CGROUP;
    (void)snprintf(r->pattern, sizeof r->pattern, "%s",
                   "user.slice/app-firefox.scope");
    r->action = MW_RULE_BLOCK;
}

static void fill_apps(dashboard_state *d, int count)
{
    mw_app *a;
    unsigned i;

    d->apps.ok = 1;
    d->apps.loaded = 1;
    d->apps.checked = 1;
    d->apps.set.count = (size_t)count;
    d->apps.next_id = (unsigned)count;
    for (i = 0; i < (unsigned)count; i++)
        d->apps.row_id[i] = i;
    if (count < 1)
        return;
    a = &d->apps.set.items[0];
    (void)snprintf(a->name, sizeof a->name, "%s", "browser");
    (void)snprintf(a->command, sizeof a->command, "%s", "/usr/bin/firefox");
    (void)snprintf(a->args, sizeof a->args, "%s", "--new-instance");
    (void)snprintf(a->profile, sizeof a->profile, "%s", "netherlands");
    a->netns = 0;
    /* Shown as running under its profile; no real child is spawned in demo. */
    d->apps.running[0] = 1;
    (void)snprintf(d->apps.running_profile[0],
                   sizeof d->apps.running_profile[0], "%s", "netherlands");
    if (count < 2)
        return;
    a = &d->apps.set.items[1];
    (void)snprintf(a->name, sizeof a->name, "%s", "terminal");
    (void)snprintf(a->command, sizeof a->command, "%s", "/usr/bin/kitty");
    (void)snprintf(a->profile, sizeof a->profile, "%s", "united-states");
    a->netns = 1;
}

static void fill_history_sites(dashboard_state *d)
{
    static const char *const hosts[] = {
        "bank.example",       "shop.example.co.uk", "mail.example.net",
        "news.example.org",   "forum.example.com",  "wiki.example.dev"
    };
    size_t i;

    d->history.locked = 0;
    d->history.exists = 1;
    for (i = 0; i < sizeof hosts / sizeof hosts[0]; i++) {
        (void)snprintf(d->history.sites[i].host,
                       sizeof d->history.sites[i].host, "%s", hosts[i]);
        (void)snprintf(d->history.sites[i].ip,
                       sizeof d->history.sites[i].ip, "203.0.113.%llu",
                       (unsigned long long)(i + 1));
    }
    d->history.sites_count = sizeof hosts / sizeof hosts[0];
    d->history.sites_loaded = 1;
    d->history.count = d->history.sites_count;
}

static void fill_browser(dashboard_state *d, int active)
{
    d->browser.ok = 1;
    d->browser.loaded = 1;
    d->browser.checked = 1;
    d->browser.mode = 3;
    d->browser.form_mode = 3;
    if (active) {
        d->browser.last_seen =
            (unsigned long long)time(NULL) - 12;
        d->browser.contexts = 42;
        d->browser.visits = 17;
    }
    d->browser.profiles.ok = 1;
    d->browser.profiles.set.count = 2;
    (void)snprintf(d->browser.profiles.set.items[0].name,
                   sizeof d->browser.profiles.set.items[0].name, "%s",
                   "berlin");
    (void)snprintf(d->browser.profiles.set.items[1].name,
                   sizeof d->browser.profiles.set.items[1].name, "%s",
                   "work");
    (void)snprintf(d->browser.launch_profile,
                   sizeof d->browser.launch_profile, "%s", "berlin");
    d->browser.launch_kind = 1;
    /* Shown as running; no real child is spawned in demo. */
    d->browser.running = 1;
    (void)snprintf(d->browser.running_label,
                   sizeof d->browser.running_label, "%s",
                   "Running chromium as berlin");
}

static void fill_leak(dashboard_state *d)
{
    /* One finding of every status, so the screenshot shows the real shapes:
     * a failing check with its fix, a warning, a skip, and the drill. */
    static const mw_leak_check demo[] = {
        { "public-ip", MW_LEAK_FAIL, "Public IP",
          "Your public IP is 198.51.100.7, but the kill switch expects "
          "203.0.113.42.",
          "Reconnect the VPN to the expected server, switch to a profile that "
          "matches this IP, or update the expected IP in Settings." },
        { "ipv6", MW_LEAK_PASS, "IPv6",
          "Global IPv6 2001:db8::9 is on tunnel interface wg0.", "" },
        { "dns", MW_LEAK_PASS, "DNS",
          "The local resolver is running and the system points at it "
          "(upstream 9.9.9.9:53).",
          "" },
        { "timezone", MW_LEAK_PASS, "Timezone",
          "System timezone Europe/Amsterdam matches this identity.", "" },
        { "kill-switch", MW_LEAK_PASS, "Kill switch",
          "Armed and monitoring (state armed-ok, backend has rules "
          "installed).",
          "Run the drill to confirm a drop would block." },
        { "webrtc", MW_LEAK_WARN, "WebRTC",
          "The extension last contacted the daemon 240 minutes ago; it may "
          "not be running now.",
          "Open a page in the browser, or reload the extension." },
        { "locale", MW_LEAK_SKIP, "Locale",
          "Profile netherlands sets nl-NL,en for apps launched through the "
          "launcher. The daemon cannot see the browser's Accept-Language.",
          "" },
        { "drill", MW_LEAK_PASS, "Kill switch drill",
          "A simulated IP change (the same blocking path a lost interface "
          "uses) from 203.0.113.42 to 203.0.113.213 installed the blocking "
          "rules, and returning to 203.0.113.42 removed them again. The real "
          "firewall was not touched.",
          "" },
    };
    size_t i;

    d->leak.checked = 1;
    d->leak.ok = 1;
    d->leak.drill = 1;
    d->leak.count = sizeof demo / sizeof demo[0];
    for (i = 0; i < d->leak.count; i++) {
        d->leak.checks[i] = demo[i];
        switch (demo[i].status) {
        case MW_LEAK_PASS:
            d->leak.passed++;
            break;
        case MW_LEAK_FAIL:
            d->leak.failed++;
            break;
        case MW_LEAK_WARN:
            d->leak.warned++;
            break;
        case MW_LEAK_SKIP:
            d->leak.skipped++;
            break;
        }
    }
}

static void fill_leak_pass(dashboard_state *d)
{
    static const mw_leak_check demo[] = {
        { "public-ip", MW_LEAK_PASS, "Public IP",
          "Your public IP is 203.0.113.42 and matches the kill switch "
          "expectation.", "" },
        { "ipv6", MW_LEAK_PASS, "IPv6",
          "Global IPv6 2001:db8::9 is on tunnel interface wg0.", "" },
        { "dns", MW_LEAK_PASS, "DNS",
          "The local resolver is running and the system points at it "
          "(upstream 9.9.9.9:53).", "" },
        { "timezone", MW_LEAK_PASS, "Timezone",
          "System timezone Europe/Amsterdam matches this identity.", "" },
        { "kill-switch", MW_LEAK_PASS, "Kill switch",
          "Armed and monitoring (state armed-ok, backend has rules "
          "installed).", "" },
        { "webrtc", MW_LEAK_PASS, "WebRTC",
          "The extension last contacted the daemon 12 seconds ago and "
          "applies the browser policy.", "" },
    };
    size_t i;

    d->tab = 8;
    d->leak.checked = 1;
    d->leak.ok = 1;
    d->leak.drill = 0;
    d->leak.count = sizeof demo / sizeof demo[0];
    d->leak.passed = (unsigned)d->leak.count;
    d->leak.failed = 0;
    d->leak.warned = 0;
    d->leak.skipped = 0;
    for (i = 0; i < d->leak.count; i++)
        d->leak.checks[i] = demo[i];
}

static void demo_health_check(mw_diag_report *r, const char *name,
                              mw_diag_status status, const char *detail,
                              const char *fix)
{
    mw_diag_check *c;

    if (r->count >= MW_DIAG_MAX_CHECKS)
        return;
    c = &r->checks[r->count++];
    (void)snprintf(c->name, sizeof c->name, "%.63s", name ? name : "");
    c->status = status;
    (void)snprintf(c->detail, sizeof c->detail, "%s", detail ? detail : "");
    (void)snprintf(c->fix, sizeof c->fix, "%s", fix ? fix : "");
    if (status == MW_DIAG_PASS)
        r->passed++;
    else if (status == MW_DIAG_WARN)
        r->warned++;
    else
        r->failed++;
}

static void fill_health(dashboard_state *d, int attention)
{
    mw_diag_report *r = &d->health.report;

    d->tab = 9;
    d->health.checked = 1;
    if (!attention) {
        demo_health_check(r, "Service active", MW_DIAG_PASS,
                          "daemon socket accepts connections", "");
        demo_health_check(r, "Socket permissions", MW_DIAG_PASS,
                          "/run/steadipie/daemon.sock mode 0666", "");
        demo_health_check(r, "Allow-list", MW_DIAG_PASS,
                          "current uid is allowed", "");
        demo_health_check(r, "nft present", MW_DIAG_PASS,
                          "nft found on PATH", "");
        demo_health_check(r, "resolv.conf mode", MW_DIAG_PASS,
                          "points at a loopback/local DNS forwarder", "");
        return;
    }
    demo_health_check(r, "Service active", MW_DIAG_PASS,
                      "daemon socket accepts connections", "");
    demo_health_check(r, "Socket permissions", MW_DIAG_PASS,
                      "/run/steadipie/daemon.sock mode 0666", "");
    demo_health_check(r, "Allow-list", MW_DIAG_PASS,
                      "current uid is allowed", "");
    demo_health_check(r, "nft tables", MW_DIAG_FAIL,
                      "cannot read nftables tables (needs root/CAP_NET_ADMIN?)",
                      "Run: sudo steadipectl doctor");
    demo_health_check(r, "resolv.conf mode", MW_DIAG_WARN,
                      "points at a loopback/local DNS forwarder",
                      "Turn on DNS takeover in Settings -> DNS or point "
                      "resolv.conf at the local resolver");
    demo_health_check(r, "Native messaging manifests", MW_DIAG_PASS,
                      "Chrome, Chromium and Firefox manifests found", "");
}

/* Fills d from scratch for the named state; 1 when the name was known. */
int demo_apply(dashboard_state *d, const char *name)
{
    /* Keep the lazily created sidebar textures across demo refreshes. */
    cui_texture brand_logo_light = d->brand_logo_light;
    cui_texture brand_logo_dark = d->brand_logo_dark;
    cui_texture brand_github = d->brand_github;
    cui_texture brand_heart = d->brand_heart;
    const cui_ctx *brand_ui = d->brand_ui;

    memset(d, 0, sizeof *d);
    d->brand_logo_light = brand_logo_light;
    d->brand_logo_dark = brand_logo_dark;
    d->brand_github = brand_github;
    d->brand_heart = brand_heart;
    d->brand_ui = brand_ui;
    d->connected = 1;
    d->events_ok = 1;
    d->status_checked = 1;
    d->events_checked = 1;
    d->settings_checked = 1;
    d->profiles.checked = 1;
    fill_settings(d);
    fill_profiles(d, 2);
    d->rules.profiles = d->profiles;
    d->rules.profiles_ok = 1;
    d->rules.checked = 1;
    fill_rules(d, 2);
    fill_apps(d, 2);
    fill_browser(d, 1);
    fill_leak(d);
    /* Site history starts locked (M7.1), so that is the demo default too. */
    d->history.ok = 1;
    d->history.checked = 1;
    d->history.locked = 1;
    d->history.exists = 1;
    (void)snprintf(d->events, sizeof d->events, "%s", events_text);
    fill_status_protected();
    (void)parse_status(d, status_protected);

    if (strcmp(name, "dashboard-unreachable") == 0) {
        d->connected = 0;
        d->events_ok = 0;
        return 1;
    }
    if (strcmp(name, "dashboard-protected") == 0)
        return 1; /* the defaults above */
    if (strcmp(name, "dashboard-loading") == 0) {
        d->status_checked = 0;
        return 1;
    }
    if (strcmp(name, "dashboard-reduced-motion") == 0) {
        d->appearance.reduce_motion = 1;
        return 1;
    }
    if (strcmp(name, "dashboard-inactive") == 0)
        return parse_status(d, status_inactive);
    if (strcmp(name, "dashboard-paused") == 0)
        return parse_status(d, status_paused);
    if (strcmp(name, "dashboard-blocked-ip") == 0)
        return parse_status(d, status_blocked_ip);
    if (strcmp(name, "dashboard-blocked-no-connection") == 0)
        return parse_status(d, status_blocked_no_connection);
    if (strcmp(name, "dashboard-reputation-flagged") == 0)
        return parse_status(d, status_reputation_flagged);
    if (strcmp(name, "eventlog") == 0) {
        d->tab = 1;
        return 1;
    }
    if (strcmp(name, "eventlog-empty") == 0) {
        d->tab = 1;
        d->events[0] = '\0';
        return 1;
    }
    if (strcmp(name, "eventlog-loading") == 0) {
        d->tab = 1;
        d->events_checked = 0;
        return 1;
    }
    if (strcmp(name, "eventlog-unsafe") == 0) {
        /* Two closed periods plus one ongoing: the three cases the timeline
         * renders differently (duration, cause, ongoing). */
        d->tab = 1;
        d->eventlog_section = 1;
        d->unsafe_ok = 1;
        d->unsafe_checked = 1;
        (void)snprintf(d->unsafe_periods, sizeof d->unsafe_periods,
                       "%llu|%llu|2\n%llu|%llu|1\n%llu|0|1\n",
                       1765700000ULL, 1765700300ULL, 1765701000ULL,
                       1765702700ULL, 1765704000ULL);
        return 1;
    }
    if (strcmp(name, "eventlog-unsafe-empty") == 0) {
        d->tab = 1;
        d->eventlog_section = 1;
        d->unsafe_ok = 1;
        d->unsafe_checked = 1;
        d->unsafe_periods[0] = '\0';
        return 1;
    }
    if (strcmp(name, "settings") == 0) {
        d->tab = 2;
        return 1;
    }
    if (strcmp(name, "settings-loading") == 0) {
        d->tab = 2;
        d->settings_checked = 0;
        return 1;
    }
    if (strcmp(name, "settings-dns") == 0) {
        d->tab = 2;
        d->settings.section = 1;
        return 1;
    }
    if (strcmp(name, "settings-unsaved") == 0) {
        d->tab = 2;
        d->kill_switch.dirty = 1;
        return 1;
    }
    if (strcmp(name, "settings-network") == 0) {
        d->tab = 2;
        d->settings.section = 2;
        return 1;
    }
    if (strcmp(name, "settings-network-unsaved") == 0) {
        d->tab = 2;
        d->settings.section = 2;
        d->settings.dirty = 1;
        return 1;
    }
    if (strcmp(name, "settings-appearance") == 0) {
        d->tab = 2;
        d->settings.section = 3;
        return 1;
    }
    if (strcmp(name, "settings-timezone") == 0) {
        d->tab = 2;
        d->settings.section = 4;
        d->settings_checked = 1;
        d->tz.ok = 1;
        d->tz.loaded = 1;
        d->tz.readable = 1;
        d->tz.changed = 1;
        d->tz.revert_on_exit = 1;
        d->tz.follow_profile = 1;
        (void)snprintf(d->tz.original, sizeof d->tz.original,
                       "Asia/Tehran");
        (void)snprintf(d->tz.applied, sizeof d->tz.applied, "Europe/Berlin");
        (void)snprintf(d->tz.current, sizeof d->tz.current,
                       "Europe/Berlin");
        return 1;
    }
    if (strcmp(name, "settings-reconnect") == 0) {
        d->tab = 2;
        d->settings.section = 5;
        return 1;
    }
    if (strcmp(name, "settings-unreachable") == 0) {
        d->tab = 2;
        d->connected = 0;
        d->events_ok = 0;
        memset(&d->settings, 0, sizeof d->settings);
        memset(&d->kill_switch, 0, sizeof d->kill_switch);
        memset(&d->dns, 0, sizeof d->dns);
        memset(&d->geo, 0, sizeof d->geo);
        memset(&d->reputation, 0, sizeof d->reputation);
        memset(&d->appearance, 0, sizeof d->appearance);
        memset(&d->reconnect, 0, sizeof d->reconnect);
        return 1;
    }
    if (strcmp(name, "profiles") == 0) {
        d->tab = 3;
        return 1;
    }
    if (strcmp(name, "profiles-loading") == 0) {
        d->tab = 3;
        d->profiles.checked = 0;
        return 1;
    }
    if (strcmp(name, "profiles-empty") == 0) {
        d->tab = 3;
        fill_profiles(d, 0);
        return 1;
    }
    if (strcmp(name, "profiles-unsaved") == 0) {
        d->tab = 3;
        d->profiles.dirty = 1;
        return 1;
    }
    if (strcmp(name, "rules") == 0) {
        d->tab = 4;
        return 1;
    }
    if (strcmp(name, "rules-loading") == 0) {
        d->tab = 4;
        d->rules.checked = 0;
        return 1;
    }
    if (strcmp(name, "rules-empty") == 0) {
        d->tab = 4;
        fill_rules(d, 0);
        return 1;
    }
    if (strcmp(name, "rules-unsaved") == 0) {
        d->tab = 4;
        d->rules.dirty = 1;
        return 1;
    }
    if (strcmp(name, "apps") == 0) {
        d->tab = 6;
        return 1;
    }
    if (strcmp(name, "apps-loading") == 0) {
        d->tab = 6;
        d->apps.checked = 0;
        return 1;
    }
    if (strcmp(name, "apps-empty") == 0) {
        d->tab = 6;
        fill_apps(d, 0);
        return 1;
    }
    if (strcmp(name, "apps-unsaved") == 0) {
        d->tab = 6;
        d->apps.dirty = 1;
        return 1;
    }
    if (strcmp(name, "browser") == 0) {
        d->tab = 7;
        return 1;
    }
    if (strcmp(name, "browser-loading") == 0) {
        d->tab = 7;
        d->browser.checked = 0;
        return 1;
    }
    if (strcmp(name, "browser-empty") == 0) {
        d->tab = 7;
        fill_browser(d, 0);
        d->browser.running = 0;
        d->browser.running_label[0] = '\0';
        return 1;
    }
    if (strcmp(name, "browser-unsaved") == 0) {
        d->tab = 7;
        d->browser.dirty = 1;
        d->browser.form_mode = 0;
        return 1;
    }
    if (strcmp(name, "leak") == 0) {
        d->tab = 8;
        return 1;
    }
    if (strcmp(name, "leak-empty") == 0) {
        d->tab = 8;
        d->leak.count = 0;
        d->leak.passed = d->leak.failed = 0;
        d->leak.warned = d->leak.skipped = 0;
        return 1;
    }
    if (strcmp(name, "leak-loading") == 0) {
        d->tab = 8;
        d->leak.checked = 0;
        return 1;
    }
    if (strcmp(name, "leak-pass") == 0) {
        fill_leak_pass(d);
        return 1;
    }
    if (strcmp(name, "history") == 0) {
        d->tab = 5; /* locked, file exists: the unlock form */
        return 1;
    }
    if (strcmp(name, "history-empty") == 0) {
        d->tab = 5;
        d->history.exists = 0; /* no file yet: the create form */
        return 1;
    }
    if (strcmp(name, "history-loading") == 0) {
        d->tab = 5;
        d->history.checked = 0;
        return 1;
    }
    if (strcmp(name, "history-unlocked") == 0) {
        d->tab = 5;
        d->history.locked = 0;
        d->history.count = 3;
        return 1;
    }
    if (strcmp(name, "history-unreachable") == 0) {
        d->tab = 5;
        d->connected = 0;
        d->history.ok = 0;
        return 1;
    }
    if (strcmp(name, "history-list") == 0) {
        d->tab = 5;
        fill_history_sites(d);
        return 1;
    }
    if (strcmp(name, "health") == 0) {
        fill_health(d, 1);
        return 1;
    }
    if (strcmp(name, "health-pass") == 0) {
        fill_health(d, 0);
        return 1;
    }
    if (strcmp(name, "health-empty") == 0) {
        d->tab = 9;
        d->health.checked = 1;
        return 1;
    }
    if (strcmp(name, "health-loading") == 0) {
        d->tab = 9;
        d->health.checked = 0;
        return 1;
    }
    if (strcmp(name, "history-mismatch") == 0) {
        site_mismatch *m = &d->history.mismatch;

        d->tab = 5;
        fill_history_sites(d);
        m->seq = 1;
        (void)snprintf(m->site, sizeof m->site, "shop.example.co.uk");
        (void)snprintf(m->seen_ip, sizeof m->seen_ip, "203.0.113.9");
        (void)snprintf(m->seen_where, sizeof m->seen_where,
                       "Amsterdam, NL");
        (void)snprintf(m->now_ip, sizeof m->now_ip, "198.51.100.7");
        (void)snprintf(m->now_where, sizeof m->now_where, "Paris, FR");
        d->history.mismatch_seen = 1;
        d->history.mismatch_dialog = true;
        return 1;
    }
    return 0;
}

#else /* NDEBUG: demo states are a debug-build harness only (DESIGN 9.2). */

int demo_apply(dashboard_state *d, const char *name)
{
    (void)d;
    (void)name;
    return 0;
}

#endif
