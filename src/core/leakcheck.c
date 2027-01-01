#include <mw/leakcheck.h>
#include <mw/branding.h>
#include <mw/fw.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include <stdio.h>
#include <string.h>

const char *mw_leak_status_name(mw_leak_status status)
{
    switch (status) {
    case MW_LEAK_PASS:
        return "pass";
    case MW_LEAK_FAIL:
        return "fail";
    case MW_LEAK_WARN:
        return "warn";
    case MW_LEAK_SKIP:
        return "skip";
    }
    return "skip";
}

static void check_init(mw_leak_check *c, const char *name, const char *title,
                       mw_leak_status status, const char *detail,
                       const char *fix)
{
    memset(c, 0, sizeof *c);
    (void)snprintf(c->name, sizeof c->name, "%s", name);
    (void)snprintf(c->title, sizeof c->title, "%s", title);
    c->status = status;
    (void)snprintf(c->detail, sizeof c->detail, "%s", detail);
    (void)snprintf(c->fix, sizeof c->fix, "%s", fix);
}

static void public_ip_check(const mw_leak_input *in, mw_leak_check *c)
{
    char detail[MW_LEAK_DETAIL_MAX];

    if (!in->ip_known) {
        check_init(c, "public-ip", "Public IP", MW_LEAK_WARN,
                   "The daemon has not seen your public IP yet.",
                   "Add or fix an IP-check endpoint in Settings and wait for "
                   "the next check; the first answer takes a few seconds.");
        return;
    }
    if (in->expected[0] && strcmp(in->ip, in->expected) != 0) {
        (void)snprintf(detail, sizeof detail,
                       "Your public IP is %s, but the kill switch expects %s.",
                       in->ip, in->expected);
        check_init(c, "public-ip", "Public IP", MW_LEAK_FAIL, detail,
                   "Reconnect the VPN to the expected server, switch to a "
                   "profile that matches this IP, or update the expected IP "
                   "in Settings.");
        return;
    }
    (void)snprintf(detail, sizeof detail,
                   "Public IP %s (IPv%d), %s.", in->ip,
                   in->ip_family == MW_IP_V6 ? 6 : 4,
                   in->via_tunnel ? "a tunnel interface is present"
                                  : "no tunnel interface is present");
    if (in->expected[0])
        check_init(c, "public-ip", "Public IP", MW_LEAK_PASS, detail,
                   "Matches the expected IP.");
    else
        check_init(c, "public-ip", "Public IP", MW_LEAK_PASS, detail, "");
}

static void ipv6_check(const mw_leak_input *in, mw_leak_check *c)
{
    char detail[MW_LEAK_DETAIL_MAX];
    char fix[MW_LEAK_FIX_MAX];

    if (!in->ipv6_found) {
        check_init(c, "ipv6", "IPv6", MW_LEAK_PASS,
                   "No global IPv6 address is present outside loopback.", "");
        return;
    }
    if (in->ipv6_tunnel) {
        (void)snprintf(detail, sizeof detail,
                       "Global IPv6 %.45s is on tunnel interface %.200s.",
                       in->ipv6_addr, in->ipv6_iface);
        check_init(c, "ipv6", "IPv6", MW_LEAK_PASS, detail, "");
        return;
    }
    (void)snprintf(detail, sizeof detail,
                   "A global IPv6 address (%.45s) is present on %.120s. The "
                   "armed baseline and blocked rules drop IPv6 outside tunnel "
                   "interfaces; if disabled or paused this is a leak.",
                   in->ipv6_addr, in->ipv6_iface);
    (void)snprintf(fix, sizeof fix,
                   "If your tunnel does not carry IPv6, disable IPv6 on %.170s "
                   "or block it in the firewall; otherwise confirm that IPv6 is "
                   "routed through the tunnel.",
                   in->ipv6_iface);
    {
        const char *state = in->ks_state ? in->ks_state : "";
        int filtering_now = strncmp(state, "blocked-", 8) == 0 ||
                            strcmp(state, "init") == 0 ||
                            strcmp(state, "armed-ok") == 0;

        check_init(c, "ipv6", "IPv6",
                   in->ks_enabled && filtering_now && in->fw_armed
                       ? MW_LEAK_PASS
                       : MW_LEAK_WARN,
                   detail, fix);
    }
}

static void dns_check(const mw_leak_input *in, mw_leak_check *c)
{
    char detail[MW_LEAK_DETAIL_MAX];

    if (!in->dns_up) {
        if (in->dns_takeover_requested) {
            check_init(c, "dns", "DNS", MW_LEAK_FAIL,
                       "The system DNS takeover is requested, but the local "
                       "resolver is not listening.",
                       "Check the listen address and port in Settings -> DNS "
                       "and apply the settings again; the event log has the "
                       "error.");
            return;
        }
        check_init(c, "dns", "DNS", MW_LEAK_SKIP,
                   "The local resolver is off, so lookups use the system's "
                   "DNS servers.",
                   "Enable the local resolver in Settings -> DNS to send "
                   "lookups through your tunnel.");
        return;
    }
    if (in->dns_degraded) {
#ifdef _WIN32
        (void)snprintf(detail, sizeof detail,
                       "The Windows interface DNS takeover is degraded or "
                       "partial%s%.115s. Apply the DNS settings again to "
                       "retry.",
                       in->dns_state[0] ? ": " : ".",
                       in->dns_state[0] ? in->dns_state : "");
        check_init(c, "dns", "DNS", MW_LEAK_FAIL, detail,
                   "Check Settings -> DNS and the service event log; retry "
                   "the takeover or run '" MW_PRODUCT_SLUG "-win-svc.exe "
                   "dns-restore' in an elevated prompt.");
#else
        (void)snprintf(detail, sizeof detail,
                       "The system DNS takeover is degraded or partial%s%.115s. "
                       "resolv.conf, NetworkManager, and resolved may disagree; "
                       "apply the DNS settings again to retry.",
                       in->dns_state[0] ? ": " : ".",
                       in->dns_state[0] ? in->dns_state : "");
        check_init(c, "dns", "DNS", MW_LEAK_FAIL, detail,
                   "Check Settings -> DNS and the event log; retry the "
                   "takeover or run the dns-restore recovery command.");
#endif
        return;
    }
    if (in->dns_takeover_active) {
        (void)snprintf(detail, sizeof detail,
                       "The local resolver is running and the system points "
                       "at it (upstream %.128s).",
                       in->dns_upstream[0] ? in->dns_upstream : "not set");
        check_init(c, "dns", "DNS", MW_LEAK_PASS, detail, "");
        return;
    }
    if (in->dns_takeover_requested) {
#ifdef _WIN32
        check_init(c, "dns", "DNS", MW_LEAK_FAIL,
                   "The local resolver is running, but pointing the Windows "
                   "interfaces at it did not take effect; lookups still use "
                   "the system's own DNS servers.",
                   "Check that the resolver listens on port 53 and apply the "
                   "settings again; if the service is stopped, run "
                   "'" MW_PRODUCT_SLUG "-win-svc.exe dns-restore' elevated "
                   "before restarting.");
#else
        check_init(c, "dns", "DNS", MW_LEAK_FAIL,
                   "The local resolver is running, but pointing the system at "
                   "it did not take effect; lookups still use the system's "
                   "own DNS servers.",
                   "Check that the resolver listens on port 53 and apply the "
                   "settings again; if the daemon is stopped, run dns-restore"
                   " before restarting; the event log has the error.");
#endif
        return;
    }
    (void)snprintf(detail, sizeof detail,
                   "The local resolver is running, but the system is not "
                   "pointed at it (upstream %.128s); lookups use the system's "
                   "own DNS servers.",
                   in->dns_upstream[0] ? in->dns_upstream : "not set");
    check_init(c, "dns", "DNS", MW_LEAK_WARN, detail,
               "Turn on the system DNS takeover in Settings -> DNS.");
}

static int timezone_text_equal(const char *a, const char *b)
{
#ifdef _WIN32
    unsigned char ca, cb;

    if (!a || !b)
        return 0;
    while (*a && *b) {
        ca = (unsigned char)*a++;
        cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z')
            ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb)
            return 0;
    }
    return *a == '\0' && *b == '\0';
#else
    return a && b && strcmp(a, b) == 0;
#endif
}

static void timezone_check(const mw_leak_input *in, mw_leak_check *c)
{
    char detail[MW_LEAK_DETAIL_MAX];

    if (!in->tz_current[0]) {
        check_init(c, "timezone", "Timezone", MW_LEAK_SKIP,
                   "The daemon cannot read the system timezone.", "");
        return;
    }
    if (!in->tz_expected[0]) {
        (void)snprintf(detail, sizeof detail,
                       "System timezone is %s; this identity has no timezone "
                       "expectation.", in->tz_current);
        check_init(c, "timezone", "Timezone", MW_LEAK_PASS, detail, "");
        return;
    }
    if (timezone_text_equal(in->tz_current, in->tz_expected)) {
        (void)snprintf(detail, sizeof detail,
                       "System timezone %s matches this identity.",
                       in->tz_current);
        check_init(c, "timezone", "Timezone", MW_LEAK_PASS, detail, "");
        return;
    }
    (void)snprintf(detail, sizeof detail,
                   "System timezone is %s, but this identity expects %s.",
                   in->tz_current, in->tz_expected);
    check_init(c, "timezone", "Timezone", MW_LEAK_FAIL, detail,
               "Turn on the timezone toggle in Settings -> Timezone, or fix "
               "the matching profile's timezone mode. Per-site zones only work "
               "inside the browser.");
}

static void kill_switch_check(const mw_leak_input *in, mw_leak_check *c)
{
    char detail[MW_LEAK_DETAIL_MAX];
    char fix[MW_LEAK_FIX_MAX];
    const char *state = in->ks_state ? in->ks_state : "unknown";
    int blocking = strncmp(state, "blocked-", 8) == 0 ||
                   strcmp(state, "init") == 0;
    int paused = strcmp(state, "paused-by-user") == 0;

    if (!in->ks_enabled) {
        check_init(c, "kill-switch", "Kill switch", MW_LEAK_WARN,
                   "The kill switch is off, so an IP change or a dropped "
                   "connection will not block traffic.",
                   "Turn on the kill switch in Settings -> Kill switch.");
        return;
    }
    if (in->fw_probe_error) {
#ifdef _WIN32
        check_init(c, "kill-switch", "Kill switch", MW_LEAK_WARN,
                   "The firewall state could not be read, so the kill "
                   "switch rules cannot be verified right now.",
                   "Check the service event log and Windows Filtering "
                   "Platform policy, then rerun the leak test.");
#else
        check_init(c, "kill-switch", "Kill switch", MW_LEAK_WARN,
                   "The firewall state could not be read, so the kill "
                   "switch rules cannot be verified right now.",
                   "Check that nft is installed and readable by the daemon, "
                   "then rerun the leak test; see the daemon log for "
                   "firewall errors.");
#endif
        return;
    }
    if (strcmp(state, "init") == 0) {
        if (!in->fw_armed) {
            check_init(c, "kill-switch", "Kill switch", MW_LEAK_FAIL,
                       "The kill switch is waiting for its first IP check, "
                       "but the firewall reports no blocking rules.",
                       "Check the daemon's log for firewall errors and restart "
                       "it; run the emergency disarm only if you need "
                       "internet back.");
            return;
        }
        check_init(c, "kill-switch", "Kill switch", MW_LEAK_WARN,
                   "The kill switch is waiting for its first IP check; "
                   "traffic is blocked until that check matches the "
                   "expected IP.",
                   "Check that an IP-check endpoint is configured and "
                   "reachable; the block lifts by itself when the check "
                   "matches.");
        return;
    }
    if (blocking && !in->fw_armed) {
        (void)snprintf(detail, sizeof detail,
                       "The kill switch is %s, but the firewall reports no "
                       "rules installed; traffic may not be filtered.", state);
#ifdef _WIN32
        (void)snprintf(fix, sizeof fix,
                       "Check the service log for firewall errors and restart "
                       "the service; run '%s-win-fw.exe disarm' only if you "
                       "need internet back.", MW_PRODUCT_SLUG);
#else
        (void)snprintf(fix, sizeof fix,
                       "Check the daemon's log for firewall errors and restart "
                       "it; run '%sctl disarm' only if you need internet back.",
                       MW_PRODUCT_SLUG);
#endif
        check_init(c, "kill-switch", "Kill switch", MW_LEAK_FAIL, detail, fix);
        return;
    }
    if (paused) {
        check_init(c, "kill-switch", "Kill switch", MW_LEAK_WARN,
                   "The kill switch is paused by you; traffic is not filtered.",
                   "Resume it from the Dashboard when you are done.");
        return;
    }
    if (blocking) {
        (void)snprintf(detail, sizeof detail,
                       "The kill switch is %s: traffic is dropped until the "
                       "expected IP returns or you resume.", state);
        check_init(c, "kill-switch", "Kill switch", MW_LEAK_WARN, detail,
                   "Reconnect the VPN to the expected server, or resume from "
                   "the Dashboard if you accept the risk.");
        return;
    }
    if (!in->fw_armed) {
        (void)snprintf(detail, sizeof detail,
                       "The kill switch is %s, but the firewall reports no "
                       "persistent baseline rules installed; a crash or "
                       "tunnel change could leak traffic or DNS.", state);
#ifdef _WIN32
        (void)snprintf(fix, sizeof fix,
                       "Check the service log for firewall errors and restart "
                       "the service; run '%s-win-fw.exe disarm' only if you "
                       "need internet back.", MW_PRODUCT_SLUG);
#else
        (void)snprintf(fix, sizeof fix,
                       "Check the daemon's log for firewall errors and restart "
                       "it; run '%sctl disarm' only if you need internet back.",
                       MW_PRODUCT_SLUG);
#endif
        check_init(c, "kill-switch", "Kill switch", MW_LEAK_FAIL, detail, fix);
        return;
    }
    (void)snprintf(detail, sizeof detail,
                   "Armed and monitoring (state %s, backend has rules "
                   "installed).", state);
    check_init(c, "kill-switch", "Kill switch", MW_LEAK_PASS, detail,
               "Run the drill to confirm a drop would block.");
}

static void webrtc_check(const mw_leak_input *in, mw_leak_check *c)
{
    char detail[MW_LEAK_DETAIL_MAX];

    if (in->browser_mode == 0) {
        check_init(c, "webrtc", "WebRTC", MW_LEAK_WARN,
                   "Browser protection mode is Off, so the extension does not "
                   "set the WebRTC policy.",
                   "Set the mode to Extension or Both in Tools -> Browser.");
        return;
    }
    if (in->ext_last_seen == 0) {
        check_init(c, "webrtc", "WebRTC", MW_LEAK_WARN,
                   "The extension has not contacted the daemon since it "
                   "started; it may be missing or disabled.",
                   "Install or reload the extension and open a page (see "
                   "docs/BROWSER.md).");
        return;
    }
    if (in->now > in->ext_last_seen && in->now - in->ext_last_seen > 3600) {
        (void)snprintf(detail, sizeof detail,
                       "The extension last contacted the daemon %llu minutes "
                       "ago; it may not be running now.",
                       (in->now - in->ext_last_seen) / 60);
        check_init(c, "webrtc", "WebRTC", MW_LEAK_WARN, detail,
                   "Open a page in the browser, or reload the extension.");
        return;
    }
    check_init(c, "webrtc", "WebRTC", MW_LEAK_SKIP,
               "The extension is active and applies the browser's WebRTC "
               "policy. The daemon cannot see the resulting ICE candidates; "
               "the Leak test screen (M11.2) checks them inside the browser.",
               "");
}

static void locale_check(const mw_leak_input *in, mw_leak_check *c)
{
    char detail[MW_LEAK_DETAIL_MAX];

    if (!in->profile_locale[0]) {
        check_init(c, "locale", "Locale", MW_LEAK_SKIP,
                   "No profile locale is set for the current identity.",
                   "Set a locale in the profile that matches this IP to align "
                   "launched apps and the browser.");
        return;
    }
    (void)snprintf(detail, sizeof detail,
                   "Profile %s sets %s for apps launched through the launcher. "
                   "The daemon cannot see the browser's Accept-Language; the "
                   "Leak test screen (M11.2) verifies it inside the browser.",
                   in->profile_name, in->profile_locale);
    check_init(c, "locale", "Locale", MW_LEAK_SKIP, detail, "");
}

void mw_leakcheck_run(const mw_leak_input *in, mw_leak_check *out,
                      size_t max, size_t *count)
{
    size_t n = 0;

    if (!in || !out || !count)
        return;
    if (n < max)
        public_ip_check(in, &out[n++]);
    if (n < max)
        ipv6_check(in, &out[n++]);
    if (n < max)
        dns_check(in, &out[n++]);
    if (n < max)
        timezone_check(in, &out[n++]);
    if (n < max)
        kill_switch_check(in, &out[n++]);
    if (n < max)
        webrtc_check(in, &out[n++]);
    if (n < max)
        locale_check(in, &out[n++]);
    *count = n;
}

/* A different literal address of the same family: flip the last byte. */
static int other_ip(const mw_public_ip *expected, mw_public_ip *out)
{
    unsigned char raw[16];
    int len;

    memset(out, 0, sizeof *out);
    if (expected->family == MW_IP_V4) {
        len = 4;
#ifdef _WIN32
        if (InetPtonA(AF_INET, expected->address, raw) != 1)
#else
        if (inet_pton(AF_INET, expected->address, raw) != 1)
#endif
            return 0;
    } else if (expected->family == MW_IP_V6) {
        len = 16;
#ifdef _WIN32
        if (InetPtonA(AF_INET6, expected->address, raw) != 1)
#else
        if (inet_pton(AF_INET6, expected->address, raw) != 1)
#endif
            return 0;
    } else {
        return 0;
    }
    raw[len - 1] ^= 0xff;
#ifdef _WIN32
    if (!InetNtopA(len == 4 ? AF_INET : AF_INET6, raw, out->address,
                   (DWORD)sizeof out->address))
#else
    if (!inet_ntop(len == 4 ? AF_INET : AF_INET6, raw, out->address,
                   sizeof out->address))
#endif
        return 0;
    out->family = expected->family;
    return 1;
}

void mw_leakcheck_drill(const mw_fw_policy *cfg,
                        const mw_public_ip *expected, mw_leak_check *out)
{
    mw_fw_backend *fw = NULL;
    mw_ksctl ks = {0};
    mw_public_ip fake;
    mw_ks_result result;
    char detail[MW_LEAK_DETAIL_MAX];
    char fix[MW_LEAK_FIX_MAX];
    mw_err rc;
    int blocked = 0;
    int waiting = 0;
    int restored = 0;

    if (!cfg || !expected || !out)
        return;
    if (expected->address[0] == '\0') {
        check_init(out, "drill", "Kill switch drill", MW_LEAK_SKIP,
                   "No expected IP is set, so there is nothing to drill "
                   "against.", "Turn on the kill switch with an expected IP "
                   "first.");
        return;
    }
    if (!other_ip(expected, &fake)) {
        check_init(out, "drill", "Kill switch drill", MW_LEAK_FAIL,
                   "The expected IP is not a literal address, so the drill "
                   "cannot construct a simulated change.", "");
        return;
    }
    rc = mw_fw_open("mock", &fw);
    if (rc != MW_OK) {
        check_init(out, "drill", "Kill switch drill", MW_LEAK_FAIL,
                   "Cannot open the simulated firewall backend.", "");
        return;
    }
    rc = mw_ksctl_init(&ks, fw, cfg, expected, 0);
    if (rc != MW_OK) {
        check_init(out, "drill", "Kill switch drill", MW_LEAK_FAIL,
                   "Cannot arm the simulated kill switch (bad pinned "
                   "endpoints or firewall text).", "");
        mw_fw_close(fw);
        return;
    }
    /* A throwaway controller has no kernel route. Model the policy-routed
     * tunnel case (BUG-158): configured pins are the explicit allowlist, so
     * the drill exercises the expected-IP transition and armed-baseline
     * restore instead of failing pin gating for lack of route data
     * (BUG-188). */
    {
        mw_gw_state gw;

        memset(&gw, 0, sizeof gw);
        gw.policy_routed = 1;
        mw_ksctl_set_gateway(&ks, &gw);
    }
    /* Arm once first so the simulated change is a post-arm runtime mismatch,
     * not the startup wait. */
    rc = mw_ksctl_observe(&ks, expected, 1, &result);
    if (rc == MW_OK && mw_ksctl_state(&ks) == MW_KS_ARMED_OK) {
        /* A simulated IP change must install the blocking ruleset. */
        rc = mw_ksctl_observe(&ks, &fake, 2, &result);
        if (rc == MW_OK && mw_ksctl_state(&ks) == MW_KS_BLOCKED_IP_CHANGED &&
            mw_ksctl_applied(&ks))
            blocked = 1;
        /* Expected IP alone must stay blocked (auto-resume is off); an
         * explicit resume restores the baseline. */
        rc = mw_ksctl_observe(&ks, expected, 3, &result);
        if (rc == MW_OK && mw_ksctl_state(&ks) == MW_KS_BLOCKED_IP_CHANGED)
            waiting = 1;
        if (rc == MW_OK)
            rc = mw_ksctl_resume(&ks, 4, &result);
        if (blocked && waiting && rc == MW_OK &&
            mw_ksctl_state(&ks) == MW_KS_ARMED_OK &&
            !mw_ksctl_applied(&ks) && mw_ksctl_rules_applied(&ks))
            restored = 1;
    }
    mw_fw_close(fw);

    if (blocked && restored) {
        (void)snprintf(detail, sizeof detail,
                       "A simulated IP change from %s to %s installed the "
                       "blocking rules, and returning to %s restored the "
                       "armed baseline. The real firewall was not touched.",
                       expected->address, fake.address, expected->address);
        check_init(out, "drill", "Kill switch drill", MW_LEAK_PASS, detail,
                   "");
    } else if (blocked) {
        (void)snprintf(detail, sizeof detail,
                       "The blocking rules installed, but the simulated "
                       "restore did not return to armed (%s).",
                       mw_ks_state_name(mw_ksctl_state(&ks)));
        check_init(out, "drill", "Kill switch drill", MW_LEAK_FAIL, detail,
                   "Report this: the restore path is broken.");
    } else {
        (void)snprintf(detail, sizeof detail,
                       "A simulated IP change did not install the blocking "
                       "rules (state %s, %s).",
                       mw_ks_state_name(mw_ksctl_state(&ks)),
                       mw_strerror(rc));
#ifdef _WIN32
        (void)snprintf(fix, sizeof fix,
                       "Run '%s-win-fw.exe dry-run' and check the service "
                       "log.", MW_PRODUCT_SLUG);
#else
        (void)snprintf(fix, sizeof fix,
                       "Run '%sctl fw dry-run' and check the daemon log.",
                       MW_PRODUCT_SLUG);
#endif
        check_init(out, "drill", "Kill switch drill", MW_LEAK_FAIL, detail,
                   fix);
    }
}
