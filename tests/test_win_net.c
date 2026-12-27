#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mw_test.h"
#include "../src/net/netmon_internal.h"
#include <mw/gwmon.h>
#include <mw/ipcheck.h>
#include <mw/netmon.h>
#include <mw/reconnect.h>
#include <mw/win_path.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int self_path(char *out, size_t cap)
{
    wchar_t wide[4096];
    wchar_t short_wide[4096];
    DWORD n;

    n = GetModuleFileNameW(NULL, wide,
                           (DWORD)(sizeof wide / sizeof wide[0]));
    if (n == 0 || n >= sizeof wide / sizeof wide[0])
        return 0;
    if (GetShortPathNameW(wide, short_wide,
                          (DWORD)(sizeof short_wide /
                                  sizeof short_wide[0])) == 0)
        wcscpy(short_wide, wide);
    return mw_win_wide_to_utf8(short_wide, out, cap) == MW_OK;
}

static void test_win_ipv6_usable(void)
{
    static const unsigned char global[16] = {
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    static const unsigned char loopback[16] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    static const unsigned char linklocal[16] = {
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    static const unsigned char multicast[16] = {
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    static const unsigned char v4mapped[16] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 10
    };
    static const unsigned char unspec[16] = { 0 };

    static const unsigned char sitelocal[16] = {
        0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };
    static const unsigned char pfx_a[4] = { 10, 0, 0, 0 };
    static const unsigned char pfx_b[4] = { 10, 1, 0, 0 };
    static const unsigned char pfx_mask24[4] = { 10, 0, 0, 5 };

    MW_CHECK(mw_win_ipv6_usable(global) == 1);
    MW_CHECK(mw_win_ipv6_usable(loopback) == 0);
    MW_CHECK(mw_win_ipv6_usable(linklocal) == 0);
    MW_CHECK(mw_win_ipv6_usable(sitelocal) == 0);
    MW_CHECK(mw_win_ipv6_usable(multicast) == 0);
    MW_CHECK(mw_win_ipv6_usable(v4mapped) == 0);
    MW_CHECK(mw_win_ipv6_usable(unspec) == 0);
    MW_CHECK(mw_win_ipv6_usable(NULL) == 0);

    MW_CHECK(mw_win_prefix_matches(MW_IP_V4, pfx_a, 24, pfx_mask24) == 1);
    MW_CHECK(mw_win_prefix_matches(MW_IP_V4, pfx_a, 24, pfx_b) == 0);
    MW_CHECK(mw_win_prefix_matches(MW_IP_V4, pfx_a, 0, pfx_b) == 1);
    MW_CHECK(mw_win_prefix_matches(MW_IP_V4, pfx_a, 33, pfx_mask24) == 0);
    MW_CHECK(mw_win_prefix_matches(MW_IP_V6, global, 64, global) == 1);
}

static void test_classify(void)
{
    MW_CHECK(mw_iface_classify(NULL) == MW_IFACE_OTHER);
    MW_CHECK(mw_iface_classify("") == MW_IFACE_OTHER);
    MW_CHECK(mw_iface_classify("lo") == MW_IFACE_OTHER);
    MW_CHECK(mw_iface_classify("docker0") == MW_IFACE_OTHER);
    MW_CHECK(mw_iface_classify("virbr0") == MW_IFACE_OTHER);
    MW_CHECK(mw_iface_classify("vEthernet (Default Switch)") ==
             MW_IFACE_OTHER);
    MW_CHECK(mw_iface_classify("nottun") == MW_IFACE_OTHER);
    MW_CHECK(mw_iface_classify("tun0") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("tap0") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("wg0") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("ppp0") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("nordlynx") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("tailscale0") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("throne-tun") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("my_tun") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("WireGuard Tunnel") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("Wintun Userspace Tunnel") ==
             MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("TAP-Windows Adapter V9") ==
             MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("OpenVPN Data Channel Offload") ==
             MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("Ethernet") == MW_IFACE_PHYSICAL);
    MW_CHECK(mw_iface_classify("Wi-Fi") == MW_IFACE_PHYSICAL);
    MW_CHECK(mw_iface_classify("enp3s0") == MW_IFACE_PHYSICAL);
    MW_CHECK(mw_iface_classify("wlp2s0") == MW_IFACE_PHYSICAL);
    MW_CHECK(mw_iface_link_kind_is_tunnel("wireguard"));
    MW_CHECK(mw_iface_link_kind_is_tunnel("tun"));
    MW_CHECK(!mw_iface_link_kind_is_tunnel("dummy"));
    MW_CHECK(!mw_iface_link_kind_is_tunnel(NULL));
}

static void test_ifaces_and_ipv6(void)
{
    mw_iface *list = NULL;
    size_t count = 0;
    char ifname[MW_IFNAME_MAX];
    char addr[64];

    MW_CHECK(mw_iface_list(NULL, &count) == MW_ERR_INVALID);
    MW_CHECK(mw_iface_list(&list, NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_iface_list(&list, &count) == MW_OK);
    MW_CHECK(list != NULL && count > 0);
    for (size_t i = 0; i < count; i++) {
        MW_CHECK(list[i].name[0] != '\0');
        MW_CHECK(list[i].index != 0);
        MW_CHECK(list[i].kind == MW_IFACE_OTHER ||
                 list[i].kind == MW_IFACE_PHYSICAL ||
                 list[i].kind == MW_IFACE_TUNNEL);
        if (strstr(list[i].name, "throne-tun") != NULL)
            MW_CHECK(list[i].kind == MW_IFACE_TUNNEL);
    }
    mw_iface_list_free(list);
    mw_iface_list_free(NULL);

    if (mw_iface_public_ipv6(ifname, sizeof ifname, addr, sizeof addr)) {
        mw_public_ip ip;

        MW_CHECK(ifname[0] != '\0');
        MW_CHECK(addr[0] != '\0');
        MW_CHECK(mw_ip_parse(addr, strlen(addr), &ip) == MW_OK);
        MW_CHECK(ip.family == MW_IP_V6);
    }
}

static void test_monitor(void)
{
    mw_netmon *mon = NULL;
    unsigned events = 77;
    HANDLE ev;
    DWORD wr;

    MW_CHECK(mw_netmon_fd(NULL) == -1);
    MW_CHECK(mw_netmon_event(NULL) == NULL);
    MW_CHECK(mw_netmon_open(&mon) == MW_OK);
    MW_CHECK(mon != NULL);
    MW_CHECK(mw_netmon_fd(mon) == -1);
    ev = (HANDLE)mw_netmon_event(mon);
    MW_CHECK(ev != NULL);
    wr = WaitForSingleObject(ev, 0);
    MW_CHECK(wr == WAIT_OBJECT_0 || wr == WAIT_TIMEOUT);
    MW_CHECK(mw_netmon_poll(mon, &events) == MW_OK);
    MW_CHECK((events & ~(MW_NET_EVENT_LINK | MW_NET_EVENT_ADDR |
                         MW_NET_EVENT_ROUTE)) == 0);
    MW_CHECK(mw_netmon_poll(NULL, &events) == MW_ERR_INVALID);
    MW_CHECK(mw_netmon_poll(mon, NULL) == MW_ERR_INVALID);
    mw_netmon_close(mon);
    mw_netmon_close(NULL);
}

static void test_gwmon(void)
{
    mw_gw_state gw;
    mw_public_ip ip;

    MW_CHECK(mw_gwmon_lookup(MW_IP_V4, NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_gwmon_lookup((mw_ip_family)0, &gw) == MW_ERR_INVALID);

    MW_CHECK(mw_gwmon_lookup(MW_IP_V4, &gw) == MW_OK);
    MW_CHECK(gw.policy_routed == 0 || gw.policy_routed == 1);
    MW_CHECK(!(gw.known && gw.policy_routed));
    if (gw.known && gw.gw.address[0] != '\0') {
        MW_CHECK(mw_ip_parse(gw.gw.address, strlen(gw.gw.address), &ip) ==
                 MW_OK);
        MW_CHECK(ip.family == MW_IP_V4);
    }
    if (gw.known)
        MW_CHECK(gw.peers.count == 0);

    MW_CHECK(mw_gwmon_lookup(MW_IP_V6, &gw) == MW_OK);
    MW_CHECK(gw.policy_routed == 0 || gw.policy_routed == 1);
    MW_CHECK(!(gw.known && gw.policy_routed));
    if (gw.known && gw.gw.address[0] != '\0') {
        MW_CHECK(mw_ip_parse(gw.gw.address, strlen(gw.gw.address), &ip) ==
                 MW_OK);
        MW_CHECK(ip.family == MW_IP_V6);
    }
    if (gw.known)
        MW_CHECK(gw.peers.count == 0);
}

static void test_reconnect(void)
{
    mw_reconnect r;
    char self[MW_RECONNECT_ARG_MAX];
    const char *args[4];
    const char *bad[2];

    memset(&r, 0, sizeof r);
    MW_CHECK(mw_reconnect_due(&r, 0) == 0);
    MW_CHECK(mw_reconnect_set(&r, 1, NULL, 0) == MW_ERR_INVALID);
    MW_CHECK(mw_reconnect_set(&r, 1, NULL, 1) == MW_ERR_INVALID);
    MW_CHECK(mw_reconnect_run(NULL, 0) == 0);
    MW_CHECK(mw_reconnect_set(&r, 0, NULL, 0) == MW_OK);

    if (!self_path(self, sizeof self) ||
        strlen(self) >= MW_RECONNECT_ARG_MAX) {
        printf("win_net: SKIP reconnect exec (test executable path too long)\n");
        return;
    }

    args[0] = self;
    args[1] = "--child-ok";
    MW_CHECK(mw_reconnect_set(&r, 1, args, 2) == MW_OK);
    MW_CHECK(r.enabled == 1 && r.argc == 2);
    MW_CHECK_STR(r.args[0], self);
    MW_CHECK(mw_reconnect_due(&r, 0) == 1);
    MW_CHECK(mw_reconnect_run(&r, 500) == 1);
    MW_CHECK(r.attempts == 1 && r.last_ok == 1 && r.last_at == 500);
    MW_CHECK(mw_reconnect_due(&r, 500) == 0);
    MW_CHECK(mw_reconnect_due(&r, 500 + MW_RECONNECT_COOLDOWN_S) == 1);

    args[1] = "--child-fail";
    MW_CHECK(mw_reconnect_set(&r, 1, args, 2) == MW_OK);
    MW_CHECK(mw_reconnect_run(&r, 900) == 0);
    MW_CHECK(r.attempts == 1 && r.last_ok == 0 && r.last_at == 900);

    bad[0] = self;
    bad[1] = "bad\"arg";
    MW_CHECK(mw_reconnect_set(&r, 1, bad, 2) == MW_ERR_INVALID);
    bad[1] = "bad\narg";
    MW_CHECK(mw_reconnect_set(&r, 1, bad, 2) == MW_ERR_INVALID);

    args[0] = "Z:\\nonexistent\\reconnect-program.exe";
    MW_CHECK(mw_reconnect_set(&r, 1, args, 1) == MW_OK);
    MW_CHECK(mw_reconnect_run(&r, 1000) == 0);
    MW_CHECK(r.attempts == 1 && r.last_ok == 0 && r.last_at == 1000);

    /* Space and trailing-backslash arguments survive CreateProcessW quoting. */
    args[0] = self;
    args[1] = "--child-echo";
    args[2] = "hello\\ world\\";
    MW_CHECK(mw_reconnect_set(&r, 1, args, 3) == MW_OK);
    MW_CHECK(mw_reconnect_run(&r, 1100) == 1);

    args[0] = self;
    args[1] = "--child-ok";
    MW_CHECK(mw_reconnect_set(&r, 0, args, 2) == MW_OK);
    MW_CHECK(mw_reconnect_due(&r, 100000) == 0);
    MW_CHECK(mw_reconnect_run(&r, 100000) == 0);
    MW_CHECK(r.attempts == 0 && r.last_at == 0 && r.last_ok == 0);

    args[1] = "--child-hang";
    MW_CHECK(mw_reconnect_set(&r, 1, args, 2) == MW_OK);
    {
        ULONGLONG start = GetTickCount64();
        ULONGLONG elapsed;

        MW_CHECK(mw_reconnect_run(&r, 1234) == 0);
        elapsed = GetTickCount64() - start;
        MW_CHECK(r.attempts == 1 && r.last_at == 1234 && r.last_ok == 0);
        MW_CHECK(elapsed >= MW_RECONNECT_TIMEOUT_MS - 1000);
        MW_CHECK(elapsed < MW_RECONNECT_TIMEOUT_MS + 10000);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2) {
        if (strcmp(argv[1], "--child-ok") == 0 && argc == 2)
            return 0;
        if (strcmp(argv[1], "--child-fail") == 0 && argc == 2)
            return 1;
        if (strcmp(argv[1], "--child-hang") == 0 && argc == 2) {
            for (;;)
                Sleep(1000);
        }
        if (strcmp(argv[1], "--child-echo") == 0 && argc == 3 &&
            strcmp(argv[2], "hello\\ world\\") == 0)
            return 0;
        return 1;
    }
    test_classify();
    test_win_ipv6_usable();
    test_ifaces_and_ipv6();
    test_monitor();
    test_gwmon();
    test_reconnect();
    return mw_test_failures ? 1 : 0;
}
