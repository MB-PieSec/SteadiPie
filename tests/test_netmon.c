#define _GNU_SOURCE
#include "mw_test.h"
#include <mw/netmon.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void wait_ms(long ms)
{
    struct timespec delay = { ms / 1000, (ms % 1000) * 1000000L };

    while (nanosleep(&delay, &delay) != 0 && errno == EINTR)
        ;
}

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

/* Induce a real RTM_NEWLINK event in a private user+network namespace by
 * creating a dummy interface, and require mw_netmon_poll to report LINK.
 * 77 = namespaces or ip unavailable/refused on this host (skip, not pass). */
static int induced_event_child(void)
{
    char map[64];
    uid_t uid = getuid();
    gid_t gid = getgid();
    mw_netmon *mon = NULL;
    pid_t ip;
    int status = 0;
    int n;
    unsigned events = 0;
    int i;

    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) {
        if (errno == EPERM || errno == EINVAL || errno == ENOSYS)
            return 77;
        return 1;
    }
    if (!write_proc_text("/proc/self/setgroups", "deny"))
        return 1;
    n = snprintf(map, sizeof map, "0 %lu 1\n", (unsigned long)uid);
    if (n < 0 || (size_t)n >= sizeof map ||
        !write_proc_text("/proc/self/uid_map", map))
        return 1;
    n = snprintf(map, sizeof map, "0 %lu 1\n", (unsigned long)gid);
    if (n < 0 || (size_t)n >= sizeof map ||
        !write_proc_text("/proc/self/gid_map", map))
        return 1;
    if (setgid(0) != 0 || setuid(0) != 0)
        return 1;
    if (mw_netmon_open(&mon) != MW_OK)
        return 1;
    ip = fork();
    if (ip == 0) {
        execlp("ip", "ip", "link", "add", "mwmon0", "type", "dummy",
               (char *)NULL);
        _exit(127);
    }
    if (ip < 0) {
        mw_netmon_close(mon);
        return 1;
    }
    while (waitpid(ip, &status, 0) < 0 && errno == EINTR)
        ;
    if (!WIFEXITED(status) || WEXITSTATUS(status) == 127) {
        mw_netmon_close(mon);
        return 77;
    }
    if (WEXITSTATUS(status) != 0) {
        mw_netmon_close(mon);
        return 1;
    }
    for (i = 0; i < 100; i++) {
        if (mw_netmon_poll(mon, &events) != MW_OK) {
            mw_netmon_close(mon);
            return 1;
        }
        if (events & MW_NET_EVENT_LINK) {
            mw_netmon_close(mon);
            return 0;
        }
        wait_ms(10);
    }
    mw_netmon_close(mon);
    return 1;
}

int main(void)
{
    mw_iface *list = NULL;
    size_t count = 0;
    mw_netmon *mon = NULL;
    unsigned events = 0;
    size_t i;
    int found_lo = 0;

    /* Name classification. */
    MW_CHECK(mw_iface_classify(NULL) == MW_IFACE_OTHER);
    MW_CHECK(mw_iface_classify("") == MW_IFACE_OTHER);
    MW_CHECK(mw_iface_classify("lo") == MW_IFACE_OTHER);
    MW_CHECK(mw_iface_classify("docker0") == MW_IFACE_OTHER);
    MW_CHECK(mw_iface_classify("br-1234") == MW_IFACE_OTHER);
    MW_CHECK(mw_iface_classify("tun0") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("tap0") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("wg0") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("ppp0") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("nordlynx") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("tailscale0") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("throne-tun") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("my_tun") == MW_IFACE_TUNNEL);
    MW_CHECK(mw_iface_classify("nottun") == MW_IFACE_OTHER);
    MW_CHECK(mw_iface_link_kind_is_tunnel("tun"));
    MW_CHECK(mw_iface_link_kind_is_tunnel("wireguard"));
    MW_CHECK(mw_iface_link_kind_is_tunnel("vti"));
    MW_CHECK(mw_iface_link_kind_is_tunnel("gre"));
    MW_CHECK(mw_iface_link_kind_is_tunnel("sit"));
    MW_CHECK(mw_iface_link_kind_is_tunnel("ip6tnl"));
    MW_CHECK(mw_iface_link_kind_is_tunnel("ipip"));
    MW_CHECK(!mw_iface_link_kind_is_tunnel("dummy"));
    MW_CHECK(!mw_iface_link_kind_is_tunnel("eth"));
    MW_CHECK(!mw_iface_link_kind_is_tunnel(NULL));
    MW_CHECK(!mw_iface_link_kind_is_tunnel(""));
    MW_CHECK(mw_iface_classify("eth0") == MW_IFACE_PHYSICAL);
    MW_CHECK(mw_iface_classify("enp3s0") == MW_IFACE_PHYSICAL);
    MW_CHECK(mw_iface_classify("wlp2s0") == MW_IFACE_PHYSICAL);
    MW_CHECK(mw_iface_classify("wwan0") == MW_IFACE_PHYSICAL);

    /* Enumeration: at least loopback must exist, with sane fields. */
    MW_CHECK(mw_iface_list(&list, &count) == MW_OK);
    MW_CHECK(list != NULL);
    MW_CHECK(count > 0);
    for (i = 0; i < count; i++) {
        MW_CHECK(list[i].name[0] != '\0');
        MW_CHECK(list[i].index != 0);
        if (strcmp(list[i].name, "lo") == 0) {
            found_lo = 1;
            MW_CHECK(list[i].kind == MW_IFACE_OTHER);
        }
    }
    MW_CHECK(found_lo);
    mw_iface_list_free(list);

    /* IPv6 parser: unusable address flags are skipped and later active
     * addresses are still found (BUG-045). */
    {
        char ifname[MW_IFNAME_MAX];
        char addr[64];
        const char *bad_tentative =
            "20010db800000000000000000000000a 02 40 00 40 eth0\n";
        const char *bad_optimistic =
            "20010db800000000000000000000000b 02 40 00 04 eth0\n";
        const char *bad_dad =
            "20010db800000000000000000000000c 02 40 00 08 eth0\n";
        const char *bad_deprecated =
            "20010db800000000000000000000000d 02 40 00 20 eth0\n";
        const char *mixed =
            "20010db800000000000000000000000a 02 40 00 40 eth0\n"
            "20010db8000000000000000000000002 07 40 00 00  wg0\n";
        const char *permanent =
            "20010db8000000000000000000000003 02 40 00 80 eth0\n";
        const char *temporary =
            "20010db8000000000000000000000004 02 40 00 01 eth0\n";

        MW_CHECK(mw_iface_ipv6_scan(bad_tentative, ifname, sizeof ifname,
                                    addr, sizeof addr) == 0);
        MW_CHECK(mw_iface_ipv6_scan(bad_optimistic, ifname, sizeof ifname,
                                    addr, sizeof addr) == 0);
        MW_CHECK(mw_iface_ipv6_scan(bad_dad, ifname, sizeof ifname, addr,
                                    sizeof addr) == 0);
        MW_CHECK(mw_iface_ipv6_scan(bad_deprecated, ifname, sizeof ifname,
                                    addr, sizeof addr) == 0);
        MW_CHECK(mw_iface_ipv6_scan(mixed, ifname, sizeof ifname, addr,
                                    sizeof addr) == 1);
        MW_CHECK_STR(ifname, "wg0");
        MW_CHECK_STR(addr, "2001:db8::2");
        MW_CHECK(mw_iface_ipv6_scan(permanent, ifname, sizeof ifname, addr,
                                    sizeof addr) == 1);
        MW_CHECK_STR(addr, "2001:db8::3");
        MW_CHECK(mw_iface_ipv6_scan(temporary, ifname, sizeof ifname, addr,
                                    sizeof addr) == 1);
        MW_CHECK_STR(addr, "2001:db8::4");
    }

    /* Argument checks. */
    MW_CHECK(mw_iface_list(NULL, &count) == MW_ERR_INVALID);
    MW_CHECK(mw_iface_list(&list, NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_netmon_fd(NULL) == -1);

    /* Monitor: opens unprivileged, is non-blocking, and drains cleanly.
     * A quiet host may legitimately have no event pending yet; say so rather
     * than presenting the zero-iteration poll as proof of decoding. */
    MW_CHECK(mw_netmon_open(&mon) == MW_OK);
    MW_CHECK(mon != NULL);
    MW_CHECK(mw_netmon_fd(mon) >= 0);
    MW_CHECK((fcntl(mw_netmon_fd(mon), F_GETFL) & O_NONBLOCK) != 0);
    MW_CHECK(mw_netmon_poll(mon, &events) == MW_OK);
    MW_CHECK((events & ~(MW_NET_EVENT_LINK | MW_NET_EVENT_ADDR |
                         MW_NET_EVENT_ROUTE)) == 0);
    if (events == 0)
        printf("netmon: SKIP pending live events (none at open)\n");
    MW_CHECK(mw_netmon_poll(NULL, &events) == MW_ERR_INVALID);
    MW_CHECK(mw_netmon_poll(mon, NULL) == MW_ERR_INVALID);
    mw_netmon_close(mon);
    mw_netmon_close(NULL);

    /* Induced RTM_NEWLINK in a private namespace (no host interfaces). */
    {
        pid_t pid = fork();
        int status = 0;

        MW_CHECK(pid >= 0);
        if (pid == 0)
            _exit(induced_event_child());
        if (pid > 0) {
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
                ;
            if (WIFEXITED(status) && WEXITSTATUS(status) == 77)
                printf("netmon: SKIP induced link event (private namespace/ip unavailable)\n");
            else
                MW_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        }
    }
    return mw_test_failures ? 1 : 0;
}
