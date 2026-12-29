/* E4 privilege reduction unit test: in a root-mapped user namespace, check the
 * daemon drop sets no_new_privs and leaves only the allowed capabilities in
 * permitted/effective/inheritable/ambient/bounding sets, dynamically toggles
 * CAP_NET_BIND_SERVICE only when permitted, and exec children gain no
 * capability outside the reduced bounding set. */

#define _GNU_SOURCE

#include "mw_test.h"
#include <mw/nft_rules.h>
#include <mw/priv.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int write_proc(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    size_t len = strlen(text);
    ssize_t n;

    if (fd < 0)
        return 0;
    n = write(fd, text, len);
    (void)close(fd);
    return n == (ssize_t)len;
}

static int become_userns_root(void)
{
    char map[64];
    uid_t uid = getuid();
    gid_t gid = getgid();

    if (unshare(CLONE_NEWUSER) != 0)
        return 0;
    if (!write_proc("/proc/self/setgroups", "deny\n"))
        return 0;
    if (snprintf(map, sizeof map, "0 %lu 1\n", (unsigned long)uid) >=
            (int)sizeof map ||
        !write_proc("/proc/self/uid_map", map))
        return 0;
    if (snprintf(map, sizeof map, "0 %lu 1\n", (unsigned long)gid) >=
            (int)sizeof map ||
        !write_proc("/proc/self/gid_map", map))
        return 0;
    return geteuid() == 0;
}

static int status_get(const char *key, uint64_t *out)
{
    FILE *fp = fopen("/proc/self/status", "r");
    char line[256];
    size_t klen = strlen(key);
    int found = 0;

    if (!fp)
        return 0;
    while (fgets(line, sizeof line, fp)) {
        if (strncmp(line, key, klen) == 0) {
            char *p = line + klen;

            while (*p == ' ' || *p == '\t')
                p++;
            *out = strtoull(p, NULL, strncmp(key, "NoNewPrivs", 10) == 0
                                   ? 10 : 16);
            found = 1;
            break;
        }
    }
    (void)fclose(fp);
    return found;
}

static uint64_t bit_of(int cap)
{
    return (uint64_t)1 << cap;
}

static void child_check_caps(unsigned keep_mask, int want_bind)
{
    uint64_t eff = 0, prm = 0, inh = 0, amb = 0, bnd = 0, nnp = 0;
    uint64_t net_admin = bit_of(CAP_NET_ADMIN);
    uint64_t net_bind = bit_of(CAP_NET_BIND_SERVICE);
    uint64_t chown = bit_of(CAP_CHOWN);

    MW_CHECK(become_userns_root());
    MW_CHECK(mw_priv_drop(keep_mask) == MW_OK);
    MW_CHECK(status_get("NoNewPrivs:", &nnp) && nnp == 1);
    MW_CHECK(status_get("CapEff:", &eff));
    MW_CHECK(status_get("CapPrm:", &prm));
    MW_CHECK(status_get("CapInh:", &inh));
    MW_CHECK(status_get("CapAmb:", &amb));
    MW_CHECK(status_get("CapBnd:", &bnd));
    MW_CHECK(mw_priv_set_bind_service(0) == MW_OK);
    MW_CHECK(status_get("CapEff:", &eff));
    if (want_bind) {
        MW_CHECK(prm == (net_admin | net_bind | chown));
        MW_CHECK(eff == (net_admin | chown));
        MW_CHECK(inh == net_admin && amb == net_admin);
        MW_CHECK(bnd == (net_admin | net_bind | chown));
        MW_CHECK(mw_priv_set_bind_service(1) == MW_OK);
        MW_CHECK(status_get("CapEff:", &eff));
        MW_CHECK(eff == (net_admin | net_bind | chown));
        MW_CHECK(mw_priv_set_bind_service(0) == MW_OK);
        MW_CHECK(status_get("CapEff:", &eff));
        MW_CHECK(eff == (net_admin | chown));
    } else {
        MW_CHECK(prm == (net_admin | chown));
        MW_CHECK(eff == (net_admin | chown));
        MW_CHECK(inh == net_admin && amb == net_admin);
        MW_CHECK(bnd == (net_admin | chown));
        MW_CHECK(mw_priv_set_bind_service(1) == MW_ERR_PERM);
        MW_CHECK(status_get("CapEff:", &eff) && eff == (net_admin | chown));
    }

    /* A repeated drop is idempotent and leaves the same reduced sets. */
    MW_CHECK(mw_priv_drop(keep_mask) == MW_OK);
    {
        uint64_t eff2, prm2, inh2, amb2, nnp2;

        MW_CHECK(status_get("NoNewPrivs:", &nnp2) && nnp2 == 1);
        MW_CHECK(status_get("CapEff:", &eff2));
        MW_CHECK(status_get("CapPrm:", &prm2));
        MW_CHECK(status_get("CapInh:", &inh2));
        MW_CHECK(status_get("CapAmb:", &amb2));
        MW_CHECK(eff2 == eff && prm2 == prm && inh2 == inh && amb2 == amb);
    }

    /* An exec child (like nft) must not gain any capability outside the
     * reduced bounding set. */
    {
        int pfd[2];
        pid_t pid;
        char out[1024];
        ssize_t total = 0, n;
        int st = 0;

        MW_CHECK(pipe(pfd) == 0);
        pid = fork();
        MW_CHECK(pid >= 0);
        if (pid == 0) {
            (void)close(pfd[0]);
            (void)dup2(pfd[1], STDOUT_FILENO);
            (void)close(pfd[1]);
            execl("/bin/sh", "sh", "-c",
                  "grep -E '^Cap(Eff|Prm|Bnd):' /proc/self/status", NULL);
            _exit(127);
        }
        (void)close(pfd[1]);
        while (total + 1 < (ssize_t)sizeof out) {
            n = read(pfd[0], out + total, sizeof out - 1 - (size_t)total);
            if (n <= 0)
                break;
            total += n;
        }
        (void)close(pfd[0]);
        uint64_t ce, cp, cb, allowed;
        char *hit;

        out[total] = '\0';
        MW_CHECK(waitpid(pid, &st, 0) == pid);
        MW_CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
        allowed = want_bind ? (net_admin | net_bind | chown)
                            : (net_admin | chown);
        hit = strstr(out, "CapEff:");
        MW_CHECK(hit != NULL);
        ce = hit ? strtoull(hit + 7, NULL, 16) : 0;
        hit = strstr(out, "CapPrm:");
        MW_CHECK(hit != NULL);
        cp = hit ? strtoull(hit + 7, NULL, 16) : 0;
        hit = strstr(out, "CapBnd:");
        MW_CHECK(hit != NULL);
        cb = hit ? strtoull(hit + 7, NULL, 16) : 0;
        MW_CHECK((ce & ~allowed) == 0 && (cp & ~allowed) == 0 &&
                 (cb & ~allowed) == 0);
        MW_CHECK((ce & net_admin) != 0 && (cp & net_admin) != 0 &&
                 (cb & net_admin) != 0);
    }
}

static void run_case(unsigned keep_mask, int want_bind)
{
    pid_t pid = fork();
    int st = 0;

    MW_CHECK(pid >= 0);
    if (pid == 0) {
        child_check_caps(keep_mask, want_bind);
        _exit(mw_test_failures ? 1 : 0);
    }
    if (pid > 0) {
        MW_CHECK(waitpid(pid, &st, 0) == pid);
        MW_CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
}

/* Non-root, no-capability path: requested caps intersect to empty, NNP set. */
static void child_check_unprivileged(void)
{
    uint64_t eff = 99, prm = 99, inh = 99, amb = 99, nnp = 0;

    MW_CHECK(mw_priv_drop(MW_PRIV_KEEP_NET_ADMIN |
                          MW_PRIV_KEEP_NET_BIND_SERVICE |
                          MW_PRIV_KEEP_CHOWN) == MW_OK);
    MW_CHECK(status_get("NoNewPrivs:", &nnp) && nnp == 1);
    MW_CHECK(status_get("CapEff:", &eff) && eff == 0);
    MW_CHECK(status_get("CapPrm:", &prm) && prm == 0);
    MW_CHECK(status_get("CapInh:", &inh) && inh == 0);
    MW_CHECK(status_get("CapAmb:", &amb) && amb == 0);
}

/* Userns-root without CAP_SETPCAP: bounding drop is skipped, permitted/
 * effective sets are still intersected and no_new_privs is set. */
static int clear_setpcap(void)
{
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[2];

    memset(&hdr, 0, sizeof hdr);
    memset(data, 0, sizeof data);
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    if (syscall(SYS_capget, &hdr, data) != 0)
        return 0;
    data[0].effective &= ~((uint32_t)1u << (CAP_SETPCAP % 32));
    data[0].permitted &= ~((uint32_t)1u << (CAP_SETPCAP % 32));
    return syscall(SYS_capset, &hdr, data) == 0;
}

static void child_check_no_setpcap(void)
{
    uint64_t eff = 0, prm = 0, nnp = 0;
    uint64_t net_admin = bit_of(CAP_NET_ADMIN);
    uint64_t net_bind = bit_of(CAP_NET_BIND_SERVICE);
    uint64_t chown = bit_of(CAP_CHOWN);

    MW_CHECK(become_userns_root());
    MW_CHECK(clear_setpcap());
    MW_CHECK(mw_priv_drop(MW_PRIV_KEEP_NET_ADMIN |
                          MW_PRIV_KEEP_NET_BIND_SERVICE |
                          MW_PRIV_KEEP_CHOWN) == MW_OK);
    MW_CHECK(status_get("NoNewPrivs:", &nnp) && nnp == 1);
    MW_CHECK(status_get("CapPrm:", &prm) &&
             prm == (net_admin | net_bind | chown));
    MW_CHECK(status_get("CapEff:", &eff) && eff == (net_admin | chown));
}

static int userns_available(void)
{
    pid_t pid = fork();
    int st = 0;

    if (pid < 0)
        return 0;
    if (pid == 0) {
        if (unshare(CLONE_NEWUSER) != 0)
            _exit(1);
        _exit(0);
    }
    if (waitpid(pid, &st, 0) != pid)
        return 0;
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

/* The network worker drops all capabilities; its tiny marker child must keep
 * only CAP_NET_ADMIN and still set the fixed kill-switch mark on sockets the
 * worker passes it. Uses a user+net namespace so SO_MARK is permitted without
 * host privileges. */
static void child_check_mark_helper(void)
{
    uint64_t eff = 99;
    int fd;
    int mark = 0;
    socklen_t mark_len = sizeof mark;

    MW_CHECK(become_userns_root());
    if (unshare(CLONE_NEWNET) != 0)
        _exit(77);
    /* The daemon has already dropped CAP_SETUID/CAP_SETGID before it spawns
     * the worker; the helper path must work without changing UID/GID. */
    MW_CHECK(mw_priv_drop(MW_PRIV_KEEP_NET_ADMIN | MW_PRIV_KEEP_CHOWN) ==
             MW_OK);
    MW_CHECK(mw_priv_net_worker() == MW_OK);
    MW_CHECK(status_get("CapEff:", &eff) && eff == 0);
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    MW_CHECK(fd >= 0);
    if (fd >= 0) {
        mw_nft_mark_socket(fd);
        MW_CHECK(getsockopt(fd, SOL_SOCKET, SO_MARK, &mark, &mark_len) == 0);
        MW_CHECK(mark == (int)MW_FW_MARK);
        (void)close(fd);
    }
}

int main(void)
{
    if (userns_available()) {
        run_case(MW_PRIV_KEEP_NET_ADMIN | MW_PRIV_KEEP_NET_BIND_SERVICE |
                     MW_PRIV_KEEP_CHOWN,
                 1);
        run_case(MW_PRIV_KEEP_NET_ADMIN | MW_PRIV_KEEP_CHOWN, 0);
        {
            pid_t pid = fork();
            int st = 0;

            MW_CHECK(pid >= 0);
            if (pid == 0) {
                child_check_no_setpcap();
                _exit(mw_test_failures ? 1 : 0);
            }
            if (pid > 0) {
                MW_CHECK(waitpid(pid, &st, 0) == pid);
                MW_CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
            }
        }
        {
            pid_t pid = fork();
            int st = 0;

            MW_CHECK(pid >= 0);
            if (pid == 0) {
                child_check_mark_helper();
                _exit(mw_test_failures ? 1 : 0);
            }
            if (pid > 0) {
                MW_CHECK(waitpid(pid, &st, 0) == pid);
                if (WIFEXITED(st) && WEXITSTATUS(st) == 77)
                    printf("priv: SKIP marker helper netns unavailable\n");
                else
                    MW_CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
            }
        }
    } else {
        printf("priv: SKIP user namespace cases unavailable"
               " (TSan or host restriction)\n");
    }
    if (geteuid() != 0) {
        pid_t pid = fork();
        int st = 0;

        MW_CHECK(pid >= 0);
        if (pid == 0) {
            child_check_unprivileged();
            _exit(mw_test_failures ? 1 : 0);
        }
        if (pid > 0) {
            MW_CHECK(waitpid(pid, &st, 0) == pid);
            MW_CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
        }
    }
    MW_CHECK(mw_priv_drop(0x80000000u) == MW_ERR_INVALID);
    return mw_test_failures ? 1 : 0;
}
