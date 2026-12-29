/* Linux privilege reduction for the daemon (E4): raw capget/capset and prctl,
 * no libcap dependency. See include/mw/priv.h for the policy. */
#define _GNU_SOURCE

#include <mw/priv.h>
#include <mw/nft_rules.h>
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <linux/capability.h>
#include <stdio.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CAP_LAST_CAP
#define CAP_LAST_CAP 63
#endif

struct cap_io {
    uint32_t effective[2];
    uint32_t permitted[2];
    uint32_t inheritable[2];
};

static int cap_bit_set(const uint32_t bits[2], int cap)
{
    if (cap < 0 || cap > 63)
        return 0;
    return (bits[cap / 32] & ((uint32_t)1u << (cap % 32))) != 0;
}

static void cap_bit_put(uint32_t bits[2], int cap)
{
    bits[cap / 32] |= (uint32_t)1u << (cap % 32);
}

static void cap_bit_clear(uint32_t bits[2], int cap)
{
    bits[cap / 32] &= ~((uint32_t)1u << (cap % 32));
}

static int cap_get(struct cap_io *out)
{
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[2];

    memset(&hdr, 0, sizeof hdr);
    memset(data, 0, sizeof data);
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    if (syscall(SYS_capget, &hdr, data) != 0)
        return -1;
    out->effective[0] = data[0].effective;
    out->effective[1] = data[1].effective;
    out->permitted[0] = data[0].permitted;
    out->permitted[1] = data[1].permitted;
    out->inheritable[0] = data[0].inheritable;
    out->inheritable[1] = data[1].inheritable;
    return 0;
}

static int cap_set(const struct cap_io *in)
{
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[2];

    memset(&hdr, 0, sizeof hdr);
    memset(data, 0, sizeof data);
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    data[0].effective = in->effective[0];
    data[1].effective = in->effective[1];
    data[0].permitted = in->permitted[0];
    data[1].permitted = in->permitted[1];
    data[0].inheritable = in->inheritable[0];
    data[1].inheritable = in->inheritable[1];
    return syscall(SYS_capset, &hdr, data);
}

static int cap_keep_mask_for(int cap, unsigned keep_mask)
{
    switch (cap) {
    case CAP_NET_ADMIN:
        return (keep_mask & MW_PRIV_KEEP_NET_ADMIN) != 0;
    case CAP_NET_BIND_SERVICE:
        return (keep_mask & MW_PRIV_KEEP_NET_BIND_SERVICE) != 0;
    case CAP_CHOWN:
        return (keep_mask & MW_PRIV_KEEP_CHOWN) != 0;
    default:
        return 0;
    }
}

mw_err mw_priv_drop(unsigned keep_mask)
{
    struct cap_io old_caps, new_caps;
    uint32_t allowed[2] = { 0, 0 };
    int cap;
    int root = geteuid() == 0;
    int can_drop_bounding;

    if (keep_mask & ~(MW_PRIV_KEEP_NET_ADMIN |
                      MW_PRIV_KEEP_NET_BIND_SERVICE |
                      MW_PRIV_KEEP_CHOWN))
        return MW_ERR_INVALID;

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return MW_ERR_IO;
    if (cap_get(&old_caps) != 0)
        return MW_ERR_IO;
    can_drop_bounding = cap_bit_set(old_caps.permitted, CAP_SETPCAP);

    /* Drop every capability outside the allow-list from the bounding set
     * while CAP_SETPCAP is available. If CAP_SETPCAP is absent (a restricted
     * unit bounding set or a non-root user namespace), intersection below
     * still removes them from this process and no_new_privs is set; the
     * bounding set is best-effort (header contract). */
    if (can_drop_bounding) {
        for (cap = 0; cap <= (int)CAP_LAST_CAP; cap++) {
            if (cap_keep_mask_for(cap, keep_mask))
                continue;
            if (prctl(PR_CAPBSET_READ, cap, 0, 0, 0) == 1 &&
                prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 && root)
                return MW_ERR_IO;
        }
    }

    /* Allowed bits come from the requested policy, then are intersected with
     * what this process actually has (no capability can be added here). */
    if (keep_mask & MW_PRIV_KEEP_NET_ADMIN)
        cap_bit_put(allowed, CAP_NET_ADMIN);
    if (keep_mask & MW_PRIV_KEEP_NET_BIND_SERVICE)
        cap_bit_put(allowed, CAP_NET_BIND_SERVICE);
    if (keep_mask & MW_PRIV_KEEP_CHOWN)
        cap_bit_put(allowed, CAP_CHOWN);

    memset(&new_caps, 0, sizeof new_caps);
    new_caps.permitted[0] = old_caps.permitted[0] & allowed[0];
    new_caps.permitted[1] = old_caps.permitted[1] & allowed[1];
    new_caps.effective[0] = new_caps.permitted[0];
    new_caps.effective[1] = new_caps.permitted[1];
    cap_bit_clear(new_caps.effective, CAP_NET_BIND_SERVICE);
    if (cap_bit_set(new_caps.permitted, CAP_NET_ADMIN))
        cap_bit_put(new_caps.inheritable, CAP_NET_ADMIN);

    if (cap_set(&new_caps) != 0)
        return MW_ERR_IO;
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0)
        return MW_ERR_IO;
    if (cap_bit_set(new_caps.permitted, CAP_NET_ADMIN) &&
        prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_ADMIN, 0, 0) != 0)
        return MW_ERR_IO;
    if (cap_get(&old_caps) != 0)
        return MW_ERR_IO;
    if (memcmp(&old_caps, &new_caps, sizeof old_caps) != 0)
        return MW_ERR_IO;
    return MW_OK;
}

mw_err mw_priv_set_bind_service(int enable)
{
    struct cap_io caps;

    if (cap_get(&caps) != 0)
        return MW_ERR_IO;
    if (enable) {
        if (!cap_bit_set(caps.permitted, CAP_NET_BIND_SERVICE))
            return MW_ERR_PERM;
        cap_bit_put(caps.effective, CAP_NET_BIND_SERVICE);
    } else {
        cap_bit_clear(caps.effective, CAP_NET_BIND_SERVICE);
    }
    return cap_set(&caps) == 0 ? MW_OK : MW_ERR_IO;
}

static int mark_helper_fd = -1;

static int caps_equal(const struct cap_io *a, const struct cap_io *b)
{
    return memcmp(a, b, sizeof *a) == 0;
}

static int id_is_mapped(const char *map_path, unsigned long id)
{
    FILE *fp = fopen(map_path, "r");
    char line[256];

    if (!fp)
        return 1; /* unable to inspect: keep the normal drop behavior */
    while (fgets(line, sizeof line, fp)) {
        unsigned long inside, outside, count;

        if (sscanf(line, "%lu %lu %lu", &inside, &outside, &count) == 3 &&
            id >= inside && id - inside < count) {
            (void)fclose(fp);
            return 1;
        }
    }
    (void)fclose(fp);
    return 0;
}

/* Changes to the worker/marker UID/GID and capability set. When
 * keep_net_admin is set the caller is the tiny marker helper and retains only
 * CAP_NET_ADMIN; otherwise every capability is dropped. */
static int drop_worker_ids(uid_t uid, gid_t gid, int keep_net_admin)
{
    struct cap_io old_caps, new_caps, want;

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return -1;
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0)
        return -1;
    if (keep_net_admin && prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0)
        return -1;
    if (uid != geteuid() || gid != getegid()) {
        if (setgroups(0, NULL) != 0)
            return -1;
        if (setresgid(gid, gid, gid) != 0)
            return -1;
        if (setresuid(uid, uid, uid) != 0)
            return -1;
    } else {
        /* Root inside a single-UID user namespace cannot map/clear groups. */
        (void)setgroups(0, NULL);
    }
    if (cap_get(&old_caps) != 0)
        return -1;
    memset(&new_caps, 0, sizeof new_caps);
    memset(&want, 0, sizeof want);
    if (keep_net_admin && cap_bit_set(old_caps.permitted, CAP_NET_ADMIN)) {
        cap_bit_put(want.permitted, CAP_NET_ADMIN);
        cap_bit_put(want.effective, CAP_NET_ADMIN);
    }
    if (cap_set(&want) != 0)
        return -1;
    if (cap_get(&new_caps) != 0 || !caps_equal(&new_caps, &want))
        return -1;
    if (!keep_net_admin) {
        memset(&want, 0, sizeof want);
        if (!caps_equal(&new_caps, &want))
            return -1;
    }
    return 0;
}

static void mark_helper_loop(int fd)
{
    for (;;) {
        struct msghdr msg;
        struct iovec iov;
        struct cmsghdr *cm;
        unsigned char ctrl[CMSG_SPACE(sizeof(int))];
        char byte = 0, reply = 0;
        ssize_t n;
        int received = -1;
        int ok = 0;

        memset(&msg, 0, sizeof msg);
        memset(ctrl, 0, sizeof ctrl);
        iov.iov_base = &byte;
        iov.iov_len = 1;
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl;
        msg.msg_controllen = sizeof ctrl;
        do {
            n = recvmsg(fd, &msg, 0);
        } while (n < 0 && errno == EINTR);
        if (n <= 0)
            break;
        cm = CMSG_FIRSTHDR(&msg);
        if (cm && cm->cmsg_level == SOL_SOCKET &&
            cm->cmsg_type == SCM_RIGHTS &&
            cm->cmsg_len >= CMSG_LEN(sizeof(int)))
            memcpy(&received, CMSG_DATA(cm), sizeof received);
        if (received >= 0) {
            int mark = (int)MW_FW_MARK;

            ok = setsockopt(received, SOL_SOCKET, SO_MARK, &mark,
                            sizeof mark) == 0;
            (void)close(received);
        }
        reply = (char)(ok ? 1 : 0);
        do {
            n = send(fd, &reply, 1, MSG_NOSIGNAL);
        } while (n < 0 && errno == EINTR);
        if (n != 1)
            break;
    }
}

int mw_priv_net_mark_socket(int fd, int mark)
{
#ifdef SO_MARK
    if (mark_helper_fd >= 0) {
        struct msghdr msg;
        struct iovec iov;
        struct cmsghdr *cm;
        unsigned char ctrl[CMSG_SPACE(sizeof(int))];
        char byte = 'm', reply = 0;
        ssize_t n;

        memset(&msg, 0, sizeof msg);
        memset(ctrl, 0, sizeof ctrl);
        iov.iov_base = &byte;
        iov.iov_len = 1;
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl;
        msg.msg_controllen = sizeof ctrl;
        cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &fd, sizeof fd);
        do {
            n = sendmsg(mark_helper_fd, &msg, 0);
        } while (n < 0 && errno == EINTR);
        if (n != 1)
            return 0;
        do {
            n = recv(mark_helper_fd, &reply, 1, 0);
        } while (n < 0 && errno == EINTR);
        return n == 1 && reply == 1;
    }
    return setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof mark) == 0;
#else
    (void)fd;
    (void)mark;
    return 0;
#endif
}

mw_err mw_priv_net_worker(void)
{
    struct passwd *pw;
    uid_t uid = 65534;
    gid_t gid = 65534;
    int sv[2];
    pid_t pid;
    int i;

    if (geteuid() != 0)
        return mw_priv_drop(0);
    pw = getpwnam("nobody");
    if (pw && pw->pw_uid != 0) {
        uid = pw->pw_uid;
        gid = pw->pw_gid;
    }
    /* A root-in-user-namespace test process maps only its own host UID; the
     * namespace root is already unprivileged on the host, so keep it when the
     * target UID/GID is not mapped instead of failing the worker. */
    if (!id_is_mapped("/proc/self/uid_map", (unsigned long)uid))
        uid = geteuid();
    if (!id_is_mapped("/proc/self/gid_map", (unsigned long)gid))
        gid = getegid();
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0)
        return MW_ERR_IO;
    pid = fork();
    if (pid < 0) {
        (void)close(sv[0]);
        (void)close(sv[1]);
        return MW_ERR_IO;
    }
    if (pid == 0) {
        (void)close(sv[0]);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() == 1)
            _exit(1);
        for (i = 0; i < 3; i++)
            if (i != sv[1])
                (void)close(i);
        if (drop_worker_ids(uid, gid, 1) != 0)
            _exit(1);
        mark_helper_loop(sv[1]);
        _exit(0);
    }
    (void)close(sv[1]);
    {
        struct timeval tv = { 2, 0 };

        (void)setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    if (drop_worker_ids(uid, gid, 0) != 0) {
        (void)close(sv[0]);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        return MW_ERR_IO;
    }
    mark_helper_fd = sv[0];
    return MW_OK;
}
