#ifndef MW_TEST_SANDBOX_H
#define MW_TEST_SANDBOX_H

/*
 * Isolates tests that spawn the daemon from the host's /run.
 *
 * The daemon keeps a product-wide instance lock under /run/<slug>. Calling
 * mw_test_sandbox_enter(argc, argv) as the first statement of main() creates a
 * private user+mount+net namespace, mounts a fresh tmpfs on /run (preserving
 * host /run/dbus and /run/systemd), brings loopback up, drops all capabilities
 * except the two needed by spawned test children, marks the environment, and
 * returns in place. It deliberately does not re-exec itself: exec drops
 * Valgrind's instrumentation when --trace-children is off, leaving only the
 * startup banner and no leak/error summary. On any setup failure the test exits
 * 97 instead of running unsandboxed.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <mw/branding.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <net/if.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static inline void mw_test_sandbox_fail(const char *step)
{
    (void)fprintf(stderr, "test sandbox: %s: %s\n", step, strerror(errno));
    _exit(97);
}

static inline int mw_test_sandbox_write(const char *path, const char *text)
{
    int fd;
    size_t len = strlen(text), off = 0;

    fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    while (off < len) {
        ssize_t n = write(fd, text + off, len - off);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            int saved = n < 0 ? errno : EIO;

            (void)close(fd);
            errno = saved;
            return -1;
        }
        off += (size_t)n;
    }
    if (close(fd) != 0)
        return -1;
    return 0;
}

static inline void mw_test_sandbox_mkdir(const char *path, mode_t mode)
{
    if (mkdir(path, mode) != 0 && errno != EEXIST)
        mw_test_sandbox_fail(path);
}

static inline void mw_test_sandbox_preserve(const char *mirror,
                                            const char *name)
{
    char src[PATH_MAX], dst[PATH_MAX];
    int n;

    n = snprintf(src, sizeof src, "%s/%s", mirror, name);
    if (n < 0 || (size_t)n >= sizeof src) {
        errno = ENAMETOOLONG;
        mw_test_sandbox_fail("preserve path");
    }
    n = snprintf(dst, sizeof dst, "/run/%s", name);
    if (n < 0 || (size_t)n >= sizeof dst) {
        errno = ENAMETOOLONG;
        mw_test_sandbox_fail("preserve path");
    }
    mw_test_sandbox_mkdir(dst, 0755);
    if (access(src, F_OK) != 0) {
        if (errno == ENOENT)
            return;
        mw_test_sandbox_fail("access preserved path");
    }
    if (mount(src, dst, "none", MS_BIND | MS_REC, NULL) != 0)
        mw_test_sandbox_fail("bind preserved path");
}

static inline void mw_test_sandbox_enter(int argc, char **argv)
{
    char mirror[] = "/tmp/mw-test-run-XXXXXX";
    char map[64], slug_dir[PATH_MAX];
    uid_t uid;
    gid_t gid;
    int fd, n;

    if (getenv("MW_TEST_SANDBOXED") != NULL)
        return;
    if (argc < 1 || argv == NULL || argv[0] == NULL) {
        errno = EINVAL;
        mw_test_sandbox_fail("invalid argv");
    }

    uid = getuid();
    gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET) != 0)
        mw_test_sandbox_fail("unshare");
    if (mw_test_sandbox_write("/proc/self/setgroups", "deny") != 0 &&
        errno != ENOENT)
        mw_test_sandbox_fail("write setgroups");
    n = snprintf(map, sizeof map, "%lu %lu 1\n", (unsigned long)uid,
                 (unsigned long)uid);
    if (n < 0 || (size_t)n >= sizeof map) {
        errno = EOVERFLOW;
        mw_test_sandbox_fail("format uid_map");
    }
    if (mw_test_sandbox_write("/proc/self/uid_map", map) != 0)
        mw_test_sandbox_fail("write uid_map");
    n = snprintf(map, sizeof map, "%lu %lu 1\n", (unsigned long)gid,
                 (unsigned long)gid);
    if (n < 0 || (size_t)n >= sizeof map) {
        errno = EOVERFLOW;
        mw_test_sandbox_fail("format gid_map");
    }
    if (mw_test_sandbox_write("/proc/self/gid_map", map) != 0)
        mw_test_sandbox_fail("write gid_map");

    /* Never let a tmpfs /run propagate into the host mount namespace. */
    if (mount(NULL, "/", "none", MS_REC | MS_PRIVATE, NULL) != 0 &&
        mount(NULL, "/run", "none", MS_REC | MS_PRIVATE, NULL) != 0)
        mw_test_sandbox_fail("make mounts private");

    if (mkdtemp(mirror) == NULL)
        mw_test_sandbox_fail("mkdtemp");
    if (mount("/run", mirror, "none", MS_BIND | MS_REC, NULL) != 0)
        mw_test_sandbox_fail("bind host /run");
    if (mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV,
              "mode=0755") != 0)
        mw_test_sandbox_fail("mount tmpfs on /run");

    mw_test_sandbox_preserve(mirror, "dbus");
    mw_test_sandbox_preserve(mirror, "systemd");
    (void)umount2(mirror, MNT_DETACH);
    (void)rmdir(mirror);

    /* Hide an installed package's root-owned users.conf (and any other
     * /etc/<slug> state) so tests keep the source-build same-euid fallback
     * even when the .deb is installed on the host. */
    {
        struct stat etcst;
        const char *etc_slug = "/etc/" MW_PRODUCT_SLUG;

        mw_test_sandbox_mkdir("/run/mw-test-empty-etc", 0755);
        if (lstat(etc_slug, &etcst) == 0 &&
            mount("/run/mw-test-empty-etc", etc_slug, "none", MS_BIND,
                  NULL) != 0)
            mw_test_sandbox_fail("hide /etc product dir");
    }

    n = snprintf(slug_dir, sizeof slug_dir, "/run/%s", MW_PRODUCT_SLUG);
    if (n < 0 || (size_t)n >= sizeof slug_dir) {
        errno = ENAMETOOLONG;
        mw_test_sandbox_fail("slug path");
    }
    mw_test_sandbox_mkdir(slug_dir, 0755);
    if (chmod(slug_dir, 0755) != 0)
        mw_test_sandbox_fail("chmod slug dir");

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        mw_test_sandbox_fail("socket");
    {
        struct ifreq req;

        memset(&req, 0, sizeof req);
        (void)snprintf(req.ifr_name, sizeof req.ifr_name, "%s", "lo");
        if (ioctl(fd, SIOCGIFFLAGS, &req) != 0)
            mw_test_sandbox_fail("get loopback flags");
        req.ifr_flags |= IFF_UP | IFF_RUNNING;
        if (ioctl(fd, SIOCSIFFLAGS, &req) != 0)
            mw_test_sandbox_fail("bring loopback up");
    }
    (void)close(fd);

    /* Keep only CAP_NET_BIND_SERVICE (bind 127.0.0.1:53 for DNS takeover
     * checks) and CAP_NET_ADMIN (create a private dummy default-route link for
     * resolved tests), in effective/permitted/inheritable so the ambient raise
     * lets spawned daemons keep them across exec; both are scoped to this
     * private user/network namespace. All other filesystem capabilities are
     * dropped now, matching the post-exec state so DAC/permission tests still
     * behave as an unprivileged user. */
    {
        struct __user_cap_header_struct hdr;
        struct __user_cap_data_struct data[2];
        static const int keep[] = { CAP_NET_BIND_SERVICE, CAP_NET_ADMIN };
        size_t ki;

        memset(&hdr, 0, sizeof hdr);
        memset(data, 0, sizeof data);
        hdr.version = _LINUX_CAPABILITY_VERSION_3;
        hdr.pid = 0;
        if (syscall(SYS_capget, &hdr, data) != 0)
            mw_test_sandbox_fail("capget");
        memset(data, 0, sizeof data);
        for (ki = 0; ki < sizeof keep / sizeof keep[0]; ki++) {
            uint32_t bit = (uint32_t)1u << (keep[ki] % 32);
            int idx = keep[ki] / 32;

            data[idx].effective |= bit;
            data[idx].permitted |= bit;
            data[idx].inheritable |= bit;
        }
        if (syscall(SYS_capset, &hdr, data) != 0)
            mw_test_sandbox_fail("capset");
        for (ki = 0; ki < sizeof keep / sizeof keep[0]; ki++)
            if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, keep[ki], 0,
                      0) != 0)
                mw_test_sandbox_fail("ambient cap");
    }

    if (setenv("MW_TEST_SANDBOXED", "1", 1) != 0)
        mw_test_sandbox_fail("setenv");
}

#endif /* MW_TEST_SANDBOX_H */
