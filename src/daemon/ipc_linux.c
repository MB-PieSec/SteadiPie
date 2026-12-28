/* Linux Unix-domain-socket IPC. Uses SO_PEERCRED and accept4, so ask for the
 * GNU interfaces explicitly; our build is otherwise strict C99. */
#define _GNU_SOURCE

#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/mem.h>
#include <mw/mono.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <time.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1u << 0)
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1u << 1)
#endif

#define MW_IPC_HEADER   6u
#define MW_IPC_BACKLOG  16
#define MW_IPC_TIMEOUT_SEC 2
#define MW_IPC_SUN_MAX  (sizeof(((struct sockaddr_un *)0)->sun_path))

struct mw_ipc_server {
    int fd;
    int dir_fd;
    dev_t sock_dev;
    ino_t sock_ino;
    int sock_ino_set;
    dev_t parent_dev;
    ino_t parent_ino;
    int parent_set;
    char path[MW_IPC_SUN_MAX];
    char name[MW_IPC_SUN_MAX];
};

struct mw_ipc_conn {
    int fd;
    int timeout_ms;
    mw_ipc_peer peer;
    uint8_t *buf;
    size_t cap;
    uint8_t *out;
    size_t out_len;
    size_t out_off;
    uint8_t header[MW_IPC_HEADER];
    size_t header_used;
    uint32_t body_len;
    size_t body_used;
};

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Arms the socket timeouts to what remains of the whole-message deadline,
 * so a peer trickling bytes cannot reset the clock per chunk (BUG-018).
 * Returns 0 when the deadline has already passed. */
static int arm_deadline(int fd, int64_t deadline_ms)
{
    int64_t remain = deadline_ms - (int64_t)mw_mono_ms();
    struct timeval tv;

    if (remain <= 0)
        return 0;
    tv.tv_sec = (time_t)(remain / 1000);
    tv.tv_usec = (suseconds_t)((remain % 1000) * 1000);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    return 1;
}

static mw_err send_all(int fd, const void *buf, size_t len, int64_t deadline_ms)
{
    const uint8_t *p = (const uint8_t *)buf;

    while (len > 0) {
        ssize_t n;

        if (!arm_deadline(fd, deadline_ms))
            return MW_ERR_TIMEOUT;
        n = send(fd, p, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return MW_ERR_TIMEOUT;
            return MW_ERR_IO;
        }
        if (n == 0)
            return MW_ERR_IO;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return MW_OK;
}

static mw_err recv_all(int fd, void *buf, size_t len, int64_t deadline_ms)
{
    uint8_t *p = (uint8_t *)buf;

    while (len > 0) {
        ssize_t n;

        if (!arm_deadline(fd, deadline_ms))
            return MW_ERR_TIMEOUT;
        n = recv(fd, p, len, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return MW_ERR_TIMEOUT;
            return MW_ERR_IO;
        }
        if (n == 0)
            return MW_ERR_IO; /* peer closed */
        p += (size_t)n;
        len -= (size_t)n;
    }
    return MW_OK;
}

static void read_peer(int fd, mw_ipc_peer *peer)
{
    struct ucred cred;
    socklen_t cred_len = sizeof cred;

    peer->pid = (pid_t)-1;
    peer->uid = (uid_t)-1;
    peer->gid = (gid_t)-1;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) == 0) {
        peer->pid = cred.pid;
        peer->uid = cred.uid;
        peer->gid = cred.gid;
    }
}

static mw_err conn_new(int fd, mw_ipc_conn **out)
{
    mw_ipc_conn *conn = mw_calloc(1, sizeof *conn);

    if (!conn)
        return MW_ERR_NOMEM;
    conn->fd = fd;
    conn->timeout_ms = MW_IPC_TIMEOUT_SEC * 1000;
    read_peer(fd, &conn->peer);
    *out = conn;
    return MW_OK;
}

static void make_addr(const char *path, size_t path_len,
                      struct sockaddr_un *addr, socklen_t *addr_len)
{
    memset(addr, 0, sizeof *addr);
    addr->sun_family = AF_UNIX;
    memcpy(addr->sun_path, path, path_len + 1);
    *addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + path_len + 1);
}

mw_err mw_ipc_default_path(char *buf, size_t len)
{
    int n;

    if (!buf)
        return MW_ERR_INVALID;
    n = snprintf(buf, len, "/run/%s/daemon.sock", MW_PRODUCT_SLUG);
    if (n < 0 || (size_t)n >= len)
        return MW_ERR_RANGE;
    return MW_OK;
}

static int dup_cloexec(int fd)
{
    return fcntl(fd, F_DUPFD_CLOEXEC, 0);
}

static int path_matches_socket_at(int dir_fd, const char *name,
                                  const struct stat *want)
{
    struct stat st;

    return fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
           S_ISSOCK(st.st_mode) && st.st_dev == want->st_dev &&
           st.st_ino == want->st_ino;
}

static int path_matches_socket(const char *path, const struct stat *want)
{
    struct stat st;

    return lstat(path, &st) == 0 && S_ISSOCK(st.st_mode) &&
           st.st_dev == want->st_dev && st.st_ino == want->st_ino;
}

/* Split a socket path into its parent directory and final component.
 * Returns 0 and rejects empty paths/components, "." and ".." components. */
static int split_parent_path(const char *path, char *dirbuf, size_t cap,
                             const char **base)
{
    const char *slash;
    size_t dlen;

    if (!path || path[0] == '\0')
        return 0;
    slash = strrchr(path, '/');
    if (!slash) {
        if (strcmp(path, ".") == 0 || strcmp(path, "..") == 0)
            return 0;
        if (cap < 2)
            return 0;
        dirbuf[0] = '.';
        dirbuf[1] = '\0';
        *base = path;
        return 1;
    }
    *base = slash + 1;
    if ((*base)[0] == '\0' || strcmp(*base, ".") == 0 ||
        strcmp(*base, "..") == 0)
        return 0;
    if (slash == path) {
        if (cap < 2)
            return 0;
        dirbuf[0] = '/';
        dirbuf[1] = '\0';
        return 1;
    }
    dlen = (size_t)(slash - path);
    if (dlen + 1 > cap)
        return 0;
    memcpy(dirbuf, path, dlen);
    dirbuf[dlen] = '\0';
    return 1;
}

static mw_err server_open_common(const char *bind_path,
                                 const char *display_path, int dir_fd,
                                 const char *name, mw_ipc_server **out)
{
    struct sockaddr_un addr;
    socklen_t addr_len;
    mw_ipc_server *server;
    struct stat st;
    size_t path_len = strlen(bind_path);
    int fd = -1;
    int bound = 0;
    mode_t old_umask;

    if (path_len == 0 || path_len >= MW_IPC_SUN_MAX)
        return MW_ERR_RANGE;
    server = mw_calloc(1, sizeof *server);
    if (!server)
        return MW_ERR_NOMEM;
    server->fd = -1;
    server->dir_fd = -1;
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        fprintf(stderr, "%s-ipc: socket: %s\n",
                MW_PRODUCT_SLUG, strerror(errno));
        goto fail;
    }
    make_addr(bind_path, path_len, &addr, &addr_len);

    /* Remove a stale socket from a previous run, but never delete a regular
     * file or anything else that happens to sit at the path. */
    if (dir_fd >= 0) {
        if (fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISSOCK(st.st_mode)) {
                fprintf(stderr, "%s-ipc: %s exists and is not a socket\n",
                        MW_PRODUCT_SLUG, display_path);
                goto fail;
            }
            if (unlinkat(dir_fd, name, 0) != 0) {
                fprintf(stderr, "%s-ipc: unlink stale %s: %s\n",
                        MW_PRODUCT_SLUG, display_path, strerror(errno));
                goto fail;
            }
        } else if (errno != ENOENT) {
            fprintf(stderr, "%s-ipc: stat %s: %s\n",
                    MW_PRODUCT_SLUG, display_path, strerror(errno));
            goto fail;
        }
    } else {
        if (lstat(bind_path, &st) == 0) {
            if (!S_ISSOCK(st.st_mode)) {
                fprintf(stderr, "%s-ipc: %s exists and is not a socket\n",
                        MW_PRODUCT_SLUG, display_path);
                goto fail;
            }
            if (unlink(bind_path) != 0) {
                fprintf(stderr, "%s-ipc: unlink stale %s: %s\n",
                        MW_PRODUCT_SLUG, display_path, strerror(errno));
                goto fail;
            }
        } else if (errno != ENOENT) {
            fprintf(stderr, "%s-ipc: stat %s: %s\n",
                    MW_PRODUCT_SLUG, display_path, strerror(errno));
            goto fail;
        }
    }
    /* The default AF_UNIX socket mode is 0777; umask 0111 creates the exact
     * 0666 mode at bind (Linux socket-fd fchmod does not update the
     * filesystem inode, but the checked call below stays as a failure point,
     * never a path chmod). Any failure after bind removes the entry again. */
    old_umask = umask(0111);
    if (bind(fd, (struct sockaddr *)&addr, addr_len) != 0) {
        fprintf(stderr, "%s-ipc: bind %s: %s\n",
                MW_PRODUCT_SLUG, display_path, strerror(errno));
        (void)umask(old_umask);
        goto fail;
    }
    (void)umask(old_umask);
    bound = 1;
    {
        struct stat pst;

        if ((dir_fd >= 0 ? fstatat(dir_fd, name, &pst, AT_SYMLINK_NOFOLLOW)
                         : lstat(bind_path, &pst)) != 0 ||
            !S_ISSOCK(pst.st_mode)) {
            fprintf(stderr, "%s-ipc: cannot verify bound %s\n",
                    MW_PRODUCT_SLUG, display_path);
            goto fail;
        }
        server->sock_dev = pst.st_dev;
        server->sock_ino = pst.st_ino;
        server->sock_ino_set = 1;
    }
    if (fchmod(fd, 0666) != 0) {
        fprintf(stderr, "%s-ipc: fchmod %s: %s\n",
                MW_PRODUCT_SLUG, display_path, strerror(errno));
        goto fail;
    }
    if (listen(fd, MW_IPC_BACKLOG) != 0) {
        fprintf(stderr, "%s-ipc: listen %s: %s\n",
                MW_PRODUCT_SLUG, display_path, strerror(errno));
        goto fail;
    }
    if (dir_fd >= 0) {
        server->dir_fd = dup_cloexec(dir_fd);
        if (server->dir_fd < 0 ||
            strlen(name) >= sizeof server->name) {
            fprintf(stderr, "%s-ipc: cannot retain runtime dir for %s: %s\n",
                    MW_PRODUCT_SLUG, display_path, strerror(errno));
            goto fail;
        }
        memcpy(server->name, name, strlen(name) + 1);
    }
    if (dir_fd < 0) {
        char dirbuf[MW_IPC_SUN_MAX];
        const char *base = NULL;
        struct stat pst;
        int pfd;

        if (!split_parent_path(bind_path, dirbuf, sizeof dirbuf, &base)) {
            fprintf(stderr, "%s-ipc: invalid path %s\n",
                    MW_PRODUCT_SLUG, display_path);
            goto fail;
        }
        pfd = open(dirbuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (pfd < 0 || fstat(pfd, &pst) != 0) {
            fprintf(stderr, "%s-ipc: cannot retain parent dir for %s: %s\n",
                    MW_PRODUCT_SLUG, display_path, strerror(errno));
            if (pfd >= 0)
                (void)close(pfd);
            goto fail;
        }
        (void)close(pfd);
        server->parent_dev = pst.st_dev;
        server->parent_ino = pst.st_ino;
        server->parent_set = 1;
    }
    server->fd = fd;
    memcpy(server->path, display_path, strlen(display_path) + 1);
    *out = server;
    return MW_OK;

fail:
    if (bound && server && server->sock_ino_set) {
        struct stat want;

        want.st_dev = server->sock_dev;
        want.st_ino = server->sock_ino;
        if (dir_fd >= 0) {
            if (path_matches_socket_at(dir_fd, name, &want))
                (void)unlinkat(dir_fd, name, 0);
        } else if (path_matches_socket(bind_path, &want)) {
            (void)unlink(bind_path);
        }
    }
    if (server && server->dir_fd >= 0)
        (void)close(server->dir_fd);
    if (fd >= 0)
        close(fd);
    free(server);
    return MW_ERR_IO;
}

mw_err mw_ipc_server_open(const char *path, mw_ipc_server **out)
{
    if (!path || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (strlen(path) == 0 || strlen(path) >= MW_IPC_SUN_MAX)
        return MW_ERR_RANGE;
    return server_open_common(path, path, -1, NULL, out);
}

static int rename2_at(int olddfd, const char *oldname, int newdfd,
                      const char *newname, unsigned flags)
{
    return (int)syscall(SYS_renameat2, olddfd, oldname, newdfd, newname,
                        flags);
}

static int temp_socket_name(char *out, size_t cap)
{
    unsigned char rnd[8];
    size_t off = 0, i;
    char hex[17];
    static const char digits[] = "0123456789abcdef";
    int n;

    while (off < sizeof rnd) {
        ssize_t got = getrandom(rnd + off, sizeof rnd - off, 0);

        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            return 0;
        off += (size_t)got;
    }
    for (i = 0; i < sizeof rnd; i++) {
        hex[i * 2] = digits[rnd[i] >> 4];
        hex[i * 2 + 1] = digits[rnd[i] & 0x0f];
    }
    hex[sizeof rnd * 2] = '\0';
    n = snprintf(out, cap, ".%s-sock-%ld-%s", MW_PRODUCT_SLUG,
                 (long)getpid(), hex);
    return n > 0 && (size_t)n < cap;
}

/* Serialize cooperating socket publishers with a root/euid-owned 0600 lock
 * file inside the runtime directory. The directory itself is 0755 so local
 * users can reach the 0666 socket; flocking the directory inode would let any
 * local user deny daemon startup or cleanup. */
static int lock_socket_dir(int dir_fd)
{
    struct stat st;
    int fd = openat(dir_fd, "." MW_PRODUCT_SLUG ".ipc.lock",
                    O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);

    if (fd < 0)
        return -1;
    if (fchmod(fd, 0600) != 0 || fstat(fd, &st) != 0 ||
        !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
        (st.st_uid != 0 && st.st_uid != geteuid())) {
        int saved = errno ? errno : EPERM;

        (void)close(fd);
        errno = saved;
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int saved = errno;

        (void)close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

/* Descriptor-relative atomic publish: bind a private temp socket in the
 * validated directory, listen on it, then publish it over the target with
 * renameat2(NOREPLACE) when absent or EXCHANGE when replacing a stale socket.
 * EXCHANGE moves the old entry to the temp name; verify it is still the exact
 * socket we inspected before unlinking, otherwise swap back so a racing writer
 * never loses a newer file. Falls back to the legacy path only on filesystems
 * without renameat2 flags. */
mw_err mw_ipc_server_open_at(int dir_fd, const char *name,
                             const char *display_path, mw_ipc_server **out)
{
    struct sockaddr_un addr;
    socklen_t addr_len;
    mw_ipc_server *server = NULL;
    const char *disp;
    char tmp[64], bind_tmp[MW_IPC_SUN_MAX];
    size_t name_len;
    int fd = -1;
    int attempt;
    int published = 0;
    int tmp_owned = 0;
    int have_ours = 0;
    int lock_fd = -1;
    int ret;
    mode_t old_umask;
    struct stat ours, old_st, displaced_st;
    int have_old_st = 0;
    int have_displaced = 0;
    int pending_swapback = 0;

    if (!out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (dir_fd < 0 || !name || name[0] == '\0' || strchr(name, '/') ||
        strcmp(name, ".") == 0 || strcmp(name, "..") == 0 ||
        strlen(name) >= MW_IPC_SUN_MAX)
        return MW_ERR_INVALID;
    name_len = strlen(name);
    disp = display_path && display_path[0] ? display_path : name;
    if (strlen(disp) >= MW_IPC_SUN_MAX)
        return MW_ERR_RANGE;
    lock_fd = lock_socket_dir(dir_fd);
    if (lock_fd < 0)
        return (errno == EWOULDBLOCK || errno == EAGAIN) ? MW_ERR_BUSY :
                                                           MW_ERR_IO;
    server = mw_calloc(1, sizeof *server);
    if (!server)
        goto fail;
    server->fd = -1;
    server->dir_fd = -1;
    server->dir_fd = dup_cloexec(dir_fd);
    if (server->dir_fd < 0)
        goto fail;
    if (name_len >= sizeof server->name) {
        errno = ENAMETOOLONG;
        goto fail;
    }
    memcpy(server->name, name, name_len + 1);
    memcpy(server->path, disp, strlen(disp) + 1);
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        fprintf(stderr, "%s-ipc: socket: %s\n",
                MW_PRODUCT_SLUG, strerror(errno));
        goto fail;
    }
    /* Bind/listen under a private temp name; retry a name collision. */
    for (attempt = 0; attempt < 32; attempt++) {
        int n;

        if (!temp_socket_name(tmp, sizeof tmp))
            goto fail;
        n = snprintf(bind_tmp, sizeof bind_tmp, "/proc/self/fd/%d/%s", dir_fd,
                     tmp);
        if (n <= 0 || (size_t)n >= sizeof bind_tmp)
            goto fail;
        make_addr(bind_tmp, (size_t)n, &addr, &addr_len);
        old_umask = umask(0111); /* 0777 masked -> exact 0666 at bind */
        ret = bind(fd, (struct sockaddr *)&addr, addr_len);
        (void)umask(old_umask);
        if (ret == 0) {
            /* A Linux AF_UNIX socket fd's fstat inode is its sockfs inode,
             * not the filesystem dentry. Capture the temp path inode now and
             * revalidate it before every rename/unlink/swap-back operation. */
            if (fstatat(dir_fd, tmp, &ours, AT_SYMLINK_NOFOLLOW) != 0 ||
                !S_ISSOCK(ours.st_mode)) {
                fprintf(stderr, "%s-ipc: cannot verify temp socket for %s\n",
                        MW_PRODUCT_SLUG, disp);
                goto fail;
            }
            have_ours = 1;
            tmp_owned = 1;
            break;
        }
        if (errno != EADDRINUSE && errno != EEXIST) {
            fprintf(stderr, "%s-ipc: bind %s: %s\n",
                    MW_PRODUCT_SLUG, disp, strerror(errno));
            goto fail;
        }
    }
    if (!tmp_owned) {
        fprintf(stderr, "%s-ipc: bind %s: cannot allocate temp socket\n",
                MW_PRODUCT_SLUG, disp);
        goto fail;
    }
    if (fchmod(fd, 0666) != 0) {
        fprintf(stderr, "%s-ipc: fchmod %s: %s\n",
                MW_PRODUCT_SLUG, disp, strerror(errno));
        goto fail;
    }
    if (listen(fd, MW_IPC_BACKLOG) != 0) {
        fprintf(stderr, "%s-ipc: listen %s: %s\n",
                MW_PRODUCT_SLUG, disp, strerror(errno));
        goto fail;
    }

    for (attempt = 0; attempt < 8; attempt++) {
        struct stat st;

        if (fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISSOCK(st.st_mode)) {
                fprintf(stderr, "%s-ipc: %s exists and is not a socket\n",
                        MW_PRODUCT_SLUG, disp);
                errno = EEXIST;
                goto fail;
            }
            if (!have_ours || !path_matches_socket_at(dir_fd, tmp, &ours)) {
                /* Temp name was swapped by a racing writer; do not rename or
                 * unlink the foreign entry. */
                tmp_owned = 0;
                fprintf(stderr, "%s-ipc: temp socket for %s was replaced\n",
                        MW_PRODUCT_SLUG, disp);
                errno = EBUSY;
                goto fail;
            }
            old_st = st;
            have_old_st = 1;
            if (rename2_at(dir_fd, tmp, dir_fd, name, RENAME_EXCHANGE) != 0) {
                int saved = errno;

                if (saved == ENOSYS || saved == EINVAL ||
                    saved == EOPNOTSUPP)
                    goto legacy_fallback;
                if (saved == ENOENT)
                    continue;
                fprintf(stderr, "%s-ipc: replace %s: %s\n",
                        MW_PRODUCT_SLUG, disp, strerror(saved));
                goto fail;
            }
            /* Exchange put our socket at name and the displaced entry at tmp. */
            tmp_owned = 0;
            pending_swapback = 1;
            {
                struct stat moved, at_name;

                if (fstatat(dir_fd, tmp, &moved, AT_SYMLINK_NOFOLLOW) == 0) {
                    displaced_st = moved;
                    have_displaced = 1;
                }
                if (!have_displaced ||
                    fstatat(dir_fd, name, &at_name,
                            AT_SYMLINK_NOFOLLOW) != 0) {
                    fprintf(stderr, "%s-ipc: cannot verify %s publish\n",
                            MW_PRODUCT_SLUG, disp);
                    goto fail;
                }
                if (moved.st_dev != old_st.st_dev ||
                    moved.st_ino != old_st.st_ino ||
                    !S_ISSOCK(moved.st_mode)) {
                    /* Target changed between inspection and exchange: fail
                     * cleanup swaps back so the displaced entry is restored. */
                    fprintf(stderr,
                            "%s-ipc: raced replacement of %s; retry\n",
                            MW_PRODUCT_SLUG, disp);
                    errno = EBUSY;
                    goto fail;
                }
                if (!have_ours || at_name.st_dev != ours.st_dev ||
                    at_name.st_ino != ours.st_ino ||
                    !S_ISSOCK(at_name.st_mode)) {
                    /* A writer replaced name after our exchange. tmp is the
                     * inspected old stale socket (safe to remove); our socket
                     * is no longer published, so do not swap back over the
                     * newer entry. */
                    pending_swapback = 0;
                    if (path_matches_socket_at(dir_fd, tmp, &old_st))
                        (void)unlinkat(dir_fd, tmp, 0);
                    have_old_st = 0;
                    have_displaced = 0;
                    fprintf(stderr,
                            "%s-ipc: %s was replaced during publish\n",
                            MW_PRODUCT_SLUG, disp);
                    errno = EBUSY;
                    goto fail;
                }
            }
            if (!path_matches_socket_at(dir_fd, tmp, &old_st)) {
                fprintf(stderr, "%s-ipc: stale socket %s changed before unlink\n",
                        MW_PRODUCT_SLUG, disp);
                errno = EBUSY;
                goto fail;
            }
            if (unlinkat(dir_fd, tmp, 0) != 0) {
                int saved = errno;

                fprintf(stderr, "%s-ipc: unlink stale %s: %s\n",
                        MW_PRODUCT_SLUG, disp, strerror(saved));
                goto fail; /* fail cleanup swaps back and removes our socket */
            }
            pending_swapback = 0;
            have_old_st = 0;
            have_displaced = 0;
            published = 1;
            break;
        }
        if (errno != ENOENT) {
            fprintf(stderr, "%s-ipc: stat %s: %s\n",
                    MW_PRODUCT_SLUG, disp, strerror(errno));
            goto fail;
        }
        if (!have_ours || !path_matches_socket_at(dir_fd, tmp, &ours)) {
            tmp_owned = 0;
            fprintf(stderr, "%s-ipc: temp socket for %s was replaced\n",
                    MW_PRODUCT_SLUG, disp);
            errno = EBUSY;
            goto fail;
        }
        if (rename2_at(dir_fd, tmp, dir_fd, name, RENAME_NOREPLACE) == 0) {
            if (!have_ours || !path_matches_socket_at(dir_fd, name, &ours)) {
                fprintf(stderr, "%s-ipc: published %s was replaced\n",
                        MW_PRODUCT_SLUG, disp);
                errno = EBUSY;
                goto fail;
            }
            tmp_owned = 0;
            pending_swapback = 0;
            have_old_st = 0;
            published = 1;
            break;
        }
        if (errno == ENOENT || errno == EEXIST)
            continue; /* another writer appeared; inspect it on next pass */
        if (errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP)
            goto legacy_fallback;
        fprintf(stderr, "%s-ipc: publish %s: %s\n",
                MW_PRODUCT_SLUG, disp, strerror(errno));
        goto fail;
    }
    if (!published) {
        fprintf(stderr, "%s-ipc: %s changed while publishing\n",
                MW_PRODUCT_SLUG, disp);
        errno = EBUSY;
        goto fail;
    }
    server->fd = fd;
    server->sock_dev = ours.st_dev;
    server->sock_ino = ours.st_ino;
    server->sock_ino_set = 1;
    *out = server;
    if (lock_fd >= 0)
        (void)close(lock_fd);
    return MW_OK;

legacy_fallback:
    if (tmp_owned) {
        if (have_ours && path_matches_socket_at(dir_fd, tmp, &ours))
            (void)unlinkat(dir_fd, tmp, 0);
        tmp_owned = 0;
    }
    if (fd >= 0) {
        (void)close(fd);
        fd = -1;
    }
    if (server && server->dir_fd >= 0) {
        (void)close(server->dir_fd);
        server->dir_fd = -1;
    }
    free(server);
    {
        int n = snprintf(bind_tmp, sizeof bind_tmp, "/proc/self/fd/%d/%s",
                         dir_fd, name);
        mw_err result;

        if (n <= 0 || (size_t)n >= sizeof bind_tmp)
            result = MW_ERR_RANGE;
        else
            result = server_open_common(bind_tmp, disp, dir_fd, name, out);
        if (lock_fd >= 0)
            (void)close(lock_fd);
        return result;
    }

fail:
    if (pending_swapback) {
        struct stat cur;
        int name_ours = have_ours &&
            path_matches_socket_at(dir_fd, name, &ours);
        int tmp_displaced_ok = have_displaced &&
            fstatat(dir_fd, tmp, &cur, AT_SYMLINK_NOFOLLOW) == 0 &&
            cur.st_dev == displaced_st.st_dev &&
            cur.st_ino == displaced_st.st_ino;

        if (name_ours && tmp_displaced_ok &&
            rename2_at(dir_fd, tmp, dir_fd, name, RENAME_EXCHANGE) == 0) {
            if (have_ours && path_matches_socket_at(dir_fd, tmp, &ours))
                tmp_owned = 1;
        } else if (name_ours) {
            /* Swap-back could not be proven safe: remove our socket from name
             * only after re-verifying its inode; leave tmp untouched. */
            if (have_ours && path_matches_socket_at(dir_fd, name, &ours))
                (void)unlinkat(dir_fd, name, 0);
        }
        pending_swapback = 0;
    }
    if (tmp_owned) {
        if (have_ours && path_matches_socket_at(dir_fd, tmp, &ours))
            (void)unlinkat(dir_fd, tmp, 0);
        tmp_owned = 0;
    } else if (have_old_st) {
        /* If tmp still names the exact inspected stale socket, removing it
         * cannot delete a newer replacement. */
        struct stat cur;

        if (fstatat(dir_fd, tmp, &cur, AT_SYMLINK_NOFOLLOW) == 0 &&
            cur.st_dev == old_st.st_dev && cur.st_ino == old_st.st_ino &&
            S_ISSOCK(cur.st_mode))
            (void)unlinkat(dir_fd, tmp, 0);
    }
    if (fd >= 0)
        (void)close(fd);
    if (server) {
        if (server->dir_fd >= 0)
            (void)close(server->dir_fd);
        free(server);
    }
    if (lock_fd >= 0)
        (void)close(lock_fd);
    return MW_ERR_IO;
}

int mw_ipc_server_fd(const mw_ipc_server *server)
{
    return server ? server->fd : -1;
}

mw_err mw_ipc_server_accept_timeout(mw_ipc_server *server, int timeout_ms,
                                    mw_ipc_conn **out)
{
    struct pollfd pfd;
    int ready;
    int fd;
    mw_err rc;

    if (!server || !out)
        return MW_ERR_INVALID;
    *out = NULL;

    pfd.fd = server->fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    do {
        ready = poll(&pfd, 1, timeout_ms);
    } while (ready < 0 && errno == EINTR);
    if (ready == 0)
        return MW_ERR_TIMEOUT;
    if (ready < 0 || !(pfd.revents & POLLIN))
        return MW_ERR_IO;

    do {
        fd = accept4(server->fd, NULL, NULL, SOCK_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0)
        return MW_ERR_IO;

    /* The daemon already queues at most one frame per client in userspace;
     * keep the kernel send queue small too so POLLOUT backpressure applies
     * promptly instead of buffering replies for a slow reader. The kernel
     * may round/double/min-clamp the request, so this is an approximate cap;
     * the userspace one-frame queue remains the exact bound. */
    {
        int sndbuf = 4096;

        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf) !=
            0) {
            close(fd);
            return MW_ERR_IO;
        }
    }

    rc = conn_new(fd, out);
    if (rc != MW_OK)
        close(fd);
    return rc;
}

mw_err mw_ipc_server_accept(mw_ipc_server *server, mw_ipc_conn **out)
{
    return mw_ipc_server_accept_timeout(server, -1, out);
}

void mw_ipc_server_close(mw_ipc_server *server)
{
    if (!server)
        return;
    if (server->fd >= 0)
        close(server->fd);
    if (server->dir_fd >= 0) {
        int lock_fd = lock_socket_dir(server->dir_fd);
        struct stat st;

        if (lock_fd >= 0 && server->sock_ino_set && server->name[0] != '\0' &&
            fstatat(server->dir_fd, server->name, &st,
                    AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISSOCK(st.st_mode) && st.st_dev == server->sock_dev &&
            st.st_ino == server->sock_ino)
            (void)unlinkat(server->dir_fd, server->name, 0);
        if (lock_fd >= 0)
            (void)close(lock_fd);
        (void)close(server->dir_fd);
    } else if (server->sock_ino_set && server->parent_set &&
               server->path[0] != '\0') {
        char dirbuf[MW_IPC_SUN_MAX];
        const char *base = NULL;
        struct stat dst, st;
        int pfd = -1;
        int locked = 0;

        if (split_parent_path(server->path, dirbuf, sizeof dirbuf, &base)) {
            pfd = open(dirbuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (pfd >= 0 && flock(pfd, LOCK_EX | LOCK_NB) == 0) {
                locked = 1;
                if (fstat(pfd, &dst) == 0 &&
                    dst.st_dev == server->parent_dev &&
                    dst.st_ino == server->parent_ino &&
                    fstatat(pfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISSOCK(st.st_mode) &&
                    st.st_dev == server->sock_dev &&
                    st.st_ino == server->sock_ino)
                    (void)unlinkat(pfd, base, 0);
            }
            if (locked)
                (void)flock(pfd, LOCK_UN);
            if (pfd >= 0)
                (void)close(pfd);
        }
    }
    free(server);
}

static mw_err connect_error(int err)
{
    if (err == ENOENT || err == ECONNREFUSED)
        return MW_ERR_NOTFOUND;
    if (err == EACCES || err == EPERM)
        return MW_ERR_PERM;
    if (err == ETIMEDOUT)
        return MW_ERR_TIMEOUT;
    return MW_ERR_IO;
}

static mw_err connect_with_timeout(const char *path, int timeout_ms,
                                   mw_ipc_conn **out)
{
    struct sockaddr_un addr;
    socklen_t addr_len;
    size_t path_len;
    int fd, rc, flags;
    mw_err err;

    if (!path || !out || timeout_ms <= 0)
        return MW_ERR_INVALID;
    *out = NULL;
    path_len = strlen(path);
    if (path_len == 0 || path_len >= MW_IPC_SUN_MAX)
        return MW_ERR_RANGE;

    /* Nonblocking connect bounded by poll so a full accept queue cannot
     * stall the caller either. Clear O_NONBLOCK after connecting: send/recv
     * use the socket SO_*TIMEO timeout instead. */
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return MW_ERR_IO;
    make_addr(path, path_len, &addr, &addr_len);
    do {
        rc = connect(fd, (struct sockaddr *)&addr, addr_len);
    } while (rc != 0 && errno == EINTR);
    if (rc != 0 && errno == EINPROGRESS) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        int prc;

        do {
            prc = poll(&pfd, 1, timeout_ms);
        } while (prc < 0 && errno == EINTR);
        if (prc == 0) {
            close(fd);
            return MW_ERR_TIMEOUT;
        }
        if (prc < 0) {
            close(fd);
            return connect_error(errno);
        }
        {
            int soerr = 0;
            socklen_t slen = sizeof soerr;

            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0)
                soerr = errno;
            if (soerr != 0) {
                close(fd);
                return connect_error(soerr);
            }
        }
    } else if (rc != 0) {
        int saved = errno;

        close(fd);
        return connect_error(saved);
    }
    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        close(fd);
        return MW_ERR_IO;
    }
    err = conn_new(fd, out);
    if (err != MW_OK) {
        close(fd);
        return err;
    }
    (*out)->timeout_ms = timeout_ms;
    return MW_OK;
}

mw_err mw_ipc_client_connect_timeout(const char *path, int timeout_ms,
                                     mw_ipc_conn **out)
{
    return connect_with_timeout(path, timeout_ms, out);
}

mw_err mw_ipc_client_connect(const char *path, mw_ipc_conn **out)
{
    return connect_with_timeout(path, MW_IPC_TIMEOUT_SEC * 1000, out);
}

mw_err mw_ipc_conn_set_timeout_ms(mw_ipc_conn *conn, int timeout_ms)
{
    if (!conn || timeout_ms <= 0)
        return MW_ERR_INVALID;
    conn->timeout_ms = timeout_ms;
    return MW_OK;
}
int mw_ipc_conn_fd(const mw_ipc_conn *conn)
{
    return conn ? conn->fd : -1;
}

mw_err mw_ipc_conn_set_nonblocking(mw_ipc_conn *conn)
{
    int flags;

    if (!conn)
        return MW_ERR_INVALID;
    flags = fcntl(conn->fd, F_GETFL, 0);
    if (flags < 0 || fcntl(conn->fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return MW_ERR_IO;
    return MW_OK;
}

int mw_ipc_conn_has_pending_output(const mw_ipc_conn *conn)
{
    return conn && conn->out_off < conn->out_len;
}

mw_err mw_ipc_conn_flush(mw_ipc_conn *conn)
{
    ssize_t n;

    if (!conn)
        return MW_ERR_INVALID;
    while (conn->out_off < conn->out_len) {
        n = send(conn->fd, conn->out + conn->out_off,
                 conn->out_len - conn->out_off, MSG_NOSIGNAL);
        if (n > 0) {
            conn->out_off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return MW_ERR_TIMEOUT;
        return MW_ERR_IO;
    }
    free(conn->out);
    conn->out = NULL;
    conn->out_len = conn->out_off = 0;
    return MW_OK;
}

mw_err mw_ipc_conn_recv_nonblocking(mw_ipc_conn *conn, const void **body,
                                    size_t *len)
{
    ssize_t n;

    if (!conn || !body || !len)
        return MW_ERR_INVALID;
    *body = NULL;
    *len = 0;
    while (conn->header_used < sizeof conn->header) {
        n = recv(conn->fd, conn->header + conn->header_used,
                 sizeof conn->header - conn->header_used, 0);
        if (n > 0) {
            conn->header_used += (size_t)n;
            continue;
        }
        if (n == 0)
            return MW_ERR_IO;
        if (errno == EINTR)
            continue;
        return errno == EAGAIN || errno == EWOULDBLOCK ? MW_ERR_TIMEOUT : MW_ERR_IO;
    }
    if (get_u16(conn->header) != MW_IPC_FRAME_VERSION)
        return MW_ERR_PARSE;
    if (conn->body_len == 0)
        conn->body_len = get_u32(conn->header + 2);
    if (conn->body_len > MW_IPC_MAX_BODY)
        return MW_ERR_RANGE;
    if ((size_t)conn->body_len > conn->cap) {
        uint8_t *grown = mw_realloc_array(conn->buf, conn->body_len ?
                                          (size_t)conn->body_len : 1, 1);
        if (!grown)
            return MW_ERR_NOMEM;
        conn->buf = grown;
        conn->cap = conn->body_len ? (size_t)conn->body_len : 1;
    }
    while (conn->body_used < (size_t)conn->body_len) {
        n = recv(conn->fd, conn->buf + conn->body_used,
                 (size_t)conn->body_len - conn->body_used, 0);
        if (n > 0) {
            conn->body_used += (size_t)n;
            continue;
        }
        if (n == 0)
            return MW_ERR_IO;
        if (errno == EINTR)
            continue;
        return errno == EAGAIN || errno == EWOULDBLOCK ? MW_ERR_TIMEOUT : MW_ERR_IO;
    }
    *body = conn->buf;
    *len = conn->body_len;
    /* Reset framing for the next frame. The body pointer stays valid until
     * the next receive call or close because conn->buf is not freed here. */
    conn->header_used = 0;
    conn->body_len = 0;
    conn->body_used = 0;
    return MW_OK;
}

const mw_ipc_peer *mw_ipc_conn_peer(const mw_ipc_conn *conn)
{
    return conn ? &conn->peer : NULL;
}

int mw_ipc_conn_peer_trusted(const mw_ipc_conn *conn)
{
    (void)conn;
    return 1; /* Linux uses the daemon uid allow-list on peer.uid */
}

mw_err mw_ipc_conn_send(mw_ipc_conn *conn, const void *body, size_t len)
{
    uint8_t header[MW_IPC_HEADER];
    uint8_t *queued;
    mw_err rc;

    if (!conn)
        return MW_ERR_INVALID;
    if (len > MW_IPC_MAX_BODY)
        return MW_ERR_RANGE;
    if (len > 0 && !body)
        return MW_ERR_INVALID;

    put_u16(header, MW_IPC_FRAME_VERSION);
    put_u32(header + 2, (uint32_t)len);
    {
        int flags = fcntl(conn->fd, F_GETFL, 0);

        if (flags < 0)
            return MW_ERR_IO;
        if (flags & O_NONBLOCK) {
            /* The queue holds at most one frame: if it is still pending, this
             * frame is dropped and must be reported as such, not as "queued". */
            if (mw_ipc_conn_has_pending_output(conn))
                return MW_ERR_BUSY;
            if (len > SIZE_MAX - MW_IPC_HEADER)
                return MW_ERR_RANGE;
            queued = mw_calloc(MW_IPC_HEADER + len, 1);
            if (!queued)
                return MW_ERR_NOMEM;
            memcpy(queued, header, MW_IPC_HEADER);
            if (len > 0)
                memcpy(queued + MW_IPC_HEADER, body, len);
            conn->out = queued;
            conn->out_len = MW_IPC_HEADER + len;
            conn->out_off = 0;
            return mw_ipc_conn_flush(conn);
        }
        {
            int64_t deadline = (int64_t)mw_mono_ms() + (int64_t)conn->timeout_ms;

            rc = send_all(conn->fd, header, sizeof header, deadline);
            if (rc != MW_OK || len == 0)
                return rc;
            return send_all(conn->fd, body, len, deadline);
        }
    }
}

mw_err mw_ipc_conn_recv(mw_ipc_conn *conn, const void **body, size_t *len)
{
    uint8_t header[MW_IPC_HEADER];
    uint32_t size;
    mw_err rc;

    if (!conn || !body || !len)
        return MW_ERR_INVALID;
    *body = NULL;
    *len = 0;

    {
        int64_t deadline = (int64_t)mw_mono_ms() + (int64_t)conn->timeout_ms;

        rc = recv_all(conn->fd, header, sizeof header, deadline);
        if (rc != MW_OK)
            return rc;
        if (get_u16(header) != MW_IPC_FRAME_VERSION)
            return MW_ERR_PARSE;

        size = get_u32(header + 2);
        if (size > MW_IPC_MAX_BODY)
            return MW_ERR_RANGE;

        if ((size_t)size > conn->cap) {
            size_t want = size ? (size_t)size : 1;
            uint8_t *grown = mw_realloc_array(conn->buf, want, 1);
            if (!grown)
                return MW_ERR_NOMEM;
            conn->buf = grown;
            conn->cap = want;
        }

        if (size > 0) {
            rc = recv_all(conn->fd, conn->buf, size, deadline);
            if (rc != MW_OK)
                return rc;
        }
    }

    *body = conn->buf;
    *len = (size_t)size;
    return MW_OK;
}

void mw_ipc_conn_close(mw_ipc_conn *conn)
{
    if (!conn)
        return;
    if (conn->fd >= 0)
        close(conn->fd);
    free(conn->buf);
    free(conn->out);
    mw_memzero(conn, sizeof *conn);
    free(conn);
}
