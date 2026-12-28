/* Strict C99 build: expose POSIX file-type macros (S_ISSOCK). */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include <mw/err.h>
#include <mw/ipc.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdarg.h>
#include <sys/syscall.h>

#ifndef MW_TEST_TMP_DIR
#error "MW_TEST_TMP_DIR must be defined by CMake"
#endif

/* fchmod/listen fault injection for post-bind failure cleanup (BUG-023):
 * this binary links -Wl,--wrap=fchmod -Wl,--wrap=listen (see tests/CMakeLists.txt). */
int __real_fchmod(int fd, mode_t mode);
static int mw_test_fchmod_fail;

int __wrap_fchmod(int fd, mode_t mode)
{
    if (mw_test_fchmod_fail) {
        errno = EIO;
        return -1;
    }
    return __real_fchmod(fd, mode);
}

/* renameat2 fault injection for the EOPNOTSUPP legacy fallback (BUG-121).
 * ipc_linux.c is the only linked caller of the variadic syscall() wrapper. */
long __real_syscall(long number, ...);
static int mw_test_renameat2_errno;

long __wrap_syscall(long number, ...)
{
    va_list ap;
    int olddfd, newdfd;
    const char *oldname, *newname;
    unsigned flags;

    if (number != SYS_renameat2) {
        errno = ENOSYS;
        return -1;
    }
    va_start(ap, number);
    olddfd = va_arg(ap, int);
    oldname = va_arg(ap, const char *);
    newdfd = va_arg(ap, int);
    newname = va_arg(ap, const char *);
    flags = va_arg(ap, unsigned);
    va_end(ap);
    if (mw_test_renameat2_errno) {
        errno = mw_test_renameat2_errno;
        return -1;
    }
    return __real_syscall(number, olddfd, oldname, newdfd, newname, flags);
}

int __real_listen(int fd, int backlog);
static int mw_test_listen_fail;

int __wrap_listen(int fd, int backlog)
{
    if (mw_test_listen_fail) {
        errno = EIO;
        return -1;
    }
    return __real_listen(fd, backlog);
}

static int count_dir_entries(const char *path)
{
    DIR *d = opendir(path);
    struct dirent *ent;
    int n = 0;

    if (!d)
        return -1;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0 ||
            strcmp(ent->d_name, ".steadipie.ipc.lock") == 0)
            continue;
        n++;
    }
    (void)closedir(d);
    return n;
}

int main(void)
{
    char path[512];
    char default_path[128];
    mw_ipc_server *server = NULL;
    mw_ipc_conn *conn = NULL;
    const void *body = NULL;
    size_t len = 0;
    pid_t child;
    int status = 0;

    if (snprintf(path, sizeof path, "%s/test_ipc-%ld.sock", MW_TEST_TMP_DIR,
                 (long)getpid()) >= (int)sizeof path)
        return 1;
    MW_CHECK(mw_ipc_default_path(default_path, sizeof default_path) == MW_OK);
    MW_CHECK(strstr(default_path, "/daemon.sock") != NULL);

    /* A missing socket is distinguishable from other I/O failures. */
    MW_CHECK(mw_ipc_client_connect(MW_TEST_TMP_DIR "/no-such.sock", &conn) ==
             MW_ERR_NOTFOUND);
    MW_CHECK(conn == NULL);

    /* A non-socket at the path must be refused, not deleted. */
    {
        FILE *f = fopen(path, "w");
        mw_ipc_server *refused = NULL;
        struct stat st;

        MW_CHECK(f != NULL);
        if (f)
            fclose(f);
        MW_CHECK(mw_ipc_server_open(path, &refused) == MW_ERR_IO);
        MW_CHECK(refused == NULL);
        MW_CHECK(stat(path, &st) == 0 && S_ISREG(st.st_mode));
        unlink(path);
    }

    /* Post-bind failure cleanup (BUG-023): with fchmod failing, open must
     * fail and leave no socket path behind. */
    {
        mw_ipc_server *refused = NULL;
        struct stat st;

        mw_test_fchmod_fail = 1;
        MW_CHECK(mw_ipc_server_open(path, &refused) == MW_ERR_IO);
        MW_CHECK(refused == NULL);
        mw_test_fchmod_fail = 0;
        MW_CHECK(stat(path, &st) != 0 && errno == ENOENT);
    }

    MW_CHECK(mw_ipc_server_open(path, &server) == MW_OK);
    MW_CHECK(server != NULL);
    {
        struct stat st;

        MW_CHECK(stat(path, &st) == 0);
        MW_CHECK(S_ISSOCK(st.st_mode));
        MW_CHECK((st.st_mode & 0777) == 0666);
    }

    child = fork();
    if (child == 0) {
        /* Server side: one good exchange, then a bad-version frame. */
        mw_ipc_conn *peer = NULL;

        if (mw_ipc_server_accept(server, &peer) != MW_OK)
            _exit(2);
        if (mw_ipc_conn_recv(peer, &body, &len) != MW_OK)
            _exit(3);
        if (len != 5 || memcmp(body, "hello", 5) != 0)
            _exit(4);
        if (mw_ipc_conn_peer(peer)->uid != getuid())
            _exit(5);
        if (mw_ipc_conn_send(peer, "world", 5) != MW_OK)
            _exit(6);
        if (mw_ipc_conn_recv(peer, &body, &len) != MW_ERR_PARSE)
            _exit(7);
        mw_ipc_conn_close(peer);
        mw_ipc_server_close(server);
        _exit(0);
    }
    if (child < 0) {
        mw_ipc_server_close(server);
        return 1;
    }

    MW_CHECK(mw_ipc_client_connect(path, &conn) == MW_OK);
    MW_CHECK(conn != NULL);
    MW_CHECK(mw_ipc_conn_send(conn, "hello", 5) == MW_OK);
    MW_CHECK(mw_ipc_conn_recv(conn, &body, &len) == MW_OK);
    MW_CHECK(len == 5 && body != NULL && memcmp(body, "world", 5) == 0);

    {
        /* version 2 instead of MW_IPC_FRAME_VERSION: the server must reject it. */
        uint8_t bad[6] = { 0x00, 0x02, 0x00, 0x00, 0x00, 0x00 };

        MW_CHECK(write(mw_ipc_conn_fd(conn), bad, sizeof bad) ==
                 (ssize_t)sizeof bad);
    }

    mw_ipc_conn_close(conn);

    MW_CHECK(waitpid(child, &status, 0) == child);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        int step = WIFEXITED(status) ? WEXITSTATUS(status) : -1;

        fprintf(stderr, "ipc: server child failed at protocol step %d%s\n",
                step, step == 5 ? " (peer uid check)" : "");
    }
    MW_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    /* Slow-trickle client (BUG-018): a frame dribbled in over >2 s must
     * fail at the whole-message deadline, not succeed once every byte
     * finally arrives (the old per-recv timeout reset on each byte). */
    {
        char path2[512];
        mw_ipc_server *server2 = NULL;
        if (snprintf(path2, sizeof path2, "%s/test_ipc_slow-%ld.sock",
                     MW_TEST_TMP_DIR, (long)getpid()) >= (int)sizeof path2)
            return 1;

        MW_CHECK(mw_ipc_server_open(path2, &server2) == MW_OK);
        child = fork();
        if (child == 0) {
            mw_ipc_conn *peer = NULL;
            struct timespec t0, t1;
            mw_err rc;
            long elapsed_ms;

            if (mw_ipc_server_accept(server2, &peer) != MW_OK)
                _exit(2);
            (void)clock_gettime(CLOCK_MONOTONIC, &t0);
            rc = mw_ipc_conn_recv(peer, &body, &len);
            (void)clock_gettime(CLOCK_MONOTONIC, &t1);
            elapsed_ms = (long)(t1.tv_sec - t0.tv_sec) * 1000 +
                         (t1.tv_nsec - t0.tv_nsec) / 1000000;
            mw_ipc_conn_close(peer);
            mw_ipc_server_close(server2);
            _exit(rc == MW_ERR_TIMEOUT && elapsed_ms >= 1500 &&
                          elapsed_ms < 3500
                      ? 0
                      : 3);
        }
        MW_CHECK(child > 0);
        if (child > 0) {
            mw_ipc_conn *slow = NULL;
            uint8_t hdr[6] = { 0, 1, 0, 0, 0, 10 };
            int sent_ok = 1;
            int i;

            MW_CHECK(mw_ipc_client_connect(path2, &slow) == MW_OK);
            if (slow) {
                int fd = mw_ipc_conn_fd(slow);

                /* The server hanging up at its deadline must not kill
                 * this process with SIGPIPE; EPIPE below is the expected
                 * hangup once the deadline fires. */
                (void)signal(SIGPIPE, SIG_IGN);
                if (write(fd, hdr, sizeof hdr) != (ssize_t)sizeof hdr)
                    sent_ok = 0;
                for (i = 0; i < 10 && sent_ok; i++) {
                    struct timespec ts = { 0, 250000000L };
                    uint8_t byte = (uint8_t)('a' + i);
                    ssize_t w = write(fd, &byte, 1);

                    if (w < 0 && errno == EPIPE)
                        break;
                    if (w != 1)
                        sent_ok = 0;
                    (void)nanosleep(&ts, NULL);
                }
                mw_ipc_conn_close(slow);
            }
            MW_CHECK(sent_ok);
            MW_CHECK(waitpid(child, &status, 0) == child);
            MW_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        }
        mw_ipc_server_close(server2);
        (void)unlink(path2);
    }

    /* Nonblocking send with a full output queue (BUG-DRAFT-C10): a frame
     * dropped because another is still queued must be MW_ERR_BUSY, while
     * MW_ERR_TIMEOUT only means "queued, flush pending". */
    {
        char path3[512];
        mw_ipc_server *server3 = NULL;
        if (snprintf(path3, sizeof path3, "%s/test_ipc_busy-%ld.sock",
                     MW_TEST_TMP_DIR, (long)getpid()) >= (int)sizeof path3)
            return 1;
        mw_ipc_conn *client = NULL;
        mw_ipc_conn *peer = NULL;
        uint8_t big[MW_IPC_MAX_BODY];
        int sndbuf = 4096;
        mw_err rc;

        memset(big, 'x', sizeof big);
        MW_CHECK(mw_ipc_server_open(path3, &server3) == MW_OK);
        MW_CHECK(mw_ipc_client_connect(path3, &client) == MW_OK);
        MW_CHECK(mw_ipc_server_accept(server3, &peer) == MW_OK);
        if (client) {
            /* The peer never reads; a small send buffer guarantees the
             * full-size frame cannot be written in one go. */
            MW_CHECK(setsockopt(mw_ipc_conn_fd(client), SOL_SOCKET, SO_SNDBUF,
                                &sndbuf, sizeof sndbuf) == 0);
            MW_CHECK(mw_ipc_conn_set_nonblocking(client) == MW_OK);
            rc = mw_ipc_conn_send(client, big, sizeof big);
            MW_CHECK(rc == MW_ERR_TIMEOUT);
            MW_CHECK(mw_ipc_conn_has_pending_output(client));
            MW_CHECK(mw_ipc_conn_send(client, "y", 1) == MW_ERR_BUSY);
            MW_CHECK(mw_ipc_conn_has_pending_output(client));
        }
        mw_ipc_conn_close(client);
        mw_ipc_conn_close(peer);
        mw_ipc_server_close(server3);
        (void)unlink(path3);
    }

    /* Framed receive state resets after each frame (BUG-018): two frames in
     * one stream must yield "one" then "two", not the first frame twice. */
    {
        char path4[512];
        mw_ipc_server *server4 = NULL;
        if (snprintf(path4, sizeof path4, "%s/test_ipc_frames-%ld.sock",
                     MW_TEST_TMP_DIR, (long)getpid()) >= (int)sizeof path4)
            return 1;
        mw_ipc_conn *client4 = NULL;
        mw_ipc_conn *peer4 = NULL;
        const void *b1 = NULL;
        const void *b2 = NULL;
        size_t l1 = 0;
        size_t l2 = 0;

        MW_CHECK(mw_ipc_server_open(path4, &server4) == MW_OK);
        MW_CHECK(mw_ipc_client_connect(path4, &client4) == MW_OK);
        MW_CHECK(mw_ipc_server_accept(server4, &peer4) == MW_OK);
        if (client4 && peer4) {
            MW_CHECK(mw_ipc_conn_set_nonblocking(peer4) == MW_OK);
            MW_CHECK(mw_ipc_conn_send(client4, "one", 3) == MW_OK);
            MW_CHECK(mw_ipc_conn_send(client4, "two", 3) == MW_OK);
            MW_CHECK(mw_ipc_conn_recv_nonblocking(peer4, &b1, &l1) == MW_OK);
            MW_CHECK(l1 == 3 && b1 && memcmp(b1, "one", 3) == 0);
            MW_CHECK(mw_ipc_conn_recv_nonblocking(peer4, &b2, &l2) == MW_OK);
            MW_CHECK(l2 == 3 && b2 && memcmp(b2, "two", 3) == 0);
            MW_CHECK(mw_ipc_conn_recv_nonblocking(peer4, &b1, &l1) ==
                     MW_ERR_TIMEOUT);
        }
        mw_ipc_conn_close(client4);
        mw_ipc_conn_close(peer4);
        mw_ipc_server_close(server4);
        (void)unlink(path4);
    }

    /* Descriptor-relative socket open: stale socket unlink, bind and close
     * cleanup stay anchored to the validated directory fd; a non-socket is
     * refused without deletion. */
    {
        char dtmpl[] = MW_TEST_TMP_DIR "/ipc-at-XXXXXX";
        char sock_path[512], shown[512], legacy_path[512];
        char *dpath = mkdtemp(dtmpl);
        int dfd, ffd;
        struct stat st;
        mw_ipc_server *server5 = NULL;
        mw_ipc_server *serverL = NULL;
        mw_ipc_conn *client5 = NULL;
        mw_ipc_conn *peer5 = NULL;

        MW_CHECK(dpath != NULL);
        if (dpath) {
            dfd = open(dpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            MW_CHECK(dfd >= 0);
            (void)snprintf(sock_path, sizeof sock_path, "%s/daemon.sock",
                           dpath);
            (void)snprintf(shown, sizeof shown, "%s", sock_path);
            ffd = openat(dfd, "not-socket", O_WRONLY | O_CREAT | O_EXCL,
                         0600);
            MW_CHECK(ffd >= 0);
            if (ffd >= 0)
                (void)close(ffd);
            MW_CHECK(mw_ipc_server_open_at(dfd, "not-socket", shown,
                                           &server5) == MW_ERR_IO);
            MW_CHECK(server5 == NULL);
            MW_CHECK(fstatat(dfd, "not-socket", &st, AT_SYMLINK_NOFOLLOW) ==
                     0 && S_ISREG(st.st_mode));
            MW_CHECK(unlinkat(dfd, "not-socket", 0) == 0);
            MW_CHECK(mw_ipc_server_open_at(dfd, "a/b", shown, &server5) ==
                     MW_ERR_INVALID);
            /* Pre-existing stale socket is replaced atomically by the new
             * listening socket; no temp names remain in the directory. */
            {
                struct sockaddr_un old_un;
                struct stat before, after;
                int sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);

                MW_CHECK(sfd >= 0);
                memset(&old_un, 0, sizeof old_un);
                old_un.sun_family = AF_UNIX;
                MW_CHECK(strlen(sock_path) < sizeof old_un.sun_path);
                if (strlen(sock_path) < sizeof old_un.sun_path)
                    memcpy(old_un.sun_path, sock_path, strlen(sock_path) + 1);
                MW_CHECK(bind(sfd, (struct sockaddr *)&old_un,
                              sizeof old_un) == 0);
                (void)close(sfd);
                MW_CHECK(fstatat(dfd, "daemon.sock", &before,
                                 AT_SYMLINK_NOFOLLOW) == 0 &&
                         S_ISSOCK(before.st_mode));
                MW_CHECK(mw_ipc_server_open_at(dfd, "daemon.sock", shown,
                                               &server5) == MW_OK);
                MW_CHECK(fstatat(dfd, "daemon.sock", &after,
                                 AT_SYMLINK_NOFOLLOW) == 0 &&
                         S_ISSOCK(after.st_mode) &&
                         (after.st_dev != before.st_dev ||
                          after.st_ino != before.st_ino));
                MW_CHECK(count_dir_entries(dpath) == 1);
            }
            MW_CHECK(mw_ipc_client_connect(sock_path, &client5) == MW_OK);
            MW_CHECK(mw_ipc_server_accept(server5, &peer5) == MW_OK);
            MW_CHECK(mw_ipc_conn_send(client5, "at", 2) == MW_OK);
            MW_CHECK(mw_ipc_conn_recv(peer5, &body, &len) == MW_OK &&
                     len == 2 && memcmp(body, "at", 2) == 0);
            mw_ipc_conn_close(client5);
            mw_ipc_conn_close(peer5);
            mw_ipc_server_close(server5);
            server5 = NULL;
            MW_CHECK(fstatat(dfd, "daemon.sock", &st, AT_SYMLINK_NOFOLLOW) !=
                     0 && errno == ENOENT);

            /* Close must not delete a newer socket published at the same
             * name by an external writer after open. */
            {
                struct sockaddr_un un;
                struct stat before, after;
                int sfd;

                MW_CHECK(mw_ipc_server_open_at(dfd, "daemon.sock", shown,
                                               &server5) == MW_OK);
                MW_CHECK(unlinkat(dfd, "daemon.sock", 0) == 0);
                sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
                MW_CHECK(sfd >= 0);
                memset(&un, 0, sizeof un);
                un.sun_family = AF_UNIX;
                if (strlen(sock_path) < sizeof un.sun_path)
                    memcpy(un.sun_path, sock_path, strlen(sock_path) + 1);
                MW_CHECK(bind(sfd, (struct sockaddr *)&un, sizeof un) == 0);
                MW_CHECK(fstatat(dfd, "daemon.sock", &before,
                                 AT_SYMLINK_NOFOLLOW) == 0);
                mw_ipc_server_close(server5);
                server5 = NULL;
                MW_CHECK(fstatat(dfd, "daemon.sock", &after,
                                 AT_SYMLINK_NOFOLLOW) == 0 &&
                         S_ISSOCK(after.st_mode) &&
                         after.st_dev == before.st_dev &&
                         after.st_ino == before.st_ino);
                (void)close(sfd);
                MW_CHECK(unlinkat(dfd, "daemon.sock", 0) == 0);
            }

            /* BUG-121: renameat2 EOPNOTSUPP must take the legacy fallback
             * path and still publish a working listening socket. */
            {
                mw_ipc_server *fallback = NULL;
                mw_ipc_conn *fc = NULL;
                mw_ipc_conn *fp = NULL;

                mw_test_renameat2_errno = EOPNOTSUPP;
                MW_CHECK(mw_ipc_server_open_at(dfd, "fallback.sock", shown,
                                               &fallback) == MW_OK);
                mw_test_renameat2_errno = 0;
                MW_CHECK(fallback != NULL);
                if (fallback) {
                    (void)snprintf(sock_path, sizeof sock_path,
                                   "%s/fallback.sock", dpath);
                    MW_CHECK(mw_ipc_client_connect(sock_path, &fc) == MW_OK);
                    MW_CHECK(mw_ipc_server_accept(fallback, &fp) == MW_OK);
                    MW_CHECK(mw_ipc_conn_send(fc, "fb", 2) == MW_OK);
                    MW_CHECK(mw_ipc_conn_recv(fp, &body, &len) == MW_OK &&
                             len == 2 && memcmp(body, "fb", 2) == 0);
                    mw_ipc_conn_close(fc);
                    mw_ipc_conn_close(fp);
                    mw_ipc_server_close(fallback);
                    MW_CHECK(fstatat(dfd, "fallback.sock", &st,
                                     AT_SYMLINK_NOFOLLOW) != 0 &&
                             errno == ENOENT);
                }
                (void)snprintf(sock_path, sizeof sock_path, "%s/daemon.sock",
                               dpath);
            }

            /* The retained runtime-directory fd is close-on-exec: an exec'd
             * child must not inherit a descriptor naming dpath. */
            {
                int pfd[2];
                pid_t child;
                int wst = 0;
                ssize_t got;
                char out[2048];

                MW_CHECK(pipe(pfd) == 0);
                MW_CHECK(mw_ipc_server_open_at(dfd, "daemon.sock", shown,
                                               &server5) == MW_OK);
                child = fork();
                if (child == 0) {
                    (void)close(pfd[0]);
                    (void)dup2(pfd[1], STDOUT_FILENO);
                    (void)close(pfd[1]);
                    execl("/bin/sh", "sh", "-c",
                          "for f in /proc/self/fd/*; do "
                          "readlink \"$f\" 2>/dev/null; done; exit 0",
                          (char *)NULL);
                    _exit(127);
                }
                MW_CHECK(child > 0);
                (void)close(pfd[1]);
                got = read(pfd[0], out, sizeof out - 1);
                (void)close(pfd[0]);
                if (got < 0)
                    got = 0;
                out[got] = '\0';
                MW_CHECK(waitpid(child, &wst, 0) == child);
                MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
                MW_CHECK(strstr(out, dpath) == NULL);
                mw_ipc_server_close(server5);
                server5 = NULL;
            }

            /* Legacy path-based close has the same inode check. */
            {
                struct sockaddr_un un;
                struct stat after;
                int sfd;

                (void)snprintf(legacy_path, sizeof legacy_path,
                               "%s/legacy.sock", dpath);
                MW_CHECK(mw_ipc_server_open(legacy_path, &serverL) == MW_OK);
                MW_CHECK(unlink(legacy_path) == 0);
                sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
                MW_CHECK(sfd >= 0);
                memset(&un, 0, sizeof un);
                un.sun_family = AF_UNIX;
                if (strlen(legacy_path) < sizeof un.sun_path)
                    memcpy(un.sun_path, legacy_path, strlen(legacy_path) + 1);
                MW_CHECK(bind(sfd, (struct sockaddr *)&un, sizeof un) == 0);
                mw_ipc_server_close(serverL);
                serverL = NULL;
                MW_CHECK(lstat(legacy_path, &after) == 0 &&
                         S_ISSOCK(after.st_mode));
                (void)close(sfd);
                MW_CHECK(unlink(legacy_path) == 0);
            }

            /* fchmod/listen failure in open_at must remove the temp socket. */
            {
                mw_test_fchmod_fail = 1;
                MW_CHECK(mw_ipc_server_open_at(dfd, "daemon.sock", shown,
                                               &server5) == MW_ERR_IO);
                MW_CHECK(server5 == NULL);
                mw_test_fchmod_fail = 0;
                MW_CHECK(count_dir_entries(dpath) == 0);

                mw_test_listen_fail = 1;
                MW_CHECK(mw_ipc_server_open_at(dfd, "daemon.sock", shown,
                                               &server5) == MW_ERR_IO);
                MW_CHECK(server5 == NULL);
                mw_test_listen_fail = 0;
                MW_CHECK(count_dir_entries(dpath) == 0);
            }

            /* Close must not unlink while another open file description
             * holds the socket lock file (dirfd path). */
            {
                struct stat before, after;
                int lockfd;

                MW_CHECK(mw_ipc_server_open_at(dfd, "daemon.sock", shown,
                                               &server5) == MW_OK);
                lockfd = openat(dfd, ".steadipie.ipc.lock",
                                O_RDWR | O_CLOEXEC);
                MW_CHECK(lockfd >= 0);
                if (lockfd >= 0) {
                    MW_CHECK(flock(lockfd, LOCK_EX | LOCK_NB) == 0);
                    MW_CHECK(fstatat(dfd, "daemon.sock", &before,
                                     AT_SYMLINK_NOFOLLOW) == 0 &&
                             S_ISSOCK(before.st_mode));
                    mw_ipc_server_close(server5);
                    server5 = NULL;
                    MW_CHECK(fstatat(dfd, "daemon.sock", &after,
                                     AT_SYMLINK_NOFOLLOW) == 0 &&
                             S_ISSOCK(after.st_mode) &&
                             after.st_dev == before.st_dev &&
                             after.st_ino == before.st_ino);
                    (void)flock(lockfd, LOCK_UN);
                    MW_CHECK(close(lockfd) == 0);
                    MW_CHECK(unlinkat(dfd, "daemon.sock", 0) == 0);
                } else {
                    mw_ipc_server_close(server5);
                    server5 = NULL;
                    (void)unlinkat(dfd, "daemon.sock", 0);
                }
            }

            /* Legacy path close takes the parent-directory flock too. */
            {
                struct stat after;
                int lockfd;

                MW_CHECK(mw_ipc_server_open(legacy_path, &serverL) == MW_OK);
                lockfd = open(dpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                MW_CHECK(lockfd >= 0);
                if (lockfd >= 0) {
                    MW_CHECK(flock(lockfd, LOCK_EX | LOCK_NB) == 0);
                    mw_ipc_server_close(serverL);
                    serverL = NULL;
                    MW_CHECK(lstat(legacy_path, &after) == 0 &&
                             S_ISSOCK(after.st_mode));
                    (void)flock(lockfd, LOCK_UN);
                    MW_CHECK(close(lockfd) == 0);
                } else {
                    mw_ipc_server_close(serverL);
                    serverL = NULL;
                }
                MW_CHECK(unlink(legacy_path) == 0);
            }
            (void)close(dfd);
            {
                char lockpath[1024];
                (void)snprintf(lockpath, sizeof lockpath,
                               "%s/.steadipie.ipc.lock", dpath);
                (void)unlink(lockpath);
            }
            MW_CHECK(rmdir(dpath) == 0);
        }
    }

    mw_ipc_server_close(server);
    return mw_test_failures ? 1 : 0;
}
