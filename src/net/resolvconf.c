/* System resolver takeover: replace resolv.conf with one nameserver and put
 * the previous state back afterwards. Small on purpose: the file is the only
 * thing edited, and the backup makes a crash recoverable.
 *
 * A regular file is rewritten in place, not renamed over: inside containers
 * resolv.conf is often a bind mount, and rename() onto a mount point fails
 * (EBUSY). A crash mid-write can leave a partial file, but the backup written
 * first restores it on the next start. A symlink is replaced with a new file
 * (its target must not be touched: systemd-resolved owns it), so that case
 * uses a temporary name and renameat(). Every operation stays relative to an
 * open parent-directory descriptor and never follows resolver/backup symlinks. */

#define _DEFAULT_SOURCE

#include <mw/resolvconf.h>
#include <mw/branding.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#define MW_RC_MAGIC "MWRB1"
#define MW_RC_HDR   24 /* 5 magic, 1 kind, 2 reserved, 4 x 4 fields */

struct rc_state {
    int kind;
    unsigned mode;
    unsigned uid;
    unsigned gid;
    char *payload;
    size_t len;
};

static void put32(unsigned char *p, unsigned v)
{
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

static unsigned get32(const unsigned char *p)
{
    return (unsigned)p[0] | (unsigned)p[1] << 8 | (unsigned)p[2] << 16 |
           (unsigned)p[3] << 24;
}

static void state_free(struct rc_state *s)
{
    free(s->payload);
    s->payload = NULL;
    s->len = 0;
}

static mw_err fsync_dir(int dir_fd)
{
    return fsync(dir_fd) == 0 ? MW_OK : MW_ERR_IO;
}

/* Opens the parent directory component by component with O_NOFOLLOW, so a
 * symlinked path component cannot redirect resolver/backup operations. */
static int open_dir_walk(const char *dir)
{
    char comp[MW_RC_PATH_MAX];
    const char *p = dir;
    int fd;

    if (!dir || dir[0] == '\0')
        return -1;
    if (dir[0] == '/') {
        fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        p++;
    } else {
        fd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    }
    if (fd < 0)
        return -1;
    while (*p != '\0') {
        const char *end;
        size_t len;
        int next;

        while (*p == '/')
            p++;
        if (*p == '\0')
            break;
        end = p;
        while (*end != '\0' && *end != '/')
            end++;
        len = (size_t)(end - p);
        p = end;
        if (len >= sizeof comp) {
            (void)close(fd);
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(comp, p - len, len);
        comp[len] = '\0';
        if (strcmp(comp, ".") == 0)
            continue;
        if (strcmp(comp, "..") == 0) {
            (void)close(fd);
            errno = EINVAL;
            return -1;
        }
        next = openat(fd, comp,
                      O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            int saved = errno;

            (void)close(fd);
            errno = saved;
            return -1;
        }
        (void)close(fd);
        fd = next;
    }
    return fd;
}

/* 128-bit random suffix: a pre-created temp name cannot block writes or be
 * guessed by another process sharing an untrusted directory. */
static int temp_name(char *out, size_t cap)
{
    unsigned char rnd[16];
    size_t off = 0;
    char hex[33];
    int n;
    static const char digits[] = "0123456789abcdef";

    while (off < sizeof rnd) {
        ssize_t got = getrandom(rnd + off, sizeof rnd - off, 0);

        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            return 0;
        off += (size_t)got;
    }
    for (off = 0; off < sizeof rnd; off++) {
        hex[off * 2] = digits[rnd[off] >> 4];
        hex[off * 2 + 1] = digits[rnd[off] & 0x0f];
    }
    hex[sizeof rnd * 2] = '\0';
    n = snprintf(out, cap, ".%s-tmp-%ld-%s", MW_PRODUCT_SLUG,
                 (long)getpid(), hex);
    return n > 0 && (size_t)n < cap;
}

/* True when the directory entry named `name` still refers to the exact
 * inode captured in `want` (type, device and inode). Used before renaming or
 * unlinking temp paths so a swapped entry is never acted on (BUG-122). */
static int entry_matches_at(int dir_fd, const char *name,
                            const struct stat *want)
{
    struct stat st;

    if (!want)
        return 0;
    if (fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0)
        return 0;
    return (st.st_mode & S_IFMT) == (want->st_mode & S_IFMT) &&
           st.st_dev == want->st_dev && st.st_ino == want->st_ino;
}

/* Unlinks name only when it still matches want; returns 0 on success or when
 * the entry was already gone/foreign (foreign entries are left untouched). */
static int unlink_matching_at(int dir_fd, const char *name,
                              const struct stat *want)
{
    if (!entry_matches_at(dir_fd, name, want))
        return -1;
    return unlinkat(dir_fd, name, 0);
}

/* Removes leftover temp files from crashed runs of this product. Callers
 * hold the daemon/recovery serialization lock, so another live writer is not
 * expected; the current pid prefix is skipped defensively. Each candidate is
 * opened and verified by inode before the unlink so a raced replacement is
 * not deleted (BUG-122). */
static void sweep_stale_temps(int dir_fd)
{
    char prefix[64], own[80];
    int dupfd;
    DIR *dir;
    struct dirent *ent;
    int pn, o;

    pn = snprintf(prefix, sizeof prefix, ".%s-tmp-", MW_PRODUCT_SLUG);
    o = snprintf(own, sizeof own, ".%s-tmp-%ld-", MW_PRODUCT_SLUG,
                 (long)getpid());
    if (pn <= 0 || (size_t)pn >= sizeof prefix || o <= 0 ||
        (size_t)o >= sizeof own)
        return;
    dupfd = openat(dir_fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dupfd < 0)
        return;
    dir = fdopendir(dupfd);
    if (!dir) {
        (void)close(dupfd);
        return;
    }
    while ((ent = readdir(dir)) != NULL) {
        struct stat st;
        size_t len;
        int fd;

        if (strncmp(ent->d_name, prefix, (size_t)pn) != 0 ||
            strncmp(ent->d_name, own, (size_t)o) == 0)
            continue;
        len = strlen(ent->d_name);
        if (len <= (size_t)pn || len >= MW_RC_PATH_MAX)
            continue;
        fd = openat(dir_fd, ent->d_name,
                    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0)
            continue;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
            (st.st_uid != 0 && st.st_uid != geteuid()) || st.st_nlink != 1) {
            (void)close(fd);
            continue;
        }
        (void)close(fd);
        if (entry_matches_at(dir_fd, ent->d_name, &st))
            (void)unlinkat(dir_fd, ent->d_name, 0);
    }
    (void)closedir(dir);
}

/* Sets just the requested mode/owner on an open file while staying valid
 * under the daemon's reduced capability set (CAP_CHOWN but no CAP_FOWNER):
 * chmod while the file is still owned by root, then chown it back to the
 * recorded owner. The reverse order needs CAP_FOWNER after ownership moves
 * away from root. */
static int set_regular_owner_mode(int fd, mode_t mode, uid_t uid, gid_t gid)
{
    struct stat st;
    int mode_ok, owner_ok;

    if (fstat(fd, &st) != 0)
        return 0;
    mode_ok = (st.st_mode & 07777) == (mode & 07777);
    owner_ok = st.st_uid == uid && st.st_gid == gid;
    if (mode_ok && owner_ok)
        return 1;
    if (!owner_ok && uid == geteuid() && st.st_uid != geteuid()) {
        /* Taking ownership of a non-root-owned file: chown first so the
         * daemon owns it for the following chmod. */
        if (fchown(fd, uid, gid) != 0)
            return 0;
        return mode_ok || fchmod(fd, mode) == 0;
    }
    if (!mode_ok && fchmod(fd, mode) != 0)
        return 0;
    if (!owner_ok && fchown(fd, uid, gid) != 0)
        return 0;
    return 1;
}

/* Writes through an already-open regular fd and syncs the directory. Checking
 * fstat on that same fd closes the check-then-open/hardlink race; the final
 * path-identity check catches a concurrent atomic replacement so success is
 * never reported for an inode that is no longer at name. */
static mw_err write_regular_fd(int dir_fd, const char *name, int fd,
                               const void *data, size_t len,
                               unsigned mode, unsigned uid, unsigned gid)
{
    const unsigned char *p = data;
    size_t off = 0;
    struct stat st;
    int ok;

    if (fstat(fd, &st) != 0) {
        (void)close(fd);
        return MW_ERR_IO;
    }
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
        (void)close(fd);
        return MW_ERR_INVALID;
    }
    if (ftruncate(fd, 0) != 0) {
        (void)close(fd);
        return MW_ERR_IO;
    }
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        off += (size_t)n;
    }
    ok = off == len &&
         set_regular_owner_mode(fd, (mode_t)(mode & 07777), (uid_t)uid,
                                (gid_t)gid) &&
         fsync(fd) == 0;
    if (close(fd) != 0)
        ok = 0;
    if (!ok)
        return MW_ERR_IO;
    if (!entry_matches_at(dir_fd, name, &st))
        return MW_ERR_IO;
    return fsync_dir(dir_fd);
}

static mw_err write_temp_regular_at(int dir_fd, const char *name,
                                    const void *data, size_t len,
                                    unsigned mode, unsigned uid,
                                    unsigned gid);

/* A regular file owned by another user may be unwritable by the root daemon
 * once CAP_DAC_OVERRIDE is dropped. Replacing that entry via rename is the
 * only way to update it without broadening the capability set; bind mounts
 * reject the rename and still fail closed. */
static int foreign_regular_at(int dir_fd, const char *name)
{
    struct stat st;

    return fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
           S_ISREG(st.st_mode) && st.st_uid != geteuid();
}

/* Writes a regular file in place under dir_fd. O_NOFOLLOW rejects a swapped
 * symlink; fstat on the open fd rejects hardlinks before truncation. */
static mw_err write_regular_at(int dir_fd, const char *name, const void *data,
                               size_t len, unsigned mode, unsigned uid,
                               unsigned gid)
{
    int fd = openat(dir_fd, name,
                    O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
                    0600);

    if (fd < 0) {
        if (errno == EACCES && foreign_regular_at(dir_fd, name))
            return write_temp_regular_at(dir_fd, name, data, len, mode, uid,
                                         gid);
        return errno == ELOOP || errno == EISDIR ? MW_ERR_INVALID : MW_ERR_IO;
    }
    return write_regular_fd(dir_fd, name, fd, data, len, mode, uid, gid);
}

/* Writes a regular temporary file and renames it over name. Used for backup
 * creation and for replacing a symlink or missing target: the old target is
 * never followed or written through. */
static mw_err write_temp_regular_at(int dir_fd, const char *name,
                                    const void *data, size_t len, unsigned mode,
                                    unsigned uid, unsigned gid)
{
    char tmp[MW_RC_PATH_MAX];
    unsigned attempt;

    sweep_stale_temps(dir_fd);
    for (attempt = 0; attempt < 100; attempt++) {
        const unsigned char *p = data;
        size_t off = 0;
        struct stat st;
        struct stat cur;
        int fd;
        int ok;

        if (!temp_name(tmp, sizeof tmp))
            return MW_ERR_RANGE;
        fd = openat(dir_fd, tmp,
                    O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW |
                        O_NONBLOCK,
                    0600);
        if (fd < 0) {
            if (errno == EEXIST)
                continue;
            return MW_ERR_IO;
        }
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
            (void)close(fd);
            return MW_ERR_INVALID;
        }
        while (off < len) {
            ssize_t n = write(fd, p + off, len - off);

            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
            off += (size_t)n;
        }
        ok = off == len &&
             set_regular_owner_mode(fd, (mode_t)(mode & 07777), (uid_t)uid,
                                    (gid_t)gid) &&
             fsync(fd) == 0;
        if (close(fd) != 0)
            ok = 0;
        if (!ok) {
            (void)unlink_matching_at(dir_fd, tmp, &st);
            return MW_ERR_IO;
        }
        /* Revalidate the temp entry (inode, type, single link) after close
         * before publishing it over name; if it was swapped, leave the
         * foreign entry untouched and fail (BUG-122). */
        if (fstatat(dir_fd, tmp, &cur, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(cur.st_mode) || cur.st_nlink != 1 ||
            cur.st_dev != st.st_dev || cur.st_ino != st.st_ino)
            return MW_ERR_IO;
        if (renameat(dir_fd, tmp, dir_fd, name) != 0) {
            (void)unlink_matching_at(dir_fd, tmp, &st);
            return MW_ERR_IO;
        }
        if (!entry_matches_at(dir_fd, name, &st))
            return MW_ERR_IO;
        return fsync_dir(dir_fd);
    }
    return MW_ERR_IO;
}

static mw_err write_symlink_at(int dir_fd, const char *name, const char *target,
                               size_t len)
{
    char tmp[MW_RC_PATH_MAX];
    unsigned attempt;

    if (!target || strlen(target) != len || len == 0 ||
        len >= MW_RC_PATH_MAX)
        return MW_ERR_INVALID;
    sweep_stale_temps(dir_fd);
    for (attempt = 0; attempt < 100; attempt++) {
        struct stat st;

        if (!temp_name(tmp, sizeof tmp))
            return MW_ERR_RANGE;
        if (symlinkat(target, dir_fd, tmp) == 0) {
            if (fstatat(dir_fd, tmp, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
                !S_ISLNK(st.st_mode))
                return MW_ERR_IO;
            if (!entry_matches_at(dir_fd, tmp, &st))
                return MW_ERR_IO;
            if (renameat(dir_fd, tmp, dir_fd, name) != 0) {
                (void)unlink_matching_at(dir_fd, tmp, &st);
                return MW_ERR_IO;
            }
            if (!entry_matches_at(dir_fd, name, &st))
                return MW_ERR_IO;
            return fsync_dir(dir_fd);
        }
        if (errno != EEXIST)
            return MW_ERR_IO;
    }
    return MW_ERR_IO;
}

/* Reads max_len bytes from an already-open descriptor and closes it. */
static mw_err read_fd_all(int fd, size_t max_len, int strict_backup,
                          char **out, size_t *len, struct stat *st)
{
    unsigned char *buf;
    size_t off = 0;

    if (fstat(fd, st) != 0) {
        (void)close(fd);
        return MW_ERR_IO;
    }
    if (!S_ISREG(st->st_mode)) {
        (void)close(fd);
        return MW_ERR_INVALID;
    }
    if (strict_backup &&
        ((st->st_uid != 0 && st->st_uid != geteuid()) ||
         (st->st_mode & 07777) != 0600 || st->st_nlink != 1)) {
        (void)close(fd);
        return MW_ERR_INVALID;
    }
    if (st->st_size < 0 || (unsigned long long)st->st_size > max_len) {
        (void)close(fd);
        return MW_ERR_RANGE;
    }
    buf = malloc((size_t)st->st_size + 1);
    if (!buf) {
        (void)close(fd);
        return MW_ERR_NOMEM;
    }
    while (off < (size_t)st->st_size) {
        ssize_t n = read(fd, buf + off, (size_t)st->st_size - off);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        off += (size_t)n;
    }
    if (close(fd) != 0 || off != (size_t)st->st_size) {
        free(buf);
        return MW_ERR_IO;
    }
    buf[off] = '\0';
    *out = (char *)buf;
    *len = off;
    return MW_OK;
}

/* Reads a regular file descriptor-relative without following symlinks.
 * strict_backup additionally requires our private 0600, single-link backup
 * metadata and owner before reading any bytes. */
static mw_err read_file_at(int dir_fd, const char *name, size_t max_len,
                           int strict_backup, char **out, size_t *len,
                           struct stat *st)
{
    int fd = openat(dir_fd, name,
                    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);

    if (fd < 0) {
        if (errno == ENOENT)
            return MW_ERR_NOTFOUND;
        if (errno == ELOOP || errno == EISDIR)
            return MW_ERR_INVALID;
        return MW_ERR_IO;
    }
    return read_fd_all(fd, max_len, strict_backup, out, len, st);
}

/* Reads a symlink target relative to dir_fd; the final component is never
 * followed and its target is bounded consistently with backup validation. */
static mw_err read_symlink_at(int dir_fd, const char *name,
                              struct rc_state *out, const struct stat *st)
{
    char target[MW_RC_PATH_MAX];
    ssize_t n;

    n = readlinkat(dir_fd, name, target, sizeof target);
    if (n < 0)
        return errno == ENOENT ? MW_ERR_NOTFOUND : MW_ERR_IO;
    if (n <= 0)
        return MW_ERR_INVALID;
    if ((size_t)n >= sizeof target)
        return MW_ERR_RANGE;
    target[n] = '\0';
    out->payload = malloc((size_t)n + 1);
    if (!out->payload)
        return MW_ERR_NOMEM;
    memcpy(out->payload, target, (size_t)n + 1);
    out->len = (size_t)n;
    out->mode = (unsigned)(st->st_mode & 07777);
    out->uid = (unsigned)st->st_uid;
    out->gid = (unsigned)st->st_gid;
    out->kind = MW_RC_SYMLINK;
    return MW_OK;
}

/* Fills kind/mode/uid/gid/payload from what name currently is. Regular files
 * are opened once with O_NOFOLLOW and classified on that fd; only ELOOP goes
 * to readlinkat, so a regular/symlink swap cannot redirect the read. */
static mw_err read_state_fd(int dir_fd, const char *name, struct rc_state *out)
{
    struct stat st;
    int fd;
    mw_err err;

    memset(out, 0, sizeof *out);
    fd = openat(dir_fd, name,
                O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0) {
        char *data = NULL;
        size_t len = 0;

        err = read_fd_all(fd, MW_RC_PAYLOAD_MAX, 0, &data, &len, &st);
        if (err != MW_OK)
            return err;
        if (st.st_nlink != 1) {
            free(data);
            return MW_ERR_INVALID;
        }
        out->payload = data;
        out->len = len;
        out->mode = (unsigned)(st.st_mode & 07777);
        out->uid = (unsigned)st.st_uid;
        out->gid = (unsigned)st.st_gid;
        out->kind = MW_RC_FILE;
        return MW_OK;
    }
    if (errno == ENOENT) {
        out->kind = MW_RC_MISSING;
        return MW_OK;
    }
    if (errno == ELOOP) {
        if (fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0)
            return errno == ENOENT ? MW_ERR_NOTFOUND : MW_ERR_IO;
        if (!S_ISLNK(st.st_mode))
            return MW_ERR_INVALID;
        return read_symlink_at(dir_fd, name, out, &st);
    }
    if (errno == EISDIR)
        return MW_ERR_INVALID;
    return MW_ERR_IO;
}

static int is_ours_fd(int dir_fd, const char *name);

static mw_err apply_state_fd(int dir_fd, const char *name,
                             const struct rc_state *state,
                             int preserve_foreign_missing)
{
    switch (state->kind) {
    case MW_RC_MISSING:
        if (preserve_foreign_missing) {
            struct stat st;

            if (fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                if (!is_ours_fd(dir_fd, name))
                    return MW_OK; /* unrelated replacement: keep it */
            } else if (errno != ENOENT) {
                return MW_ERR_IO;
            }
        }
        if (unlinkat(dir_fd, name, 0) != 0 && errno != ENOENT)
            return MW_ERR_IO;
        return fsync_dir(dir_fd);
    case MW_RC_SYMLINK:
        return write_symlink_at(dir_fd, name, state->payload, state->len);
    case MW_RC_FILE:
        return write_regular_at(dir_fd, name, state->payload, state->len,
                                state->mode, state->uid, state->gid);
    default:
        return MW_ERR_INVALID;
    }
}

static mw_err save_backup_fd(int dir_fd, const char *backup_name,
                             const struct rc_state *state)
{
    unsigned char *buf;
    mw_err err;

    if (state->len > MW_RC_PAYLOAD_MAX)
        return MW_ERR_RANGE;
    buf = malloc(MW_RC_HDR + state->len);
    if (!buf)
        return MW_ERR_NOMEM;
    memcpy(buf, MW_RC_MAGIC, 5);
    buf[5] = (unsigned char)state->kind;
    buf[6] = 0;
    buf[7] = 0;
    put32(buf + 8, state->mode);
    put32(buf + 12, state->uid);
    put32(buf + 16, state->gid);
    put32(buf + 20, (unsigned)state->len);
    if (state->len > 0)
        memcpy(buf + MW_RC_HDR, state->payload, state->len);
    err = write_temp_regular_at(dir_fd, backup_name, buf, MW_RC_HDR + state->len,
                                0600, (unsigned)geteuid(),
                                (unsigned)getegid());
    free(buf);
    return err;
}

/* Removes the backup and syncs the directory. If the sync fails after the
 * unlink, recreate the backup from the retained state so callers can honestly
 * report that the backup is still available for retry. */
static mw_err remove_backup_sync(int dir_fd, const char *backup_name,
                                 const struct rc_state *state)
{
    if (unlinkat(dir_fd, backup_name, 0) != 0) {
        if (errno == ENOENT)
            return fsync_dir(dir_fd);
        return MW_ERR_IO;
    }
    if (fsync_dir(dir_fd) != MW_OK) {
        (void)save_backup_fd(dir_fd, backup_name, state);
        return MW_ERR_IO;
    }
    return MW_OK;
}

/* Loads a backup (kind/mode/uid/gid/payload) after validating that it is a
 * regular 0600 single-link file owned by root or this effective uid, never a
 * symlink. Group membership is deliberately not part of ownership (the service
 * group can differ from a root CLI recovery process). */
static mw_err load_backup_fd(int dir_fd, const char *backup_name,
                             struct rc_state *out)
{
    struct stat st;
    char *buf = NULL;
    size_t len = 0;
    unsigned kind;
    mw_err err;

    memset(out, 0, sizeof *out);
    err = read_file_at(dir_fd, backup_name, MW_RC_HDR + MW_RC_PAYLOAD_MAX, 1,
                       &buf, &len, &st);
    if (err != MW_OK)
        return err;
    if (len < MW_RC_HDR || memcmp(buf, MW_RC_MAGIC, 5) != 0 ||
        buf[6] != 0 || buf[7] != 0 ||
        (size_t)get32((unsigned char *)buf + 20) != len - MW_RC_HDR) {
        free(buf);
        return MW_ERR_PARSE;
    }
    kind = (unsigned char)buf[5];
    out->mode = get32((unsigned char *)buf + 8);
    out->uid = get32((unsigned char *)buf + 12);
    out->gid = get32((unsigned char *)buf + 16);
    out->len = len - MW_RC_HDR;
    if ((kind != MW_RC_MISSING && kind != MW_RC_FILE &&
         kind != MW_RC_SYMLINK) ||
        out->mode > 07777 || (kind == MW_RC_MISSING && out->len != 0) ||
        (kind == MW_RC_SYMLINK &&
         (out->len == 0 || out->len >= MW_RC_PATH_MAX ||
          memchr(buf + MW_RC_HDR, '\0', out->len) != NULL)) ||
        (kind == MW_RC_FILE && out->len > MW_RC_PAYLOAD_MAX)) {
        free(buf);
        return MW_ERR_PARSE;
    }
    out->kind = (int)kind;
    memmove(buf, buf + MW_RC_HDR, out->len);
    buf[out->len] = '\0';
    out->payload = buf;
    return MW_OK;
}

/* True when the regular file already carries our takeover marker. Symlinks and
 * non-regular files are never followed and return false. */
static int is_ours_fd(int dir_fd, const char *name)
{
    char head[256];
    struct stat st;
    ssize_t n;
    int fd;

    fd = openat(dir_fd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return 0;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return 0;
    }
    n = read(fd, head, sizeof head - 1);
    (void)close(fd);
    if (n <= 0)
        return 0;
    head[n] = '\0';
    return strstr(head, "# " MW_PRODUCT_SLUG ": DNS takeover") != NULL;
}

static int backup_present(int dir_fd, const char *backup_name)
{
    struct stat st;

    if (fstatat(dir_fd, backup_name, &st, AT_SYMLINK_NOFOLLOW) == 0)
        return 1;
    return errno == ENOENT ? 0 : -1;
}

/* Puts the marker in place. A symlink or missing target is replaced via a
 * temp file + renameat (never written through). A regular target is opened
 * once with O_NOFOLLOW and classified on that fd, then rewritten in place to
 * preserve bind-mounted files. */
static mw_err write_marker_fd(int dir_fd, const char *name, const char *data,
                              size_t len)
{
    int fd;

    fd = openat(dir_fd, name, O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0)
        return write_regular_fd(dir_fd, name, fd, data, len, 0644,
                                (unsigned)geteuid(), (unsigned)getegid());
    if (errno == ENOENT || errno == ELOOP ||
        (errno == EACCES && foreign_regular_at(dir_fd, name)))
        return write_temp_regular_at(dir_fd, name, data, len, 0644,
                                     (unsigned)geteuid(), (unsigned)getegid());
    return errno == EISDIR ? MW_ERR_INVALID : MW_ERR_IO;
}

static void state_from_rc(const mw_resolvconf *rc, struct rc_state *out)
{
    out->kind = rc->kind;
    out->mode = rc->mode;
    out->uid = rc->uid;
    out->gid = rc->gid;
    out->payload = rc->payload;
    out->len = rc->len;
}

static mw_err parse_path(mw_resolvconf *rc, const char *path)
{
    const char *slash;
    const char *base;
    size_t plen;
    int n;

    memset(rc, 0, sizeof *rc);
    rc->dir_fd = -1;
    if (!path || path[0] == '\0')
        return MW_ERR_INVALID;
    plen = strlen(path);
    if (plen > sizeof rc->path - strlen(MW_PRODUCT_SLUG) - 9)
        return MW_ERR_RANGE;
    slash = strrchr(path, '/');
    base = slash ? slash + 1 : path;
    if (base[0] == '\0' || strcmp(base, ".") == 0 || strcmp(base, "..") == 0)
        return MW_ERR_INVALID;
    if (strlen(base) >= sizeof rc->name ||
        (slash && (size_t)(slash - path) >= sizeof rc->dir))
        return MW_ERR_RANGE;
    if (slash) {
        size_t dlen = (size_t)(slash - path);

        if (dlen == 0) {
            n = snprintf(rc->dir, sizeof rc->dir, "/");
        } else {
            memcpy(rc->dir, path, dlen);
            rc->dir[dlen] = '\0';
            n = 1;
        }
    } else {
        n = snprintf(rc->dir, sizeof rc->dir, ".");
    }
    if (n < 0)
        return MW_ERR_RANGE;
    n = snprintf(rc->path, sizeof rc->path, "%s", path);
    if (n < 0 || (size_t)n >= sizeof rc->path)
        return MW_ERR_RANGE;
    n = snprintf(rc->name, sizeof rc->name, "%s", base);
    if (n < 0 || (size_t)n >= sizeof rc->name)
        return MW_ERR_RANGE;
    n = snprintf(rc->backup, sizeof rc->backup, "%s.%s-backup", path,
                 MW_PRODUCT_SLUG);
    if (n < 0 || (size_t)n >= sizeof rc->backup)
        return MW_ERR_RANGE;
    n = snprintf(rc->backup_name, sizeof rc->backup_name, "%s.%s-backup", base,
                 MW_PRODUCT_SLUG);
    if (n < 0 || (size_t)n >= sizeof rc->backup_name)
        return MW_ERR_RANGE;
    return MW_OK;
}

/* The shared tail of every takeover: refuse if one is already in progress,
 * save the original, then put the new bytes in place. */
static mw_err write_owned(mw_resolvconf *rc, const char *data, size_t len)
{
    struct rc_state state;
    mw_err err;
    int has;

    if (!rc || !rc->dir_open)
        return MW_ERR_INVALID;
    has = backup_present(rc->dir_fd, rc->backup_name);
    if (has < 0)
        return MW_ERR_IO;
    if (has)
        return MW_ERR_INVALID; /* a takeover is already in progress */
    if (is_ours_fd(rc->dir_fd, rc->name))
        return MW_ERR_INVALID; /* ours, but the original is unrecoverable */

    state_from_rc(rc, &state);
    err = save_backup_fd(rc->dir_fd, rc->backup_name, &state);
    if (err != MW_OK)
        return err;
    err = write_marker_fd(rc->dir_fd, rc->name, data, len);
    if (err != MW_OK) {
        mw_err restore = apply_state_fd(rc->dir_fd, rc->name, &state, 0);

        /* The write may have truncated or half-written the file: put the
         * captured original back before dropping the backup. */
        if (restore != MW_OK)
            return restore; /* backup stays for the next start to recover */
        if (remove_backup_sync(rc->dir_fd, rc->backup_name, &state) != MW_OK)
            return MW_ERR_IO; /* backup stays; a retry can still clean it */
    }
    return err;
}

mw_err mw_rc_point(mw_resolvconf *rc, const char *nameserver)
{
    char content[MW_RC_PATH_MAX + 256];
    struct in_addr v4;
    struct in6_addr v6;
    int n;

    if (!rc || !nameserver || rc->path[0] == '\0' || nameserver[0] == '\0')
        return MW_ERR_INVALID;
    /* resolv.conf is a line format: only a literal IPv4/IPv6 address. */
    if (strchr(nameserver, '%') != NULL ||
        (inet_pton(AF_INET, nameserver, &v4) != 1 &&
         inet_pton(AF_INET6, nameserver, &v6) != 1))
        return MW_ERR_INVALID;
    n = snprintf(content, sizeof content,
                 "# " MW_PRODUCT_SLUG ": DNS takeover active; the original is"
                 " restored when the daemon stops\n"
                 "nameserver %s\n", nameserver);
    if (n < 0 || (size_t)n >= sizeof content)
        return MW_ERR_RANGE;
    return write_owned(rc, content, (size_t)n);
}

mw_err mw_rc_write(mw_resolvconf *rc, const char *content)
{
    size_t len;

    if (!rc || !content || rc->path[0] == '\0')
        return MW_ERR_INVALID;
    len = strlen(content);
    if (len > MW_RC_PAYLOAD_MAX)
        return MW_ERR_RANGE;
    return write_owned(rc, content, len);
}

mw_err mw_rc_restore(mw_resolvconf *rc)
{
    struct rc_state state;
    mw_err err;

    if (!rc || rc->path[0] == '\0' || !rc->dir_open)
        return MW_ERR_INVALID;
    state_from_rc(rc, &state);
    err = apply_state_fd(rc->dir_fd, rc->name, &state, 1);
    if (err != MW_OK)
        return err;
    return remove_backup_sync(rc->dir_fd, rc->backup_name, &state);
}

/* Takes the product daemon lock for the recovery duration so a live daemon
 * cannot interleave and a concurrent daemon start waits/fails instead. The
 * run directory and lock file are created when missing (root after reboot),
 * matching the daemon's direct-start behavior. If the lock cannot be created
 * or acquired, recovery fails closed instead of touching resolver state
 * unlocked. */
static mw_err product_lock_acquire(int *out_fd)
{
    char dir[128];
    int dfd, fd, n;
    struct stat st;
    mode_t old_mask;

    *out_fd = -1;
    n = snprintf(dir, sizeof dir, "/run/%s", MW_PRODUCT_SLUG);
    if (n <= 0 || (size_t)n >= sizeof dir)
        return MW_ERR_RANGE;
    dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dfd < 0 && errno == ENOENT) {
        int run_fd = open("/run", O_RDONLY | O_DIRECTORY | O_CLOEXEC |
                                     O_NOFOLLOW);

        if (run_fd < 0)
            return MW_ERR_IO;
        old_mask = umask(0);
        n = mkdirat(run_fd, MW_PRODUCT_SLUG, 0755);
        (void)umask(old_mask);
        if (n != 0 && errno != EEXIST) {
            (void)close(run_fd);
            return MW_ERR_IO;
        }
        dfd = openat(run_fd, MW_PRODUCT_SLUG,
                     O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        {
            int saved = errno;

            (void)close(run_fd);
            errno = saved;
        }
    }
    if (dfd < 0)
        return MW_ERR_IO;
    /* Match the daemon's runtime-directory contract (BUG-109): owner
     * root/euid, no special bits, mode 0755 (migrating legacy 0750), so the
     * 0666 socket is reachable and the uid allow-list is the sole gate. */
    if (fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode) ||
        (st.st_uid != 0 && st.st_uid != geteuid()) ||
        (st.st_mode & 07000) != 0) {
        (void)close(dfd);
        return MW_ERR_IO;
    }
    if ((st.st_mode & 07777) == 0750) {
        if (fchmod(dfd, 0755) != 0 || fstat(dfd, &st) != 0) {
            (void)close(dfd);
            return MW_ERR_IO;
        }
    }
    if ((st.st_mode & 07777) != 0755) {
        (void)close(dfd);
        return MW_ERR_IO;
    }
    old_mask = umask(0);
    fd = openat(dfd, "daemon.lock",
                O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    (void)umask(old_mask);
    if (fd < 0 && errno == EACCES) {
        /* Legacy restrictive-umask lock (0400/0200): open read-only or
         * write-only, migrate permissions, then reopen normally. */
        int mfd = openat(dfd, "daemon.lock",
                         O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);

        if (mfd < 0 && errno == EACCES)
            mfd = openat(dfd, "daemon.lock",
                         O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (mfd >= 0) {
            struct stat mst;
            mode_t mmode;

            if (fstat(mfd, &mst) == 0 && S_ISREG(mst.st_mode) &&
                (mst.st_uid == 0 || mst.st_uid == geteuid()) &&
                mst.st_nlink == 1 && (mst.st_mode & 07000) == 0) {
                mmode = (mode_t)(mst.st_mode & 0777);
                if ((mmode == 0400 || mmode == 0200 || mmode == 0600 ||
                     mmode == 0640 || mmode == 0660) &&
                    fchmod(mfd, 0600) == 0) {
                    old_mask = umask(0);
                    fd = openat(dfd, "daemon.lock",
                                O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW |
                                    O_NONBLOCK,
                                0600);
                    (void)umask(old_mask);
                }
            }
            (void)close(mfd);
        }
    }
    if (fd < 0) {
        (void)close(dfd);
        return MW_ERR_IO;
    }
    {
        mode_t mode;

        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
            (st.st_uid != 0 && st.st_uid != geteuid()) ||
            st.st_nlink != 1 || (st.st_mode & 07000) != 0) {
            (void)close(fd);
            (void)close(dfd);
            return MW_ERR_IO;
        }
        mode = (mode_t)(st.st_mode & 0777);
        if (!(mode == 0600 || mode == 0640 || mode == 0660 ||
              mode == 0400 || mode == 0200) ||
            fchmod(fd, 0600) != 0 || fstat(fd, &st) != 0 ||
            !S_ISREG(st.st_mode) ||
            (st.st_uid != 0 && st.st_uid != geteuid()) ||
            st.st_nlink != 1 || (st.st_mode & 07000) != 0 ||
            (st.st_mode & 0777) != 0600) {
            (void)close(fd);
            (void)close(dfd);
            return MW_ERR_IO;
        }
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int saved = errno;

        (void)close(fd);
        (void)close(dfd);
        return saved == EWOULDBLOCK || saved == EAGAIN ? MW_ERR_BUSY :
                                                         MW_ERR_IO;
    }
    {
        struct stat pst;

        /* Re-anchor the locked inode to the still-open runtime directory
         * path after flock; a migration/reopen race cannot swap in a different
         * lock file unnoticed. */
        if (fstatat(dfd, "daemon.lock", &pst, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(pst.st_mode) || pst.st_dev != st.st_dev ||
            pst.st_ino != st.st_ino ||
            (pst.st_uid != 0 && pst.st_uid != geteuid()) ||
            pst.st_nlink != 1 || (pst.st_mode & 07000) != 0 ||
            (pst.st_mode & 0777) != 0600) {
            (void)close(fd);
            (void)close(dfd);
            return MW_ERR_IO;
        }
    }
    (void)close(dfd);
    *out_fd = fd;
    return MW_OK;
}

/* Standalone crash recovery for the CLI: refuses while the product daemon
 * lock is held, so it cannot interleave with a live takeover. Only touches
 * the target when a backup is present, validates it, restores it, removes
 * the backup and syncs the directory before reporting success. */
mw_err mw_rc_recover_locked(const char *path, int *recovered)
{
    mw_resolvconf rc;
    struct rc_state old;
    mw_err err;
    int has;

    if (recovered)
        *recovered = 0;
    err = parse_path(&rc, path);
    if (err != MW_OK)
        return err;
    rc.dir_fd = open_dir_walk(rc.dir);
    if (rc.dir_fd < 0)
        return errno == ENOENT ? MW_ERR_NOTFOUND : MW_ERR_IO;
    rc.dir_open = 1;
    has = backup_present(rc.dir_fd, rc.backup_name);
    if (has < 0) {
        err = MW_ERR_IO;
        goto done;
    }
    if (!has) {
        err = MW_OK;
        goto done;
    }
    sweep_stale_temps(rc.dir_fd);
    err = load_backup_fd(rc.dir_fd, rc.backup_name, &old);
    if (err == MW_OK) {
        err = apply_state_fd(rc.dir_fd, rc.name, &old, 1);
        if (err == MW_OK)
            err = remove_backup_sync(rc.dir_fd, rc.backup_name, &old);
        state_free(&old);
    }
    if (err == MW_OK && recovered)
        *recovered = 1;
done:
    mw_rc_free(&rc);
    return err;
}

mw_err mw_rc_lock_acquire(int *lock_fd)
{
    if (!lock_fd)
        return MW_ERR_INVALID;
    return product_lock_acquire(lock_fd);
}

void mw_rc_lock_release(int lock_fd)
{
    if (lock_fd >= 0)
        (void)close(lock_fd);
}

mw_err mw_rc_recover(const char *path, int *recovered)
{
    int lock_fd = -1;
    mw_err err;

    if (recovered)
        *recovered = 0;
    err = mw_rc_lock_acquire(&lock_fd);
    if (err != MW_OK)
        return err;
    err = mw_rc_recover_locked(path, recovered);
    mw_rc_lock_release(lock_fd);
    return err;
}

mw_err mw_rc_has_backup(const char *path, int *present)
{
    mw_resolvconf rc;
    mw_err err;
    int has;

    if (!present)
        return MW_ERR_INVALID;
    *present = 0;
    memset(&rc, 0, sizeof rc);
    rc.dir_fd = -1;
    err = parse_path(&rc, path);
    if (err != MW_OK)
        return err;
    rc.dir_fd = open_dir_walk(rc.dir);
    if (rc.dir_fd < 0)
        return errno == ENOENT ? MW_ERR_NOTFOUND : MW_ERR_IO;
    has = backup_present(rc.dir_fd, rc.backup_name);
    (void)close(rc.dir_fd);
    if (has < 0)
        return MW_ERR_IO;
    *present = has != 0;
    return MW_OK;
}

static void close_dir(mw_resolvconf *rc)
{
    if (rc->dir_open && rc->dir_fd >= 0)
        (void)close(rc->dir_fd);
    rc->dir_fd = -1;
    rc->dir_open = 0;
}

mw_err mw_rc_capture(mw_resolvconf *rc, const char *path)
{
    struct rc_state state;
    mw_err err;
    int has;

    if (!rc)
        return MW_ERR_INVALID;
    err = parse_path(rc, path);
    if (err != MW_OK)
        return err;
    rc->dir_fd = open_dir_walk(rc->dir);
    if (rc->dir_fd < 0) {
        err = errno == ENOENT ? MW_ERR_NOTFOUND : MW_ERR_IO;
        goto fail;
    }
    rc->dir_open = 1;
    has = backup_present(rc->dir_fd, rc->backup_name);
    if (has < 0) {
        err = MW_ERR_IO;
        goto fail;
    }
    if (has) {
        struct rc_state old;

        err = load_backup_fd(rc->dir_fd, rc->backup_name, &old);
        if (err != MW_OK) {
            state_free(&old);
            goto fail;
        }
        err = apply_state_fd(rc->dir_fd, rc->name, &old, 1);
        if (err == MW_OK)
            err = remove_backup_sync(rc->dir_fd, rc->backup_name, &old);
        state_free(&old);
        if (err != MW_OK)
            goto fail;
        rc->recovered = 1;
    }
    err = read_state_fd(rc->dir_fd, rc->name, &state);
    if (err != MW_OK) {
        state_free(&state);
        goto fail;
    }
    rc->kind = state.kind;
    rc->mode = state.mode;
    rc->uid = state.uid;
    rc->gid = state.gid;
    rc->payload = state.payload;
    rc->len = state.len;
    return MW_OK;

fail:
    close_dir(rc);
    free(rc->payload);
    memset(rc, 0, sizeof *rc);
    rc->dir_fd = -1;
    return err;
}

void mw_rc_free(mw_resolvconf *rc)
{
    if (!rc)
        return;
    free(rc->payload);
    close_dir(rc);
    memset(rc, 0, sizeof *rc);
    rc->dir_fd = -1;
}
