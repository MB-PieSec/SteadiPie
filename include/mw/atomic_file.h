#ifndef MW_ATOMIC_FILE_H
#define MW_ATOMIC_FILE_H

#include <mw/err.h>
#include <stddef.h>

/* Atomic file replacement shared by the settings/config/history saves
 * (BUG-009/048/052): create a unique O_EXCL/O_NOFOLLOW temp file in the target
 * directory with openat (mode 0600, close-on-exec), fsync it, rename it over
 * the target with renameat, then fsync the containing directory. The parent
 * directory is opened once, its metadata validated once, and that same dirfd
 * is used for temp creation, publish and cleanup; no path string is re-resolved
 * during the save. No pre-existing path is unlinked, so concurrent saves do
 * not collide. Every failure path closes fds and removes only the unique temp
 * file it created.
 *
 * Directory policy / ceiling: the parent directory (`.` for a path without a
 * slash, `/` for a root path) must exist, must not itself be a symlink, must
 * be a directory owned by root or the effective uid, and must not be
 * world-writable. Non-canonical parent forms that would defeat O_NOFOLLOW
 * (trailing slash other than `/`, final component `.`/`..`, except plain `.`
 * for a no-slash relative path) are rejected with MW_ERR_IO. Group-writable
 * parents are accepted because the trusted group is assumed not to race the
 * directory; mw_atomic_save validates the opened parent and returns MW_ERR_IO
 * before creating anything when policy fails. Symlinked ancestor components
 * are not resolved/rejected: callers must pass a trusted parent path that an
 * attacker cannot swap.
 *
 * Durability/failure semantics: MW_OK means the temp file was fsynced and
 * renamed and the parent directory fsync succeeded. Failures before rename
 * leave the target untouched and remove the temp file, returning MW_ERR_IO.
 * If the parent directory fsync fails after rename, the target is already
 * replaced but durability is unconfirmed; mw_atomic_save returns
 * MW_ERR_DURABILITY, closes all fds, and does not unlink the target. Callers
 * must treat MW_ERR_DURABILITY as a committed save with a warning.
 *
 * Windows backend: the parent is opened once with OPEN_REPARSE_POINT and must
 * be a non-reparse directory owned by the current user, SYSTEM or
 * Administrators, whose DACL grants no write access to Everyone, Anonymous,
 * Builtin Users or Authenticated Users. A unique CREATE_NEW temp file is
 * created under the validated directory handle's canonical path, receives a
 * protected private DACL, is flushed with FlushFileBuffers, and is renamed
 * with a handle-based replace; parent durability uses FlushFileBuffers on the
 * directory handle (returning MW_ERR_DURABILITY if only that final flush
 * fails). */
typedef mw_err (*mw_atomic_fill_fn)(int fd, void *ctx);

/* Writes all bytes, retrying on EINTR. MW_ERR_IO on any failure. */
mw_err mw_write_all_fd(int fd, const void *buf, size_t len);

/* Runs fill(fd, ctx) against a fresh temp file, fsyncs, closes and
 * renames it over path, then fsyncs the parent directory. On any failure
 * before rename the temp file is removed and the fd is closed before
 * returning MW_ERR_IO; after rename the fds are closed and either MW_OK or
 * MW_ERR_DURABILITY (target already replaced) is returned. */
mw_err mw_atomic_save(const char *path, mw_atomic_fill_fn fill, void *ctx);

/* Convenience form for whole-buffer payloads. */
mw_err mw_atomic_write(const char *path, const void *data, size_t len);

#endif
