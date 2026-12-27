#ifndef MW_FILE_IO_H
#define MW_FILE_IO_H

#include <mw/err.h>
#include <stddef.h>
#include <stdio.h>

/* Platform-backed read helpers shared by config/profile/rules/apps/history.
 * Paths are UTF-8 on both platforms (Win32 converts to UTF-16 and rejects
 * reparse points / untrusted file policy before reading). */

/* Opens an existing file for binary reading. Missing path -> MW_ERR_NOTFOUND. */
mw_err mw_file_open_read(const char *path, FILE **out);

/* Reads a whole file up to max_len bytes into a NUL-terminated heap buffer.
 * Missing -> MW_ERR_NOTFOUND; larger than max_len -> MW_ERR_RANGE. */
mw_err mw_file_read_all(const char *path, unsigned char **out, size_t *out_len,
                        size_t max_len);

/* Returns 1 when path currently exists, 0 otherwise. */
int mw_file_exists(const char *path);

#endif /* MW_FILE_IO_H */
