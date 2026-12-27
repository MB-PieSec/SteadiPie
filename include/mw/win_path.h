#ifndef MW_WIN_PATH_H
#define MW_WIN_PATH_H

#include <mw/err.h>
#include <stddef.h>
#include <wchar.h>

/* Windows path/runtime policy. Paths at API boundaries are UTF-8;
 * conversion is strict and NUL-terminated. All buffers are caller-owned. */
mw_err mw_win_utf8_to_wide(const char *src, wchar_t *dst, size_t cap);
mw_err mw_win_wide_to_utf8(const wchar_t *src, char *dst, size_t cap);

/* Join a directory and a relative leaf with a backslash. An absolute or
 * drive-prefixed leaf, an empty part, "." or ".." is refused. */
mw_err mw_win_path_join(const char *base, const char *leaf, char *out,
                        size_t cap);

/* Return OK for an existing path whose final component is not a reparse
 * point/junction/symlink. Missing paths return MW_ERR_NOTFOUND. */
mw_err mw_win_path_check_not_reparse(const char *path);

/* Create a directory with a protected private DACL (SYSTEM, Administrators
 * and the current user have full control). An existing directory is accepted
 * only if it is a real directory owned by a trusted SID and its DACL is
 * tightened to the private DACL. */
mw_err mw_win_path_mkdir_private(const char *path);

/* Product path policy (UTF-8, absolute, no trailing slash):
 * machine data: %ProgramData%\<slug>
 * user data:    %LOCALAPPDATA%\<slug>
 * logs:         %ProgramData%\<slug>\logs
 * temp:         current user's temp directory. */
mw_err mw_win_paths_machine_data(char *out, size_t cap);
mw_err mw_win_paths_user_data(char *out, size_t cap);
mw_err mw_win_paths_logs(char *out, size_t cap);
mw_err mw_win_paths_temp(char *out, size_t cap);

#endif /* MW_WIN_PATH_H */
