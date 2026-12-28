#ifndef MW_WIN32_INTERNAL_H
#define MW_WIN32_INTERNAL_H

#include <mw/err.h>
#include <stddef.h>
#include <windows.h>

/* Internal Win32 helpers shared by atomic_file_win32.c, eventlog.c and
 * win_path.c. Not installed; UTF-8 at the boundary, UTF-16 for Win32 calls. */
mw_err mw_win_wide_alloc(const char *utf8, wchar_t **out);
mw_err mw_win_utf8_alloc(const wchar_t *wide, char **out);

/* Opens an existing directory with FILE_FLAG_OPEN_REPARSE_POINT and verifies
 * it is a non-reparse directory, its owner is the current user/SYSTEM/
 * Administrators, and its DACL grants no write access to Everyone, Anonymous,
 * Builtin Users or Authenticated Users. The handle has list/add/flush rights. */
mw_err mw_win_open_verified_dir(const char *path, HANDLE *out);

/* Validate one Windows path component: non-empty, not . or .., no path/
 * wildcard/ADS characters, no trailing dot/space, and no reserved device
 * name (CON, PRN, AUX, NUL, COM1-9, LPT1-9), case-insensitively. */
int mw_win_path_component_valid(const char *name);

/* Reject final reparse points and check owner/DACL policy on an open handle. */
mw_err mw_win_handle_owner_trusted(HANDLE h);
mw_err mw_win_handle_dacl_safe(HANDLE h);
mw_err mw_win_handle_not_reparse(HANDLE h);

/* Replace the object's DACL with SYSTEM + Administrators + current user full
 * control (protected; optionally inheritable for directories). The handle
 * must include WRITE_DAC and READ_CONTROL access. */
mw_err mw_win_set_private_dacl(HANDLE h, int inherit);

/* SYSTEM + Administrators only DACL with owner Administrators (no caller
 * user SID), for elevated-created markers the LocalSystem service reads. */
mw_err mw_win_set_admin_dacl(HANDLE h, int inherit);

/* Build a self-relative security descriptor with that protected private DACL
 * for SECURITY_ATTRIBUTES at creation. Caller frees with free(). */
mw_err mw_win_make_private_sd(SECURITY_DESCRIPTOR **sd_out, int inherit);

/* Final DOS path of an open handle (\\?\...), allocated; caller frees. */
mw_err mw_win_final_path(HANDLE h, wchar_t **out);

/* Join wide directory + relative UTF-8 leaf, allocated; caller frees. */
mw_err mw_win_join_wide_leaf(const wchar_t *dir, const char *leaf,
                             wchar_t **out);

#endif /* MW_WIN32_INTERNAL_H */
