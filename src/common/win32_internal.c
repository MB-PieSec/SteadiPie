#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "win32_internal.h"
#include <mw/mem.h>
#include <mw/win_path.h>
#include <aclapi.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

int mw_win_path_component_valid(const char *name)
{
    const char *p, *dot;
    char device[8];
    size_t n;

    if (!name || name[0] == '\0' || strcmp(name, ".") == 0 ||
        strcmp(name, "..") == 0)
        return 0;
    n = strlen(name);
    if (name[n - 1] == '.' || name[n - 1] == ' ')
        return 0;
    for (p = name; *p; p++) {
        unsigned char c = (unsigned char)*p;

        if (c < 0x20 || c == '<' || c == '>' || c == ':' || c == '"' ||
            c == '|' || c == '?' || c == '*' || c == '\\' || c == '/')
            return 0;
    }
    dot = strchr(name, '.');
    n = dot ? (size_t)(dot - name) : strlen(name);
    while (n > 0 && name[n - 1] == ' ')
        n--;
    if (n == 0 || n >= sizeof device)
        return 1;
    for (p = name; p < name + n; p++) {
        char c = *p;

        if (c >= 'a' && c <= 'z')
            c = (char)(c - 'a' + 'A');
        device[p - name] = c;
    }
    device[n] = '\0';
    if (strcmp(device, "CON") == 0 || strcmp(device, "PRN") == 0 ||
        strcmp(device, "AUX") == 0 || strcmp(device, "NUL") == 0 ||
        strcmp(device, "CLOCK$") == 0 || strcmp(device, "CONIN$") == 0 ||
        strcmp(device, "CONOUT$") == 0)
        return 0;
    if (n == 4 && (strncmp(device, "COM", 3) == 0 ||
                   strncmp(device, "LPT", 3) == 0) &&
        device[3] >= '1' && device[3] <= '9')
        return 0;
    /* Windows also treats COM/LPT followed by superscript 1/2/3 (UTF-8
     * C2 B9 / C2 B2 / C2 B3) as a reserved device name. */
    if (n == 5 && (strncmp(device, "COM", 3) == 0 ||
                   strncmp(device, "LPT", 3) == 0) &&
        (unsigned char)device[3] == 0xC2 &&
        ((unsigned char)device[4] == 0xB9 ||
         (unsigned char)device[4] == 0xB2 ||
         (unsigned char)device[4] == 0xB3))
        return 0;
    return 1;
}

static int sid_equals_wellknown(PSID sid, WELL_KNOWN_SID_TYPE type)
{
    BYTE buf[SECURITY_MAX_SID_SIZE];
    DWORD len = (DWORD)sizeof buf;

    if (!sid || !CreateWellKnownSid(type, NULL, (PSID)buf, &len))
        return 0;
    return EqualSid(sid, (PSID)buf) ? 1 : 0;
}

static mw_err current_user_sid_alloc(PSID *out)
{
    HANDLE token = NULL;
    BYTE buf[TOKEN_USER_MAX_SIZE];
    DWORD len = (DWORD)sizeof buf;
    TOKEN_USER *user = (TOKEN_USER *)buf;
    PSID copy;
    DWORD sid_len;

    *out = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return MW_ERR_IO;
    if (!GetTokenInformation(token, TokenUser, buf, len, &len)) {
        CloseHandle(token);
        return MW_ERR_IO;
    }
    sid_len = GetLengthSid(user->User.Sid);
    copy = mw_calloc(1, sid_len);
    if (!copy) {
        CloseHandle(token);
        return MW_ERR_NOMEM;
    }
    if (!CopySid(sid_len, copy, user->User.Sid)) {
        free(copy);
        CloseHandle(token);
        return MW_ERR_IO;
    }
    CloseHandle(token);
    *out = copy;
    return MW_OK;
}

mw_err mw_win_wide_alloc(const char *utf8, wchar_t **out)
{
    int n;
    wchar_t *buf;
    mw_err rc;

    if (!utf8 || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, NULL, 0);
    if (n <= 0)
        return MW_ERR_INVALID;
    buf = mw_calloc((size_t)n, sizeof *buf);
    if (!buf)
        return MW_ERR_NOMEM;
    rc = mw_win_utf8_to_wide(utf8, buf, (size_t)n);
    if (rc != MW_OK) {
        free(buf);
        return rc;
    }
    *out = buf;
    return MW_OK;
}

mw_err mw_win_utf8_alloc(const wchar_t *wide, char **out)
{
    int n;
    char *buf;
    mw_err rc;

    if (!wide || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1, NULL, 0,
                            NULL, NULL);
    if (n <= 0)
        return MW_ERR_INVALID;
    buf = mw_calloc((size_t)n, 1);
    if (!buf)
        return MW_ERR_NOMEM;
    rc = mw_win_wide_to_utf8(wide, buf, (size_t)n);
    if (rc != MW_OK) {
        free(buf);
        return rc;
    }
    *out = buf;
    return MW_OK;
}

mw_err mw_win_handle_not_reparse(HANDLE h)
{
    BY_HANDLE_FILE_INFORMATION info;

    if (h == INVALID_HANDLE_VALUE || !h)
        return MW_ERR_INVALID;
    if (!GetFileInformationByHandle(h, &info))
        return MW_ERR_IO;
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        return MW_ERR_PERM;
    return MW_OK;
}

mw_err mw_win_handle_owner_trusted(HANDLE h)
{
    PSID owner = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID user = NULL;
    DWORD rc;
    mw_err err = MW_ERR_PERM;

    if (!h || h == INVALID_HANDLE_VALUE)
        return MW_ERR_INVALID;
    rc = GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                         &owner, NULL, NULL, NULL, &sd);
    if (rc != ERROR_SUCCESS || !owner) {
        if (sd)
            LocalFree(sd);
        return MW_ERR_IO;
    }
    if (sid_equals_wellknown(owner, WinLocalSystemSid) ||
        sid_equals_wellknown(owner, WinBuiltinAdministratorsSid)) {
        err = MW_OK;
    } else if (current_user_sid_alloc(&user) == MW_OK) {
        if (EqualSid(owner, user))
            err = MW_OK;
        free(user);
    }
    LocalFree(sd);
    return err;
}

static int mask_has_write(DWORD mask)
{
    return (mask & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                    FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE |
                    WRITE_DAC | WRITE_OWNER | GENERIC_WRITE |
                    GENERIC_ALL)) != 0;
}

static int sid_is_trusted_writer(PSID sid, PSID user)
{
    return (user && EqualSid(sid, user)) ||
           sid_equals_wellknown(sid, WinLocalSystemSid) ||
           sid_equals_wellknown(sid, WinBuiltinAdministratorsSid);
}

mw_err mw_win_handle_dacl_safe(HANDLE h)
{
    PACL dacl = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    BY_HANDLE_FILE_INFORMATION info;
    PSID user = NULL;
    DWORD rc;
    ACL_SIZE_INFORMATION size;
    DWORD i;
    mw_err err = MW_OK;
    int is_dir;

    if (!h || h == INVALID_HANDLE_VALUE)
        return MW_ERR_INVALID;
    if (!GetFileInformationByHandle(h, &info))
        return MW_ERR_IO;
    is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    rc = GetSecurityInfo(h, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                         NULL, NULL, &dacl, NULL, &sd);
    if (rc != ERROR_SUCCESS) {
        if (sd)
            LocalFree(sd);
        return MW_ERR_IO;
    }
    if (!dacl) {
        LocalFree(sd);
        return MW_ERR_PERM; /* NULL DACL grants everyone full access */
    }
    if (current_user_sid_alloc(&user) != MW_OK) {
        LocalFree(sd);
        return MW_ERR_IO;
    }
    if (!GetAclInformation(dacl, &size, (DWORD)sizeof size,
                           AclSizeInformation))
        err = MW_ERR_IO;
    for (i = 0; err == MW_OK && i < size.AceCount; i++) {
        LPVOID ace_ptr = NULL;
        ACE_HEADER *hdr;

        if (!GetAce(dacl, i, &ace_ptr) || !ace_ptr) {
            err = MW_ERR_IO;
            break;
        }
        hdr = (ACE_HEADER *)ace_ptr;
        if (hdr->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
            hdr->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE ||
            hdr->AceType == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE) {
            err = MW_ERR_PERM;
            break;
        }
        if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE)
            continue;
        if ((hdr->AceFlags & INHERIT_ONLY_ACE) != 0 && !is_dir)
            continue;
        {
            ACCESS_ALLOWED_ACE *ace = (ACCESS_ALLOWED_ACE *)ace_ptr;
            PSID sid = (PSID)&ace->SidStart;

            if (mask_has_write(ace->Mask) &&
                !sid_is_trusted_writer(sid, user))
                err = MW_ERR_PERM;
        }
    }
    free(user);
    LocalFree(sd);
    return err;
}

mw_err mw_win_open_verified_dir(const char *path, HANDLE *out)
{
    wchar_t *wide = NULL;
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    mw_err rc;

    if (!path || !out)
        return MW_ERR_INVALID;
    *out = INVALID_HANDLE_VALUE;
    rc = mw_win_wide_alloc(path, &wide);
    if (rc != MW_OK)
        return rc;
    h = CreateFileW(wide, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES |
                           FILE_WRITE_ATTRIBUTES | FILE_ADD_FILE |
                           FILE_TRAVERSE | READ_CONTROL,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    NULL);
    free(wide);
    if (h == INVALID_HANDLE_VALUE)
        return MW_ERR_IO;
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        CloseHandle(h);
        return MW_ERR_IO;
    }
    rc = mw_win_handle_owner_trusted(h);
    if (rc == MW_OK)
        rc = mw_win_handle_dacl_safe(h);
    if (rc != MW_OK) {
        CloseHandle(h);
        return MW_ERR_IO;
    }
    *out = h;
    return MW_OK;
}

static mw_err build_private_acl(PACL *acl_out, int inherit, int include_user)
{
    PSID user = NULL;
    BYTE sys_buf[SECURITY_MAX_SID_SIZE];
    BYTE adm_buf[SECURITY_MAX_SID_SIZE];
    DWORD sys_len = (DWORD)sizeof sys_buf;
    DWORD adm_len = (DWORD)sizeof adm_buf;
    EXPLICIT_ACCESS_W ea[3];
    PACL acl = NULL;
    DWORD rc;
    mw_err err = MW_OK;
    size_t count = include_user ? 3 : 2;

    *acl_out = NULL;
    if (include_user && current_user_sid_alloc(&user) != MW_OK)
        return MW_ERR_IO;
    if (!CreateWellKnownSid(WinLocalSystemSid, NULL, (PSID)sys_buf,
                            &sys_len) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL,
                            (PSID)adm_buf, &adm_len)) {
        free(user);
        return MW_ERR_IO;
    }
    memset(ea, 0, sizeof ea);
    BuildTrusteeWithSidW(&ea[0].Trustee, include_user ? user
                                                      : (PSID)sys_buf);
    BuildTrusteeWithSidW(&ea[1].Trustee,
                         include_user ? (PSID)sys_buf : (PSID)adm_buf);
    if (include_user)
        BuildTrusteeWithSidW(&ea[2].Trustee, (PSID)adm_buf);
    for (size_t i = 0; i < count; i++) {
        ea[i].grfAccessPermissions = GENERIC_ALL;
        ea[i].grfAccessMode = SET_ACCESS;
        ea[i].grfInheritance = inherit ? SUB_CONTAINERS_AND_OBJECTS_INHERIT
                                       : NO_INHERITANCE;
    }
    rc = SetEntriesInAclW((ULONG)count, ea, NULL, &acl);
    if (rc != ERROR_SUCCESS)
        err = MW_ERR_IO;
    free(user);
    if (err != MW_OK)
        return err;
    *acl_out = acl;
    return MW_OK;
}

mw_err mw_win_set_private_dacl(HANDLE h, int inherit)
{
    PACL acl = NULL;
    DWORD rc;
    mw_err err;

    if (!h || h == INVALID_HANDLE_VALUE)
        return MW_ERR_INVALID;
    err = build_private_acl(&acl, inherit, 1);
    if (err != MW_OK)
        return err;
    rc = SetSecurityInfo(h, SE_FILE_OBJECT,
                         DACL_SECURITY_INFORMATION |
                             PROTECTED_DACL_SECURITY_INFORMATION,
                         NULL, NULL, acl, NULL);
    LocalFree(acl);
    return rc == ERROR_SUCCESS ? MW_OK : MW_ERR_IO;
}

/* SYSTEM + Administrators only, owner Administrators: for files written by an
 * elevated administrator that the LocalSystem service must trust. */
mw_err mw_win_set_admin_dacl(HANDLE h, int inherit)
{
    PACL acl = NULL;
    BYTE adm_buf[SECURITY_MAX_SID_SIZE];
    DWORD adm_len = (DWORD)sizeof adm_buf;
    DWORD rc;
    mw_err err;

    if (!h || h == INVALID_HANDLE_VALUE)
        return MW_ERR_INVALID;
    err = build_private_acl(&acl, inherit, 0);
    if (err != MW_OK)
        return err;
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL,
                            (PSID)adm_buf, &adm_len)) {
        LocalFree(acl);
        return MW_ERR_IO;
    }
    rc = SetSecurityInfo(h, SE_FILE_OBJECT,
                         OWNER_SECURITY_INFORMATION |
                             DACL_SECURITY_INFORMATION |
                             PROTECTED_DACL_SECURITY_INFORMATION,
                         (PSID)adm_buf, NULL, acl, NULL);
    LocalFree(acl);
    return rc == ERROR_SUCCESS ? MW_OK : MW_ERR_IO;
}

mw_err mw_win_make_private_sd(SECURITY_DESCRIPTOR **sd_out, int inherit)
{
    PACL acl = NULL;
    SECURITY_DESCRIPTOR abs_sd;
    DWORD len = 0;
    mw_err err;
    SECURITY_DESCRIPTOR *sd;

    if (!sd_out)
        return MW_ERR_INVALID;
    *sd_out = NULL;
    err = build_private_acl(&acl, inherit, 1);
    if (err != MW_OK)
        return err;
    if (!InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(&abs_sd, TRUE, acl, FALSE) ||
        !SetSecurityDescriptorControl(&abs_sd, SE_DACL_PROTECTED,
                                      SE_DACL_PROTECTED)) {
        LocalFree(acl);
        return MW_ERR_IO;
    }
    if (!MakeSelfRelativeSD(&abs_sd, NULL, &len) &&
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
        LocalFree(acl);
        return MW_ERR_IO;
    }
    sd = (SECURITY_DESCRIPTOR *)malloc(len);
    if (!sd) {
        LocalFree(acl);
        return MW_ERR_NOMEM;
    }
    if (!MakeSelfRelativeSD(&abs_sd, sd, &len)) {
        free(sd);
        LocalFree(acl);
        return MW_ERR_IO;
    }
    LocalFree(acl);
    *sd_out = sd;
    return MW_OK;
}

mw_err mw_win_final_path(HANDLE h, wchar_t **out)
{
    DWORD cap = 256;

    if (!h || h == INVALID_HANDLE_VALUE || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    for (;;) {
        wchar_t *buf = mw_calloc(cap, sizeof *buf);
        DWORD got;

        if (!buf)
            return MW_ERR_NOMEM;
        got = GetFinalPathNameByHandleW(h, buf, cap,
                                        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (got == 0) {
            free(buf);
            return MW_ERR_IO;
        }
        if (got < cap) {
            *out = buf;
            return MW_OK;
        }
        free(buf);
        if (got == UINT_MAX)
            return MW_ERR_RANGE;
        cap = got + 1;
    }
}

mw_err mw_win_join_wide_leaf(const wchar_t *dir, const char *leaf,
                             wchar_t **out)
{
    wchar_t *leaf_w = NULL;
    size_t dlen, llen, total;
    wchar_t *res;
    mw_err rc;

    if (!dir || !leaf || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    rc = mw_win_wide_alloc(leaf, &leaf_w);
    if (rc != MW_OK)
        return rc;
    dlen = wcslen(dir);
    llen = wcslen(leaf_w);
    if (dlen > (size_t)-1 - llen - 4) {
        free(leaf_w);
        return MW_ERR_RANGE;
    }
    total = dlen + 1 + llen + 1;
    res = mw_calloc(total, sizeof *res);
    if (!res) {
        free(leaf_w);
        return MW_ERR_NOMEM;
    }
    memcpy(res, dir, dlen * sizeof *res);
    if (dlen > 0 && dir[dlen - 1] != L'\\' && dir[dlen - 1] != L'/') {
        res[dlen] = L'\\';
        memcpy(res + dlen + 1, leaf_w, (llen + 1) * sizeof *res);
    } else {
        memcpy(res + dlen, leaf_w, (llen + 1) * sizeof *res);
    }
    free(leaf_w);
    *out = res;
    return MW_OK;
}
