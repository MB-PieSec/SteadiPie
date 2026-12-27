#ifndef MW_TZ_MAP_H
#define MW_TZ_MAP_H

#include <mw/err.h>
#include <stddef.h>

/* IANA <-> Windows time-zone id mapping for the Windows daemon. Generated
 * from current CLDR windowsZones.xml plus tzdata Link aliases, so canonical
 * tzdata names and common legacy aliases both resolve. Pure data: safe on
 * either platform. Output is NUL-terminated; MW_ERR_RANGE when the output
 * buffer is too small and MW_ERR_NOTFOUND for an unmapped id. */
mw_err mw_tz_iana_to_windows(const char *iana, char *out, size_t cap);
mw_err mw_tz_windows_to_iana(const char *win, char *out, size_t cap);

/* Canonical spelling of a Windows zone key (case-insensitive lookup), or
 * MW_ERR_NOTFOUND when it is not in the mapping table. */
mw_err mw_tz_canonical_windows(const char *win, char *out, size_t cap);

#endif /* MW_TZ_MAP_H */
