#ifndef MW_PROFILE_H
#define MW_PROFILE_H

#include <mw/err.h>
#include <mw/ipc_proto.h>
#include <mw/ipcheck.h>
#include <stddef.h>

/* Identity profiles (F11). A profile bundles what the app expects to be true:
 * an IP/region, a timezone mode and a locale. Rules (F7) map sites and apps to
 * a profile; nothing enforces these values yet (M8/M9/M10 do).
 *
 * File and IPC format, one profile per line:
 *
 *     name|expect_ip|country|tz_mode|tz|locale
 *
 * '#' starts a comment line and blank lines are skipped. Fields are printable
 * ASCII without '|', '"' or '\', so the text needs no escaping and the same
 * bytes are the config file and the IPC string.
 *
 *   name       required, unique, at most MW_PROFILE_NAME_MAX-1 bytes
 *   expect_ip  empty follows the current IP, else one IPv4/IPv6 literal
 *   country    empty accepts any region, else ISO 3166-1 alpha-2 (upper case)
 *   tz_mode    follow-ip | system | custom
 *   tz         IANA id, only with tz_mode custom, empty otherwise
 *   locale     empty, or a locale name such as de_DE.UTF-8
 */
#define MW_PROFILE_MAX MW_IPC_PROFILE_MAX
#define MW_PROFILE_NAME_MAX MW_IPC_PROFILE_NAME_MAX
#define MW_PROFILE_TZ_MAX MW_IPC_PROFILE_TZ_MAX
#define MW_PROFILE_LOCALE_MAX MW_IPC_PROFILE_LOCALE_MAX
/* Bounds one formatted set (16 * 168 bytes plus comments); the IPC layer sizes
 * its reply buffers from it. */
#define MW_PROFILE_TEXT_MAX MW_IPC_PROFILE_TEXT_MAX

typedef enum mw_tz_mode {
    MW_TZ_FOLLOW_IP = 0,
    MW_TZ_SYSTEM,
    MW_TZ_CUSTOM
} mw_tz_mode;

typedef struct mw_profile {
    char name[MW_PROFILE_NAME_MAX];
    char expect_ip[MW_IP_TEXT_MAX]; /* canonical form when set */
    char country[3];
    mw_tz_mode tz_mode;
    char tz[MW_PROFILE_TZ_MAX];
    char locale[MW_PROFILE_LOCALE_MAX];
} mw_profile;

typedef struct mw_profile_set {
    mw_profile items[MW_PROFILE_MAX];
    size_t count;
} mw_profile_set;

/* Parses text into out. Everything is validated before out is touched, so a
 * rejected text leaves the previous set intact. */
mw_err mw_profiles_parse(mw_profile_set *out, const char *text, size_t len);

/* Writes set as text (the config file format) and stores the length in used.
 * MW_ERR_RANGE when cap is too small. */
mw_err mw_profiles_format(const mw_profile_set *set, char *out, size_t cap,
                          size_t *used);

/* Loads path into out. A missing file is an empty set, not an error. */
mw_err mw_profiles_load(const char *path, mw_profile_set *out);

/* Writes set to path atomically (temp file + fsync + rename + parent fsync),
 * mode 0600. MW_ERR_DURABILITY means committed but durability unconfirmed. */
mw_err mw_profiles_save(const char *path, const mw_profile_set *set);

/* Wire name of a timezone mode; never NULL. */
const char *mw_tz_mode_name(mw_tz_mode mode);

/* The first profile accepting this identity, or NULL: expect_ip empty or
 * equal to ip, and country empty or equal to country. An empty ip or country
 * (unknown yet) matches only profiles that leave that field empty. */
const mw_profile *mw_profile_match(const mw_profile_set *set, const char *ip,
                                   const char *country);

#endif /* MW_PROFILE_H */
