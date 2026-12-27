#ifndef MW_GEO_H
#define MW_GEO_H

#include <mw/err.h>
#include <mw/http.h>
#include <mw/ipc_proto.h>
#include <stddef.h>

/* Approximate location derived from the public IP. The online source is
 * user-configured; nothing is contacted unless a template is set. */
#define MW_GEO_COUNTRY_MAX MW_IPC_GEO_COUNTRY_MAX
#define MW_GEO_TEXT_MAX MW_IPC_GEO_TEXT_MAX
#define MW_GEO_LOC_MAX MW_IPC_GEO_LOC_MAX

/* Settings limits shared by the daemon, its IPC geo command and the UI. */
#define MW_GEO_URL_MAX MW_IPC_GEO_URL_MAX
#define MW_GEO_PATH_MAX MW_IPC_GEO_PATH_MAX

typedef struct mw_geo {
    char country[MW_GEO_COUNTRY_MAX]; /* ISO 3166-1 alpha-2 */
    char region[MW_GEO_TEXT_MAX];
    char city[MW_GEO_TEXT_MAX];
    char timezone[MW_GEO_TEXT_MAX];   /* IANA id, e.g. Europe/Berlin */
    double lat;
    double lon;
    int has_coords;
} mw_geo;

/* True when at least one meaningful field is set. */
int mw_geo_has_data(const mw_geo *geo);

/* Parses the documented flat JSON response (see docs/GEO.md).
 * Strings are sanitised: quotes, backslashes and control bytes are dropped.
 * Returns MW_ERR_NOTFOUND when the object carries no usable field. */
mw_err mw_geo_parse(const char *body, size_t len, mw_geo *out);

/* Expands the first "{ip}" in an https:// template, fetches it, and parses
 * the reply. The template must start with https:// and contain {ip}. */
mw_err mw_geo_fetch(const char *url_template, const char *ip, mw_geo *out);
/* Cancellable form used by the Windows daemon workers. */
mw_err mw_geo_fetch_cancel(const char *url_template, const char *ip,
                           mw_geo *out, mw_cancel_fn cancelled,
                           void *cancel_ctx);

#endif /* MW_GEO_H */
