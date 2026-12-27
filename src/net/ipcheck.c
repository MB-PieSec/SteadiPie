/* Public IP lookup over user-configured HTTPS endpoints. The response is
 * tiny and treated as hostile; literal parsing lives in ip_parse.c. */
#define _POSIX_C_SOURCE 200809L

#include <mw/http.h>
#include <mw/ipcheck.h>
#include <string.h>

#define MW_IPCHECK_BODY_MAX 128

mw_err mw_ipcheck_fetch(const char *const *urls, size_t count,
                        mw_public_ip *out)
{
    char body[MW_IPCHECK_BODY_MAX];
    mw_err rc = MW_ERR_IO;
    size_t i;

    if (!urls || !out || count == 0)
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);

    for (i = 0; i < count; i++) {
        size_t len = 0;

        if (!urls[i] || strncmp(urls[i], "https://", 8) != 0) {
            rc = MW_ERR_INVALID;
            continue;
        }
        rc = mw_http_get(urls[i], body, sizeof body, &len);
        if (rc != MW_OK)
            continue;
        rc = mw_ip_parse(body, len, out);
        if (rc == MW_OK)
            break;
    }
    return rc;
}
