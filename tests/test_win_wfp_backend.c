/* Windows WFP backend link/read-only smoke: calls mw_fw_open("wfp") and
 * queries read-only state (mw_fw_name, mw_fw_is_armed) before closing, so
 * fw_wfp.c's engine/session calls are linked without touching the firewall.
 * It never calls mw_fw_apply or mw_fw_clear. On a non-elevated or Wine host
 * the documented open failure (MW_ERR_IO) is asserted and printed as SKIP;
 * MW_STRICT_SKIPS=1 requires open plus read-only status to succeed. */
#include "mw_test.h"
#include <mw/fw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int strict_mode(void)
{
    const char *v = getenv("MW_STRICT_SKIPS");

    return v != NULL && strcmp(v, "1") == 0;
}

int main(void)
{
    int strict = strict_mode();
    mw_fw_backend *fw = NULL;
    mw_err rc;

    rc = mw_fw_open("wfp", &fw);
    if (rc != MW_OK) {
        if (strict) {
            fprintf(stderr,
                    "wfp_backend: FAIL strict mode (MW_STRICT_SKIPS=1): "
                    "mw_fw_open(wfp) returned %s\n", mw_strerror(rc));
            MW_CHECK(rc == MW_OK);
        } else {
            MW_CHECK(rc == MW_ERR_IO);
            MW_CHECK(fw == NULL);
            printf("wfp_backend: SKIP live WFP engine open/read-only status "
                   "(%s; needs an elevated Windows token with WFP BFE; "
                   "set MW_STRICT_SKIPS=1 to require it)\n",
                   mw_strerror(rc));
        }
        return mw_test_failures ? 1 : 0;
    }

    MW_CHECK(fw != NULL);
    MW_CHECK(strcmp(mw_fw_name(fw), "wfp") == 0);
    {
        int armed = -1;

        rc = mw_fw_is_armed(fw, &armed);
        if (rc != MW_OK) {
            if (strict) {
                fprintf(stderr,
                        "wfp_backend: FAIL strict mode (MW_STRICT_SKIPS=1): "
                        "mw_fw_is_armed returned %s\n", mw_strerror(rc));
                MW_CHECK(rc == MW_OK);
            } else {
                MW_CHECK(rc == MW_ERR_IO);
                printf("wfp_backend: SKIP live WFP read-only status query "
                       "(%s; needs an elevated Windows token; set "
                       "MW_STRICT_SKIPS=1 to require it)\n",
                       mw_strerror(rc));
            }
        } else {
            MW_CHECK(armed == 0 || armed == 1);
        }
    }
    {
        mw_fw_live live;

        rc = mw_fw_read_live_facts(fw, &live);
        if (rc != MW_OK) {
            if (strict) {
                fprintf(stderr,
                        "wfp_backend: FAIL strict mode (MW_STRICT_SKIPS=1): "
                        "mw_fw_read_live_facts returned %s\n",
                        mw_strerror(rc));
                MW_CHECK(rc == MW_OK);
            } else {
                printf("wfp_backend: SKIP live WFP live-facts query (%s; "
                       "set MW_STRICT_SKIPS=1 to require it)\n",
                       mw_strerror(rc));
            }
        } else {
            MW_CHECK(live.parsed == 0 || live.parsed == 1);
        }
    }
    mw_fw_close(fw);
    return mw_test_failures ? 1 : 0;
}
