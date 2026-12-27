#include "mw_test.h"
#include <mw/err.h>
#include <mw/mem.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    size_t out = 0;
    char *dup;
    char secret[4] = { 'a', 'b', 'c', 'd' };

    MW_CHECK(mw_size_mul(6, 7, &out) == 0);
    MW_CHECK(out == 42);
    out = 77;
    MW_CHECK(mw_size_mul(SIZE_MAX, 2, &out) != 0);
    MW_CHECK(out == 77); /* overflow leaves *out untouched */
    MW_CHECK(mw_size_mul(0, SIZE_MAX, &out) == 0 && out == 0);
    MW_CHECK(mw_calloc(SIZE_MAX, 2) == NULL);
    {
        unsigned char *zero = mw_calloc(0, 16);
        int *arr = mw_realloc_array(NULL, 4, sizeof(int));
        int *grown;

        MW_CHECK(zero != NULL && zero[0] == 0);
        free(zero);
        MW_CHECK(arr != NULL);
        if (arr) {
            arr[3] = 42;
            MW_CHECK(mw_realloc_array(arr, SIZE_MAX, 2) == NULL);
            MW_CHECK(arr[3] == 42); /* failed realloc keeps original */
            grown = mw_realloc_array(arr, 8, sizeof(int));
            MW_CHECK(grown != NULL);
            if (grown) {
                MW_CHECK(grown[3] == 42);
                arr = grown;
            }
            free(arr);
        }
    }

    MW_CHECK(mw_strdup(NULL) == NULL);
    dup = mw_strdup("hello");
    MW_CHECK(dup != NULL);
    MW_CHECK(dup != NULL && strcmp(dup, "hello") == 0);
    free(dup);

    mw_memzero(secret, sizeof secret);
    MW_CHECK(secret[0] == 0 && secret[1] == 0 && secret[2] == 0 &&
             secret[3] == 0);
    mw_memzero(NULL, 0);

    MW_CHECK_STR(mw_strerror(MW_OK), "ok");
    MW_CHECK_STR(mw_strerror(MW_ERR_INVALID), "invalid argument");
    MW_CHECK_STR(mw_strerror(MW_ERR_NOMEM), "out of memory");
    MW_CHECK_STR(mw_strerror(MW_ERR_IO), "i/o error");
    MW_CHECK_STR(mw_strerror(MW_ERR_PARSE), "parse error");
    MW_CHECK_STR(mw_strerror(MW_ERR_RANGE), "value out of range");
    MW_CHECK_STR(mw_strerror(MW_ERR_NOTFOUND), "not found");
    MW_CHECK_STR(mw_strerror(MW_ERR_TIMEOUT), "timed out");
    MW_CHECK_STR(mw_strerror(MW_ERR_HTTP),
                 "the endpoint answered with HTTP, but not 200");
    MW_CHECK_STR(mw_strerror(MW_ERR_BUSY), "busy");
    MW_CHECK_STR(mw_strerror(MW_ERR_UNSUPPORTED), "unsupported option");
    MW_CHECK_STR(mw_strerror(MW_ERR_DURABILITY),
                 "saved, but durability not confirmed");
    MW_CHECK_STR(mw_strerror(MW_ERR_INUSE),
                 "address or port already in use");
    MW_CHECK_STR(mw_strerror((mw_err)9999), "unknown error");

    return mw_test_failures ? 1 : 0;
}
