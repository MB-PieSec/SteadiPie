/* libFuzzer harness for HTTP response body readers: geo JSON, IP text and
 * reputation verdict parsers. Clang only; -DMW_BUILD_FUZZER=ON. */
#include <mw/geo.h>
#include <mw/ipcheck.h>
#include <mw/reputation.h>
#include <stddef.h>
#include <stdint.h>

int mw_fuzz_responses_one_input(const uint8_t *data, size_t size)
{
    mw_geo geo;
    mw_public_ip ip;
    mw_reputation_result rep;

    (void)mw_geo_parse((const char *)data, size, &geo);
    (void)mw_reputation_parse((const char *)data, size, &rep);
    (void)mw_ip_parse((const char *)data, size, &ip);
    return 0;
}

#ifndef MW_FUZZ_NO_ENTRY
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return mw_fuzz_responses_one_input(data, size);
}
#endif
