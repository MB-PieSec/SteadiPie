/* libFuzzer harness for the profile text parser and formatter. Clang only;
 * built with -DMW_BUILD_FUZZER=ON (see scripts/audit/fuzz-all.sh). */
#include <mw/ipcheck.h>
#include <mw/profile.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static char text_out[MW_PROFILE_TEXT_MAX];

int mw_fuzz_profiles_one_input(const uint8_t *data, size_t size)
{
    mw_profile_set set;
    mw_profile_set rt;
    size_t used = 0;

    memset(&set, 0, sizeof set);
    if (mw_profiles_parse(&set, (const char *)data, size) == MW_OK) {
        if (mw_profiles_format(&set, text_out, sizeof text_out, &used) ==
            MW_OK) {
            memset(&rt, 0, sizeof rt);
            (void)mw_profiles_parse(&rt, text_out, used);
            (void)mw_profile_match(&rt, "203.0.113.9", "US");
        }
    }
    return 0;
}

#ifndef MW_FUZZ_NO_ENTRY
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return mw_fuzz_profiles_one_input(data, size);
}
#endif
