/* libFuzzer harness for the rules parser, formatter, nft compiler and DNS
 * decision path. Clang only; -DMW_BUILD_FUZZER=ON. */
#include <mw/ipcheck.h>
#include <mw/profile.h>
#include <mw/rules.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static char text_out[MW_RULE_TEXT_MAX];
static char nft_out[MW_RULE_TEXT_MAX];

int mw_fuzz_rules_one_input(const uint8_t *data, size_t size)
{
    mw_rule_set set;
    mw_profile_set profiles;
    size_t used = 0;

    memset(&set, 0, sizeof set);
    memset(&profiles, 0, sizeof profiles);
    if (mw_rules_parse(&set, (const char *)data, size) == MW_OK) {
        (void)mw_rules_format(&set, text_out, sizeof text_out, &used);
        (void)mw_rules_compile_nft(&set, nft_out, sizeof nft_out, &used);
        (void)mw_rules_dns_decide(&set, &profiles, "example.com",
                                  "203.0.113.9", "US");
        (void)mw_rules_site_match(&set, "example.com");
    }
    return 0;
}

#ifndef MW_FUZZ_NO_ENTRY
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return mw_fuzz_rules_one_input(data, size);
}
#endif
