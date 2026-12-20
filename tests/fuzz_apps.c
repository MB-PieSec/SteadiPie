/* libFuzzer harness for the apps parser, formatter and arg splitter. Clang
 * only; -DMW_BUILD_FUZZER=ON. */
#include <mw/apps.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static char text_out[MW_APP_TEXT_MAX];

int mw_fuzz_apps_one_input(const uint8_t *data, size_t size)
{
    mw_app_set set;
    size_t used = 0;
    size_t i;

    memset(&set, 0, sizeof set);
    if (mw_apps_parse(&set, (const char *)data, size) == MW_OK) {
        (void)mw_apps_format(&set, text_out, sizeof text_out, &used);
        for (i = 0; i < set.count; i++) {
            char args[MW_APP_ARGS_MAX];
            char *argv[MW_APP_MAX_ARGS];

            memcpy(args, set.items[i].args, sizeof args);
            args[sizeof args - 1] = '\0';
            (void)mw_app_split_args(args, argv, MW_APP_MAX_ARGS);
        }
    }
    return 0;
}

#ifndef MW_FUZZ_NO_ENTRY
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return mw_fuzz_apps_one_input(data, size);
}
#endif
