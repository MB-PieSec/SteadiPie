/* libFuzzer harness for the IPC JSON body parser. Clang only; built with
 * -DMW_BUILD_FUZZER=ON (see scripts/fuzz.sh). */
#include <mw/json.h>
#include <stddef.h>
#include <stdint.h>

int mw_fuzz_json_one_input(const uint8_t *data, size_t size)
{
    mw_json_obj obj;

    if (mw_json_parse((const char *)data, size, &obj) == MW_OK) {
        size_t i;

        for (i = 0; i < obj.count; i++) {
            uint64_t n = 0;

            (void)mw_json_str(&obj, obj.items[i].key);
            (void)mw_json_uint(&obj, obj.items[i].key, &n);
        }
    }
    return 0;
}

#ifndef MW_FUZZ_NO_ENTRY
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return mw_fuzz_json_one_input(data, size);
}
#endif
