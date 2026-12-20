/* libFuzzer harness for the curl body sink (upload/download response body
 * accumulation and overflow guard). http.c is included so the static on_body
 * callback is instrumented directly. Clang only; -DMW_BUILD_FUZZER=ON. */
#include "../src/common/http.c"

int mw_fuzz_http_response_one_input(const uint8_t *data, size_t size)
{
    char buf[512];
    struct sink s;
    size_t cap = 16 + (size ? (size_t)data[0] % (sizeof buf - 16) : 0);

    s.data = buf;
    s.cap = cap;
    s.len = 0;
    s.overflow = 0;
    if (size > 1)
        (void)on_body((char *)data + 1, 1, size - 1, &s);
    (void)on_body((char *)data, 0, 0, &s);
    return 0;
}

#ifndef MW_FUZZ_NO_ENTRY
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return mw_fuzz_http_response_one_input(data, size);
}
#endif
