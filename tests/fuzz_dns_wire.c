/* libFuzzer harness for the forwarder's DNS wire handling: query header/name
 * parsing, shared reply validation and marked-DNS answer parsing. dns.c is
 * included so its static wire helpers are instrumented directly. Clang only;
 * -DMW_BUILD_FUZZER=ON. */
#include "../src/net/dns.c"

mw_err mw_fuzz_dns_wire_self_check(const unsigned char *data, size_t size,
                                  int *is_q, int *name_ok, char *name,
                                  size_t name_cap)
{
    if (!data || !is_q || !name_ok || !name)
        return MW_ERR_INVALID;
    *is_q = is_query(data, size);
    *name_ok = query_name(data, size, name, name_cap);
    return validate_reply(data, data, size, size);
}

int mw_fuzz_dns_wire_one_input(const uint8_t *data, size_t size)
{
    char name[MW_DNS_HOST_MAX];
    char addrs[MW_DNS_MAX_ADDRS][MW_DNS_ADDR_MAX];

    if (size >= 12) {
        (void)is_query(data, size);
        (void)query_name(data, size, name, sizeof name);
        (void)validate_reply(data, data, size, size);
    }
    (void)mw_dns_answer_addrs(data, size, addrs, MW_DNS_MAX_ADDRS);
    return 0;
}

#ifndef MW_FUZZ_NO_ENTRY
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    return mw_fuzz_dns_wire_one_input(data, size);
}
#endif
