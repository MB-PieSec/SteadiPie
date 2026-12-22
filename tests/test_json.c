#include "mw_test.h"
#include <mw/json.h>
#include <mw/nft_rules.h>
#include <mw/rules.h>
#include <string.h>

static mw_err parse(const char *s, mw_json_obj *out)
{
    return mw_json_parse(s, strlen(s), out);
}

int main(void)
{
    mw_json_obj obj;
    uint64_t n = 0;

    /* Flat object; string/number lookups are type-strict. */
    MW_CHECK(parse("{\"id\":1,\"cmd\":\"status\"}", &obj) == MW_OK);
    MW_CHECK(mw_json_uint(&obj, "id", &n) && n == 1);
    MW_CHECK_STR(mw_json_str(&obj, "cmd"), "status");
    MW_CHECK(mw_json_str(&obj, "id") == NULL);
    MW_CHECK(!mw_json_uint(&obj, "cmd", &n));
    MW_CHECK(mw_json_str(&obj, "missing") == NULL);
    MW_CHECK(!mw_json_uint(&obj, "missing", &n));

    /* Whitespace and the empty object. */
    MW_CHECK(parse(" \t\r\n{ } \n", &obj) == MW_OK);
    MW_CHECK(obj.count == 0);
    MW_CHECK(parse(" { \"a\" : \"b\" , \"n\" : 42 } ", &obj) == MW_OK);
    MW_CHECK_STR(mw_json_str(&obj, "a"), "b");
    MW_CHECK(mw_json_uint(&obj, "n", &n) && n == 42);

    /* Escapes, including an escaped quote and slash. */
    MW_CHECK(parse("{\"s\":\"a\\\"b\\\\c\\/d\\n\\t\"}", &obj) == MW_OK);
    MW_CHECK_STR(mw_json_str(&obj, "s"), "a\"b\\c/d\n\t");
    MW_CHECK(parse("{\"s\":\"\\b\\f\\r\"}", &obj) == MW_OK);
    MW_CHECK_STR(mw_json_str(&obj, "s"), "\b\f\r");

    /* Top-level non-objects are rejected. */
    MW_CHECK(parse("[]", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("1", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("true", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("null", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("\"string\"", &obj) == MW_ERR_PARSE);

    /* Length-based API: embedded NUL is data, not an early terminator. */
    {
        const char embedded[] = "{\"s\":\"a\0b\"}";
        const char trailing[] = "{\"a\":1}\0garbage";

        MW_CHECK(mw_json_parse(embedded, sizeof embedded - 1, &obj) ==
                 MW_ERR_PARSE);
        MW_CHECK(mw_json_parse(trailing, sizeof trailing - 1, &obj) ==
                 MW_ERR_PARSE);
        MW_CHECK(mw_json_parse(trailing, 7, &obj) == MW_OK);
        MW_CHECK(mw_json_uint(&obj, "a", &n) && n == 1);
    }

    /* Duplicate keys are ambiguous: rejected. */
    MW_CHECK(parse("{\"a\":1,\"a\":2}", &obj) == MW_ERR_PARSE);

    /* Unsupported value shapes. */
    MW_CHECK(parse("{\"a\":{\"b\":1}}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("{\"a\":[1]}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("{\"a\":true}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("{\"a\":null}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("{\"a\":-1}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("{\"a\":1.5}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("{\"a\":1e3}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("{\"a\":01}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("{\"a\":\"\\u0041\"}", &obj) == MW_ERR_PARSE);

    /* Structural errors. */
    MW_CHECK(parse("{\"a\" 1}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("{\"a\":1 \"b\":2}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("{\"a\":1,}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("{\"a\":\"b}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("{\"a\":\"b\x01c\"}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("{\"a\":1}x", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("x{\"a\":1}", &obj) == MW_ERR_PARSE);
    MW_CHECK(parse("", &obj) == MW_ERR_PARSE);

    /* Argument checks. */
    MW_CHECK(mw_json_parse(NULL, 0, &obj) == MW_ERR_INVALID);
    MW_CHECK(mw_json_parse("{}", 2, NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_json_str(NULL, "a") == NULL);
    MW_CHECK(mw_json_str(&obj, NULL) == NULL);
    MW_CHECK(!mw_json_uint(&obj, "a", NULL));

    /* Number boundaries. */
    MW_CHECK(parse("{\"n\":18446744073709551615}", &obj) == MW_OK);
    MW_CHECK(mw_json_uint(&obj, "n", &n) && n == UINT64_MAX);
    MW_CHECK(parse("{\"n\":18446744073709551616}", &obj) == MW_ERR_RANGE);

    /* Fixed-size limits: MW_JSON_KEY_MAX-1 and MW_JSON_STR_MAX-1 fit, one
     * more does not. */
    {
        static char buf[MW_JSON_STR_MAX + MW_JSON_KEY_MAX + 16];
        static char val[MW_JSON_STR_MAX];
        char key31[32];
        size_t pos;

        memset(key31, 'k', 31);
        key31[31] = '\0';
        pos = (size_t)snprintf(buf, sizeof buf, "{\"");
        memcpy(buf + pos, key31, 31);
        pos += 31;
        memcpy(buf + pos, "\":1}", 4);
        MW_CHECK(parse(buf, &obj) == MW_OK);
        MW_CHECK(mw_json_uint(&obj, key31, &n) && n == 1);

        pos = (size_t)snprintf(buf, sizeof buf, "{\"");
        memset(buf + pos, 'k', 32);
        pos += 32;
        memcpy(buf + pos, "\":1}", 4);
        MW_CHECK(parse(buf, &obj) == MW_ERR_RANGE);

        memset(val, 'v', sizeof val);
        pos = (size_t)snprintf(buf, sizeof buf, "{\"s\":\"");
        memcpy(buf + pos, val, MW_JSON_STR_MAX - 1);
        pos += MW_JSON_STR_MAX - 1;
        memcpy(buf + pos, "\"}", 2);
        MW_CHECK(parse(buf, &obj) == MW_OK);
        {
            const char *s = mw_json_str(&obj, "s");

            MW_CHECK(s != NULL && strlen(s) == MW_JSON_STR_MAX - 1);
        }

        pos = (size_t)snprintf(buf, sizeof buf, "{\"s\":\"");
        memcpy(buf + pos, val, MW_JSON_STR_MAX);
        pos += MW_JSON_STR_MAX;
        memcpy(buf + pos, "\"}", 2);
        MW_CHECK(parse(buf, &obj) == MW_ERR_RANGE);
    }

    /* BUG-007: the fixed limits must cover every declared IPC shape. The
     * largest is kill-switch settings: 10 base fields (D8 adds block_on_stop)
     * + 4 pins + 16 exempt interfaces (status reaches 20); rules text is the
     * longest string. */
    MW_CHECK(MW_JSON_MAX_MEMBERS >= 10 + MW_NFT_MAX_PINS + MW_NFT_MAX_EXEMPT);
    MW_CHECK(MW_JSON_MAX_MEMBERS >= 20);
    MW_CHECK(MW_JSON_STR_MAX > MW_RULE_TEXT_MAX);
    MW_CHECK(MW_JSON_STR_MAX - 1 >= MW_RULE_TEXT_MAX);

    /* A fully populated status reply uses all 20 fields together. */
    MW_CHECK(parse("{\"id\":1,\"ok\":1,\"pid\":123,\"version\":\"0.1.0\","
                   "\"status\":\"running\",\"ip\":\"203.0.113.7\","
                   "\"family\":4,\"tunnel\":0,\"since\":1765700000,"
                   "\"country\":\"DE\",\"region\":\"Berlin\","
                   "\"city\":\"Berlin\",\"timezone\":\"Europe/Berlin\","
                   "\"loc\":\"52.520000,13.405000\","
                   "\"killswitch\":\"paused-by-user\","
                   "\"expected\":\"203.0.113.7\",\"pause_seconds\":300,"
                   "\"panic\":1,\"reputation\":\"flagged\","
                   "\"reputation_detail\":\"listed\"}", &obj) == MW_OK);
    MW_CHECK(obj.count == 20);
    MW_CHECK_STR(mw_json_str(&obj, "reputation_detail"), "listed");
    MW_CHECK(mw_json_uint(&obj, "pause_seconds", &n) && n == 300);

    /* Member cap: MW_JSON_MAX_MEMBERS fit, one more is rejected. */
    {
        char buf[512];
        size_t pos = 0;
        int i;

        buf[pos++] = '{';
        for (i = 0; i < MW_JSON_MAX_MEMBERS + 1; i++)
            pos += (size_t)snprintf(buf + pos, sizeof buf - pos,
                                    "%s\"m%d\":1", i ? "," : "", i);
        pos += (size_t)snprintf(buf + pos, sizeof buf - pos, "}");
        MW_CHECK(pos < sizeof buf);
        MW_CHECK(parse(buf, &obj) == MW_ERR_RANGE);

        buf[0] = '{';
        pos = 1;
        for (i = 0; i < MW_JSON_MAX_MEMBERS; i++)
            pos += (size_t)snprintf(buf + pos, sizeof buf - pos,
                                    "%s\"m%d\":1", i ? "," : "", i);
        pos += (size_t)snprintf(buf + pos, sizeof buf - pos, "}");
        MW_CHECK(pos < sizeof buf);
        MW_CHECK(parse(buf, &obj) == MW_OK);
        MW_CHECK(obj.count == MW_JSON_MAX_MEMBERS);
    }

    return mw_test_failures ? 1 : 0;
}
