#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include <mw/fw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    mw_fw_backend *fw = NULL;
    int armed = -1;
    char live_buf[256];

    /* Factory contract. */
    MW_CHECK(mw_fw_open(NULL, &fw) == MW_ERR_INVALID);
    MW_CHECK(mw_fw_open("mock", NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_fw_open("wfp", &fw) == MW_ERR_INVALID);
    MW_CHECK(fw == NULL);
    MW_CHECK(mw_fw_name(NULL) == NULL);
    MW_CHECK(mw_fw_apply(NULL, "x") == MW_ERR_INVALID);
    MW_CHECK(mw_fw_clear(NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_fw_is_armed(NULL, &armed) == MW_ERR_INVALID);
    mw_fw_close(NULL);

    MW_CHECK(mw_fw_open("mock", &fw) == MW_OK);
    MW_CHECK(fw != NULL);
    MW_CHECK(strcmp(mw_fw_name(fw), "mock") == 0);

    MW_CHECK(mw_fw_is_armed(fw, &armed) == MW_OK && armed == 0);

    /* Empty rules never arm the backend, so a bug cannot silently unblock. */
    MW_CHECK(mw_fw_apply(fw, NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_fw_apply(fw, "") == MW_ERR_INVALID);
    MW_CHECK(mw_fw_is_armed(fw, &armed) == MW_OK && armed == 0);

    MW_CHECK(mw_fw_apply(fw, "table inet test {}") == MW_OK);
    MW_CHECK(mw_fw_is_armed(fw, &armed) == MW_OK && armed == 1);

    /* Applying again replaces the ruleset instead of stacking one. */
    MW_CHECK(mw_fw_apply(fw, "table inet test { chain c {} }") == MW_OK);
    MW_CHECK(mw_fw_is_armed(fw, &armed) == MW_OK && armed == 1);

    MW_CHECK(mw_fw_clear(fw) == MW_OK);
    MW_CHECK(mw_fw_is_armed(fw, &armed) == MW_OK && armed == 0);
    MW_CHECK(mw_fw_clear(fw) == MW_OK); /* idempotent */
    MW_CHECK(mw_fw_is_armed(fw, &armed) == MW_OK && armed == 0);

    MW_CHECK(mw_fw_is_armed(fw, NULL) == MW_ERR_INVALID);

    /* D5d-2: mw_fw_read_live(). Argument contract first. */
    MW_CHECK(mw_fw_read_live(NULL, live_buf, sizeof live_buf) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_fw_read_live(fw, NULL, sizeof live_buf) == MW_ERR_INVALID);
    MW_CHECK(mw_fw_read_live(fw, live_buf, 0) == MW_ERR_INVALID);

    /* Cleared (from above): the mock has nothing applied, so the live read
     * is the empty table text, not an error. */
    MW_CHECK(mw_fw_read_live(fw, live_buf, sizeof live_buf) == MW_OK);
    MW_CHECK(live_buf[0] == '\0');

    /* By default read_live() echoes back exactly what was last applied --
     * an independent read agreeing with the mock's own belief. */
    MW_CHECK(mw_fw_apply(fw, "table inet test { chain c {} }") == MW_OK);
    MW_CHECK(mw_fw_read_live(fw, live_buf, sizeof live_buf) == MW_OK);
    MW_CHECK(strcmp(live_buf, "table inet test { chain c {} }") == 0);

    /* Too small a buffer for the live text is an error, not silent
     * truncation (BUG-133 precedent: a probe that cannot be trusted must
     * say so, not guess). */
    MW_CHECK(mw_fw_read_live(fw, live_buf, 4) == MW_ERR_IO);

    /* MW_FW_MOCK_LIVE_FILE simulates something outside the app having
     * changed the installed table: its content is returned instead of what
     * was applied, independent of apply()/clear(). */
    {
        char path[] = "/tmp/mw-test-fw-live-XXXXXX";
        int fd = mkstemp(path);

        MW_CHECK(fd >= 0);
        MW_CHECK(write(fd, "table inet test { chain c { drop } }", 37) == 37);
        MW_CHECK(close(fd) == 0);
        MW_CHECK(setenv("MW_FW_MOCK_LIVE_FILE", path, 1) == 0);

        MW_CHECK(mw_fw_read_live(fw, live_buf, sizeof live_buf) == MW_OK);
        MW_CHECK(strcmp(live_buf, "table inet test { chain c { drop } }") ==
                 0);
        /* Too small a buffer for the live file is an error, not silent
         * truncation. */
        MW_CHECK(mw_fw_read_live(fw, live_buf, 4) == MW_ERR_IO);
        /* apply()/clear() still work normally; they do not consult the live
         * override file, only read_live() does. */
        MW_CHECK(mw_fw_apply(fw, "table inet test {}") == MW_OK);
        MW_CHECK(mw_fw_read_live(fw, live_buf, sizeof live_buf) == MW_OK);
        MW_CHECK(strcmp(live_buf, "table inet test { chain c { drop } }") ==
                 0);

        MW_CHECK(unsetenv("MW_FW_MOCK_LIVE_FILE") == 0);
        unlink(path);
    }

    /* Fault injection (same file apply/clear/is_armed already honour):
     * read_live() fails too, never silently reporting an empty/absent
     * ruleset. */
    {
        char path[] = "/tmp/mw-test-fw-fail-XXXXXX";
        int fd = mkstemp(path);

        MW_CHECK(fd >= 0);
        MW_CHECK(close(fd) == 0);
        MW_CHECK(setenv("MW_FW_MOCK_FAIL_FILE", path, 1) == 0);
        MW_CHECK(mw_fw_read_live(fw, live_buf, sizeof live_buf) ==
                 MW_ERR_IO);
        MW_CHECK(unsetenv("MW_FW_MOCK_FAIL_FILE") == 0);
        unlink(path);
    }

    /* Backend-neutral policy API on the mock backend: apply compiles the
     * policy, and live facts round-trip the parsed policy and user rules. */
    {
        mw_fw_policy p;
        mw_fw_user_rules rules;
        mw_fw_live live;

        memset(&p, 0, sizeof p);
        memset(&rules, 0, sizeof rules);
        p.allow_lan = 1;
        p.dns_takeover = 1;
        p.ipv6_allow_tunnel = 1;
        MW_CHECK(mw_fw_pin_parse("203.0.113.9:51820", &p.pins[0]) == MW_OK);
        p.pin_count = 1;
        strcpy(p.exempt[0], "wg0");
        p.exempt_count = 1;
        rules.count = 2;
        rules.items[0].direct = 0;
        strcpy(rules.items[0].cgroup, "a/b");
        rules.items[1].direct = 1;
        strcpy(rules.items[1].cgroup, "c/d/e");

        MW_CHECK(mw_fw_apply_policy(NULL, &p, 0, NULL) == MW_ERR_INVALID);
        MW_CHECK(mw_fw_apply_policy(fw, NULL, 0, NULL) == MW_ERR_INVALID);
        MW_CHECK(mw_fw_apply_policy(fw, &p, 2, NULL) == MW_ERR_INVALID);
        MW_CHECK(mw_fw_read_live_facts(NULL, &live) == MW_ERR_INVALID);
        MW_CHECK(mw_fw_read_live_facts(fw, NULL) == MW_ERR_INVALID);
        p.pin_count = MW_FW_MAX_PINS + 1;
        MW_CHECK(mw_fw_apply_policy(fw, &p, 0, NULL) == MW_ERR_RANGE);
        p.pin_count = 1;
        rules.items[0].direct = 2;
        MW_CHECK(mw_fw_apply_policy(fw, &p, 1, &rules) == MW_ERR_INVALID);
        rules.items[0].direct = 0;

        MW_CHECK(mw_fw_apply_policy(fw, &p, 0, NULL) == MW_OK);
        MW_CHECK(mw_fw_read_live_facts(fw, &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.allow_lan == 1 && live.dns_takeover == 1);
        MW_CHECK(live.ipv4_tunnel == 0 && live.ipv6_allow_tunnel == 1);
        MW_CHECK(live.ipv6_drop == 1);
        MW_CHECK(live.pin_count == 1 && live.pins[0].port == 51820);
        MW_CHECK_STR(live.pins[0].addr, "203.0.113.9");
        MW_CHECK(live.exempt_count == 1);
        MW_CHECK_STR(live.exempt[0], "wg0");
        MW_CHECK(live.user_rules.count == 0);

        MW_CHECK(mw_fw_apply_policy(fw, &p, 1, &rules) == MW_OK);
        MW_CHECK(mw_fw_read_live_facts(fw, &live) == MW_OK);
        MW_CHECK(live.parsed == 1 && live.ipv4_tunnel == 1);
        MW_CHECK(mw_fw_user_rules_equal(&live.user_rules, &rules));
    }

    mw_fw_close(fw);
    return mw_test_failures ? 1 : 0;
}
