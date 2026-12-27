#define _POSIX_C_SOURCE 200809L

#include "mw_test.h"
#include <mw/profile.h>
#include <mw/rules.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

static char test_file[512];
#define TEST_FILE test_file

static const char good_text[] =
    "# rules\n"
    "\n"
    "site|Example.COM|profile|home\n"
    "domain|*.bank.example|ip|de\r\n"
    "cgroup|steadipie.slice/mw-home.scope|block|\n"
    "site|example.net|ip|2001:0db8::1\n";

/* Mixed rules for the compiler: site and profile actions are skipped. */
static const char compile_text[] =
    "site|example.com|profile|home\n"
    "cgroup|steadipie.slice/mw-home.scope|block|\n"
    "cgroup|steadipie.slice/mw-work.scope|direct|\n"
    "cgroup|steadipie.slice/mw-shop.scope|profile|home\n"
    "cgroup|user.slice/user-1000.slice/mw-x.scope|block|\n";

/* A rejected text must leave the set untouched, so the test keeps one
 * populated set around and checks that a bad line changes nothing. */
static int rejects(const char *text, mw_rule_set *set)
{
    char before[MW_RULE_TEXT_MAX];
    char after[MW_RULE_TEXT_MAX];
    size_t b = 0;
    size_t a = 0;

    if (mw_rules_format(set, before, sizeof before, &b) != MW_OK)
        return 0;
    if (mw_rules_parse(set, text, strlen(text)) == MW_OK)
        return 0;
    if (mw_rules_format(set, after, sizeof after, &a) != MW_OK)
        return 0;
    return b == a && memcmp(before, after, b) == 0;
}

int main(void)
{
    mw_rule_set set;
    mw_rule_set guard;
    char text[MW_RULE_TEXT_MAX];
    char small[16];
    size_t used = 0;
    int i;

    /* Good input: comments, a blank line, a CRLF line, mixed matches. Fields
     * are canonicalized (hostname lower case, country upper case, IP). */
    MW_CHECK(mw_rules_parse(&set, good_text, sizeof good_text - 1) == MW_OK);
    MW_CHECK(set.count == 4);
    MW_CHECK(mw_rules_format(&set, text, sizeof text, &used) == MW_OK);
    MW_CHECK_STR(text,
                 "site|example.com|profile|home\n"
                 "domain|*.bank.example|ip|DE\n"
                 "cgroup|steadipie.slice/mw-home.scope|block|\n"
                 "site|example.net|ip|2001:db8::1\n");
    MW_CHECK(used == strlen(text));

    /* Format -> parse round-trips, and order is preserved. */
    MW_CHECK(mw_rules_parse(&guard, text, used) == MW_OK);
    MW_CHECK(guard.count == set.count);
    MW_CHECK_STR(guard.items[2].pattern, "steadipie.slice/mw-home.scope");
    MW_CHECK(guard.items[3].action == MW_RULE_REQUIRE_IP);

    /* Invalid text is refused and changes nothing. */
#define CHECK_BAD(t)                                                        \
    do {                                                                    \
        if (!rejects(t, &guard)) {                                          \
            fprintf(stderr, "%s:%d: accepted \"%s\"\n", __FILE__, __LINE__, \
                    t);                                                     \
            mw_test_failures++;                                             \
        }                                                                   \
    } while (0)

    CHECK_BAD("site|example.com|allow|\n");   /* no such action */
    CHECK_BAD("host|example.com|block|\n");    /* no such match */
    CHECK_BAD("site|example.com|block\n");     /* 3 fields */
    CHECK_BAD("site|example.com|block||\n");   /* 5 fields */
    CHECK_BAD("site||block|\n");               /* empty pattern */
    CHECK_BAD("site|*.example.com|block|\n");  /* wildcard needs domain */
    CHECK_BAD("domain|*example.com|block|\n"); /* wildcard is "*." */
    CHECK_BAD("domain|example..com|block|\n");
    CHECK_BAD("domain|example.com.|block|\n");
    CHECK_BAD("domain|-example.com|block|\n");
    CHECK_BAD("domain|exa mple.com|block|\n");
    CHECK_BAD("site|example.com|block|x\n");   /* block has no target */
    CHECK_BAD("site|example.com|profile|\n");  /* profile needs a name */
    CHECK_BAD("site|example.com|ip|999.0.113.7\n");
    CHECK_BAD("site|example.com|ip|deu\n");
    CHECK_BAD("cgroup|/steadipie.slice|block|\n");
    CHECK_BAD("cgroup|steadipie.slice/|block|\n");
    CHECK_BAD("cgroup|a//b|block|\n");
    CHECK_BAD("cgroup|a/../b|block|\n");
    CHECK_BAD("cgroup|a b|block|\n");
    CHECK_BAD("site|exa\"mple.com|block|\n");
#undef CHECK_BAD

    /* App-match rules are refused as unsupported, not stored as no-ops. */
    MW_CHECK(mw_rules_parse(&guard, "app|firefox|block|\n",
                            sizeof("app|firefox|block|\n") - 1) ==
             MW_ERR_UNSUPPORTED);
    /* A rejected line leaves the four stored rules alone. */
    MW_CHECK(guard.count == 4);
    MW_CHECK_STR(guard.items[0].pattern, "example.com");

    /* Too many rules. */
    {
        char many[MW_RULE_TEXT_MAX];
        size_t off = 0;

        for (i = 0; i <= MW_RULE_MAX; i++) {
            int n = snprintf(many + off, sizeof many - off,
                             "site|h%d.example|block|\n", i);

            MW_CHECK(n > 0 && (size_t)n < sizeof many - off);
            off += (size_t)n;
        }
        MW_CHECK(mw_rules_parse(&set, many, off) == MW_ERR_RANGE);
    }

    /* A buffer that cannot hold the formatted set is refused. */
    MW_CHECK(mw_rules_parse(&set, good_text, sizeof good_text - 1) == MW_OK);
    MW_CHECK(mw_rules_format(&set, small, sizeof small, &used) ==
             MW_ERR_RANGE);

    /* Empty input is an empty set, and formats to empty text. */
    MW_CHECK(mw_rules_parse(&set, "", 0) == MW_OK);
    MW_CHECK(set.count == 0);
    MW_CHECK(mw_rules_format(&set, text, sizeof text, &used) == MW_OK);
    MW_CHECK(used == 0 && text[0] == '\0');

    /* Golden compile: only cgroup block/direct rules reach nftables, in
     * order, with the level counted from the path's components. */
    MW_CHECK(mw_rules_parse(&set, compile_text, sizeof compile_text - 1) ==
             MW_OK);
    MW_CHECK(mw_rules_compile_nft(&set, text, sizeof text, &used) == MW_OK);
    MW_CHECK_STR(text,
                 "        socket cgroupv2 level 2"
                 " \"steadipie.slice/mw-home.scope\" drop\n"
                 "        meta nfproto ipv4 socket cgroupv2 level 2"
                 " \"steadipie.slice/mw-work.scope\" accept\n"
                 "        socket cgroupv2 level 3"
                 " \"user.slice/user-1000.slice/mw-x.scope\" drop\n");
    MW_CHECK(used == strlen(text));

    /* Backend-neutral compile keeps only cgroup block/direct rules, in
     * order, with the same paths and flags the nft renderer above uses. */
    {
        mw_fw_user_rules fw_rules;

        MW_CHECK(mw_rules_compile_fw(NULL, &fw_rules) == MW_ERR_INVALID);
        MW_CHECK(mw_rules_compile_fw(&set, NULL) == MW_ERR_INVALID);
        MW_CHECK(mw_rules_compile_fw(&set, &fw_rules) == MW_OK);
        MW_CHECK(fw_rules.count == 3);
        MW_CHECK_STR(fw_rules.items[0].cgroup,
                     "steadipie.slice/mw-home.scope");
        MW_CHECK(fw_rules.items[0].direct == 0);
        MW_CHECK_STR(fw_rules.items[1].cgroup,
                     "steadipie.slice/mw-work.scope");
        MW_CHECK(fw_rules.items[1].direct == 1);
        MW_CHECK_STR(fw_rules.items[2].cgroup,
                     "user.slice/user-1000.slice/mw-x.scope");
        MW_CHECK(fw_rules.items[2].direct == 0);
        MW_CHECK(mw_fw_user_rules_valid(&fw_rules));
        MW_CHECK(mw_fw_user_rules_equal(&fw_rules, &fw_rules));
        fw_rules.items[1].cgroup[0] = '/';
        MW_CHECK(!mw_fw_user_rules_valid(&fw_rules));
        /* A full cgroup array without a NUL terminator is rejected without
         * reading past the field. */
        MW_CHECK(mw_rules_compile_fw(&set, &fw_rules) == MW_OK);
        memset(fw_rules.items[0].cgroup, 'a',
               sizeof fw_rules.items[0].cgroup);
        MW_CHECK(!mw_fw_user_rules_valid(&fw_rules));
    }

    /* Nothing enforceable is a valid, empty result. */
    MW_CHECK(mw_rules_parse(&set, "site|example.com|block|\n",
                            sizeof("site|example.com|block|\n") - 1) == MW_OK);
    MW_CHECK(mw_rules_compile_nft(&set, text, sizeof text, &used) == MW_OK);
    MW_CHECK(used == 0 && text[0] == '\0');

    /* A small output buffer is refused instead of truncated. */
    MW_CHECK(mw_rules_parse(&set, "cgroup|a|block|\n",
                            sizeof("cgroup|a|block|\n") - 1) == MW_OK);
    MW_CHECK(mw_rules_compile_nft(&set, small, sizeof small, &used) ==
             MW_ERR_RANGE);

        /* Resolver policy (M6.4): first matching site/domain rule decides. */
    {
        static const char policy_text[] =
            "site|bank.example|profile|home\n"
            "domain|*.shop.example|ip|DE\n"
            "site|blocked.example|block|\n"
            "site|open.example|direct|\n"
            "site|pinned.example|ip|203.0.113.7\n"
            "cgroup|user.slice/app.scope|block|\n";
        mw_profile_set profiles;

        MW_CHECK(mw_profiles_parse(&profiles,
                                   "home|203.0.113.7|DE|follow-ip||\n",
                                   sizeof("home|203.0.113.7|DE|"
                                          "follow-ip||\n") - 1) == MW_OK);
        MW_CHECK(mw_rules_parse(&set, policy_text,
                                sizeof policy_text - 1) == MW_OK);
        /* Matching identity allows; anything else refuses. */
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "bank.example",
                                     "203.0.113.7", "DE") ==
                 MW_RULES_DNS_ALLOW);
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "bank.example",
                                     "198.51.100.9", "DE") ==
                 MW_RULES_DNS_REFUSE);
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "bank.example",
                                     "", "") == MW_RULES_DNS_REFUSE);
        /* Wildcard domain matches subdomains only, country target. */
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "pay.shop.example",
                                     "198.51.100.9", "DE") ==
                 MW_RULES_DNS_ALLOW);
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "a.b.shop.example",
                                     "198.51.100.9", "DE") ==
                 MW_RULES_DNS_ALLOW);
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "shop.example",
                                     "198.51.100.9", "DE") ==
                 MW_RULES_DNS_ALLOW); /* no match: default allow */
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "pay.shop.example",
                                     "198.51.100.9", "") ==
                 MW_RULES_DNS_REFUSE);
        /* Block always refuses, direct always allows, IP literal pins. */
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "blocked.example",
                                     "203.0.113.7", "DE") ==
                 MW_RULES_DNS_REFUSE);
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "open.example",
                                     "", "") == MW_RULES_DNS_ALLOW);
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "pinned.example",
                                     "203.0.113.7", "") ==
                 MW_RULES_DNS_ALLOW);
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "pinned.example",
                                     "203.0.113.8", "") ==
                 MW_RULES_DNS_REFUSE);
        /* cgroup rules are invisible to the resolver; unknown names pass. */
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "anything.example",
                                     "", "") == MW_RULES_DNS_ALLOW);
        /* A profile that vanished (deleted) fails closed. */
        profiles.count = 0;
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "bank.example",
                                     "203.0.113.7", "DE") ==
                 MW_RULES_DNS_REFUSE);
        /* First-match ordering: an earlier wildcard block beats a later
         * direct site rule, and reversing them lets the site through. */
        {
            static const char order_block_first[] =
                "domain|*.shop.example|block|\n"
                "site|pay.shop.example|direct|\n";
            static const char order_direct_first[] =
                "site|pay.shop.example|direct|\n"
                "domain|*.shop.example|block|\n";
            mw_rule_set ordered;

            MW_CHECK(mw_rules_parse(&ordered, order_block_first,
                                    sizeof order_block_first - 1) == MW_OK);
            MW_CHECK(mw_rules_dns_decide(&ordered, &profiles,
                                         "pay.shop.example", "", "") ==
                     MW_RULES_DNS_REFUSE);
            MW_CHECK(mw_rules_dns_decide(&ordered, &profiles,
                                         "a.b.shop.example", "", "") ==
                     MW_RULES_DNS_REFUSE);
            MW_CHECK(mw_rules_dns_decide(&ordered, &profiles, "shop.example",
                                         "", "") == MW_RULES_DNS_ALLOW);
            MW_CHECK(mw_rules_parse(&ordered, order_direct_first,
                                    sizeof order_direct_first - 1) == MW_OK);
            MW_CHECK(mw_rules_dns_decide(&ordered, &profiles,
                                         "pay.shop.example", "", "") ==
                     MW_RULES_DNS_ALLOW);
            MW_CHECK(mw_rules_dns_decide(&ordered, &profiles,
                                         "a.b.shop.example", "", "") ==
                     MW_RULES_DNS_REFUSE);
        }
        /* NULL rule-engine arguments fail closed (deny), even for a direct
         * rule that would otherwise allow without consulting profiles. */
        MW_CHECK(mw_rules_dns_decide(NULL, &profiles, "open.example", "", "") ==
                 MW_RULES_DNS_REFUSE);
        MW_CHECK(mw_rules_dns_decide(&set, NULL, "open.example", "", "") ==
                 MW_RULES_DNS_REFUSE);
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, NULL, "", "") ==
                 MW_RULES_DNS_REFUSE);
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "open.example", NULL,
                                     "") == MW_RULES_DNS_REFUSE);
        MW_CHECK(mw_rules_dns_decide(&set, &profiles, "open.example", "",
                                     NULL) == MW_RULES_DNS_REFUSE);
    }

    /* Missing file: an empty set, not an error. */
    if (snprintf(test_file, sizeof test_file, "%s/rules_test-%ld.conf",
                 MW_TEST_TMP_DIR, (long)getpid()) >= (int)sizeof test_file)
        return 1;
    unlink(TEST_FILE);
    MW_CHECK(mw_rules_load(TEST_FILE, &set) == MW_OK);
    MW_CHECK(set.count == 0);

    /* Legacy app match lines are dropped on load while valid rules survive. */
    {
        FILE *lf = fopen(TEST_FILE, "w");

        MW_CHECK(lf != NULL);
        if (lf) {
            MW_CHECK(fputs("site|kept.example|block|\n"
                           "app|firefox|block|\n"
                           "cgroup|user.slice/keep.scope|direct|\n", lf) >= 0);
            MW_CHECK(fclose(lf) == 0);
        }
        MW_CHECK(mw_rules_load(TEST_FILE, &guard) == MW_OK);
        MW_CHECK(guard.count == 2);
        if (guard.count == 2) {
            MW_CHECK_STR(guard.items[0].pattern, "kept.example");
            MW_CHECK_STR(guard.items[1].pattern,
                         "user.slice/keep.scope");
        }
    }

    /* Save, mode, and round-trip through the file. */
    MW_CHECK(mw_rules_parse(&set, good_text, sizeof good_text - 1) == MW_OK);
    MW_CHECK(mw_rules_save(TEST_FILE, &set) == MW_OK);
    {
        struct stat st;

        MW_CHECK(stat(TEST_FILE, &st) == 0);
        MW_CHECK((st.st_mode & 0777) == 0600);
    }
    MW_CHECK(mw_rules_load(TEST_FILE, &guard) == MW_OK);
    MW_CHECK(guard.count == 4);
    MW_CHECK_STR(guard.items[1].pattern, "*.bank.example");

    return mw_test_failures != 0;
}
