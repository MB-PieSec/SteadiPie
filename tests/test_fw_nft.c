/* Exercises the nft backend without root or a real nft: PATH points at a fake
 * script that records argv and the ruleset file it was given. */
#define _POSIX_C_SOURCE 200809L

#include "mw_test.h"
#include <mw/branding.h>
#include <mw/fw.h>
#include <mw/nft_rules.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef MW_TEST_TMP_DIR
#error "MW_TEST_TMP_DIR must be defined by CMake"
#endif

static char bin_dir[512];
static char bin_script[600];
static char empty_dir[512];
static char log_path[512];
#define BIN_DIR bin_dir
#define EMPTY_DIR empty_dir
#define LOG_PATH log_path

static const char fake_nft[] =
    "#!/bin/sh\n"
    "{\n"
    "  printf 'ARG %s\\n' \"$@\"\n"
    "  if [ \"$1\" = \"-f\" ]; then\n"
    "    printf 'FILE %s\\n' \"$2\"\n"
    "    while IFS= read -r line || [ -n \"$line\" ]; do\n"
    "      printf '%s\\n' \"$line\"\n"
    "    done < \"$2\"\n"
    "  fi\n"
    "} >> \"$MW_FAKE_NFT_LOG\"\n"
    "if [ \"$1\" = \"-s\" ]; then\n"
    "  if [ \"${MW_FAKE_LIVE_LONG:-0}\" = \"1\" ]; then\n"
    "    i=0; while [ \"$i\" -lt 5000 ]; do printf 'x'; i=$((i + 1)); done\n"
    "  else\n"
    "    printf '%s' \"${MW_FAKE_LIVE_OUTPUT:-}\"\n"
    "  fi\n"
    "  exit \"${MW_FAKE_LIVE_EXIT:-0}\"\n"
    "fi\n"
    "if [ \"$1\" = \"list\" ]; then\n"
    "  if [ \"$2\" = \"tables\" ]; then\n"
    "    printf '%s\\n' \"${MW_FAKE_TABLES_OUTPUT:-table inet filter}\"\n"
    "    exit \"${MW_FAKE_LIST_TABLES_EXIT:-0}\"\n"
    "  fi\n"
    "  printf 'FAKE_NFT_TABLE_OUTPUT\\n'\n"
    "  exit \"${MW_FAKE_LIST_EXIT:-1}\"\n"
    "fi\n"
    "exit \"${MW_FAKE_APPLY_EXIT:-0}\"\n";

static int write_script(void)
{
    FILE *f;

    if (mkdir(BIN_DIR, 0700) != 0 && errno != EEXIST)
        return -1;
    f = fopen(bin_script, "w");
    if (!f)
        return -1;
    fputs(fake_nft, f);
    if (fclose(f) != 0)
        return -1;
    return chmod(bin_script, 0755);
}

static size_t slurp(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "r");
    size_t n = 0;
    int c;

    if (!f) {
        buf[0] = '\0';
        return 0;
    }
    while (n + 1 < cap && (c = fgetc(f)) != EOF)
        buf[n++] = (char)c;
    buf[n] = '\0';
    fclose(f);
    return n;
}

/* The fake logs "FILE <path>" for the -f invocation; the backend must unlink
 * that file before returning, whatever the exit code was. */
static int logged_temp_path(char *out, size_t cap)
{
    char log[8192];
    const char *p;
    size_t n = 0;

    slurp(LOG_PATH, log, sizeof log);
    p = strstr(log, "FILE ");
    if (!p)
        return -1;
    p += 5;
    while (p[n] != '\0' && p[n] != '\n' && n + 1 < cap) {
        out[n] = p[n];
        n++;
    }
    out[n] = '\0';
    return n > 0 ? 0 : -1;
}

static void expect_apply_log(const char *log, const char *path,
                             const char *rules)
{
    char expected[1200];
    int n = snprintf(expected, sizeof expected,
                     "ARG -f\nARG %s\nFILE %s\n%s", path, path, rules);

    MW_CHECK(n > 0 && (size_t)n < sizeof expected);
    MW_CHECK_STR(log, expected);
}

static void capture_is_armed(mw_fw_backend *fw, mw_err *rc, int *armed,
                             char *out, size_t cap)
{
    char path[] = MW_TEST_TMP_DIR "/test_fw_nft_stdout_XXXXXX";
    int fd = -1;
    int saved = -1;
    ssize_t n = 0;

    out[0] = '\0';
    *rc = MW_ERR_IO;
    *armed = 0;
    fd = mkstemp(path);
    MW_CHECK(fd >= 0);
    if (fd < 0)
        return;
    saved = dup(STDOUT_FILENO);
    MW_CHECK(saved >= 0);
    if (saved < 0)
        goto cleanup;
    if (dup2(fd, STDOUT_FILENO) != STDOUT_FILENO) {
        MW_CHECK(0);
        goto cleanup;
    }
    *rc = mw_fw_is_armed(fw, armed);
    if (dup2(saved, STDOUT_FILENO) != STDOUT_FILENO)
        MW_CHECK(0);
    (void)close(saved);
    saved = -1;
    if (lseek(fd, 0, SEEK_SET) < 0)
        MW_CHECK(0);
    else {
        n = read(fd, out, cap - 1);
        if (n < 0)
            n = 0;
        out[n] = '\0';
    }
cleanup:
    if (saved >= 0)
        (void)close(saved);
    if (fd >= 0)
        (void)close(fd);
    (void)unlink(path);
}

int main(void)
{
    mw_fw_backend *fw = NULL;
    char log[8192];
    char tmp[512];
    int armed = 0;

    if (snprintf(bin_dir, sizeof bin_dir, "%s/test_fw_nft_bin-%ld",
                 MW_TEST_TMP_DIR, (long)getpid()) >= (int)sizeof bin_dir ||
        snprintf(empty_dir, sizeof empty_dir, "%s/test_fw_nft_empty-%ld",
                 MW_TEST_TMP_DIR, (long)getpid()) >= (int)sizeof empty_dir ||
        snprintf(log_path, sizeof log_path, "%s/test_fw_nft-%ld.log",
                 MW_TEST_TMP_DIR, (long)getpid()) >= (int)sizeof log_path)
        return 1;
    if (snprintf(bin_script, sizeof bin_script, "%s/nft", bin_dir) >=
        (int)sizeof bin_script)
        return 1;
    unlink(LOG_PATH);
    MW_CHECK(write_script() == 0);
    MW_CHECK(setenv("PATH", BIN_DIR, 1) == 0);
    MW_CHECK(setenv("MW_FAKE_NFT_LOG", LOG_PATH, 1) == 0);
    MW_CHECK(setenv("MW_FAKE_APPLY_EXIT", "0", 1) == 0);
    MW_CHECK(setenv("MW_FAKE_LIST_EXIT", "1", 1) == 0);

    MW_CHECK(mw_fw_open("nft", &fw) == MW_OK);
    MW_CHECK(fw != NULL);
    MW_CHECK_STR(mw_fw_name(fw), "nft");

    /* Apply: whole ruleset goes through "nft -f <temp file>", and the file is
     * gone afterwards. */
    unlink(LOG_PATH);
    MW_CHECK(mw_fw_apply(fw, "table inet probe { }\ndelete table inet probe\n")
             == MW_OK);
    slurp(LOG_PATH, log, sizeof log);
    MW_CHECK(logged_temp_path(tmp, sizeof tmp) == 0);
    expect_apply_log(log, tmp,
                     "table inet probe { }\ndelete table inet probe\n");
    MW_CHECK(access(tmp, F_OK) != 0);

    /* Clear replaces the table with nothing, still through one transaction. */
    unlink(LOG_PATH);
    MW_CHECK(mw_fw_clear(fw) == MW_OK);
    slurp(LOG_PATH, log, sizeof log);
    MW_CHECK(logged_temp_path(tmp, sizeof tmp) == 0);
    expect_apply_log(log, tmp,
                     "table inet " MW_PRODUCT_SLUG " { }\n"
                     "delete table inet " MW_PRODUCT_SLUG "\n");

    /* A failing nft is an error, and its temp file is still removed. */
    unlink(LOG_PATH);
    MW_CHECK(setenv("MW_FAKE_APPLY_EXIT", "1", 1) == 0);
    MW_CHECK(mw_fw_apply(fw, "table inet probe { }\n") == MW_ERR_IO);
    slurp(LOG_PATH, log, sizeof log);
    MW_CHECK(logged_temp_path(tmp, sizeof tmp) == 0);
    expect_apply_log(log, tmp, "table inet probe { }\n");
    MW_CHECK(access(tmp, F_OK) != 0);
    MW_CHECK(setenv("MW_FAKE_APPLY_EXIT", "0", 1) == 0);

    /* Armed is read from nft's list exit status, and the quiet probe must
     * suppress nft stdout (BUG-051). */
    {
        char captured[128];
        mw_err rc;

        unlink(LOG_PATH);
        MW_CHECK(setenv("MW_FAKE_LIST_EXIT", "0", 1) == 0);
        capture_is_armed(fw, &rc, &armed, captured, sizeof captured);
        MW_CHECK(rc == MW_OK && armed == 1);
        MW_CHECK_STR(captured, "");
        slurp(LOG_PATH, log, sizeof log);
        MW_CHECK_STR(log, "ARG list\nARG table\nARG inet\nARG "
                          MW_PRODUCT_SLUG "\n");
        unlink(LOG_PATH);
        MW_CHECK(setenv("MW_FAKE_LIST_EXIT", "1", 1) == 0);
        MW_CHECK(setenv("MW_FAKE_LIST_TABLES_EXIT", "0", 1) == 0);
        capture_is_armed(fw, &rc, &armed, captured, sizeof captured);
        MW_CHECK(rc == MW_OK && armed == 0);
        MW_CHECK_STR(captured, "");
        slurp(LOG_PATH, log, sizeof log);
        MW_CHECK_STR(log, "ARG list\nARG table\nARG inet\nARG "
                          MW_PRODUCT_SLUG "\nARG list\nARG tables\n");

        /* BUG-133: a probe failure (nft list tables also fails) is an error,
         * never quietly reported as unarmed. */
        unlink(LOG_PATH);
        MW_CHECK(setenv("MW_FAKE_LIST_TABLES_EXIT", "1", 1) == 0);
        capture_is_armed(fw, &rc, &armed, captured, sizeof captured);
        MW_CHECK(rc == MW_ERR_IO && armed == 0);
        MW_CHECK_STR(captured, "");
        MW_CHECK(setenv("MW_FAKE_LIST_TABLES_EXIT", "127", 1) == 0);
        capture_is_armed(fw, &rc, &armed, captured, sizeof captured);
        MW_CHECK(rc == MW_ERR_NOTFOUND && armed == 0);
        MW_CHECK(setenv("MW_FAKE_LIST_TABLES_EXIT", "0", 1) == 0);

        /* Authoritative probe: even if the first lookup failed transiently,
         * table presence in `nft list tables` reports armed (not unarmed). */
        unlink(LOG_PATH);
        MW_CHECK(setenv("MW_FAKE_LIST_EXIT", "1", 1) == 0);
        MW_CHECK(setenv("MW_FAKE_TABLES_OUTPUT",
                        "table inet filter\ntable inet " MW_PRODUCT_SLUG
                        "\n", 1) == 0);
        capture_is_armed(fw, &rc, &armed, captured, sizeof captured);
        MW_CHECK(rc == MW_OK && armed == 1);
        MW_CHECK_STR(captured, "");
        slurp(LOG_PATH, log, sizeof log);
        MW_CHECK_STR(log, "ARG list\nARG table\nARG inet\nARG "
                          MW_PRODUCT_SLUG "\nARG list\nARG tables\n");
        /* Malformed table-list output is an error, not unarmed. */
        MW_CHECK(setenv("MW_FAKE_TABLES_OUTPUT", "garbage line\n", 1) == 0);
        capture_is_armed(fw, &rc, &armed, captured, sizeof captured);
        MW_CHECK(rc == MW_ERR_PARSE && armed == 0);
        MW_CHECK(unsetenv("MW_FAKE_TABLES_OUTPUT") == 0);
        MW_CHECK(setenv("MW_FAKE_LIST_TABLES_EXIT", "0", 1) == 0);
    }

    /* D5d-2: read_live() captures the read-only `nft -s list table inet
     * <slug>` output (argv order verified), errors on overflow/failure, and
     * maps missing nft to NOTFOUND. */
    {
        char live[4096];
        const char *fixture =
            "table inet " MW_PRODUCT_SLUG " {\n"
            "    chain output {\n"
            "        type filter hook output priority 0; policy drop;\n"
            "    }\n"
            "}\n";

        unlink(LOG_PATH);
        MW_CHECK(setenv("MW_FAKE_LIVE_OUTPUT", fixture, 1) == 0);
        MW_CHECK(mw_fw_read_live(fw, live, sizeof live) == MW_OK);
        MW_CHECK_STR(live, fixture);
        slurp(LOG_PATH, log, sizeof log);
        MW_CHECK_STR(log, "ARG -s\nARG list\nARG table\nARG inet\nARG "
                          MW_PRODUCT_SLUG "\n");
        MW_CHECK(mw_fw_read_live(fw, live, 8) == MW_ERR_IO);

        MW_CHECK(setenv("MW_FAKE_LIVE_LONG", "1", 1) == 0);
        MW_CHECK(mw_fw_read_live(fw, live, sizeof live) == MW_ERR_IO);
        MW_CHECK(unsetenv("MW_FAKE_LIVE_LONG") == 0);

        MW_CHECK(setenv("MW_FAKE_LIVE_EXIT", "1", 1) == 0);
        MW_CHECK(mw_fw_read_live(fw, live, sizeof live) == MW_ERR_IO);
        MW_CHECK(setenv("MW_FAKE_LIVE_EXIT", "127", 1) == 0);
        MW_CHECK(mw_fw_read_live(fw, live, sizeof live) == MW_ERR_NOTFOUND);
        MW_CHECK(unsetenv("MW_FAKE_LIVE_EXIT") == 0);
        MW_CHECK(unsetenv("MW_FAKE_LIVE_OUTPUT") == 0);
    }

    /* Backend-neutral policy compilation is byte-identical to the direct
     * nft golden renderers, and the backend applies/reads it. */
    {
        mw_fw_policy p;
        mw_fw_user_rules rules;
        mw_nft_live live;
        char compiled[4096];
        char expected[4096];

        memset(&p, 0, sizeof p);
        memset(&rules, 0, sizeof rules);
        p.allow_lan = 1;
        p.dns_takeover = 1;
        p.ipv6_allow_tunnel = 1;
        MW_CHECK(mw_fw_pin_parse("203.0.113.5:51820", &p.pins[0]) ==
                 MW_OK);
        p.pin_count = 1;
        strcpy(p.exempt[0], "wg0");
        p.exempt_count = 1;
        rules.count = 2;
        rules.items[0].direct = 0;
        strcpy(rules.items[0].cgroup, "a/b");
        rules.items[1].direct = 1;
        strcpy(rules.items[1].cgroup, "x/y/z");

        MW_CHECK(mw_nft_compile_policy(&p, 0, NULL, compiled,
                                       sizeof compiled) == MW_OK);
        MW_CHECK(mw_nft_ruleset(&p, expected, sizeof expected) == MW_OK);
        MW_CHECK_STR(compiled, expected);

        MW_CHECK(mw_nft_compile_policy(&p, 1, &rules, compiled,
                                       sizeof compiled) == MW_OK);
        MW_CHECK(mw_nft_ruleset_armed(
                     &p,
                     "        socket cgroupv2 level 2 \"a/b\" drop\n"
                     "        meta nfproto ipv4 socket cgroupv2 level 3"
                     " \"x/y/z\" accept\n",
                     expected, sizeof expected) == MW_OK);
        MW_CHECK_STR(compiled, expected);

        unlink(LOG_PATH);
        MW_CHECK(mw_fw_apply_policy(fw, &p, 1, &rules) == MW_OK);
        slurp(LOG_PATH, log, sizeof log);
        MW_CHECK(strstr(log, "ARG -f\n") == log);
        MW_CHECK(strstr(log, "armed-baseline ruleset") != NULL);

        MW_CHECK(setenv("MW_FAKE_LIVE_OUTPUT", compiled, 1) == 0);
        MW_CHECK(mw_fw_read_live_facts(fw, &live) == MW_OK);
        MW_CHECK(live.parsed == 1);
        MW_CHECK(live.allow_lan == 1 && live.dns_takeover == 1);
        MW_CHECK(live.ipv4_tunnel == 1 && live.ipv6_allow_tunnel == 1);
        MW_CHECK(live.pin_count == 1 && live.exempt_count == 1);
        MW_CHECK(mw_fw_user_rules_equal(&live.user_rules, &rules));
        MW_CHECK(unsetenv("MW_FAKE_LIVE_OUTPUT") == 0);

        MW_CHECK(setenv("MW_FAKE_APPLY_EXIT", "1", 1) == 0);
        MW_CHECK(mw_fw_apply_policy(fw, &p, 1, &rules) == MW_ERR_IO);
        MW_CHECK(setenv("MW_FAKE_APPLY_EXIT", "0", 1) == 0);
    }

    /* No nft on PATH is reported, not silently treated as success. */
    MW_CHECK(mkdir(EMPTY_DIR, 0700) == 0 || errno == EEXIST);
    MW_CHECK(setenv("PATH", EMPTY_DIR, 1) == 0);
    MW_CHECK(mw_fw_apply(fw, "table inet probe { }\n") == MW_ERR_NOTFOUND);
    MW_CHECK(mw_fw_clear(fw) == MW_ERR_NOTFOUND);
    MW_CHECK(mw_fw_is_armed(fw, &armed) == MW_ERR_NOTFOUND);
    MW_CHECK(setenv("PATH", BIN_DIR, 1) == 0);

    mw_fw_close(fw);

    unlink(bin_script);
    unlink(LOG_PATH);
    rmdir(EMPTY_DIR);
    rmdir(BIN_DIR);
    return mw_test_failures ? 1 : 0;
}
