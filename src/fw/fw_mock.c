#include "fw_internal.h"
#include <mw/nft_rules.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Records what was asked of it and enforces the same contract a real backend
 * must honour. It never touches the host network. */
struct mock_ctx {
    int armed;
    unsigned applies;
    unsigned clears;
    /* D5d-2: malloc'd copy of the last successfully applied ruleset text, or
     * NULL after a clear/before any apply. This is what read_live() returns
     * by default, standing in for "the live installed table happens to
     * match what we last applied" -- a test can override it via
     * MW_FW_MOCK_LIVE_FILE below to simulate something else having changed
     * it (the same drift tz_mock.c's MW_TZ_MOCK_FILE already simulates for
     * timezone). */
    char *last_ruleset;
};

/* Test fault injection for daemon firewall transactions: when the named file
 * exists, apply/clear/is_armed fail without changing the mock's recorded
 * state (D5a: a failing probe must be reproducible so the daemon's "cannot
 * verify" path, not just its apply/clear paths, has test coverage). The
 * mock backend never touches the system. */
static int mock_fail_requested(void)
{
    const char *path = getenv("MW_FW_MOCK_FAIL_FILE");

    return path && path[0] != '\0' && access(path, F_OK) == 0;
}

/* Test-only state dump: when MW_FW_MOCK_STATE_FILE names a nonempty path,
 * successful apply/clear write the resulting firewall content verbatim. */
static mw_err mock_dump_state(const char *content)
{
    const char *path = getenv("MW_FW_MOCK_STATE_FILE");
    FILE *fp;

    if (!path || path[0] == '\0')
        return MW_OK;
    fp = fopen(path, "w");
    if (!fp)
        return MW_ERR_IO;
    if (fputs(content, fp) < 0) {
        (void)fclose(fp);
        return MW_ERR_IO;
    }
    if (fclose(fp) != 0)
        return MW_ERR_IO;
    return MW_OK;
}

static mw_err mock_apply(void *ctx, const char *ruleset)
{
    struct mock_ctx *m = ctx;
    char *copy;
    size_t len;

    if (mock_fail_requested())
        return MW_ERR_IO;
    if (mock_dump_state(ruleset) != MW_OK)
        return MW_ERR_IO;
    /* Manual copy instead of strdup(): strdup is POSIX, not C99, and this
     * project builds strict C99 (AGENTS.md Sec. 3). */
    len = strlen(ruleset);
    copy = malloc(len + 1);
    if (!copy)
        return MW_ERR_NOMEM;
    memcpy(copy, ruleset, len + 1);
    free(m->last_ruleset);
    m->last_ruleset = copy;
    m->applies++;
    m->armed = 1;
    return MW_OK;
}

static mw_err mock_clear(void *ctx)
{
    struct mock_ctx *m = ctx;

    if (mock_fail_requested())
        return MW_ERR_IO;
    if (mock_dump_state("") != MW_OK)
        return MW_ERR_IO;
    free(m->last_ruleset);
    m->last_ruleset = NULL;
    m->clears++;
    m->armed = 0;
    return MW_OK;
}

static mw_err mock_armed(const void *ctx, int *out)
{
    const struct mock_ctx *m = ctx;
    const char *state_path = getenv("MW_FW_MOCK_STATE_FILE");

    if (mock_fail_requested())
        return MW_ERR_IO;
    /* D7 crash-restart tests use the state dump as the surviving installed
     * ruleset across processes: nonempty content means a product table is
     * still present (empty/missing means cleared/none). */
    if (state_path && state_path[0] != '\0') {
        FILE *fp = fopen(state_path, "r");
        int c;

        if (!fp) {
            if (errno == ENOENT) {
                *out = m->armed;
                return MW_OK;
            }
            return MW_ERR_IO;
        }
        c = fgetc(fp);
        if (ferror(fp)) {
            (void)fclose(fp);
            return MW_ERR_IO;
        }
        if (fclose(fp) != 0)
            return MW_ERR_IO;
        *out = c != EOF ? 1 : 0;
        return MW_OK;
    }
    *out = m->armed;
    return MW_OK;
}

/* D5d-2: returns the mock's notion of the live installed ruleset text. When
 * MW_FW_MOCK_LIVE_FILE names a nonempty path, its content is returned
 * verbatim instead -- a test can rewrite that file to simulate something
 * outside the app changing the installed table, the same convention
 * tz_mock.c uses for an independently-settable "live" value. Otherwise
 * returns the last successfully applied ruleset (or an empty table text
 * when nothing has been applied), mirroring a real backend that is in sync
 * with what it was told to apply. Shares the same fault-injection file as
 * apply/clear/armed: a real backend's list/read can fail for the identical
 * reasons (tool missing, permission, transient failure). */
static mw_err mock_read_live(const void *ctx, char *out, size_t cap)
{
    const struct mock_ctx *m = ctx;
    const char *live_path = getenv("MW_FW_MOCK_LIVE_FILE");
    const char *text;
    size_t len;

    if (mock_fail_requested())
        return MW_ERR_IO;
    if (live_path && live_path[0] != '\0') {
        FILE *fp = fopen(live_path, "r");
        size_t n;
        int overflow = 0;

        if (!fp)
            return MW_ERR_IO;
        n = fread(out, 1, cap - 1, fp);
        if (ferror(fp)) {
            (void)fclose(fp);
            return MW_ERR_IO;
        }
        if (n == cap - 1) {
            int c = fgetc(fp);

            if (c != EOF)
                overflow = 1;
            else if (ferror(fp))
                overflow = 1;
        }
        if (fclose(fp) != 0 || overflow)
            return MW_ERR_IO;
        out[n] = '\0';
        return MW_OK;
    }
    text = m->last_ruleset ? m->last_ruleset : "";
    len = strlen(text);
    if (len >= cap)
        return MW_ERR_IO;
    memcpy(out, text, len + 1);
    return MW_OK;
}

/* The mock keeps its nft-text fixture behavior (state files and live
 * overrides are consumed by existing daemon tests); only compilation and live
 * parsing are delegated here, never to ksctl. */
static mw_err mock_apply_policy(void *ctx, const mw_fw_policy *policy,
                                int armed,
                                const mw_fw_user_rules *user_rules)
{
    char text[MW_RULE_TEXT_MAX];
    mw_err rc = mw_nft_compile_policy(policy, armed, user_rules, text,
                                      sizeof text);

    if (rc != MW_OK)
        return rc;
    return mock_apply(ctx, text);
}

static mw_err mock_live_facts(const void *ctx, mw_fw_live *out)
{
    char *buf = malloc(65536);
    mw_err rc;

    if (!buf)
        return MW_ERR_NOMEM;
    rc = mock_read_live(ctx, buf, 65536);
    if (rc == MW_OK)
        rc = mw_nft_parse_live(buf, out);
    free(buf);
    return rc;
}

static void mock_destroy(void *ctx)
{
    struct mock_ctx *m = ctx;

    if (m)
        free(m->last_ruleset);
    free(ctx);
}

static const mw_fw_ops mock_ops = {
    "mock",
    mock_apply,
    mock_clear,
    mock_armed,
    mock_read_live,
    mock_apply_policy,
    mock_live_facts,
    mock_destroy,
};

mw_err mw_fw_mock_create(mw_fw_backend **out)
{
    mw_fw_backend *fw;
    struct mock_ctx *ctx;

    if (!out)
        return MW_ERR_INVALID;
    *out = NULL;
    fw = calloc(1, sizeof *fw);
    ctx = calloc(1, sizeof *ctx);
    if (!fw || !ctx) {
        free(fw);
        free(ctx);
        return MW_ERR_NOMEM;
    }
    fw->ops = &mock_ops;
    fw->ctx = ctx;
    *out = fw;
    return MW_OK;
}
