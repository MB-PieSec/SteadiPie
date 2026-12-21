#include "fw_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* Records what was asked of it and enforces the same contract a real backend
 * must honour. It never touches the host network. */
struct mock_ctx {
    int armed;
    unsigned applies;
    unsigned clears;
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

    if (mock_fail_requested())
        return MW_ERR_IO;
    if (mock_dump_state(ruleset) != MW_OK)
        return MW_ERR_IO;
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
    m->clears++;
    m->armed = 0;
    return MW_OK;
}

static mw_err mock_armed(const void *ctx, int *out)
{
    const struct mock_ctx *m = ctx;

    if (mock_fail_requested())
        return MW_ERR_IO;
    *out = m->armed;
    return MW_OK;
}

static void mock_destroy(void *ctx)
{
    free(ctx);
}

static const mw_fw_ops mock_ops = {
    "mock",
    mock_apply,
    mock_clear,
    mock_armed,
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
