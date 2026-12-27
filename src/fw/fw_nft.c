/* Linux nftables backend. A ruleset is written to a private temp file and
 * handed to `nft -f` as one transaction, so nothing is ever half-applied.
 * We only ever touch our own table (MW_PRODUCT_SLUG). */
#define _POSIX_C_SOURCE 200809L

#include "fw_internal.h"
#include <mw/branding.h>
#include <mw/exec.h>
#include <mw/nft_rules.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define MW_NFT_TMP_PREFIX "/tmp/" MW_PRODUCT_SLUG "-fw-"

/* nft is found through PATH on purpose: the test harness substitutes a fake
 * script. The systemd unit (M3.5) must keep /usr/sbin in PATH. */
static mw_err run_nft(char *const argv[], int quiet)
{
    pid_t pid;
    int status;

    pid = fork();
    if (pid < 0)
        return MW_ERR_IO;
    if (pid == 0) {
        if (quiet) {
            int nul = open("/dev/null", O_WRONLY);

            if (nul < 0 || dup2(nul, STDOUT_FILENO) < 0 ||
                dup2(nul, STDERR_FILENO) < 0) {
                if (nul >= 0)
                    close(nul);
                _exit(126);
            }
            close(nul);
        }
        execvp("nft", argv);
        _exit(127);
    }
    if (mw_exec_finish(pid, -1, NULL, 0, NULL,
                       MW_EXEC_DEFAULT_TIMEOUT_MS, &status) != MW_OK)
        return MW_ERR_IO;
    if (!WIFEXITED(status))
        return MW_ERR_IO;
    if (WEXITSTATUS(status) == 127)
        return MW_ERR_NOTFOUND; /* execvp failed: nft not installed */
    return WEXITSTATUS(status) == 0 ? MW_OK : MW_ERR_IO;
}

/* Runs nft with stdout captured into out (stderr discarded), draining the
 * pipe even after the capture cap so the child cannot block. Status mapping
 * matches run_nft. */
static mw_err run_nft_capture(char *const argv[], char *out, size_t cap)
{
    int pfd[2];
    pid_t pid;
    int status = 0;
    int overflow = 0;
    mw_err er;

    if (!out || cap == 0)
        return MW_ERR_INVALID;
    out[0] = '\0';
    if (pipe(pfd) != 0)
        return MW_ERR_IO;
    pid = fork();
    if (pid < 0) {
        (void)close(pfd[0]);
        (void)close(pfd[1]);
        return MW_ERR_IO;
    }
    if (pid == 0) {
        int nul;

        (void)close(pfd[0]);
        nul = open("/dev/null", O_WRONLY);
        if (dup2(pfd[1], STDOUT_FILENO) < 0 ||
            (nul >= 0 && dup2(nul, STDERR_FILENO) < 0)) {
            if (nul >= 0)
                (void)close(nul);
            _exit(126);
        }
        (void)close(pfd[1]);
        if (nul >= 0)
            (void)close(nul);
        execvp("nft", argv);
        _exit(127);
    }
    (void)close(pfd[1]);
    er = mw_exec_finish(pid, pfd[0], out, cap, &overflow,
                        MW_EXEC_DEFAULT_TIMEOUT_MS, &status);
    if (er != MW_OK || overflow || !WIFEXITED(status))
        return MW_ERR_IO;
    if (WEXITSTATUS(status) == 127)
        return MW_ERR_NOTFOUND;
    return WEXITSTATUS(status) == 0 ? MW_OK : MW_ERR_IO;
}

static mw_err write_all(int fd, const char *text, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, text, len);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return MW_ERR_IO;
        }
        text += (size_t)n;
        len -= (size_t)n;
    }
    return MW_OK;
}

static mw_err nft_apply_text(const char *text)
{
    char path[] = MW_NFT_TMP_PREFIX "XXXXXX";
    char *argv[4];
    mw_err rc;
    int fd;

    fd = mkstemp(path);
    if (fd < 0)
        return MW_ERR_IO;
    rc = write_all(fd, text, strlen(text));
    if (close(fd) != 0 && rc == MW_OK)
        rc = MW_ERR_IO;
    if (rc == MW_OK) {
        argv[0] = "nft";
        argv[1] = "-f";
        argv[2] = path;
        argv[3] = NULL;
        rc = run_nft(argv, 0);
    }
    unlink(path);
    return rc;
}

static mw_err nft_apply(void *ctx, const char *ruleset)
{
    (void)ctx;
    return nft_apply_text(ruleset);
}

static mw_err nft_clear(void *ctx)
{
    static const char rules[] = "table inet " MW_PRODUCT_SLUG " { }\n"
                                "delete table inet " MW_PRODUCT_SLUG "\n";

    (void)ctx;
    return nft_apply_text(rules);
}

/* Parses `nft list tables` output: every non-blank line must be
 * "table <family> <name>" (extra tokens are an error). Returns 1 when the
 * product `table inet <slug>` is present, 0 when valid output lacks it, -1 on
 * malformed output. */
static int parse_tables_output(const char *text)
{
    const char *p = text;
    int present = 0;

    while (*p != '\0') {
        const char *line = p;
        const char *end;
        char tok[4][128];
        int ntok = 0;
        const char *q;

        while (*line != '\0' && (*line == ' ' || *line == '\t'))
            line++;
        end = strchr(line, '\n');
        if (!end)
            end = line + strlen(line);
        p = *end == '\n' ? end + 1 : end;
        while (end > line && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r'))
            end--;
        if (end == line)
            continue;
        q = line;
        while (q < end) {
            const char *t;

            while (q < end && (*q == ' ' || *q == '\t'))
                q++;
            if (q == end)
                break;
            t = q;
            while (q < end && *q != ' ' && *q != '\t')
                q++;
            if (ntok >= 4 || (size_t)(q - t) >= sizeof tok[0])
                return -1;
            memcpy(tok[ntok], t, (size_t)(q - t));
            tok[ntok][q - t] = '\0';
            ntok++;
        }
        if (ntok != 3 || strcmp(tok[0], "table") != 0)
            return -1;
        if (strcmp(tok[1], "inet") == 0 &&
            strcmp(tok[2], MW_PRODUCT_SLUG) == 0)
            present = 1;
    }
    return present;
}

static mw_err nft_armed(const void *ctx, int *out)
{
    char *argv[] = {"nft", "list", "table", "inet", (char *)MW_PRODUCT_SLUG,
                    NULL};
    char *list[] = {"nft", "list", "tables", NULL};
    char buf[32768];
    mw_err rc;
    int present;

    (void)ctx;
    rc = run_nft(argv, 1);
    if (rc == MW_OK) {
        *out = 1;
        return MW_OK;
    }
    if (rc == MW_ERR_NOTFOUND)
        return rc;
    /* A failed table lookup could mean the table is absent or that nft
     * itself is broken/permission-denied/transiently failing (BUG-133).
     * Make the probe authoritative: parse `nft list tables` presence of our
     * table; only valid output without it is "unarmed"; command errors,
     * overflow and malformed output propagate as errors. */
    rc = run_nft_capture(list, buf, sizeof buf);
    if (rc != MW_OK)
        return rc;
    present = parse_tables_output(buf);
    if (present < 0)
        return MW_ERR_PARSE;
    *out = present;
    return MW_OK;
}

/* D5d-2: captures the actually-installed table via a read-only `nft -s list
 * table inet <slug>`, independent of nft_armed()'s presence-only probe. The
 * `-s` flag asks for stateless output; mw_nft_parse_live() only looks for
 * specific recognized line shapes and ignores the rest. Never applies,
 * clears, or otherwise mutates anything -- this is a list, not a
 * transaction. */
static mw_err nft_read_live(const void *ctx, char *out, size_t cap)
{
    char *argv[] = {"nft", "-s", "list", "table", "inet",
                    (char *)MW_PRODUCT_SLUG, NULL};

    (void)ctx;
    return run_nft_capture(argv, out, cap);
}

static mw_err nft_apply_policy(void *ctx, const mw_fw_policy *policy,
                               int armed,
                               const mw_fw_user_rules *user_rules)
{
    char text[MW_RULE_TEXT_MAX];
    mw_err rc = mw_nft_compile_policy(policy, armed, user_rules, text,
                                      sizeof text);

    if (rc != MW_OK)
        return rc;
    return nft_apply(ctx, text);
}

static mw_err nft_live_facts(const void *ctx, mw_fw_live *out)
{
    char *buf = malloc(65536);
    mw_err rc;

    if (!buf)
        return MW_ERR_NOMEM;
    rc = nft_read_live(ctx, buf, 65536);
    if (rc == MW_OK)
        rc = mw_nft_parse_live(buf, out);
    free(buf);
    return rc;
}

static void nft_destroy(void *ctx)
{
    free(ctx);
}

static const mw_fw_ops nft_ops = {
    "nft",
    nft_apply,
    nft_clear,
    nft_armed,
    nft_read_live,
    nft_apply_policy,
    nft_live_facts,
    nft_destroy,
};

mw_err mw_fw_nft_create(mw_fw_backend **out)
{
    mw_fw_backend *fw;

    if (!out)
        return MW_ERR_INVALID;
    *out = NULL;
    fw = calloc(1, sizeof *fw);
    if (!fw)
        return MW_ERR_NOMEM;
    fw->ops = &nft_ops;
    fw->ctx = NULL;
    *out = fw;
    return MW_OK;
}
