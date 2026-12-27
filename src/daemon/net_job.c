#include <mw/net_job.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MW_NET_JOB_IP_TIMEOUT_MS  60000
#define MW_NET_JOB_GEO_TIMEOUT_MS 20000
#define MW_NET_JOB_REP_TIMEOUT_MS 60000

mw_err mw_net_job_request_build(mw_net_job_kind kind,
                                const char *const *args, size_t argc,
                                mw_net_job_request *out)
{
    size_t i;

    if (!out || (argc > 0 && !args))
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);
    out->kind = (int)kind;
    if (kind == MW_NET_JOB_GEO) {
        if (argc != 2 ||
            strlen(args[0]) >= sizeof out->items[0] ||
            strlen(args[1]) >= sizeof out->ip)
            return MW_ERR_INVALID;
        (void)snprintf(out->items[0], sizeof out->items[0], "%s", args[0]);
        (void)snprintf(out->ip, sizeof out->ip, "%s", args[1]);
        return MW_OK;
    }
    if (kind == MW_NET_JOB_REP) {
        if (argc < 2 || argc > MW_REPUTATION_SOURCES_MAX + 1 ||
            strlen(args[0]) >= sizeof out->ip)
            return MW_ERR_INVALID;
        (void)snprintf(out->ip, sizeof out->ip, "%s", args[0]);
        out->count = (int)argc - 1;
        for (i = 0; i + 1 < argc; i++) {
            if (strlen(args[i + 1]) >= sizeof out->items[0])
                return MW_ERR_INVALID;
            (void)snprintf(out->items[i], sizeof out->items[i], "%s",
                           args[i + 1]);
        }
        return MW_OK;
    }
    if (kind == MW_NET_JOB_IP) {
        if (argc < 1 || argc > MW_ENDPOINT_MAX)
            return MW_ERR_INVALID;
        out->count = (int)argc;
        for (i = 0; i < argc; i++) {
            if (strlen(args[i]) >= sizeof out->items[0])
                return MW_ERR_INVALID;
            (void)snprintf(out->items[i], sizeof out->items[i], "%s",
                           args[i]);
        }
        return MW_OK;
    }
    return MW_ERR_INVALID;
}

mw_err mw_net_job_worker_run(const mw_net_job_io *io)
{
    mw_net_job_request req;
    mw_net_job_result res;
    mw_err rc = MW_ERR_INVALID;
    size_t i;
    int ok = 0;

    if (!io || !io->read_exact || !io->write_exact)
        return MW_ERR_INVALID;
    if (!io->read_exact(io->ctx, &req, sizeof req))
        return MW_ERR_IO;
    for (i = 0; i < MW_NET_JOB_MAX_ITEMS; i++)
        req.items[i][sizeof req.items[i] - 1] = '\0';
    req.ip[sizeof req.ip - 1] = '\0';

    memset(&res, 0, sizeof res);
    if (req.kind == MW_NET_JOB_IP && req.count >= 1 &&
        req.count <= MW_ENDPOINT_MAX) {
        const char *urls[MW_ENDPOINT_MAX];
        int j;

        for (j = 0; j < req.count; j++)
            urls[j] = req.items[j];
        rc = mw_ipcheck_fetch(urls, (size_t)req.count, &res.ip);
        ok = 1;
    } else if (req.kind == MW_NET_JOB_GEO && req.items[0][0] && req.ip[0]) {
        rc = mw_geo_fetch(req.items[0], req.ip, &res.geo);
        ok = 1;
    } else if (req.kind == MW_NET_JOB_REP && req.ip[0] && req.count >= 1 &&
               req.count <= MW_REPUTATION_SOURCES_MAX) {
        const char *urls[MW_REPUTATION_SOURCES_MAX];
        int j;

        for (j = 0; j < req.count; j++)
            urls[j] = req.items[j];
        rc = mw_reputation_check(urls, (size_t)req.count, req.ip, &res.rep);
        ok = 1;
    }
    if (!ok)
        return MW_ERR_INVALID;
    res.rc = rc;
    if (!io->write_exact(io->ctx, &res, sizeof res))
        return MW_ERR_IO;
    return MW_OK;
}

int mw_net_job_timeout_ms(mw_net_job_kind kind)
{
    const char *override = getenv("MW_TEST_NET_JOB_TIMEOUT_MS");

    if (override && override[0]) {
        char *end = NULL;
        long v;

        errno = 0;
        v = strtol(override, &end, 10);
        if (errno == 0 && end && *end == '\0' && v > 0 && v <= 600000)
            return (int)v;
    }
    return kind == MW_NET_JOB_GEO ? MW_NET_JOB_GEO_TIMEOUT_MS :
           kind == MW_NET_JOB_REP ? MW_NET_JOB_REP_TIMEOUT_MS :
                                    MW_NET_JOB_IP_TIMEOUT_MS;
}
