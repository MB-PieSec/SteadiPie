#ifndef MW_NET_JOB_H
#define MW_NET_JOB_H

#include <mw/err.h>
#include <mw/geo.h>
#include <mw/ipcheck.h>
#include <mw/ipc_proto.h>
#include <mw/reputation.h>
#include <stddef.h>

/* Platform-neutral network-worker job protocol. The parent adapter transports
 * mw_net_job_request to a detached child and reads mw_net_job_result back;
 * the worker side uses the supplied exact-read/write callbacks (fd pipes on
 * Linux, pipe handles on Windows). */
typedef enum mw_net_job_kind {
    MW_NET_JOB_IP = 1,
    MW_NET_JOB_GEO,
    MW_NET_JOB_REP
} mw_net_job_kind;

#define MW_NET_JOB_MAX_ITEMS 8

typedef struct mw_net_job_result {
    mw_err rc;
    mw_public_ip ip;
    mw_geo geo;
    mw_reputation_result rep;
} mw_net_job_result;

typedef struct mw_net_job_request {
    int kind;
    int count;
    char ip[MW_IP_TEXT_MAX];
    char items[MW_NET_JOB_MAX_ITEMS][MW_ENDPOINT_URL_MAX];
} mw_net_job_request;

typedef struct mw_net_job_io {
    void *ctx;
    int (*read_exact)(void *ctx, void *buf, size_t len);
    int (*write_exact)(void *ctx, const void *buf, size_t len);
} mw_net_job_io;

/* Builds a bounded request from the caller's argument array, preserving the
 * per-kind limits (IP: endpoint URLs; GEO: template+IP; REP: IP+source URLs). */
mw_err mw_net_job_request_build(mw_net_job_kind kind,
                                const char *const *args, size_t argc,
                                mw_net_job_request *out);

/* Runs one job from io callbacks: reads one request, validates it, performs
 * the network operation, and writes one result. Returns MW_ERR_INVALID for a
 * malformed request and MW_ERR_IO for a transport failure. */
mw_err mw_net_job_worker_run(const mw_net_job_io *io);

/* Per-kind parent deadline, with the test-only MW_TEST_NET_JOB_TIMEOUT_MS
 * override (positive milliseconds). */
int mw_net_job_timeout_ms(mw_net_job_kind kind);

#endif /* MW_NET_JOB_H */
