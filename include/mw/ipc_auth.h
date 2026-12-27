#ifndef MW_IPC_AUTH_H
#define MW_IPC_AUTH_H

#include <mw/ipc.h>
#include <stddef.h>
#include <stdint.h>

/* Windows IPC authorization (D-W4): per-user SID allowlist, read-only/panic
 * command allowlist and per-SID connection rate limiting. The pre-read peer
 * token check is only a preliminary gate; callers must parse/authorize
 * commands using the post-recv peer SID and trust verdict, because the server
 * refreshes them from the impersonated pipe client token on the first
 * completed recv. Rate limits can be consulted at accept time. */
#define MW_IPC_AUTH_MAX_SIDS 64
#define MW_IPC_AUTH_RATE_BUCKETS 64
#define MW_IPC_AUTH_RATE_BURST 1024
#define MW_IPC_AUTH_RATE_REFILL_PER_SEC 16

typedef struct mw_ipc_auth_bucket {
    char sid[MW_IPC_SID_MAX];
    int64_t tokens;
    int64_t last_ms;
    int used;
} mw_ipc_auth_bucket;

typedef struct mw_ipc_auth {
    char allowed[MW_IPC_AUTH_MAX_SIDS][MW_IPC_SID_MAX];
    size_t allowed_count;
    mw_ipc_auth_bucket buckets[MW_IPC_AUTH_RATE_BUCKETS];
} mw_ipc_auth;

void mw_ipc_auth_init(mw_ipc_auth *auth);
/* Adds an allowlisted string SID (for example "S-1-5-21-..."). A malformed
 * SID or a full list returns MW_ERR_INVALID/MW_ERR_RANGE; duplicates are OK. */
mw_err mw_ipc_auth_add_sid(mw_ipc_auth *auth, const char *sid);
int mw_ipc_auth_sid_allowed(const mw_ipc_auth *auth, const char *sid);
/* True for public read-only queries and panic; all mutating commands require
 * an allowlisted SID. An empty/missing peer SID never authorizes a command. */
int mw_ipc_auth_command_allowed(const mw_ipc_auth *auth, const char *sid,
                                const char *cmd);
/* Per-SID token bucket (burst then refill). Missing/empty SID is rejected. */
int mw_ipc_auth_rate_allow(mw_ipc_auth *auth, const char *sid, int64_t now_ms);

#endif /* MW_IPC_AUTH_H */
