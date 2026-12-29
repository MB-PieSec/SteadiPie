#include <mw/ipc_auth.h>
#include <stdio.h>
#include <string.h>

static int sid_valid(const char *sid)
{
    size_t i = 0;
    int components = 0;

    if (!sid)
        return 0;
    while (i < MW_IPC_SID_MAX && sid[i] != '\0')
        i++;
    if (i == MW_IPC_SID_MAX || i < 4 ||
        sid[0] != 'S' || sid[1] != '-')
        return 0;
    i = 2;
    for (;;) {
        size_t start;

        if (sid[i] < '0' || sid[i] > '9')
            return 0;
        start = i;
        while (sid[i] >= '0' && sid[i] <= '9')
            i++;
        if (i == start || ++components > 17)
            return 0;
        if (sid[i] == '\0')
            break;
        if (sid[i] != '-')
            return 0;
        i++;
        if (sid[i] == '\0')
            return 0;
    }
    return components >= 2;
}

static int command_restricted(const char *cmd)
{
    static const char *const restricted[] = {
        MW_IPC_CMD_EVENTS_EXPORT,
        MW_IPC_CMD_SET_SETTINGS,
        MW_IPC_CMD_DIAGNOSTICS,
        MW_IPC_CMD_IP_CHECK,
        MW_IPC_CMD_SET_KILL_SWITCH,
        MW_IPC_CMD_SET_RECONNECT,
        MW_IPC_CMD_RECONNECT_RUN,
        MW_IPC_CMD_SET_PROFILES,
        MW_IPC_CMD_SET_RULES,
        MW_IPC_CMD_SET_APPS,
        MW_IPC_CMD_BROWSER_CONTEXT,
        MW_IPC_CMD_SITE_VISIT,
        MW_IPC_CMD_SET_BROWSER_MODE,
        MW_IPC_CMD_TZ_SET,
        MW_IPC_CMD_TZ_RESTORE,
        MW_IPC_CMD_TZ_SETTINGS,
        MW_IPC_CMD_LAUNCH_PREP,
        MW_IPC_CMD_UNLOCK_HISTORY,
        MW_IPC_CMD_CREATE_HISTORY,
        MW_IPC_CMD_LOCK_HISTORY,
        MW_IPC_CMD_HISTORY_SITES,
        MW_IPC_CMD_FORGET_SITE,
        MW_IPC_CMD_WIPE_HISTORY,
        MW_IPC_CMD_SITE_ACTION,
        MW_IPC_CMD_SET_DNS,
        MW_IPC_CMD_SET_GEO,
        MW_IPC_CMD_SET_REPUTATION,
        MW_IPC_CMD_REPUTATION_RUN,
        MW_IPC_CMD_SET_APPEARANCE,
        MW_IPC_CMD_SERVICE_STOP,
        MW_IPC_CMD_PAUSE,
        MW_IPC_CMD_RESUME,
    };
    size_t i;

    for (i = 0; i < sizeof restricted / sizeof restricted[0]; i++) {
        if (strcmp(cmd, restricted[i]) == 0)
            return 1;
    }
    return 0;
}

static int command_public(const char *cmd)
{
    static const char *const public_cmds[] = {
        MW_IPC_CMD_HELLO,
        MW_IPC_CMD_STATUS,
        MW_IPC_CMD_EVENTS,
        MW_IPC_CMD_UNSAFE_PERIODS,
        MW_IPC_CMD_SELFTEST,
        MW_IPC_CMD_SETTINGS,
        MW_IPC_CMD_KILL_SWITCH_SETTINGS,
        MW_IPC_CMD_RECONNECT_SETTINGS,
        MW_IPC_CMD_PROFILES,
        MW_IPC_CMD_RULES,
        MW_IPC_CMD_APPS,
        MW_IPC_CMD_BROWSER_STATUS,
        MW_IPC_CMD_HISTORY_STATUS,
        MW_IPC_CMD_TZ_STATUS,
        MW_IPC_CMD_SITE_MISMATCHES,
        MW_IPC_CMD_DNS_SETTINGS,
        MW_IPC_CMD_GEO_SETTINGS,
        MW_IPC_CMD_REPUTATION_SETTINGS,
        MW_IPC_CMD_APPEARANCE_SETTINGS,
        MW_IPC_CMD_SUBSCRIBE,
        MW_IPC_CMD_PANIC,
    };
    size_t i;

    for (i = 0; i < sizeof public_cmds / sizeof public_cmds[0]; i++) {
        if (strcmp(cmd, public_cmds[i]) == 0)
            return 1;
    }
    return 0;
}

void mw_ipc_auth_init(mw_ipc_auth *auth)
{
    if (auth)
        memset(auth, 0, sizeof *auth);
}

mw_err mw_ipc_auth_add_sid(mw_ipc_auth *auth, const char *sid)
{
    size_t i;

    if (!auth || !sid_valid(sid))
        return MW_ERR_INVALID;
    for (i = 0; i < auth->allowed_count; i++) {
        if (strcmp(auth->allowed[i], sid) == 0)
            return MW_OK;
    }
    if (auth->allowed_count >= MW_IPC_AUTH_MAX_SIDS)
        return MW_ERR_RANGE;
    (void)snprintf(auth->allowed[auth->allowed_count],
                   sizeof auth->allowed[0], "%s", sid);
    auth->allowed_count++;
    return MW_OK;
}

int mw_ipc_auth_sid_allowed(const mw_ipc_auth *auth, const char *sid)
{
    size_t i;

    if (!auth || !sid || sid[0] == '\0')
        return 0;
    for (i = 0; i < auth->allowed_count; i++) {
        if (strcmp(auth->allowed[i], sid) == 0)
            return 1;
    }
    return 0;
}

int mw_ipc_auth_command_allowed(const mw_ipc_auth *auth, const char *sid,
                                const char *cmd)
{
    if (!sid || sid[0] == '\0' || !cmd)
        return 0;
    if (command_public(cmd))
        return 1;
    if (!command_restricted(cmd))
        return 0;
    return mw_ipc_auth_sid_allowed(auth, sid);
}

static mw_ipc_auth_bucket *bucket_for(mw_ipc_auth *auth, const char *sid,
                                      int64_t now_ms)
{
    size_t i;
    size_t victim = 0;
    int64_t oldest = 0;

    for (i = 0; i < MW_IPC_AUTH_RATE_BUCKETS; i++) {
        if (auth->buckets[i].used &&
            strcmp(auth->buckets[i].sid, sid) == 0)
            return &auth->buckets[i];
    }
    for (i = 0; i < MW_IPC_AUTH_RATE_BUCKETS; i++) {
        if (!auth->buckets[i].used) {
            victim = i;
            break;
        }
        if (i == 0 || auth->buckets[i].last_ms < oldest) {
            oldest = auth->buckets[i].last_ms;
            victim = i;
        }
    }
    auth->buckets[victim].used = 1;
    (void)snprintf(auth->buckets[victim].sid,
                   sizeof auth->buckets[victim].sid, "%s", sid);
    auth->buckets[victim].tokens = MW_IPC_AUTH_RATE_BURST;
    auth->buckets[victim].last_ms = now_ms;
    return &auth->buckets[victim];
}

int mw_ipc_auth_rate_allow(mw_ipc_auth *auth, const char *sid, int64_t now_ms)
{
    mw_ipc_auth_bucket *b;
    int64_t elapsed;
    int64_t add;

    if (!auth || !sid_valid(sid))
        return 0;
    b = bucket_for(auth, sid, now_ms);
    if (now_ms < b->last_ms)
        b->last_ms = now_ms;
    elapsed = now_ms - b->last_ms;
    if (elapsed >= 1000) {
        int64_t seconds = elapsed / 1000;

        add = seconds * MW_IPC_AUTH_RATE_REFILL_PER_SEC;
        if (add > MW_IPC_AUTH_RATE_BURST - b->tokens)
            b->tokens = MW_IPC_AUTH_RATE_BURST;
        else
            b->tokens += add;
        b->last_ms += seconds * 1000;
    }
    if (b->tokens <= 0)
        return 0;
    b->tokens--;
    return 1;
}
