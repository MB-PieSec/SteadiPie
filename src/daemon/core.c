#include <mw/daemon_core.h>
#include <string.h>

void mw_daemon_core_init(mw_daemon_core *core)
{
    if (!core)
        return;
    memset(core, 0, sizeof *core);
}

void mw_daemon_core_request_stop(mw_daemon_core *core)
{
    if (core)
        core->stop_requested = 1;
}

int mw_daemon_core_stop_requested(const mw_daemon_core *core)
{
    return core && core->stop_requested;
}

int mw_daemon_core_service_stop_requested(const mw_daemon_core *core)
{
    return core && core->service_stop_requested;
}

void mw_daemon_core_request_service_stop(mw_daemon_core *core, int64_t now_ms)
{
    if (!core || core->service_stop_requested)
        return;
    core->service_stop_requested = 1;
    core->service_stop_deadline = now_ms + 500;
}

int mw_daemon_core_service_stop_due(const mw_daemon_core *core,
                                    int64_t now_ms, int reply_pending)
{
    if (!core || !core->service_stop_requested)
        return 0;
    return !reply_pending || now_ms >= core->service_stop_deadline;
}

int mw_daemon_dispatch(const mw_daemon_cmd *cmds, size_t count,
                       const char *cmd, void *ctx, mw_ipc_conn *conn,
                       const mw_json_obj *req, uint64_t id)
{
    size_t i;

    if (!cmds || !cmd)
        return 0;
    for (i = 0; i < count; i++) {
        if (cmds[i].name && strcmp(cmds[i].name, cmd) == 0) {
            if (cmds[i].run)
                return cmds[i].run(ctx, cmd, conn, req, id);
            return 1;
        }
    }
    return 0;
}
