#include "fw_internal.h"
#include <stdlib.h>
#include <string.h>

mw_err mw_fw_open(const char *name, mw_fw_backend **out)
{
    if (!name || !out)
        return MW_ERR_INVALID;
    *out = NULL;
    if (strcmp(name, "mock") == 0)
        return mw_fw_mock_create(out);
#ifdef _WIN32
    if (strcmp(name, "wfp") == 0)
        return mw_fw_wfp_create(out);
#else
    if (strcmp(name, "nft") == 0)
        return mw_fw_nft_create(out);
#endif
    return MW_ERR_INVALID;
}

void mw_fw_close(mw_fw_backend *fw)
{
    if (!fw)
        return;
    fw->ops->destroy(fw->ctx);
    free(fw);
}

const char *mw_fw_name(const mw_fw_backend *fw)
{
    return fw ? fw->ops->name : NULL;
}

mw_err mw_fw_apply(mw_fw_backend *fw, const char *ruleset)
{
    if (!fw || !ruleset || ruleset[0] == '\0')
        return MW_ERR_INVALID;
    return fw->ops->apply(fw->ctx, ruleset);
}

mw_err mw_fw_clear(mw_fw_backend *fw)
{
    if (!fw)
        return MW_ERR_INVALID;
    return fw->ops->clear(fw->ctx);
}

mw_err mw_fw_is_armed(const mw_fw_backend *fw, int *armed)
{
    if (!fw || !armed)
        return MW_ERR_INVALID;
    return fw->ops->armed(fw->ctx, armed);
}

mw_err mw_fw_read_live(const mw_fw_backend *fw, char *out, size_t cap)
{
    if (!fw || !out || cap == 0)
        return MW_ERR_INVALID;
    return fw->ops->read_live(fw->ctx, out, cap);
}

mw_err mw_fw_apply_policy(mw_fw_backend *fw, const mw_fw_policy *policy,
                          int armed, const mw_fw_user_rules *user_rules)
{
    if (!fw || !policy || (armed != 0 && armed != 1))
        return MW_ERR_INVALID;
    if (policy->pin_count > MW_FW_MAX_PINS ||
        policy->exempt_count > MW_FW_MAX_EXEMPT)
        return MW_ERR_RANGE;
    if (user_rules && !mw_fw_user_rules_valid(user_rules))
        return MW_ERR_INVALID;
    return fw->ops->apply_policy(fw->ctx, policy, armed, user_rules);
}

mw_err mw_fw_read_live_facts(const mw_fw_backend *fw, mw_fw_live *out)
{
    if (!fw || !out)
        return MW_ERR_INVALID;
    memset(out, 0, sizeof *out);
    return fw->ops->live_facts(fw->ctx, out);
}
