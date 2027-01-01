#include "mw_test.h"
#include <mw/ksctl.h>
#include <mw/nft_rules.h>
#include "../src/fw/fw_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static mw_public_ip ip_of(const char *text)
{
    mw_public_ip out;

    memset(&out, 0, sizeof out);
    MW_CHECK(mw_ip_parse(text, strlen(text), &out) == MW_OK);
    return out;
}

static mw_nft_config config(void)
{
    mw_nft_config cfg;

    memset(&cfg, 0, sizeof cfg);
    MW_CHECK(mw_nft_pin_parse("203.0.113.9:51820", &cfg.pins[0]) == MW_OK);
    cfg.pin_count = 1;
    return cfg;
}

static mw_fw_user_rules rules_with(const char *cgroup, int direct)
{
    mw_fw_user_rules rules;

    memset(&rules, 0, sizeof rules);
    if (cgroup) {
        rules.count = 1;
        rules.items[0].direct = direct;
        (void)snprintf(rules.items[0].cgroup, sizeof rules.items[0].cgroup,
                       "%s", cgroup);
    }
    return rules;
}

static mw_err set_rule(mw_ksctl *c, const char *cgroup, int direct)
{
    mw_fw_user_rules rules = rules_with(cgroup, direct);

    return mw_ksctl_set_user_rules(c, &rules);
}

/* BUG-139 Fix-X: config()'s one pin is 203.0.113.9:51820. Every pre-existing
 * test here predates gateway-pin gating and expects arming to depend only on
 * the expected public IP, exactly as before this fix -- so each of them
 * calls this right after a successful mw_ksctl_init() to report a matching,
 * known gateway and keep that original behavior. Dedicated new tests for the
 * gating itself call mw_ksctl_set_gateway() directly with a mismatched or
 * unknown state instead of calling this helper. */
static void gw_match_pin(mw_ksctl *ctl)
{
    mw_gw_state gw;

    memset(&gw, 0, sizeof gw);
    gw.known = 1;
    gw.gw = ip_of("203.0.113.9");
    mw_ksctl_set_gateway(ctl, &gw);
}

static int fw_armed(mw_fw_backend *fw)
{
    int armed = -1;

    MW_CHECK(mw_fw_is_armed(fw, &armed) == MW_OK);
    return armed;
}

#define REC_MAX 8192
struct rec_fw {
    char last[REC_MAX];
    int applies;
    int clears;
    int ok_applies; /* let this many applies succeed before fail_applies */
    int fail_applies; /* mutate last then fail this many applies */
    int fail_clears; /* fail this many clears; mutate first if requested */
    int mutate_clear_fail; /* clear last before returning a failed clear */
    /* D5d-2: when non-empty, rec_read_live() returns this instead of last,
     * simulating something outside the app having changed the installed
     * ruleset. When fail_read_live is set, rec_read_live() fails instead,
     * simulating a probe failure (BUG-133 precedent). */
    char live_override[REC_MAX];
    int fail_read_live;
    int unsupported_read_live;
};

static mw_err rec_apply(void *ctx, const char *ruleset)
{
    struct rec_fw *r = ctx;
    size_t n = strlen(ruleset);

    if (n >= sizeof r->last)
        n = sizeof r->last - 1;
    memcpy(r->last, ruleset, n);
    r->last[n] = '\0';
    r->applies++;
    if (r->ok_applies > 0) {
        r->ok_applies--;
        return MW_OK;
    }
    if (r->fail_applies > 0) {
        r->fail_applies--;
        return MW_ERR_IO;
    }
    return MW_OK;
}

static mw_err rec_clear(void *ctx)
{
    struct rec_fw *r = ctx;

    if (r->fail_clears > 0) {
        r->fail_clears--;
        if (r->mutate_clear_fail)
            r->last[0] = '\0';
        return MW_ERR_IO;
    }
    r->last[0] = '\0';
    r->clears++;
    return MW_OK;
}

static mw_err rec_armed(const void *ctx, int *out)
{
    const struct rec_fw *r = ctx;

    *out = r->last[0] != '\0';
    return MW_OK;
}

static void rec_destroy(void *ctx)
{
    (void)ctx;
}

/* D5d-2: echoes back the fake backend's own recorded last-applied text, so
 * existing tests that never touch mw_ksctl_ruleset_truth() keep seeing a
 * backend that is trivially in sync with itself. */
static mw_err rec_read_live(const void *ctx, char *out, size_t cap)
{
    const struct rec_fw *r = ctx;
    const char *src;
    size_t len;

    if (r->fail_read_live)
        return MW_ERR_IO;
    if (r->unsupported_read_live)
        return MW_ERR_UNSUPPORTED;
    src = r->live_override[0] != '\0' ? r->live_override : r->last;
    len = strlen(src);
    if (len >= cap)
        return MW_ERR_IO;
    memcpy(out, src, len + 1);
    return MW_OK;
}

static mw_err rec_apply_policy(void *ctx, const mw_fw_policy *cfg,
                               int armed,
                               const mw_fw_user_rules *rules)
{
    char text[MW_RULE_TEXT_MAX];
    mw_err rc = mw_nft_compile_policy(cfg, armed, rules, text, sizeof text);

    if (rc != MW_OK)
        return rc;
    return rec_apply(ctx, text);
}

static mw_err rec_live_facts(const void *ctx, mw_fw_live *out)
{
    char buf[REC_MAX];
    mw_err rc = rec_read_live(ctx, buf, sizeof buf);

    if (rc != MW_OK)
        return rc;
    return mw_nft_parse_live(buf, out);
}

static const mw_fw_ops rec_ops = {
    "record", rec_apply, rec_clear, rec_armed, rec_read_live,
    rec_apply_policy, rec_live_facts, rec_destroy
};

/* Build a disabled-controller failed-re-enable state: stale state kind 0..2
 * (INIT, BLOCKED_IP_CHANGED, ARMED_OK+rules) or kind 3 (BLOCKED_NO_CONNECTION)
 * with pending CLEAR and no backend fault left armed. */
static void make_disabled_pending_clear(mw_ksctl *ctl, mw_fw_backend *fwrec,
                                        struct rec_fw *rec, mw_nft_config *rc,
                                        const mw_public_ip *expected, int kind)
{
    mw_ks_result obs;
    mw_public_ip other = ip_of("198.51.100.8");

    memset(ctl, 0, sizeof *ctl);
    memset(rec, 0, sizeof *rec);
    fwrec->ops = &rec_ops;
    fwrec->ctx = rec;
    rc->dns_takeover = 0;
    MW_CHECK(mw_ksctl_init(ctl, fwrec, rc, expected, 0) == MW_OK);
    gw_match_pin(ctl);
    if (kind == 1) {
        MW_CHECK(mw_ksctl_observe(ctl, &other, 10, &obs) == MW_OK);
        MW_CHECK(mw_ksctl_state(ctl) == MW_KS_BLOCKED_IP_CHANGED);
    } else if (kind == 2) {
        MW_CHECK(mw_ksctl_observe(ctl, expected, 11, &obs) == MW_OK);
        MW_CHECK(mw_ksctl_state(ctl) == MW_KS_ARMED_OK);
        MW_CHECK(set_rule(ctl, "a/b", 0) == MW_OK);
    } else if (kind == 3) {
        MW_CHECK(mw_ksctl_observe(ctl, expected, 11, &obs) == MW_OK);
        MW_CHECK(mw_ksctl_panic(ctl, 12, &obs) == MW_OK);
        MW_CHECK(mw_ksctl_state(ctl) == MW_KS_BLOCKED_NO_CONNECTION);
    }
    MW_CHECK(mw_fw_clear(fwrec) == MW_OK);
    ctl->applied = 0;
    ctl->rules_applied = 0;
    ctl->resync_pending = 0;
    ctl->resync_target = MW_KS_RESYNC_NONE;
    rec->fail_applies = 1;
    rec->fail_clears = 1;
    MW_CHECK(mw_ksctl_init(ctl, fwrec, rc, expected, 0) == MW_ERR_IO);
    MW_CHECK(ctl->resync_pending == 1);
    MW_CHECK(ctl->resync_target == MW_KS_RESYNC_CLEAR);
    rec->fail_applies = 0;
    rec->fail_clears = 0;
}

int main(void)
{
    mw_ksctl ctl = {0};
    mw_ks_result r;
    mw_nft_config cfg = config();
    mw_public_ip expected = ip_of("198.51.100.7");
    mw_public_ip other = ip_of("198.51.100.8");
    mw_fw_backend *fw = NULL;
    mw_fw_backend *fw2 = NULL;
    mw_fw_backend *fw3 = NULL;
    mw_fw_backend *fw4 = NULL;
    mw_fw_backend *fw5 = NULL;
    mw_nft_config bad_cfg;

    /* Argument contract. */
    MW_CHECK(mw_ksctl_init(NULL, NULL, NULL, NULL, 0) == MW_ERR_INVALID);
    MW_CHECK(mw_ksctl_state(NULL) == MW_KS_INIT);
    MW_CHECK(mw_ksctl_applied(NULL) == 0);
    MW_CHECK(mw_ksctl_expected(NULL) == NULL);
    MW_CHECK(mw_fw_open("mock", &fw) == MW_OK);
    MW_CHECK(mw_ksctl_init(&ctl, NULL, &cfg, &expected, 0) == MW_ERR_INVALID);
    MW_CHECK(mw_ksctl_init(&ctl, fw, NULL, &expected, 0) == MW_ERR_INVALID);
    MW_CHECK(mw_ksctl_init(&ctl, fw, &cfg, NULL, 0) == MW_ERR_INVALID);
    {
        mw_public_ip empty = {0};

        MW_CHECK(mw_ksctl_init(&ctl, fw, &cfg, &empty, 0) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_INIT);
        MW_CHECK(mw_ksctl_applied(&ctl) == 1);
        MW_CHECK(mw_ksctl_expected(&ctl)->address[0] == '\0');
        int armed = 0;

        MW_CHECK(mw_fw_is_armed(fw, &armed) == MW_OK && armed == 1);
        MW_CHECK(mw_ksctl_observe(&ctl, &expected, 9, &r) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
        /* Blocked startup with empty expected must not auto-arm on a zeroed
         * observation through startup_can_arm(). */
        MW_CHECK(mw_ksctl_observe(&ctl, &empty, 10, &r) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(ctl.startup_wait == 1);
        MW_CHECK(mw_ksctl_resume(&ctl, 10, &r) == MW_ERR_INVALID);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
        /* Empty expected (BUG-152) must never arm even if the observed
         * address is also zeroed. */
        MW_CHECK(mw_ksctl_init(&ctl, fw, &cfg, &empty, 0) == MW_OK);
        MW_CHECK(mw_ksctl_observe(&ctl, &empty, 11, &r) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(ctl.startup_wait == 1);
        MW_CHECK(mw_ksctl_init(&ctl, fw, &cfg, &expected, 0) == MW_OK);
    }
    bad_cfg = cfg;
    bad_cfg.pin_count = MW_NFT_MAX_PINS + 1;
    MW_CHECK(mw_ksctl_init(&ctl, fw, &bad_cfg, &expected, 0) ==
             MW_ERR_INVALID);
    bad_cfg = cfg;
    bad_cfg.exempt_count = MW_NFT_MAX_EXEMPT + 1;
    MW_CHECK(mw_ksctl_init(&ctl, fw, &bad_cfg, &expected, 0) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_ksctl_observe(NULL, &expected, 0, &r) == MW_ERR_INVALID);
    MW_CHECK(mw_ksctl_observe(&ctl, NULL, 0, &r) == MW_ERR_INVALID);
    MW_CHECK(mw_ksctl_observe(&ctl, &expected, 0, NULL) == MW_ERR_INVALID);

    /* INIT is fail-closed: the blocking ruleset is installed before any check,
     * and the expected IP is exactly what was set. */
    MW_CHECK(mw_ksctl_init(&ctl, fw, &cfg, &expected, 0) == MW_OK);
    gw_match_pin(&ctl);
    MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_INIT);
    MW_CHECK(mw_ksctl_applied(&ctl) == 1);
    MW_CHECK(fw_armed(fw) == 1);
    MW_CHECK_STR(mw_ksctl_expected(&ctl)->address, "198.51.100.7");
    MW_CHECK(mw_ksctl_expected(&ctl)->family == MW_IP_V4);

    /* First matching observation arms: the persistent armed baseline is
     * installed even though no user rules are configured. */
    MW_CHECK(mw_ksctl_observe(&ctl, &expected, 10, &r) == MW_OK);
    MW_CHECK(r.changed && r.from == MW_KS_INIT && r.to == MW_KS_ARMED_OK);
    MW_CHECK(mw_ksctl_applied(&ctl) == 0);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
    MW_CHECK(fw_armed(fw) == 1);

    MW_CHECK(mw_ksctl_observe(&ctl, &expected, 11, &r) == MW_OK);
    MW_CHECK(!r.changed);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
    MW_CHECK(fw_armed(fw) == 1);

    /* A different IP blocks: the ruleset is applied once, not per check. */
    MW_CHECK(mw_ksctl_observe(&ctl, &other, 12, &r) == MW_OK);
    MW_CHECK(r.changed && r.from == MW_KS_ARMED_OK &&
             r.to == MW_KS_BLOCKED_IP_CHANGED);
    MW_CHECK(mw_ksctl_applied(&ctl) == 1);
    MW_CHECK(fw_armed(fw) == 1);
    MW_CHECK(mw_ksctl_observe(&ctl, &other, 13, &r) == MW_OK);
    MW_CHECK(!r.changed);
    MW_CHECK(fw_armed(fw) == 1);

    /* Auto-resume is off by default: the right IP coming back is not enough. */
    MW_CHECK(mw_ksctl_observe(&ctl, &expected, 14, &r) == MW_OK);
    MW_CHECK(!r.changed && mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
    MW_CHECK(mw_ksctl_applied(&ctl) == 1);
    MW_CHECK(fw_armed(fw) == 1);

    /* Startup wait: before the first ARMED_OK, a VPN still coming up at boot
     * is not a runtime IP change. The expected IP appearing later arms even
     * with auto-resume disabled; after that first arm, a later mismatch needs
     * auto-resume or manual resume again. */
    {
        mw_ks_result boot;

        MW_CHECK(mw_ksctl_init(&ctl, fw, &cfg, &expected, 0) == MW_OK);
        gw_match_pin(&ctl);
        MW_CHECK(ctl.startup_wait == 1);
        MW_CHECK(mw_ksctl_observe(&ctl, &other, 20, &boot) == MW_OK);
        MW_CHECK(boot.changed && boot.from == MW_KS_INIT &&
                 boot.to == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(ctl.startup_wait == 1);
        MW_CHECK(mw_ksctl_observe(&ctl, &expected, 21, &boot) == MW_OK);
        MW_CHECK(boot.changed && boot.from == MW_KS_BLOCKED_IP_CHANGED &&
                 boot.to == MW_KS_ARMED_OK);
        MW_CHECK(ctl.startup_wait == 0);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
        MW_CHECK(fw_armed(fw) == 1);

        /* Post-arm mismatch keeps the normal fail-closed resume rule. */
        MW_CHECK(mw_ksctl_observe(&ctl, &other, 22, &boot) == MW_OK);
        MW_CHECK(boot.changed && boot.to == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_observe(&ctl, &expected, 23, &boot) == MW_OK);
        MW_CHECK(!boot.changed &&
                 mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(fw_armed(fw) == 1);

        /* A failed first check also waits for the expected IP at startup. */
        MW_CHECK(mw_ksctl_init(&ctl, fw, &cfg, &expected, 0) == MW_OK);
        gw_match_pin(&ctl);
        MW_CHECK(mw_ksctl_connection_lost(&ctl, 30, &boot) == MW_OK);
        MW_CHECK(boot.changed && boot.from == MW_KS_INIT &&
                 boot.to == MW_KS_BLOCKED_NO_CONNECTION);
        MW_CHECK(ctl.startup_wait == 1);
        MW_CHECK(mw_ksctl_observe(&ctl, &expected, 31, &boot) == MW_OK);
        MW_CHECK(boot.changed && boot.from == MW_KS_BLOCKED_NO_CONNECTION &&
                 boot.to == MW_KS_ARMED_OK);
        MW_CHECK(ctl.startup_wait == 0);

        /* Panic during startup is still latched: seeing the expected IP does
         * not auto-arm until an explicit resume. */
        MW_CHECK(mw_ksctl_init(&ctl, fw, &cfg, &expected, 0) == MW_OK);
        gw_match_pin(&ctl);
        MW_CHECK(mw_ksctl_panic(&ctl, 40, &boot) == MW_OK);
        MW_CHECK(mw_ksctl_observe(&ctl, &expected, 41, &boot) == MW_OK);
        MW_CHECK(!boot.changed &&
                 mw_ksctl_state(&ctl) == MW_KS_BLOCKED_NO_CONNECTION);
        MW_CHECK(ctl.startup_wait == 1);
        MW_CHECK(mw_ksctl_resume(&ctl, 42, &boot) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_ARMED_OK);
        MW_CHECK(ctl.startup_wait == 0);

        /* A pin mismatch during startup retries on later expected-IP checks
         * instead of requiring manual resume, and still never arms early. */
        MW_CHECK(mw_ksctl_init(&ctl, fw, &cfg, &expected, 0) == MW_OK);
        {
            mw_gw_state bad_gw, good_gw;

            memset(&bad_gw, 0, sizeof bad_gw);
            bad_gw.known = 1;
            bad_gw.gw = ip_of("203.0.113.99");
            mw_ksctl_set_gateway(&ctl, &bad_gw);
            MW_CHECK(mw_ksctl_observe(&ctl, &expected, 50, &boot) == MW_OK);
            MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
            MW_CHECK(mw_ksctl_pin_blocked(&ctl) == 1);
            MW_CHECK(ctl.startup_wait == 1);
            memset(&good_gw, 0, sizeof good_gw);
            good_gw.known = 1;
            good_gw.gw = ip_of("203.0.113.9");
            mw_ksctl_set_gateway(&ctl, &good_gw);
            MW_CHECK(mw_ksctl_observe(&ctl, &expected, 51, &boot) == MW_OK);
            MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_ARMED_OK);
            MW_CHECK(ctl.startup_wait == 0);
        }

        /* A pending resync blocks startup auto-arm until its retry succeeds. */
        {
            struct rec_fw rec;
            mw_fw_backend fwrec;
            mw_nft_config rcfg = config();
            mw_ksctl sctl = {0};
            mw_ks_result sr;

            rcfg.dns_takeover = 0;
            fwrec.ops = &rec_ops;
            fwrec.ctx = &rec;
            memset(&rec, 0, sizeof rec);
            MW_CHECK(mw_ksctl_init(&sctl, &fwrec, &rcfg, &expected, 0) ==
                     MW_OK);
            gw_match_pin(&sctl);
            MW_CHECK(mw_ksctl_observe(&sctl, &other, 60, &sr) == MW_OK);
            MW_CHECK(mw_ksctl_state(&sctl) == MW_KS_BLOCKED_IP_CHANGED);
            MW_CHECK(sctl.startup_wait == 1);

            /* Double failure leaves a pending blocked resync; observing the
             * expected IP must repair sync without also auto-arming. */
            rec.fail_applies = 2;
            MW_CHECK(mw_ksctl_observe(&sctl, &expected, 61, &sr) ==
                     MW_ERR_IO);
            MW_CHECK(sctl.resync_pending == 1);
            MW_CHECK(sctl.resync_target == MW_KS_RESYNC_BLOCKED);
            MW_CHECK(mw_ksctl_state(&sctl) == MW_KS_BLOCKED_IP_CHANGED);
            MW_CHECK(sctl.startup_wait == 1);
            rec.fail_applies = 0;
            MW_CHECK(mw_ksctl_observe(&sctl, &expected, 62, &sr) == MW_OK);
            MW_CHECK(!sr.changed);
            MW_CHECK(sctl.resync_pending == 0);
            MW_CHECK(mw_ksctl_state(&sctl) == MW_KS_BLOCKED_IP_CHANGED);
            MW_CHECK(sctl.startup_wait == 1);
            MW_CHECK(mw_ksctl_observe(&sctl, &expected, 63, &sr) == MW_OK);
            MW_CHECK(sr.changed && sr.to == MW_KS_ARMED_OK);
            MW_CHECK(sctl.startup_wait == 0);

            /* A failed transition restores the blocked snapshot including
             * startup_wait, so the next expected-IP check still arms. */
            memset(&rec, 0, sizeof rec);
            memset(&sctl, 0, sizeof sctl);
            MW_CHECK(mw_ksctl_init(&sctl, &fwrec, &rcfg, &expected, 0) ==
                     MW_OK);
            gw_match_pin(&sctl);
            MW_CHECK(mw_ksctl_observe(&sctl, &other, 70, &sr) == MW_OK);
            rec.fail_applies = 1;
            MW_CHECK(mw_ksctl_observe(&sctl, &expected, 71, &sr) ==
                     MW_ERR_IO);
            MW_CHECK(sctl.resync_pending == 0);
            MW_CHECK(mw_ksctl_state(&sctl) == MW_KS_BLOCKED_IP_CHANGED);
            MW_CHECK(sctl.startup_wait == 1);
            rec.fail_applies = 0;
            MW_CHECK(mw_ksctl_observe(&sctl, &expected, 72, &sr) == MW_OK);
            MW_CHECK(sr.changed && sr.to == MW_KS_ARMED_OK);
            MW_CHECK(sctl.startup_wait == 0);

            /* Failed init rollback also preserves the old startup_wait. */
            memset(&rec, 0, sizeof rec);
            memset(&sctl, 0, sizeof sctl);
            MW_CHECK(mw_ksctl_init(&sctl, &fwrec, &rcfg, &expected, 0) ==
                     MW_OK);
            gw_match_pin(&sctl);
            MW_CHECK(mw_ksctl_observe(&sctl, &other, 80, &sr) == MW_OK);
            rec.fail_applies = 1;
            MW_CHECK(mw_ksctl_init(&sctl, &fwrec, &rcfg, &expected, 0) ==
                     MW_ERR_IO);
            MW_CHECK(mw_ksctl_state(&sctl) == MW_KS_BLOCKED_IP_CHANGED);
            MW_CHECK(sctl.startup_wait == 1);
            rec.fail_applies = 0;
            MW_CHECK(mw_ksctl_observe(&sctl, &expected, 81, &sr) == MW_OK);
            MW_CHECK(sr.changed && sr.to == MW_KS_ARMED_OK);
            MW_CHECK(sctl.startup_wait == 0);
        }
    }

    /* With a window, the expected IP returning reinstalls the armed baseline. */
    MW_CHECK(mw_fw_open("mock", &fw2) == MW_OK);
    MW_CHECK(mw_ksctl_init(&ctl, fw2, &cfg, &expected, 5) == MW_OK);
    gw_match_pin(&ctl);
    MW_CHECK(mw_ksctl_observe(&ctl, &expected, 100, &r) == MW_OK &&
             r.to == MW_KS_ARMED_OK);
    MW_CHECK(mw_ksctl_observe(&ctl, &other, 101, &r) == MW_OK &&
             r.to == MW_KS_BLOCKED_IP_CHANGED);
    MW_CHECK(fw_armed(fw2) == 1);
    MW_CHECK(mw_ksctl_observe(&ctl, &expected, 106, &r) == MW_OK);
    MW_CHECK(r.changed && r.to == MW_KS_ARMED_OK);
    MW_CHECK(mw_ksctl_applied(&ctl) == 0);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
    MW_CHECK(fw_armed(fw2) == 1);

    /* One second past the window stays blocked. */
    MW_CHECK(mw_ksctl_init(&ctl, fw2, &cfg, &expected, 5) == MW_OK);
    gw_match_pin(&ctl);
    MW_CHECK(mw_ksctl_observe(&ctl, &expected, 200, &r) == MW_OK);
    MW_CHECK(mw_ksctl_observe(&ctl, &other, 201, &r) == MW_OK);
    MW_CHECK(mw_ksctl_observe(&ctl, &expected, 207, &r) == MW_OK);
    MW_CHECK(!r.changed && mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
    MW_CHECK(mw_ksctl_applied(&ctl) == 1);
    MW_CHECK(fw_armed(fw2) == 1);

    /* A ruleset that cannot be rendered fails at init, before the daemon can
     * run and pretend to be protected. A failed init is transactional: the
     * previous controller/backend snapshot is restored. */
    MW_CHECK(mw_fw_open("mock", &fw3) == MW_OK);
    bad_cfg = config();
    bad_cfg.pins[0].port = 0;
    MW_CHECK(mw_ksctl_init(&ctl, fw3, &bad_cfg, &expected, 0) ==
             MW_ERR_INVALID);
    MW_CHECK(mw_ksctl_applied(&ctl) == 1);
    MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
    MW_CHECK(fw_armed(fw3) == 0);

    /* Rules left by an earlier run are replaced at init, then replaced by the
     * armed baseline as soon as the expected IP is seen. */
    MW_CHECK(mw_fw_open("mock", &fw4) == MW_OK);
    MW_CHECK(mw_fw_apply(fw4, "table inet probe { }\n") == MW_OK);
    MW_CHECK(mw_ksctl_init(&ctl, fw4, &cfg, &expected, 0) == MW_OK);
    gw_match_pin(&ctl);
    MW_CHECK(mw_ksctl_applied(&ctl) == 1);
    MW_CHECK(mw_ksctl_observe(&ctl, &expected, 400, &r) == MW_OK);
    MW_CHECK(r.to == MW_KS_ARMED_OK && mw_ksctl_applied(&ctl) == 0);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
    MW_CHECK(fw_armed(fw4) == 1);

    MW_CHECK(mw_fw_apply(fw4, "table inet probe { }\n") == MW_OK);
    MW_CHECK(mw_ksctl_init(&ctl, fw4, &cfg, &expected, 0) == MW_OK);
    gw_match_pin(&ctl);
    MW_CHECK(mw_ksctl_observe(&ctl, &other, 500, &r) == MW_OK);
    MW_CHECK(r.to == MW_KS_BLOCKED_IP_CHANGED && mw_ksctl_applied(&ctl) == 1);
    MW_CHECK(fw_armed(fw4) == 1);

    /* Timed pause, explicit resume, and panic keep the mock firewall in step. */
    MW_CHECK(mw_fw_open("mock", &fw5) == MW_OK);
    MW_CHECK(mw_ksctl_init(&ctl, fw5, &cfg, &expected, 5) == MW_OK);
    gw_match_pin(&ctl);
    MW_CHECK(mw_ksctl_pause(&ctl, 30, 600, &r) == MW_ERR_INVALID);
    MW_CHECK(mw_ksctl_observe(&ctl, &expected, 601, &r) == MW_OK);
    MW_CHECK(mw_ksctl_pause(&ctl, 30, 602, &r) == MW_OK);
    MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_PAUSED_BY_USER);
    MW_CHECK(fw_armed(fw5) == 0);
    MW_CHECK(mw_ksctl_expire_pause(&ctl, 631, &r) == MW_OK && !r.changed);
    MW_CHECK(mw_ksctl_expire_pause(&ctl, 632, &r) == MW_OK && r.changed);
    MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_ARMED_OK);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
    MW_CHECK(fw_armed(fw5) == 1);
    MW_CHECK(mw_ksctl_panic(&ctl, 640, &r) == MW_OK);
    MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_NO_CONNECTION);
    MW_CHECK(fw_armed(fw5) == 1);
    MW_CHECK(mw_ksctl_observe(&ctl, &expected, 641, &r) == MW_OK);
    MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_NO_CONNECTION);
    MW_CHECK(mw_ksctl_resume(&ctl, 642, &r) == MW_OK);
    MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_ARMED_OK);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
    MW_CHECK(fw_armed(fw5) == 1);
    MW_CHECK(mw_ksctl_observe(&ctl, &other, 643, &r) == MW_OK);
    MW_CHECK(mw_ksctl_pause(&ctl, 10, 644, &r) == MW_OK);
    MW_CHECK(fw_armed(fw5) == 0);
    MW_CHECK(mw_ksctl_expire_pause(&ctl, 654, &r) == MW_OK && r.changed);
    MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
    MW_CHECK(fw_armed(fw5) == 1);
    MW_CHECK(mw_ksctl_panic(&ctl, 655, &r) == MW_OK);
    MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_NO_CONNECTION);

    /* User cgroup rules (M6.4): installed only while ARMED_OK, and a
     * triggered kill switch replaces them with the full block. */
    mw_fw_close(fw5);
    MW_CHECK(mw_fw_open("mock", &fw5) == MW_OK);
    MW_CHECK(mw_ksctl_init(&ctl, fw5, &cfg, &expected, 0) == MW_OK);
    gw_match_pin(&ctl);
    {
        mw_fw_user_rules one = rules_with("a/b", 0);

        MW_CHECK(mw_ksctl_set_user_rules(NULL, &one) == MW_ERR_INVALID);
    }
    MW_CHECK(mw_ksctl_set_user_rules(&ctl, NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_ksctl_rules_applied(NULL) == 0);
    /* INIT: stored, not applied (the blocked ruleset is what runs). */
    MW_CHECK(set_rule(&ctl, "a/b", 0) == MW_OK);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);
    MW_CHECK(mw_ksctl_applied(&ctl) == 1);
    /* Arm with the expected IP: user rules go in. */
    MW_CHECK(mw_ksctl_observe(&ctl, &expected, 700, &r) == MW_OK);
    MW_CHECK(r.to == MW_KS_ARMED_OK);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
    MW_CHECK(mw_ksctl_applied(&ctl) == 0);
    /* Clearing rules while armed re-renders the armed baseline atomically. */
    MW_CHECK(set_rule(&ctl, NULL, 0) == MW_OK);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
    MW_CHECK(mw_ksctl_applied(&ctl) == 0);
    MW_CHECK(fw_armed(fw5) == 1);
    MW_CHECK(set_rule(&ctl, "a/b", 1) == MW_OK);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
    /* IP change: the full block wins and the user table is gone. */
    MW_CHECK(mw_ksctl_observe(&ctl, &other, 701, &r) == MW_OK);
    MW_CHECK(r.to == MW_KS_BLOCKED_IP_CHANGED);
    MW_CHECK(mw_ksctl_applied(&ctl) == 1);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);
    /* Updating rules while blocked must not punch through. */
    MW_CHECK(set_rule(&ctl, NULL, 0) == MW_OK);
    MW_CHECK(mw_ksctl_applied(&ctl) == 1);
    MW_CHECK(mw_ksctl_resume(&ctl, 702, &r) == MW_OK);
    MW_CHECK(r.to == MW_KS_ARMED_OK);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1); /* armed baseline */
    MW_CHECK(mw_ksctl_applied(&ctl) == 0);
    MW_CHECK(fw_armed(fw5) == 1);
    MW_CHECK(set_rule(&ctl, "a/b", 0) == MW_OK);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
    /* Pause clears the table; expiry to ARMED_OK reinstalls. */
    MW_CHECK(mw_ksctl_pause(&ctl, 30, 703, &r) == MW_OK);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);
    MW_CHECK(fw_armed(fw5) == 0);
    MW_CHECK(mw_ksctl_expire_pause(&ctl, 734, &r) == MW_OK && r.changed);
    MW_CHECK(r.to == MW_KS_ARMED_OK);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
    /* Panic: blocked again, user rules gone. */
    MW_CHECK(mw_ksctl_panic(&ctl, 735, &r) == MW_OK);
    MW_CHECK(mw_ksctl_applied(&ctl) == 1);
    MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);

    /* Failed user-rules apply preserves the installed-table state; an empty
     * update re-renders the armed baseline instead of leaving old rules
     * stale (BUG-049). */
    {
        struct rec_fw rec;
        mw_fw_backend fwrec;
        mw_nft_config rc = config();
        mw_ksctl uctl = {0};
        mw_fw_user_rules rules_a = rules_with("a/old", 0);
        mw_fw_user_rules rules_b = rules_with("b/new", 0);

        fwrec.ops = &rec_ops;
        fwrec.ctx = &rec;
        rc.dns_takeover = 0;

        memset(&rec, 0, sizeof rec);
        memset(&uctl, 0, sizeof uctl);
        MW_CHECK(mw_ksctl_init(&uctl, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&uctl);
        MW_CHECK(mw_ksctl_observe(&uctl, &expected, 10, &r) == MW_OK &&
                 r.to == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_set_user_rules(&uctl, &rules_a) == MW_OK);
        MW_CHECK(mw_ksctl_rules_applied(&uctl) == 1);
        rec.fail_applies = 1;
        MW_CHECK(mw_ksctl_set_user_rules(&uctl, &rules_b) == MW_ERR_IO);
        MW_CHECK(mw_ksctl_rules_applied(&uctl) == 1);
        MW_CHECK(mw_ksctl_applied(&uctl) == 0);
        MW_CHECK(mw_fw_user_rules_equal(&uctl.rules, &rules_a));
        MW_CHECK(strstr(rec.last, "a/old") != NULL);
        MW_CHECK(strstr(rec.last, "b/new") == NULL);
        rec.fail_applies = 0;
        MW_CHECK(set_rule(&uctl, NULL, 0) == MW_OK);
        MW_CHECK(mw_ksctl_rules_applied(&uctl) == 1);
        MW_CHECK(mw_ksctl_applied(&uctl) == 0);
        MW_CHECK(uctl.rules.count == 0);
        MW_CHECK(strstr(rec.last, "armed-baseline") != NULL);
        MW_CHECK(strstr(rec.last, "a/old") == NULL);
        MW_CHECK(fw_armed(&fwrec) == 1);

        /* A failed first user-rules apply that mutated the backend restores
         * the old empty-rules baseline snapshot. */
        memset(&rec, 0, sizeof rec);
        memset(&uctl, 0, sizeof uctl);
        MW_CHECK(mw_ksctl_init(&uctl, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&uctl);
        MW_CHECK(mw_ksctl_observe(&uctl, &expected, 10, &r) == MW_OK &&
                 r.to == MW_KS_ARMED_OK);
        rec.fail_applies = 1;
        MW_CHECK(mw_ksctl_set_user_rules(&uctl, &rules_a) == MW_ERR_IO);
        MW_CHECK(mw_ksctl_rules_applied(&uctl) == 1);
        MW_CHECK(uctl.rules.count == 0);
        MW_CHECK(strstr(rec.last, "armed-baseline") != NULL);
        MW_CHECK(strstr(rec.last, "a/old") == NULL);
        MW_CHECK(fw_armed(&fwrec) == 1);

        /* A failed empty-update baseline apply that mutated the backend
         * restores the old rules and state. */
        memset(&rec, 0, sizeof rec);
        memset(&uctl, 0, sizeof uctl);
        MW_CHECK(mw_ksctl_init(&uctl, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&uctl);
        MW_CHECK(mw_ksctl_observe(&uctl, &expected, 11, &r) == MW_OK &&
                 r.to == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_set_user_rules(&uctl, &rules_a) == MW_OK);
        rec.fail_applies = 1;
        MW_CHECK(set_rule(&uctl, NULL, 0) == MW_ERR_IO);
        MW_CHECK(mw_ksctl_rules_applied(&uctl) == 1);
        MW_CHECK(mw_ksctl_applied(&uctl) == 0);
        MW_CHECK(mw_fw_user_rules_equal(&uctl.rules, &rules_a));
        MW_CHECK(strstr(rec.last, "a/old") != NULL);
        rec.fail_applies = 0;
        MW_CHECK(set_rule(&uctl, NULL, 0) == MW_OK);
        MW_CHECK(mw_ksctl_rules_applied(&uctl) == 1);
        MW_CHECK(strstr(rec.last, "armed-baseline") != NULL);
        MW_CHECK(strstr(rec.last, "a/old") == NULL);
        MW_CHECK(fw_armed(&fwrec) == 1);

        /* Retrying a previously failed replacement commits the new rules. */
        memset(&rec, 0, sizeof rec);
        memset(&uctl, 0, sizeof uctl);
        MW_CHECK(mw_ksctl_init(&uctl, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&uctl);
        MW_CHECK(mw_ksctl_observe(&uctl, &expected, 12, &r) == MW_OK &&
                 r.to == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_set_user_rules(&uctl, &rules_a) == MW_OK);
        rec.fail_applies = 1;
        MW_CHECK(mw_ksctl_set_user_rules(&uctl, &rules_b) == MW_ERR_IO);
        MW_CHECK(mw_fw_user_rules_equal(&uctl.rules, &rules_a));
        MW_CHECK(strstr(rec.last, "a/old") != NULL);
        MW_CHECK(strstr(rec.last, "b/new") == NULL);
        rec.fail_applies = 0;
        MW_CHECK(mw_ksctl_set_user_rules(&uctl, &rules_b) == MW_OK);
        MW_CHECK(mw_ksctl_rules_applied(&uctl) == 1);
        MW_CHECK(mw_fw_user_rules_equal(&uctl.rules, &rules_b));
        MW_CHECK(strstr(rec.last, "b/new") != NULL);

        /* Double apply failure keeps explicit USER_RULES pending target;
         * retry reapplies the old user-rules snapshot. */
        memset(&rec, 0, sizeof rec);
        memset(&uctl, 0, sizeof uctl);
        MW_CHECK(mw_ksctl_init(&uctl, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&uctl);
        MW_CHECK(mw_ksctl_observe(&uctl, &expected, 13, &r) == MW_OK &&
                 r.to == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_set_user_rules(&uctl, &rules_a) == MW_OK);
        rec.fail_applies = 2;
        MW_CHECK(set_rule(&uctl, NULL, 0) == MW_ERR_IO);
        MW_CHECK(mw_ksctl_state(&uctl) == MW_KS_ARMED_OK);
        MW_CHECK(uctl.resync_pending == 1);
        MW_CHECK(uctl.resync_target == MW_KS_RESYNC_USER_RULES);
        MW_CHECK(mw_ksctl_applied(&uctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&uctl) == 0);
        MW_CHECK(mw_fw_user_rules_equal(&uctl.rules, &rules_a));
        rec.fail_applies = 0;
        MW_CHECK(mw_ksctl_retry_sync(&uctl) == MW_OK);
        MW_CHECK(uctl.resync_pending == 0);
        MW_CHECK(uctl.resync_target == MW_KS_RESYNC_NONE);
        MW_CHECK(mw_ksctl_rules_applied(&uctl) == 1);
        MW_CHECK(strstr(rec.last, "a/old") != NULL);
    }

    /* Runtime firewall config updates resynchronize the active blocked
     * ruleset so enabling/disabling DNS takeover changes 53/853 drops. */
    {
        struct rec_fw rec;
        mw_fw_backend fwrec;
        mw_nft_config rc = config();

        memset(&rec, 0, sizeof rec);
        fwrec.ops = &rec_ops;
        fwrec.ctx = &rec;
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_set_config(NULL, &rc) == MW_ERR_INVALID);
        MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&ctl);
        MW_CHECK(strstr(rec.last, "policy drop") != NULL);
        MW_CHECK(strstr(rec.last, "udp dport 53 drop") == NULL);
        MW_CHECK(rec.applies == 1);
        rc.dns_takeover = 1;
        MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_OK);
        MW_CHECK(rec.applies == 2);
        MW_CHECK(strstr(rec.last, "udp dport 53 drop") != NULL);
        MW_CHECK(strstr(rec.last, "tcp dport 53 drop") != NULL);
        MW_CHECK(strstr(rec.last, "udp dport 853 drop") != NULL);
        MW_CHECK(strstr(rec.last, "tcp dport 853 drop") != NULL);
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_OK);
        MW_CHECK(rec.applies == 3);
        MW_CHECK(strstr(rec.last, "udp dport 53 drop") == NULL);
        MW_CHECK(strstr(rec.last, "policy drop") != NULL);
        /* Mutate-then-fail backend: failed new apply is rolled back by
         * explicitly reapplying the old ruleset snapshot. */
        {
            char old_snapshot[REC_MAX];

            memcpy(old_snapshot, rec.last, sizeof old_snapshot);
            rc.dns_takeover = 1;
            rec.fail_applies = 1;
            MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_ERR_IO);
            MW_CHECK(rec.applies == 5);
            MW_CHECK(strcmp(rec.last, old_snapshot) == 0);
            MW_CHECK(strstr(rec.last, "udp dport 53 drop") == NULL);
            MW_CHECK(mw_ksctl_applied(&ctl) == 1);
            MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);

            /* If restoring the old snapshot also fails, clear applied flags
             * so the next sync retries instead of lying; a later call can
             * recover the old snapshot. */
            rec.fail_applies = 2;
            MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_ERR_IO);
            MW_CHECK(mw_ksctl_applied(&ctl) == 0);
            rc.dns_takeover = 0;
            MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_OK);
            MW_CHECK(mw_ksctl_applied(&ctl) == 1);
            MW_CHECK(strstr(rec.last, "udp dport 53 drop") == NULL);
        }
        /* Empty user rules in ARMED_OK still own a baseline snapshot: a failed
         * forced baseline apply is rolled back by reapplying the old baseline,
         * never by clearing the table. */
        MW_CHECK(mw_ksctl_observe(&ctl, &expected, 800, &r) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
        MW_CHECK(strstr(rec.last, "armed-baseline") != NULL);
        rc.dns_takeover = 1;
        {
            char baseline_snapshot[REC_MAX];
            int applies_before = rec.applies;
            int clears_before = rec.clears;

            memcpy(baseline_snapshot, rec.last, sizeof baseline_snapshot);
            rec.fail_applies = 1;
            MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_ERR_IO);
            MW_CHECK(rec.applies == applies_before + 2);
            MW_CHECK(rec.clears == clears_before);
            MW_CHECK(strcmp(rec.last, baseline_snapshot) == 0);
            MW_CHECK(strstr(rec.last, "udp dport 53 drop") == NULL);
            MW_CHECK(mw_ksctl_applied(&ctl) == 0);
            MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
            MW_CHECK(ctl.resync_pending == 0);
        }
        /* Successful DNS-takeover enable in healthy ARMED_OK keeps the
         * persistent baseline and adds the 53/853 drops (BUG-143). */
        rec.fail_applies = 0;
        MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_OK);
        MW_CHECK(strstr(rec.last, "armed-baseline") != NULL);
        MW_CHECK(strstr(rec.last, "udp dport 53 drop") != NULL);
        MW_CHECK(strstr(rec.last, "tcp dport 53 drop") != NULL);
        MW_CHECK(strstr(rec.last, "udp dport 853 drop") != NULL);
        MW_CHECK(strstr(rec.last, "tcp dport 853 drop") != NULL);
        rec.fail_applies = 2;
        MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_ERR_IO);
        MW_CHECK(ctl.resync_pending == 1);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_USER_RULES);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);
        rec.fail_applies = 0;
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_OK);
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
        MW_CHECK(strstr(rec.last, "udp dport 53 drop") == NULL);

        /* Armed user-rules snapshot is explicitly reapplied on failure. */
        MW_CHECK(set_rule(&ctl, "a/b", 0) == MW_OK);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
        {
            int applies_before = rec.applies;
            char rules_snapshot[REC_MAX];

            memcpy(rules_snapshot, rec.last, sizeof rules_snapshot);
            rc.dns_takeover = 1;
            rec.fail_applies = 1;
            MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_ERR_IO);
            MW_CHECK(rec.applies == applies_before + 2);
            MW_CHECK(strcmp(rec.last, rules_snapshot) == 0);
            MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
        }
        rc.pin_count = MW_NFT_MAX_PINS + 51;
        MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_ERR_INVALID);
    }

    /* Failed restore in a paused state sets retry-pending CLEAR; expiry to
     * ARMED_OK installs the armed baseline instead of clearing again. */
    {
        struct rec_fw rec2;
        mw_fw_backend fwrec2;
        mw_nft_config rc2 = config();
        mw_ksctl ctl2 = {0};

        memset(&rec2, 0, sizeof rec2);
        fwrec2.ops = &rec_ops;
        fwrec2.ctx = &rec2;
        rc2.dns_takeover = 0;
        MW_CHECK(mw_ksctl_init(&ctl2, &fwrec2, &rc2, &expected, 0) == MW_OK);
        gw_match_pin(&ctl2);
        MW_CHECK(mw_ksctl_observe(&ctl2, &expected, 890, &r) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl2) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_pause(&ctl2, 30, 900, &r) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl2) == MW_KS_PAUSED_BY_USER);
        MW_CHECK(rec2.clears == 1);
        rec2.fail_clears = 2;
        MW_CHECK(mw_ksctl_set_config(&ctl2, &rc2) == MW_ERR_IO);
        MW_CHECK(ctl2.resync_pending == 1);
        MW_CHECK(ctl2.resync_target == MW_KS_RESYNC_CLEAR);
        MW_CHECK(mw_ksctl_applied(&ctl2) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl2) == 0);
        MW_CHECK(rec2.clears == 1);
        rec2.fail_clears = 0;
        MW_CHECK(mw_ksctl_expire_pause(&ctl2, 931, &r) == MW_OK &&
                 r.changed);
        MW_CHECK(mw_ksctl_state(&ctl2) == MW_KS_ARMED_OK);
        MW_CHECK(ctl2.resync_target == MW_KS_RESYNC_NONE);
        MW_CHECK(rec2.clears == 1);
        MW_CHECK(strstr(rec2.last, "armed-baseline") != NULL);
        MW_CHECK(mw_ksctl_rules_applied(&ctl2) == 1);
        MW_CHECK(mw_ksctl_applied(&ctl2) == 0);
        MW_CHECK(set_rule(&ctl2, NULL, 0) == MW_OK);
        MW_CHECK(rec2.clears == 1);
        MW_CHECK(mw_ksctl_rules_applied(&ctl2) == 1);
        MW_CHECK(strstr(rec2.last, "armed-baseline") != NULL);
    }

    /* Pending resync in a blocked state: rollback must restore the logical
     * blocked ruleset, never treat cleared flags as "no product table". */
    {
        struct rec_fw rec3;
        mw_fw_backend fwrec3;
        mw_nft_config rc3 = config();
        mw_ksctl ctl3 = {0};

        memset(&rec3, 0, sizeof rec3);
        fwrec3.ops = &rec_ops;
        fwrec3.ctx = &rec3;
        rc3.dns_takeover = 0;
        MW_CHECK(mw_ksctl_init(&ctl3, &fwrec3, &rc3, &expected, 0) == MW_OK);
        gw_match_pin(&ctl3);
        MW_CHECK(mw_ksctl_state(&ctl3) == MW_KS_INIT);
        MW_CHECK(mw_ksctl_applied(&ctl3) == 1);
        rc3.dns_takeover = 1;
        rec3.fail_applies = 2;
        MW_CHECK(mw_ksctl_set_config(&ctl3, &rc3) == MW_ERR_IO);
        MW_CHECK(ctl3.resync_pending == 1);
        MW_CHECK(ctl3.resync_target == MW_KS_RESYNC_BLOCKED);
        MW_CHECK(mw_ksctl_applied(&ctl3) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl3) == 0);
        /* Second set_config while pending, new apply and restore fail: the
         * rollback must stay on the logical blocked snapshot, not clear. */
        rec3.fail_applies = 2;
        MW_CHECK(mw_ksctl_set_config(&ctl3, &rc3) == MW_ERR_IO);
        MW_CHECK(strstr(rec3.last, "policy drop") != NULL);
        MW_CHECK(rec3.last[0] != '\0');
        MW_CHECK(mw_ksctl_applied(&ctl3) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl3) == 0);
        MW_CHECK(ctl3.resync_pending == 1);
        /* New apply fails while pending, logical blocked restore succeeds. */
        rec3.fail_applies = 1;
        MW_CHECK(mw_ksctl_set_config(&ctl3, &rc3) == MW_ERR_IO);
        MW_CHECK(strstr(rec3.last, "policy drop") != NULL);
        MW_CHECK(mw_ksctl_applied(&ctl3) == 1);
        MW_CHECK(mw_ksctl_rules_applied(&ctl3) == 0);
        MW_CHECK(ctl3.resync_pending == 0);
        MW_CHECK(ctl3.resync_target == MW_KS_RESYNC_NONE);
    }

    /* Pending resync while ARMED_OK with user rules: rollback must restore
     * the logical user-rules snapshot instead of clearing the table. */
    {
        struct rec_fw rec4;
        mw_fw_backend fwrec4;
        mw_nft_config rc4 = config();
        mw_ksctl ctl4 = {0};

        memset(&rec4, 0, sizeof rec4);
        fwrec4.ops = &rec_ops;
        fwrec4.ctx = &rec4;
        rc4.dns_takeover = 0;
        MW_CHECK(mw_ksctl_init(&ctl4, &fwrec4, &rc4, &expected, 0) == MW_OK);
        gw_match_pin(&ctl4);
        MW_CHECK(mw_ksctl_observe(&ctl4, &expected, 950, &r) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl4) == MW_KS_ARMED_OK);
        MW_CHECK(set_rule(&ctl4, "a/b", 0) == MW_OK);
        MW_CHECK(mw_ksctl_rules_applied(&ctl4) == 1);
        MW_CHECK(strstr(rec4.last, "socket cgroupv2") != NULL);
        rc4.dns_takeover = 1;
        rec4.fail_applies = 2;
        MW_CHECK(mw_ksctl_set_config(&ctl4, &rc4) == MW_ERR_IO);
        MW_CHECK(ctl4.resync_pending == 1);
        MW_CHECK(ctl4.resync_target == MW_KS_RESYNC_USER_RULES);
        MW_CHECK(mw_ksctl_applied(&ctl4) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl4) == 0);
        /* Second set_config while pending, new apply and restore fail: the
         * rollback must reapply the user-rules snapshot, not clear. */
        rec4.fail_applies = 2;
        MW_CHECK(mw_ksctl_set_config(&ctl4, &rc4) == MW_ERR_IO);
        MW_CHECK(strstr(rec4.last, "socket cgroupv2") != NULL);
        MW_CHECK(rec4.last[0] != '\0');
        MW_CHECK(mw_ksctl_applied(&ctl4) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl4) == 0);
        MW_CHECK(ctl4.resync_pending == 1);
        /* New apply fails while pending, logical user-rules restore succeeds. */
        rec4.fail_applies = 1;
        MW_CHECK(mw_ksctl_set_config(&ctl4, &rc4) == MW_ERR_IO);
        MW_CHECK(strstr(rec4.last, "socket cgroupv2") != NULL);
        MW_CHECK(mw_ksctl_applied(&ctl4) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl4) == 1);
        MW_CHECK(ctl4.resync_pending == 0);
        MW_CHECK(ctl4.resync_target == MW_KS_RESYNC_NONE);
    }

    /* A state transition while pending must apply the new state's table, not
     * replay the stale pending target and claim success. */
    {
        struct rec_fw rec;
        mw_fw_backend fwrec;
        mw_nft_config rc = config();
        mw_ksctl ctl = {0};
        mw_ks_result obs;

        memset(&rec, 0, sizeof rec);
        fwrec.ops = &rec_ops;
        fwrec.ctx = &rec;
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&ctl);
        MW_CHECK(mw_ksctl_observe(&ctl, &expected, 100, &obs) == MW_OK &&
                 obs.to == MW_KS_ARMED_OK);
        MW_CHECK(set_rule(&ctl, "a/b", 0) == MW_OK);
        rc.dns_takeover = 1;
        rec.fail_applies = 2;
        MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_ERR_IO);
        MW_CHECK(ctl.resync_pending == 1);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_USER_RULES);
        rec.fail_applies = 1;
        MW_CHECK(mw_ksctl_panic(&ctl, 101, &obs) == MW_ERR_IO);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_ARMED_OK);
        MW_CHECK(ctl.resync_pending == 1);
        /* ARMED_OK with user rules: the logical snapshot is USER_RULES, and
         * the failed transition's backend restore re-established it. */
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_USER_RULES);
        rec.fail_applies = 0;
        MW_CHECK(mw_ksctl_observe(&ctl, &other, 102, &obs) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
        MW_CHECK(mw_ksctl_applied(&ctl) == 1);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);
        MW_CHECK(strstr(rec.last, "policy drop") != NULL);
        MW_CHECK(strstr(rec.last, "socket cgroupv2") == NULL);
    }

    /* Pending targets also yield to panic and pause transitions. */
    {
        struct rec_fw rec;
        mw_fw_backend fwrec;
        mw_nft_config rc = config();
        mw_ksctl ctl = {0};
        mw_ks_result obs;

        memset(&rec, 0, sizeof rec);
        fwrec.ops = &rec_ops;
        fwrec.ctx = &rec;
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&ctl);
        MW_CHECK(mw_ksctl_observe(&ctl, &expected, 100, &obs) == MW_OK &&
                 obs.to == MW_KS_ARMED_OK);
        MW_CHECK(set_rule(&ctl, "a/b", 0) == MW_OK);
        rc.dns_takeover = 1;
        rec.fail_applies = 2;
        MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_ERR_IO);
        MW_CHECK(ctl.resync_pending == 1);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_USER_RULES);
        rec.fail_applies = 0;
        MW_CHECK(mw_ksctl_panic(&ctl, 102, &obs) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_NO_CONNECTION);
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
        MW_CHECK(mw_ksctl_applied(&ctl) == 1);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);
        MW_CHECK(strstr(rec.last, "policy drop") != NULL);
        MW_CHECK(strstr(rec.last, "socket cgroupv2") == NULL);

        memset(&rec, 0, sizeof rec);
        memset(&ctl, 0, sizeof ctl);
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&ctl);
        MW_CHECK(mw_ksctl_observe(&ctl, &expected, 100, &obs) == MW_OK &&
                 obs.to == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_observe(&ctl, &other, 101, &obs) == MW_OK &&
                 obs.to == MW_KS_BLOCKED_IP_CHANGED);
        rec.fail_applies = 2;
        MW_CHECK(mw_ksctl_set_config(&ctl, &rc) == MW_ERR_IO);
        MW_CHECK(ctl.resync_pending == 1);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_BLOCKED);
        rec.fail_applies = 1;
        MW_CHECK(mw_ksctl_resume(&ctl, 201, &obs) == MW_ERR_IO);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(ctl.resync_pending == 1);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_BLOCKED);
        MW_CHECK(mw_ksctl_applied(&ctl) == 1);
        MW_CHECK(strstr(rec.last, "policy drop") != NULL);
        rec.fail_applies = 0;
        rec.fail_clears = 1;
        MW_CHECK(mw_ksctl_pause(&ctl, 30, 200, &obs) == MW_ERR_IO);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(ctl.resync_pending == 1);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_BLOCKED);
        /* The failed pause restored the blocked table, so a retry must
         * re-apply it rather than trust a stale flag. */
        MW_CHECK(mw_ksctl_applied(&ctl) == 1);
        rec.fail_clears = 0;
        MW_CHECK(mw_ksctl_pause(&ctl, 30, 200, &obs) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_PAUSED_BY_USER);
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);
        MW_CHECK(rec.last[0] == '\0');

        /* Expire-pause transition failure restores the paused state and its
         * pending CLEAR target. */
        memset(&rec, 0, sizeof rec);
        memset(&ctl, 0, sizeof ctl);
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&ctl);
        MW_CHECK(mw_ksctl_observe(&ctl, &expected, 10, &obs) == MW_OK &&
                 obs.to == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_pause(&ctl, 30, 20, &obs) == MW_OK);
        rec.fail_clears = 2;
        MW_CHECK(mw_ksctl_reconfigure(&ctl, &rc, &expected, 0) == MW_ERR_IO);
        MW_CHECK(ctl.resync_pending == 1);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_CLEAR);
        rec.fail_clears = 0;
        rec.fail_applies = 1;
        MW_CHECK(mw_ksctl_expire_pause(&ctl, 60, &obs) == MW_ERR_IO);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_PAUSED_BY_USER);
        MW_CHECK(ctl.resync_pending == 1);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_CLEAR);
        MW_CHECK(rec.last[0] == '\0');
        rec.fail_applies = 0;
        MW_CHECK(mw_ksctl_expire_pause(&ctl, 60, &obs) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_ARMED_OK);
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(strstr(rec.last, "armed-baseline") != NULL);
    }

    /* Live reconfigure (BUG-029): preserves the state machine instead of
     * resetting to INIT, and a failed backend update restores the old
     * in-memory config/expected/auto-resume and backend snapshot. */
    {
        struct rec_fw rec;
        mw_fw_backend fwrec;
        mw_nft_config rc = config();
        mw_ksctl ctl5 = {0};
        mw_public_ip expected2 = ip_of("203.0.113.9");
        char rules_snapshot[REC_MAX];
        char blocked_snapshot[REC_MAX];

        memset(&rec, 0, sizeof rec);
        fwrec.ops = &rec_ops;
        fwrec.ctx = &rec;
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_reconfigure(NULL, &rc, &expected, 0) ==
                 MW_ERR_INVALID);
        MW_CHECK(mw_ksctl_init(&ctl5, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&ctl5);
        MW_CHECK(mw_ksctl_reconfigure(&ctl5, &rc, &expected, 0) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl5) == MW_KS_INIT);
        MW_CHECK(mw_ksctl_applied(&ctl5) == 1);
        MW_CHECK(strstr(rec.last, "policy drop") != NULL);
        MW_CHECK(mw_ksctl_observe(&ctl5, &expected, 100, &r) == MW_OK &&
                 r.to == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_applied(&ctl5) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl5) == 1);
        MW_CHECK(strstr(rec.last, "armed-baseline") != NULL);
        MW_CHECK(fw_armed(&fwrec) == 1);

        /* Unchanged/same expected while ARMED_OK keeps state and re-renders
         * the armed baseline without applying a blocking table. */
        {
            int applies_before = rec.applies;

            MW_CHECK(mw_ksctl_reconfigure(&ctl5, &rc, &expected, 5) ==
                     MW_OK);
            MW_CHECK(mw_ksctl_state(&ctl5) == MW_KS_ARMED_OK);
            MW_CHECK(mw_ksctl_applied(&ctl5) == 0);
            MW_CHECK(mw_ksctl_rules_applied(&ctl5) == 1);
            MW_CHECK(strstr(rec.last, "armed-baseline") != NULL);
            MW_CHECK(rec.applies == applies_before + 1);
            MW_CHECK(ctl5.ks.auto_resume_secs == 5);
        }
        {
            mw_nft_config bad = rc;
            mw_public_ip empty = {0};
            mw_public_ip bad_family = expected;

            MW_CHECK(mw_ksctl_reconfigure(&ctl5, NULL, &expected, 0) ==
                     MW_ERR_INVALID);
            MW_CHECK(mw_ksctl_reconfigure(&ctl5, &rc, NULL, 0) ==
                     MW_ERR_INVALID);
            MW_CHECK(mw_ksctl_reconfigure(&ctl5, &rc, &expected,
                                          MW_KS_AUTO_RESUME_MAX + 1) ==
                     MW_ERR_INVALID);
            MW_CHECK(mw_ksctl_reconfigure_observe(&ctl5, &rc, &expected, 0,
                                                   &expected, 0, NULL) ==
                     MW_ERR_INVALID);
            bad.pin_count = MW_NFT_MAX_PINS + 1;
            MW_CHECK(mw_ksctl_reconfigure(&ctl5, &bad, &expected, 0) ==
                     MW_ERR_INVALID);
            bad = rc;
            bad.exempt_count = MW_NFT_MAX_EXEMPT + 1;
            MW_CHECK(mw_ksctl_reconfigure(&ctl5, &bad, &expected, 0) ==
                     MW_ERR_INVALID);
            MW_CHECK(mw_ksctl_reconfigure(&ctl5, &rc, &empty, 0) ==
                     MW_ERR_INVALID);
            bad_family.family = 99;
            MW_CHECK(mw_ksctl_reconfigure(&ctl5, &rc, &bad_family, 0) ==
                     MW_ERR_INVALID);
            {
                mw_ksctl nofw = {0};
                mw_ks_result out = { MW_KS_PAUSED_BY_USER, MW_KS_PAUSED_BY_USER,
                                     7 };

                memset(&nofw, 0, sizeof nofw);
                MW_CHECK(mw_ksctl_reconfigure(&nofw, &rc, &expected, 0) ==
                         MW_ERR_INVALID);
                bad = rc;
                bad.pin_count = MW_NFT_MAX_PINS + 1;
                MW_CHECK(mw_ksctl_reconfigure_observe(
                             &ctl5, &bad, &expected, 0, &expected, 0, &out) ==
                         MW_ERR_INVALID);
                MW_CHECK(out.from == MW_KS_ARMED_OK &&
                         out.to == MW_KS_ARMED_OK && out.changed == 0);
                out.from = MW_KS_PAUSED_BY_USER;
                out.to = MW_KS_PAUSED_BY_USER;
                out.changed = 7;
                MW_CHECK(mw_ksctl_reconfigure_observe(
                             &ctl5, &rc, &expected,
                             MW_KS_AUTO_RESUME_MAX + 1, &expected, 0, &out) ==
                         MW_ERR_INVALID);
                MW_CHECK(out.from == MW_KS_ARMED_OK &&
                         out.to == MW_KS_ARMED_OK && out.changed == 0);
                out.from = MW_KS_PAUSED_BY_USER;
                out.to = MW_KS_PAUSED_BY_USER;
                out.changed = 7;
                MW_CHECK(mw_ksctl_reconfigure_observe(
                             &ctl5, NULL, &expected, 0, &expected, 0, &out) ==
                         MW_ERR_INVALID);
                MW_CHECK(out.from == MW_KS_ARMED_OK &&
                         out.to == MW_KS_ARMED_OK && out.changed == 0);
                out.from = MW_KS_PAUSED_BY_USER;
                out.to = MW_KS_PAUSED_BY_USER;
                out.changed = 7;
                MW_CHECK(mw_ksctl_reconfigure_observe(
                             &ctl5, &rc, NULL, 0, &expected, 0, &out) ==
                         MW_ERR_INVALID);
                MW_CHECK(out.from == MW_KS_ARMED_OK &&
                         out.to == MW_KS_ARMED_OK && out.changed == 0);
                out.from = MW_KS_PAUSED_BY_USER;
                out.to = MW_KS_PAUSED_BY_USER;
                out.changed = 7;
                MW_CHECK(mw_ksctl_reconfigure_observe(
                             &nofw, &rc, &expected, 0, &expected, 0, &out) ==
                         MW_ERR_INVALID);
                MW_CHECK(out.from == MW_KS_INIT &&
                         out.to == MW_KS_INIT && out.changed == 0);
            }
        }

        /* Armed with user rules: mutate-then-fail new apply restores the old
         * snapshot and controller fields, including a second restore apply. */
        {
            int applies_before;

            MW_CHECK(set_rule(&ctl5, "a/b", 0) == MW_OK);
            MW_CHECK(mw_ksctl_rules_applied(&ctl5) == 1);
            memcpy(rules_snapshot, rec.last, sizeof rules_snapshot);
            applies_before = rec.applies;
            rc.dns_takeover = 1;
            rec.fail_applies = 1;
            MW_CHECK(mw_ksctl_reconfigure(&ctl5, &rc, &expected2, 9) ==
                     MW_ERR_IO);
            MW_CHECK(rec.applies == applies_before + 2);
            MW_CHECK(mw_ksctl_state(&ctl5) == MW_KS_ARMED_OK);
            MW_CHECK(mw_ksctl_applied(&ctl5) == 0);
            MW_CHECK(mw_ksctl_rules_applied(&ctl5) == 1);
            MW_CHECK(ctl5.cfg.dns_takeover == 0);
            MW_CHECK(ctl5.ks.auto_resume_secs == 5);
            MW_CHECK_STR(mw_ksctl_expected(&ctl5)->address, "198.51.100.7");
            MW_CHECK(strcmp(rec.last, rules_snapshot) == 0);
            MW_CHECK(ctl5.resync_pending == 0);
        }

        /* Successful live reconfigure updates expected/config/auto_resume and
         * keeps ARMED_OK; a later IP mismatch applies the new blocked cfg. */
        MW_CHECK(mw_ksctl_reconfigure(&ctl5, &rc, &expected2, 9) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl5) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_rules_applied(&ctl5) == 1);
        MW_CHECK(ctl5.cfg.dns_takeover == 1);
        MW_CHECK(ctl5.ks.auto_resume_secs == 9);
        MW_CHECK_STR(mw_ksctl_expected(&ctl5)->address, "203.0.113.9");
        MW_CHECK(mw_ksctl_observe(&ctl5, &expected, 101, &r) == MW_OK &&
                 r.to == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(strstr(rec.last, "udp dport 53 drop") != NULL);
        memcpy(blocked_snapshot, rec.last, sizeof blocked_snapshot);

        rc.dns_takeover = 0;
        rec.fail_applies = 1;
        MW_CHECK(mw_ksctl_reconfigure(&ctl5, &rc, &expected, 0) ==
                 MW_ERR_IO);
        MW_CHECK(mw_ksctl_state(&ctl5) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&ctl5) == 1);
        MW_CHECK(ctl5.cfg.dns_takeover == 1);
        MW_CHECK_STR(mw_ksctl_expected(&ctl5)->address, "203.0.113.9");
        MW_CHECK(strcmp(rec.last, blocked_snapshot) == 0);
        MW_CHECK(strstr(rec.last, "udp dport 53 drop") != NULL);
        MW_CHECK(ctl5.resync_pending == 0);

        MW_CHECK(mw_ksctl_reconfigure(&ctl5, &rc, &expected, 0) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl5) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(ctl5.cfg.dns_takeover == 0);
        MW_CHECK(strstr(rec.last, "udp dport 53 drop") == NULL);
        MW_CHECK(mw_ksctl_applied(&ctl5) == 1);
    }

    /* Transactional reconfigure+observe, paused/baseline rollback,
     * double-restore pending, and transactional init failure. */
    {
        struct rec_fw rec;
        mw_fw_backend fwrec;
        mw_nft_config rc = config();
        mw_public_ip expected_old = ip_of("198.51.100.7");
        mw_public_ip expected_new = ip_of("203.0.113.9");
        mw_ksctl ctl = {0};
        mw_ks_result obs;
        int applies_before;

        memset(&rec, 0, sizeof rec);
        fwrec.ops = &rec_ops;
        fwrec.ctx = &rec;
        rc.dns_takeover = 0;

        /* Reconstitute+observe from INIT succeeds and transitions ARMED_OK. */
        MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected_old, 0) ==
                 MW_OK);
        gw_match_pin(&ctl);
        MW_CHECK(mw_ksctl_reconfigure_observe(&ctl, &rc, &expected_old, 0,
                                               &expected_old, 10, &obs) ==
                 MW_OK);
        MW_CHECK(obs.changed && obs.to == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
        MW_CHECK(strstr(rec.last, "armed-baseline") != NULL);

        /* Observation-stage apply failure after reconfigure baseline
         * re-render rolls back old state/config/expected/backend and reports
         * the error. */
        rc.dns_takeover = 1;
        rec.fail_applies = 1;
        MW_CHECK(mw_ksctl_reconfigure_observe(&ctl, &rc, &expected_new, 5,
                                               &expected_old, 20, &obs) ==
                 MW_ERR_IO);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
        MW_CHECK(ctl.cfg.dns_takeover == 0);
        MW_CHECK(ctl.ks.auto_resume_secs == 0);
        MW_CHECK_STR(mw_ksctl_expected(&ctl)->address, "198.51.100.7");
        MW_CHECK(strstr(rec.last, "armed-baseline") != NULL);
        MW_CHECK(ctl.resync_pending == 0);

        /* Successful reconfigure+observe with mismatching known IP transitions
         * to BLOCKED_IP_CHANGED and applies the new blocked ruleset. */
        MW_CHECK(mw_ksctl_reconfigure_observe(&ctl, &rc, &expected_new, 5,
                                               &expected_old, 30, &obs) ==
                 MW_OK);
        MW_CHECK(obs.changed && obs.to == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&ctl) == 1);
        MW_CHECK(ctl.cfg.dns_takeover == 1);
        MW_CHECK(ctl.ks.auto_resume_secs == 5);
        MW_CHECK_STR(mw_ksctl_expected(&ctl)->address, "203.0.113.9");
        MW_CHECK(strstr(rec.last, "udp dport 53 drop") != NULL);

        /* Changing expected to match the known IP from a blocked state sends
         * CONNECTION_OK, but with auto-resume disabled it stays blocked. */
        MW_CHECK(mw_ksctl_reconfigure(&ctl, &rc, &expected_new, 0) ==
                 MW_OK);
        MW_CHECK(mw_ksctl_reconfigure_observe(&ctl, &rc, &expected_old, 0,
                                               &expected_old, 40, &obs) ==
                 MW_OK);
        MW_CHECK(!obs.changed);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&ctl) == 1);
        MW_CHECK_STR(mw_ksctl_expected(&ctl)->address, "198.51.100.7");

        /* Double restore failure clears flags and sets resync_pending; a
         * later forced reconfigure recovers and clears pending. */
        rc.dns_takeover = 0;
        rec.fail_applies = 2;
        MW_CHECK(mw_ksctl_reconfigure(&ctl, &rc, &expected_new, 0) ==
                 MW_ERR_IO);
        MW_CHECK(ctl.resync_pending == 1);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(ctl.cfg.dns_takeover == 1);
        MW_CHECK_STR(mw_ksctl_expected(&ctl)->address, "198.51.100.7");
        MW_CHECK(mw_ksctl_reconfigure(&ctl, &rc, &expected_new, 0) == MW_OK);
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&ctl) == 1);

        /* PAUSED success/failure and clear-restore paths. */
        memset(&rec, 0, sizeof rec);
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected_old, 0) ==
                 MW_OK);
        gw_match_pin(&ctl);
        MW_CHECK(mw_ksctl_observe(&ctl, &expected_old, 50, &obs) == MW_OK &&
                 obs.to == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_pause(&ctl, 30, 51, &obs) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_PAUSED_BY_USER);
        rc.dns_takeover = 1;
        MW_CHECK(mw_ksctl_reconfigure_observe(&ctl, &rc, &expected_new, 2,
                                               &expected_old, 52, &obs) ==
                 MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_PAUSED_BY_USER);
        MW_CHECK(ctl.cfg.dns_takeover == 1);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(rec.last[0] == '\0');

        /* New forced clear fails; rollback clear succeeds. */
        applies_before = rec.clears;
        rec.fail_clears = 1;
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_reconfigure(&ctl, &rc, &expected_new, 0) ==
                 MW_ERR_IO);
        MW_CHECK(rec.clears == applies_before + 1);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_PAUSED_BY_USER);
        MW_CHECK(ctl.cfg.dns_takeover == 1);
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(rec.last[0] == '\0');

        /* Both new clear and rollback clear fail -> pending retry state. */
        rec.fail_clears = 2;
        MW_CHECK(mw_ksctl_reconfigure(&ctl, &rc, &expected_new, 0) ==
                 MW_ERR_IO);
        MW_CHECK(ctl.resync_pending == 1);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_PAUSED_BY_USER);
        MW_CHECK(ctl.cfg.dns_takeover == 1);
        rec.fail_clears = 0;
        MW_CHECK(mw_ksctl_reconfigure(&ctl, &rc, &expected_new, 0) == MW_OK);
        MW_CHECK(ctl.resync_pending == 0);

        /* Transactional init apply failure restores old controller/backend. */
        memset(&rec, 0, sizeof rec);
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected_old, 3) ==
                 MW_OK);
        gw_match_pin(&ctl);
        MW_CHECK(mw_ksctl_observe(&ctl, &expected_old, 60, &obs) == MW_OK &&
                 obs.to == MW_KS_ARMED_OK);
        rc.dns_takeover = 1;
        rec.fail_applies = 1;
        MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected_new, 7) ==
                 MW_ERR_IO);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
        MW_CHECK(ctl.cfg.dns_takeover == 0);
        MW_CHECK(ctl.ks.auto_resume_secs == 3);
        MW_CHECK_STR(mw_ksctl_expected(&ctl)->address, "198.51.100.7");
        MW_CHECK(strstr(rec.last, "armed-baseline") != NULL);
        MW_CHECK(ctl.resync_pending == 0);
    }

    /* Fresh zero-initialized controller storage: failed first init clears the
     * attempted backend; clear failure leaves fail-closed pending retry. */
    {
        struct rec_fw rec;
        mw_fw_backend fwrec;
        mw_nft_config rc = config();
        mw_ksctl fresh = {0};
        int applies_before;

        memset(&rec, 0, sizeof rec);
        fwrec.ops = &rec_ops;
        fwrec.ctx = &rec;
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_retry_sync(NULL) == MW_ERR_INVALID);
        MW_CHECK(mw_ksctl_retry_sync(&fresh) == MW_ERR_INVALID);
        memset(&fresh, 0, sizeof fresh);
        rec.fail_applies = 1;
        MW_CHECK(mw_ksctl_init(&fresh, &fwrec, &rc, &expected, 0) ==
                 MW_ERR_IO);
        MW_CHECK(rec.clears == 1 && rec.last[0] == '\0');
        MW_CHECK(mw_ksctl_state(&fresh) == MW_KS_INIT);
        MW_CHECK(mw_ksctl_applied(&fresh) == 0);
        MW_CHECK(fresh.resync_pending == 0);

        memset(&rec, 0, sizeof rec);
        memset(&fresh, 0, sizeof fresh);
        rec.fail_applies = 1;
        rec.fail_clears = 1;
        MW_CHECK(mw_ksctl_init(&fresh, &fwrec, &rc, &expected, 0) ==
                 MW_ERR_IO);
        MW_CHECK(fresh.resync_pending == 1);
        MW_CHECK(fresh.resync_target == MW_KS_RESYNC_BLOCKED);
        MW_CHECK(mw_ksctl_applied(&fresh) == 0);
        MW_CHECK(rec.last[0] != '\0');
        rec.fail_applies = 0;
        rec.fail_clears = 0;
        MW_CHECK(mw_ksctl_retry_sync(&fresh) == MW_OK);
        MW_CHECK(fresh.resync_pending == 0);
        MW_CHECK(fresh.resync_target == MW_KS_RESYNC_NONE);
        MW_CHECK(mw_ksctl_applied(&fresh) == 1);
        MW_CHECK(strstr(rec.last, "policy drop") != NULL);

        memset(&rec, 0, sizeof rec);
        memset(&fresh, 0, sizeof fresh);
        applies_before = rec.applies;
        MW_CHECK(mw_ksctl_init(&fresh, &fwrec, &rc, &expected,
                               MW_KS_AUTO_RESUME_MAX + 1) == MW_ERR_INVALID);
        MW_CHECK(rec.applies == applies_before);
    }

    /* Failed re-enable from a disabled controller always retries clear, even
     * when stale state is INIT, blocked, or ARMED_OK with user rules. */
    {
        struct rec_fw rec;
        mw_fw_backend fwrec;
        mw_nft_config rc = config();
        mw_public_ip expected_new = ip_of("203.0.113.9");
        int kind;

        fwrec.ops = &rec_ops;
        fwrec.ctx = &rec;
        rc.dns_takeover = 0;
        for (kind = 0; kind < 3; kind++) {
            mw_ksctl ctl = {0};

            memset(&rec, 0, sizeof rec);
            MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected, 0) ==
                     MW_OK);
            gw_match_pin(&ctl);
            if (kind == 1) {
                MW_CHECK(mw_ksctl_observe(&ctl, &other, 10, &r) == MW_OK);
                MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
            } else if (kind == 2) {
                MW_CHECK(mw_ksctl_observe(&ctl, &expected, 11, &r) == MW_OK);
                MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_ARMED_OK);
                MW_CHECK(set_rule(&ctl, "a/b", 0) == MW_OK);
            }
            /* Simulate a successful disable: backend cleared, flags zeroed. */
            MW_CHECK(mw_fw_clear(&fwrec) == MW_OK);
            ctl.applied = 0;
            ctl.rules_applied = 0;
            ctl.resync_pending = 0;
            ctl.resync_target = MW_KS_RESYNC_NONE;
            MW_CHECK(rec.last[0] == '\0');

            rec.fail_applies = 1;
            rec.fail_clears = 1;
            MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected_new, 0) ==
                     MW_ERR_IO);
            MW_CHECK(ctl.resync_pending == 1);
            MW_CHECK(ctl.resync_target == MW_KS_RESYNC_CLEAR);
            MW_CHECK(mw_ksctl_applied(&ctl) == 0);
            MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);

            rec.fail_applies = 0;
            rec.fail_clears = 1;
            MW_CHECK(mw_ksctl_retry_sync(&ctl) == MW_ERR_IO);
            MW_CHECK(ctl.resync_pending == 1);
            MW_CHECK(ctl.resync_target == MW_KS_RESYNC_CLEAR);
            rec.fail_clears = 0;
            MW_CHECK(mw_ksctl_retry_sync(&ctl) == MW_OK);
            MW_CHECK(ctl.resync_pending == 0);
            MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
            MW_CHECK(mw_ksctl_applied(&ctl) == 0);
            MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);
            MW_CHECK(rec.last[0] == '\0');
        }
    }

    /* Non-transition calls honor a disabled controller's pending CLEAR
     * target instead of deriving blocking/user tables from stale state. */
    {
        struct rec_fw rec;
        mw_fw_backend fwrec;
        mw_nft_config rc = config();
        mw_nft_config cfg2;
        mw_ksctl ctl;
        mw_public_ip expected_new = ip_of("203.0.113.9");
        mw_ks_result obs;
        int kind;

        cfg2 = rc;
        cfg2.dns_takeover = 1;
        for (kind = 0; kind < 3; kind++) {
            make_disabled_pending_clear(&ctl, &fwrec, &rec, &rc, &expected,
                                        kind);
            MW_CHECK(mw_ksctl_set_config(&ctl, &cfg2) == MW_OK);
            MW_CHECK(ctl.resync_pending == 0);
            MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
            MW_CHECK(mw_ksctl_applied(&ctl) == 0);
            MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);
            MW_CHECK(rec.last[0] == '\0');

            make_disabled_pending_clear(&ctl, &fwrec, &rec, &rc, &expected,
                                        kind);
            rec.fail_clears = 2;
            MW_CHECK(mw_ksctl_set_config(&ctl, &cfg2) == MW_ERR_IO);
            MW_CHECK(ctl.resync_pending == 1);
            MW_CHECK(ctl.resync_target == MW_KS_RESYNC_CLEAR);
            rec.fail_clears = 0;
            MW_CHECK(mw_ksctl_retry_sync(&ctl) == MW_OK);
            MW_CHECK(ctl.resync_pending == 0);
            MW_CHECK(rec.last[0] == '\0');

            make_disabled_pending_clear(&ctl, &fwrec, &rec, &rc, &expected,
                                        kind);
            MW_CHECK(mw_ksctl_reconfigure(&ctl, &cfg2, &expected_new, 5) ==
                     MW_OK);
            MW_CHECK(ctl.resync_pending == 0);
            MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
            MW_CHECK(mw_ksctl_applied(&ctl) == 0);
            MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);
            MW_CHECK(rec.last[0] == '\0');

            make_disabled_pending_clear(&ctl, &fwrec, &rec, &rc, &expected,
                                        kind);
            rec.fail_clears = 2;
            MW_CHECK(mw_ksctl_reconfigure(&ctl, &cfg2, &expected_new, 5) ==
                     MW_ERR_IO);
            MW_CHECK(ctl.resync_pending == 1);
            MW_CHECK(ctl.resync_target == MW_KS_RESYNC_CLEAR);
            rec.fail_clears = 0;
            MW_CHECK(mw_ksctl_retry_sync(&ctl) == MW_OK);
            MW_CHECK(ctl.resync_pending == 0);
            MW_CHECK(rec.last[0] == '\0');
        }

        /* Observe without a state change (stale blocked or stale armed). */
        for (kind = 1; kind <= 2; kind++) {
            make_disabled_pending_clear(&ctl, &fwrec, &rec, &rc, &expected,
                                        kind);
            MW_CHECK(mw_ksctl_observe(&ctl, &expected, 20, &obs) == MW_OK);
            MW_CHECK(!obs.changed);
            MW_CHECK(ctl.resync_pending == 0);
            MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
            MW_CHECK(mw_ksctl_applied(&ctl) == 0);
            MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);
            MW_CHECK(rec.last[0] == '\0');

            make_disabled_pending_clear(&ctl, &fwrec, &rec, &rc, &expected,
                                        kind);
            rec.fail_clears = 1;
            MW_CHECK(mw_ksctl_observe(&ctl, &expected, 20, &obs) ==
                     MW_ERR_IO);
            MW_CHECK(ctl.resync_pending == 1);
            /* The failed observe kept the explicit pre-call CLEAR target. */
            MW_CHECK(ctl.resync_target == MW_KS_RESYNC_CLEAR);
            rec.fail_clears = 0;
            MW_CHECK(mw_ksctl_retry_sync(&ctl) == MW_OK);
        }

        /* Reconfigure+unchanged observation keeps the pending CLEAR target
         * through both internal syncs. */
        for (kind = 1; kind <= 2; kind++) {
            make_disabled_pending_clear(&ctl, &fwrec, &rec, &rc, &expected,
                                        kind);
            MW_CHECK(mw_ksctl_reconfigure_observe(
                         &ctl, &cfg2, &expected_new, 0, &expected_new, 20,
                         &obs) == MW_OK);
            MW_CHECK(!obs.changed);
            MW_CHECK(ctl.resync_pending == 0);
            MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
            MW_CHECK(mw_ksctl_applied(&ctl) == 0);
            MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);
            MW_CHECK(rec.last[0] == '\0');
        }

        /* set_user_rules on stale ARMED must clear, not apply user rules. */
        make_disabled_pending_clear(&ctl, &fwrec, &rec, &rc, &expected, 2);
        MW_CHECK(set_rule(&ctl, NULL, 0) == MW_OK);
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 0);
        MW_CHECK(rec.last[0] == '\0');

        make_disabled_pending_clear(&ctl, &fwrec, &rec, &rc, &expected, 2);
        rec.fail_clears = 2;
        MW_CHECK(set_rule(&ctl, "a/b", 0) == MW_ERR_IO);
        MW_CHECK(ctl.resync_pending == 1);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_CLEAR);
        rec.fail_clears = 0;
        MW_CHECK(mw_ksctl_retry_sync(&ctl) == MW_OK);
        MW_CHECK(rec.last[0] == '\0');

        /* Panic without a state change on stale blocked-no-connection. */
        make_disabled_pending_clear(&ctl, &fwrec, &rec, &rc, &expected, 3);
        MW_CHECK(mw_ksctl_panic(&ctl, 20, &obs) == MW_OK);
        MW_CHECK(!obs.changed);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_NO_CONNECTION);
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(rec.last[0] == '\0');

        make_disabled_pending_clear(&ctl, &fwrec, &rec, &rc, &expected, 3);
        rec.fail_clears = 1;
        MW_CHECK(mw_ksctl_panic(&ctl, 20, &obs) == MW_ERR_IO);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_NO_CONNECTION);
        MW_CHECK(ctl.resync_pending == 1);
        /* The explicit pre-call CLEAR target is kept for retry. */
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_CLEAR);
        rec.fail_clears = 0;
        MW_CHECK(mw_ksctl_retry_sync(&ctl) == MW_OK);
        MW_CHECK(rec.last[0] == '\0');
    }

    /* Explicit-target guards and non-pending transition failure behavior. */
    {
        struct rec_fw rec;
        mw_fw_backend fwrec;
        mw_nft_config rc = config();
        mw_ksctl ctl = {0};
        mw_public_ip expected_other = ip_of("198.51.100.8");
        mw_ks_result obs;
        int applies_before;
        int clears_before;

        memset(&rec, 0, sizeof rec);
        fwrec.ops = &rec_ops;
        fwrec.ctx = &rec;
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&ctl);
        ctl.resync_pending = 1;
        ctl.resync_target = MW_KS_RESYNC_NONE;
        MW_CHECK(mw_ksctl_retry_sync(&ctl) == MW_ERR_INVALID);
        MW_CHECK(ctl.resync_pending == 1);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
        ctl.resync_target = (mw_ks_resync_target)99;
        MW_CHECK(mw_ksctl_retry_sync(&ctl) == MW_ERR_INVALID);
        ctl.resync_target = MW_KS_RESYNC_CLEAR;
        MW_CHECK(mw_ksctl_retry_sync(&ctl) == MW_OK);
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
        MW_CHECK(rec.last[0] == '\0');

        /* Empty user-rules target in ARMED_OK installs the armed baseline
         * instead of clearing or producing an empty table. */
        memset(&rec, 0, sizeof rec);
        memset(&ctl, 0, sizeof ctl);
        MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&ctl);
        ctl.resync_pending = 1;
        ctl.resync_target = MW_KS_RESYNC_USER_RULES;
        ctl.applied = 0;
        ctl.rules_applied = 1;
        ctl.rules.count = 0;
        applies_before = rec.applies;
        clears_before = rec.clears;
        MW_CHECK(mw_ksctl_retry_sync(&ctl) == MW_OK);
        MW_CHECK(rec.applies == applies_before + 1);
        MW_CHECK(rec.clears == clears_before);
        MW_CHECK(strstr(rec.last, "armed-baseline") != NULL);
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);

        /* Transition failure with no prior pending rolls back (BUG-120) and
         * the next observation retries the transition cleanly. */
        memset(&rec, 0, sizeof rec);
        memset(&ctl, 0, sizeof ctl);
        MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected, 0) == MW_OK);
        gw_match_pin(&ctl);
        MW_CHECK(mw_ksctl_observe(&ctl, &expected, 10, &obs) == MW_OK &&
                 obs.to == MW_KS_ARMED_OK);
        rec.fail_applies = 1;
        obs.from = MW_KS_PAUSED_BY_USER;
        obs.to = MW_KS_PAUSED_BY_USER;
        obs.changed = 7;
        MW_CHECK(mw_ksctl_observe(&ctl, &expected_other, 11, &obs) ==
                 MW_ERR_IO);
        MW_CHECK(obs.from == MW_KS_ARMED_OK && obs.to == MW_KS_ARMED_OK &&
                 obs.changed == 0);
        /* BUG-120: the failed transition is rolled back in memory and the
         * backend restored to the old ARMED_OK baseline table. */
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_ARMED_OK);
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
        /* ARMED_OK with no user rules: the restore reinstalls the baseline. */
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
        MW_CHECK(strstr(rec.last, "armed-baseline") != NULL);
        rec.fail_applies = 0;
        MW_CHECK(mw_ksctl_observe(&ctl, &expected_other, 12, &obs) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&ctl) == 1);
        MW_CHECK(strstr(rec.last, "policy drop") != NULL);
    }

    /* Observe-stage restore failure sets pending; pre-call out state is kept
     * on failure and a pending retry recovers; aliased out/observed is safe. */
    {
        struct rec_fw rec;
        mw_fw_backend fwrec;
        mw_nft_config rc = config();
        mw_public_ip expected_old = ip_of("198.51.100.7");
        mw_public_ip expected_new = ip_of("203.0.113.9");
        mw_ksctl ctl = {0};
        mw_ks_result obs;

        memset(&rec, 0, sizeof rec);
        fwrec.ops = &rec_ops;
        fwrec.ctx = &rec;
        rc.dns_takeover = 0;
        MW_CHECK(mw_ksctl_init(&ctl, &fwrec, &rc, &expected_old, 0) ==
                 MW_OK);
        gw_match_pin(&ctl);
        MW_CHECK(mw_ksctl_observe(&ctl, &expected_old, 80, &obs) == MW_OK &&
                 obs.to == MW_KS_ARMED_OK);
        MW_CHECK(set_rule(&ctl, "a/b", 0) == MW_OK);
        obs.from = MW_KS_PAUSED_BY_USER;
        obs.to = MW_KS_PAUSED_BY_USER;
        obs.changed = 7;
        rec.ok_applies = 1;
        rec.fail_applies = 2;
        MW_CHECK(mw_ksctl_reconfigure_observe(&ctl, &rc, &expected_new, 5,
                                               &expected_old, 90, &obs) ==
                 MW_ERR_IO);
        /* The inner transition rollback fails (leaving pending), then the
         * outer reconfigure rollback restores the old user-rules table, so
         * the transaction ends clean instead of pending. */
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
        MW_CHECK(mw_ksctl_state(&ctl) == MW_KS_ARMED_OK);
        MW_CHECK(ctl.cfg.dns_takeover == 0);
        MW_CHECK(ctl.ks.auto_resume_secs == 0);
        MW_CHECK_STR(mw_ksctl_expected(&ctl)->address, "198.51.100.7");
        MW_CHECK(mw_ksctl_applied(&ctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);
        MW_CHECK(strstr(rec.last, "socket cgroupv2") != NULL);
        MW_CHECK(ctl.rules.count != 0);
        MW_CHECK(obs.from == MW_KS_ARMED_OK && obs.to == MW_KS_ARMED_OK &&
                 obs.changed == 0);
        rec.ok_applies = 0;
        rec.fail_applies = 0;
        MW_CHECK(mw_ksctl_retry_sync(&ctl) == MW_OK);
        MW_CHECK(ctl.resync_pending == 0);
        MW_CHECK(ctl.resync_target == MW_KS_RESYNC_NONE);
        MW_CHECK(mw_ksctl_rules_applied(&ctl) == 1);

        /* out and observed may share storage: observed is copied first. */
        {
            union alias_buf {
                mw_public_ip ip;
                mw_ks_result res;
            } alias;
            mw_ksctl fresh = {0};

            memset(&rec, 0, sizeof rec);
            memset(&fresh, 0, sizeof fresh);
            MW_CHECK(mw_ksctl_init(&fresh, &fwrec, &rc, &expected_old, 0) ==
                     MW_OK);
            gw_match_pin(&fresh);
            memset(&alias, 0, sizeof alias);
            alias.ip = expected_old;
            MW_CHECK(mw_ksctl_reconfigure_observe(
                         &fresh, &rc, &expected_old, 0, &alias.ip, 100,
                         &alias.res) == MW_OK);
            MW_CHECK(alias.res.changed == 1 &&
                     alias.res.from == MW_KS_INIT &&
                     alias.res.to == MW_KS_ARMED_OK);
        }
        {
            union obs_alias_buf {
                mw_public_ip ip;
                mw_ks_result res;
            } alias;
            mw_ksctl fresh = {0};

            memset(&rec, 0, sizeof rec);
            memset(&fresh, 0, sizeof fresh);
            MW_CHECK(mw_ksctl_init(&fresh, &fwrec, &rc, &expected_old, 0) ==
                     MW_OK);
            gw_match_pin(&fresh);
            memset(&alias, 0, sizeof alias);
            alias.ip = expected_old;
            MW_CHECK(mw_ksctl_observe(&fresh, &alias.ip, 101, &alias.res) ==
                     MW_OK);
            MW_CHECK(alias.res.changed == 1 &&
                     alias.res.from == MW_KS_INIT &&
                     alias.res.to == MW_KS_ARMED_OK);
        }
    }

    /* BUG-139 Fix-X: dedicated gateway-pin gating tests. config()'s one pin
     * is 203.0.113.9:51820 (see gw_match_pin() above); these cases exercise
     * the gating itself directly instead of relying on the
     * regression-preservation helper. The BUG-145/147 cases cover a
     * gateway-less tunnel route (empty gw.address) verified against the
     * kernel WireGuard peer endpoint(s). */
    {
        mw_ksctl gctl = {0};
        mw_fw_backend *gfw = NULL;
        mw_gw_state ggw;
        mw_ks_result gres;

        /* A known gateway that matches no configured pin stays blocked even
         * though the expected IP matches, and pin_blocked reports why. */
        MW_CHECK(mw_fw_open("mock", &gfw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&gctl, gfw, &cfg, &expected, 0) == MW_OK);
        memset(&ggw, 0, sizeof ggw);
        ggw.known = 1;
        ggw.gw = ip_of("203.0.113.99"); /* not in cfg.pins[] */
        mw_ksctl_set_gateway(&gctl, &ggw);
        MW_CHECK(mw_ksctl_observe(&gctl, &expected, 900, &gres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&gctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&gctl) == 1);
        MW_CHECK(mw_ksctl_pin_blocked(&gctl) == 1);
        MW_CHECK(fw_armed(gfw) == 1);
        mw_fw_close(gfw);

        /* An unresolved/unknown gateway (no tunnel, a lookup error, or never
         * reported) is never treated as a match: same fail-closed block. */
        MW_CHECK(mw_fw_open("mock", &gfw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&gctl, gfw, &cfg, &expected, 0) == MW_OK);
        memset(&ggw, 0, sizeof ggw);
        ggw.known = 0;
        mw_ksctl_set_gateway(&gctl, &ggw);
        MW_CHECK(mw_ksctl_observe(&gctl, &expected, 901, &gres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&gctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&gctl) == 1);
        MW_CHECK(mw_ksctl_pin_blocked(&gctl) == 1);
        MW_CHECK(fw_armed(gfw) == 1);
        mw_fw_close(gfw);

        /* BUG-158: a policy-routed tunnel (no main default via a tunnel,
         * but gwmon found a non-main route through a recognized tunnel) has
         * no kernel gateway/peer list to compare against; configured pins
         * are accepted as the explicit allowlist while expected IP still
         * gates arming. */
        MW_CHECK(mw_fw_open("mock", &gfw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&gctl, gfw, &cfg, &expected, 0) == MW_OK);
        memset(&ggw, 0, sizeof ggw);
        ggw.known = 0;
        ggw.policy_routed = 1;
        mw_ksctl_set_gateway(&gctl, &ggw);
        MW_CHECK(mw_ksctl_observe(&gctl, &expected, 907, &gres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&gctl) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_applied(&gctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&gctl) == 1);
        MW_CHECK(mw_ksctl_pin_blocked(&gctl) == 0);
        MW_CHECK(fw_armed(gfw) == 1);
        mw_fw_close(gfw);

        /* A known mismatching tunnel gateway is still fail-closed even if a
         * policy route exists. */
        MW_CHECK(mw_fw_open("mock", &gfw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&gctl, gfw, &cfg, &expected, 0) == MW_OK);
        memset(&ggw, 0, sizeof ggw);
        ggw.known = 1;
        ggw.gw = ip_of("203.0.113.99");
        ggw.policy_routed = 1;
        mw_ksctl_set_gateway(&gctl, &ggw);
        MW_CHECK(mw_ksctl_observe(&gctl, &expected, 908, &gres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&gctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&gctl) == 1);
        MW_CHECK(mw_ksctl_pin_blocked(&gctl) == 1);
        MW_CHECK(fw_armed(gfw) == 1);
        mw_fw_close(gfw);

        /* pin_count == 0 is a complete no-op: an unknown gateway never
         * blocks an unpinned config, and pin_blocked stays 0. */
        {
            mw_nft_config nopin;

            memset(&nopin, 0, sizeof nopin);
            MW_CHECK(mw_fw_open("mock", &gfw) == MW_OK);
            MW_CHECK(mw_ksctl_init(&gctl, gfw, &nopin, &expected, 0) ==
                     MW_OK);
        }
        memset(&ggw, 0, sizeof ggw);
        ggw.known = 0;
        mw_ksctl_set_gateway(&gctl, &ggw);
        MW_CHECK(mw_ksctl_observe(&gctl, &expected, 902, &gres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&gctl) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_applied(&gctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&gctl) == 1);
        MW_CHECK(mw_ksctl_pin_blocked(&gctl) == 0);
        MW_CHECK(fw_armed(gfw) == 1);
        mw_fw_close(gfw);

        /* BUG-147: a known, gateway-less tunnel default route (empty
         * gw.address, e.g. WireGuard's `dev wg0`) must verify every
         * configured pin against the tunnel's actual peer endpoint(s) read
         * from the kernel by gwmon. A matching endpoint arms. */
        MW_CHECK(mw_fw_open("mock", &gfw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&gctl, gfw, &cfg, &expected, 0) == MW_OK);
        memset(&ggw, 0, sizeof ggw);
        ggw.known = 1; /* ggw.gw stays zeroed: gateway-less tunnel route */
        ggw.peers.count = 1;
        ggw.peers.peers[0].ip = ip_of("203.0.113.9");
        ggw.peers.peers[0].port = 51820;
        mw_ksctl_set_gateway(&gctl, &ggw);
        MW_CHECK(mw_ksctl_observe(&gctl, &expected, 903, &gres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&gctl) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_applied(&gctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&gctl) == 1);
        MW_CHECK(mw_ksctl_pin_blocked(&gctl) == 0);
        MW_CHECK(fw_armed(gfw) == 1);
        mw_fw_close(gfw);

        /* A different actual peer endpoint stays blocked (lab group 3). */
        MW_CHECK(mw_fw_open("mock", &gfw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&gctl, gfw, &cfg, &expected, 0) == MW_OK);
        memset(&ggw, 0, sizeof ggw);
        ggw.known = 1;
        ggw.peers.count = 1;
        ggw.peers.peers[0].ip = ip_of("10.30.0.1");
        ggw.peers.peers[0].port = 51820;
        mw_ksctl_set_gateway(&gctl, &ggw);
        MW_CHECK(mw_ksctl_observe(&gctl, &expected, 904, &gres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&gctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&gctl) == 1);
        MW_CHECK(mw_ksctl_pin_blocked(&gctl) == 1);
        MW_CHECK(fw_armed(gfw) == 1);
        mw_fw_close(gfw);

        /* No peer endpoint could be read (non-WireGuard tunnel or query
         * failure): unverifiable gateway-less route fails closed. */
        MW_CHECK(mw_fw_open("mock", &gfw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&gctl, gfw, &cfg, &expected, 0) == MW_OK);
        memset(&ggw, 0, sizeof ggw);
        ggw.known = 1;
        mw_ksctl_set_gateway(&gctl, &ggw);
        MW_CHECK(mw_ksctl_observe(&gctl, &expected, 905, &gres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&gctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&gctl) == 1);
        MW_CHECK(mw_ksctl_pin_blocked(&gctl) == 1);
        MW_CHECK(fw_armed(gfw) == 1);
        mw_fw_close(gfw);

        /* Same peer IP on a different port does not verify the pin. */
        MW_CHECK(mw_fw_open("mock", &gfw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&gctl, gfw, &cfg, &expected, 0) == MW_OK);
        memset(&ggw, 0, sizeof ggw);
        ggw.known = 1;
        ggw.peers.count = 1;
        ggw.peers.peers[0].ip = ip_of("203.0.113.9");
        ggw.peers.peers[0].port = 51821;
        mw_ksctl_set_gateway(&gctl, &ggw);
        MW_CHECK(mw_ksctl_observe(&gctl, &expected, 906, &gres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&gctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_pin_blocked(&gctl) == 1);
        MW_CHECK(fw_armed(gfw) == 1);
        mw_fw_close(gfw);

        /* Every configured pin must be verified against a peer endpoint: an
         * extra unreachable pin blocks arming even when another pin matches
         * (lab group 3 starts with its base pin plus the mismatched pin). */
        {
            mw_nft_config multi;

            memset(&multi, 0, sizeof multi);
            MW_CHECK(mw_nft_pin_parse("203.0.113.9:51820",
                                      &multi.pins[0]) == MW_OK);
            MW_CHECK(mw_nft_pin_parse("203.0.113.10:51820",
                                      &multi.pins[1]) == MW_OK);
            multi.pin_count = 2;
            memset(&ggw, 0, sizeof ggw);
            ggw.known = 1;
            ggw.peers.count = 2;
            ggw.peers.peers[0].ip = ip_of("203.0.113.9");
            ggw.peers.peers[0].port = 51820;
            ggw.peers.peers[1].ip = ip_of("203.0.113.10");
            ggw.peers.peers[1].port = 51820;

            MW_CHECK(mw_fw_open("mock", &gfw) == MW_OK);
            MW_CHECK(mw_ksctl_init(&gctl, gfw, &multi, &expected, 0) ==
                     MW_OK);
            mw_ksctl_set_gateway(&gctl, &ggw);
            MW_CHECK(mw_ksctl_observe(&gctl, &expected, 907, &gres) ==
                     MW_OK);
            MW_CHECK(mw_ksctl_state(&gctl) == MW_KS_ARMED_OK);
            MW_CHECK(mw_ksctl_pin_blocked(&gctl) == 0);
            MW_CHECK(fw_armed(gfw) == 1);
            mw_fw_close(gfw);

            ggw.peers.count = 1; /* second pin unverified */
            MW_CHECK(mw_fw_open("mock", &gfw) == MW_OK);
            MW_CHECK(mw_ksctl_init(&gctl, gfw, &multi, &expected, 0) ==
                     MW_OK);
            mw_ksctl_set_gateway(&gctl, &ggw);
            MW_CHECK(mw_ksctl_observe(&gctl, &expected, 908, &gres) ==
                     MW_OK);
            MW_CHECK(mw_ksctl_state(&gctl) == MW_KS_BLOCKED_IP_CHANGED);
            MW_CHECK(mw_ksctl_pin_blocked(&gctl) == 1);
            MW_CHECK(fw_armed(gfw) == 1);
            mw_fw_close(gfw);
        }

        /* A valid noncanonical IPv6 pin (uppercase/zero-padded) matches the
         * canonical endpoint text produced by inet_ntop. */
        {
            mw_nft_config v6cfg;

            memset(&v6cfg, 0, sizeof v6cfg);
            MW_CHECK(mw_nft_pin_parse(
                         "[2001:0DB8:0000:0000:0000:0000:0000:0001]:51820",
                         &v6cfg.pins[0]) == MW_OK);
            v6cfg.pin_count = 1;
            memset(&ggw, 0, sizeof ggw);
            ggw.known = 1;
            ggw.peers.count = 1;
            ggw.peers.peers[0].ip = ip_of("2001:db8::1");
            ggw.peers.peers[0].port = 51820;
            MW_CHECK(mw_fw_open("mock", &gfw) == MW_OK);
            MW_CHECK(mw_ksctl_init(&gctl, gfw, &v6cfg, &expected, 0) ==
                     MW_OK);
            mw_ksctl_set_gateway(&gctl, &ggw);
            MW_CHECK(mw_ksctl_observe(&gctl, &expected, 909, &gres) ==
                     MW_OK);
            MW_CHECK(mw_ksctl_state(&gctl) == MW_KS_ARMED_OK);
            MW_CHECK(mw_ksctl_pin_blocked(&gctl) == 0);
            MW_CHECK(fw_armed(gfw) == 1);
            mw_fw_close(gfw);
        }

        /* The routed-gateway path must also compare IPv6 pins canonically,
         * not by strcmp against the kernel's canonical gateway text. */
        {
            mw_nft_config v6cfg;

            memset(&v6cfg, 0, sizeof v6cfg);
            MW_CHECK(mw_nft_pin_parse(
                         "[2001:0DB8:0000:0000:0000:0000:0000:0001]:51820",
                         &v6cfg.pins[0]) == MW_OK);
            v6cfg.pin_count = 1;
            memset(&ggw, 0, sizeof ggw);
            ggw.known = 1;
            ggw.gw = ip_of("2001:db8::1");
            MW_CHECK(mw_fw_open("mock", &gfw) == MW_OK);
            MW_CHECK(mw_ksctl_init(&gctl, gfw, &v6cfg, &expected, 0) ==
                     MW_OK);
            mw_ksctl_set_gateway(&gctl, &ggw);
            MW_CHECK(mw_ksctl_observe(&gctl, &expected, 910, &gres) ==
                     MW_OK);
            MW_CHECK(mw_ksctl_state(&gctl) == MW_KS_ARMED_OK);
            MW_CHECK(mw_ksctl_pin_blocked(&gctl) == 0);
            mw_fw_close(gfw);
        }
    }

    /* BUG-139 Fix-X revision: mw_ksctl_resume() and mw_ksctl_expire_pause()
     * independently recompute ARMED_OK and must honor the same pin gate as
     * mw_ksctl_observe() instead of arming past a mismatched or unknown
     * gateway. Each drives a real pin mismatch through the function under
     * test by first reaching a non-ARMED state through a path unrelated to
     * IP matching (panic for resume, a timed pause for expire_pause), then
     * installing a bad gateway and calling the function, so any observed
     * re-block is attributable to the gate, not to a stale IP mismatch. */
    {
        mw_ksctl rctl = {0};
        mw_fw_backend *rfw = NULL;
        mw_gw_state rgw;
        mw_ks_result rres;

        /* mw_ksctl_resume(): a known gateway that matches no configured pin
         * must re-block instead of arming. */
        MW_CHECK(mw_fw_open("mock", &rfw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&rctl, rfw, &cfg, &expected, 0) == MW_OK);
        gw_match_pin(&rctl);
        MW_CHECK(mw_ksctl_observe(&rctl, &expected, 910, &rres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&rctl) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_panic(&rctl, 911, &rres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&rctl) == MW_KS_BLOCKED_NO_CONNECTION);
        memset(&rgw, 0, sizeof rgw);
        rgw.known = 1;
        rgw.gw = ip_of("203.0.113.99"); /* not in cfg.pins[] */
        mw_ksctl_set_gateway(&rctl, &rgw);
        MW_CHECK(mw_ksctl_resume(&rctl, 912, &rres) == MW_OK);
        MW_CHECK(rres.changed == 1);
        MW_CHECK(mw_ksctl_state(&rctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&rctl) == 1);
        MW_CHECK(mw_ksctl_pin_blocked(&rctl) == 1);
        MW_CHECK(fw_armed(rfw) == 1);
        mw_fw_close(rfw);

        /* mw_ksctl_resume(): an unresolved/unknown gateway is the same
         * fail-closed case. */
        MW_CHECK(mw_fw_open("mock", &rfw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&rctl, rfw, &cfg, &expected, 0) == MW_OK);
        gw_match_pin(&rctl);
        MW_CHECK(mw_ksctl_observe(&rctl, &expected, 913, &rres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&rctl) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_panic(&rctl, 914, &rres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&rctl) == MW_KS_BLOCKED_NO_CONNECTION);
        memset(&rgw, 0, sizeof rgw);
        rgw.known = 0;
        mw_ksctl_set_gateway(&rctl, &rgw);
        MW_CHECK(mw_ksctl_resume(&rctl, 915, &rres) == MW_OK);
        MW_CHECK(rres.changed == 1);
        MW_CHECK(mw_ksctl_state(&rctl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&rctl) == 1);
        MW_CHECK(mw_ksctl_pin_blocked(&rctl) == 1);
        MW_CHECK(fw_armed(rfw) == 1);
        mw_fw_close(rfw);
    }

    {
        mw_ksctl ectl = {0};
        mw_fw_backend *efw = NULL;
        mw_gw_state egw;
        mw_ks_result eres;

        /* mw_ksctl_expire_pause(): completing a timed pause with a known
         * gateway that matches no configured pin must re-block instead of
         * arming. */
        MW_CHECK(mw_fw_open("mock", &efw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&ectl, efw, &cfg, &expected, 0) == MW_OK);
        gw_match_pin(&ectl);
        MW_CHECK(mw_ksctl_observe(&ectl, &expected, 920, &eres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ectl) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_pause(&ectl, 30, 921, &eres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ectl) == MW_KS_PAUSED_BY_USER);
        memset(&egw, 0, sizeof egw);
        egw.known = 1;
        egw.gw = ip_of("203.0.113.99"); /* not in cfg.pins[] */
        mw_ksctl_set_gateway(&ectl, &egw);
        MW_CHECK(mw_ksctl_expire_pause(&ectl, 952, &eres) == MW_OK);
        MW_CHECK(eres.changed == 1);
        MW_CHECK(mw_ksctl_state(&ectl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&ectl) == 1);
        MW_CHECK(mw_ksctl_pin_blocked(&ectl) == 1);
        MW_CHECK(fw_armed(efw) == 1);
        mw_fw_close(efw);

        /* mw_ksctl_expire_pause(): an unresolved/unknown gateway is the same
         * fail-closed case. */
        MW_CHECK(mw_fw_open("mock", &efw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&ectl, efw, &cfg, &expected, 0) == MW_OK);
        gw_match_pin(&ectl);
        MW_CHECK(mw_ksctl_observe(&ectl, &expected, 923, &eres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ectl) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_pause(&ectl, 30, 924, &eres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ectl) == MW_KS_PAUSED_BY_USER);
        memset(&egw, 0, sizeof egw);
        egw.known = 0;
        mw_ksctl_set_gateway(&ectl, &egw);
        MW_CHECK(mw_ksctl_expire_pause(&ectl, 955, &eres) == MW_OK);
        MW_CHECK(eres.changed == 1);
        MW_CHECK(mw_ksctl_state(&ectl) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&ectl) == 1);
        MW_CHECK(mw_ksctl_pin_blocked(&ectl) == 1);
        MW_CHECK(fw_armed(efw) == 1);
        mw_fw_close(efw);
    }

    /* mw_ksctl_set_gateway() argument contract (BUG-139 Fix-X revision, item
     * 1): c == NULL must not crash and must have no effect; gw == NULL is
     * NOT a no-op -- it clears the stored gateway to unknown, matching the
     * corrected doc comment in ksctl.h. */
    {
        mw_ksctl sctl = {0};
        mw_gw_state sgw;

        mw_ksctl_set_gateway(NULL, NULL); /* must not crash */

        memset(&sgw, 0, sizeof sgw);
        sgw.known = 1;
        sgw.gw = ip_of("203.0.113.9");
        mw_ksctl_set_gateway(&sctl, &sgw);
        MW_CHECK(sctl.gw.known == 1);

        mw_ksctl_set_gateway(NULL, &sgw); /* c == NULL: no-op */
        MW_CHECK(sctl.gw.known == 1); /* unaffected by the call above */

        mw_ksctl_set_gateway(&sctl, NULL); /* gw == NULL: clears to unknown */
        MW_CHECK(sctl.gw.known == 0);
    }

    /* BUG-138: mw_ksctl_connection_lost() feeds MW_KS_EV_CONNECTION_LOST
     * directly so a real link/endpoint loss fails closed immediately,
     * instead of only reacting whenever the next *successful* check happens
     * to observe a different IP (see daemon/main.c's check_ip()). */
    {
        mw_ksctl lctl = {0};
        mw_fw_backend *lfw = NULL;
        mw_ks_result lres;

        MW_CHECK(mw_fw_open("mock", &lfw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&lctl, lfw, &cfg, &expected, 0) == MW_OK);
        gw_match_pin(&lctl);

        MW_CHECK(mw_ksctl_connection_lost(NULL, 1000, &lres) ==
                 MW_ERR_INVALID);
        MW_CHECK(mw_ksctl_connection_lost(&lctl, 1000, NULL) ==
                 MW_ERR_INVALID);

        /* Healthy and armed (baseline installed), then the connection drops. */
        MW_CHECK(mw_ksctl_observe(&lctl, &expected, 1001, &lres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&lctl) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_applied(&lctl) == 0);
        MW_CHECK(mw_ksctl_rules_applied(&lctl) == 1);
        MW_CHECK(fw_armed(lfw) == 1);

        MW_CHECK(mw_ksctl_connection_lost(&lctl, 1002, &lres) == MW_OK);
        MW_CHECK(lres.changed && lres.from == MW_KS_ARMED_OK &&
                 lres.to == MW_KS_BLOCKED_NO_CONNECTION);
        MW_CHECK(mw_ksctl_state(&lctl) == MW_KS_BLOCKED_NO_CONNECTION);
        MW_CHECK(mw_ksctl_applied(&lctl) == 1);
        MW_CHECK(fw_armed(lfw) == 1);

        /* Repeated loss reports while already blocked do not re-apply. */
        MW_CHECK(mw_ksctl_connection_lost(&lctl, 1003, &lres) == MW_OK);
        MW_CHECK(!lres.changed);
        MW_CHECK(fw_armed(lfw) == 1);
        mw_fw_close(lfw);

        /* Lost before the first successful check (still INIT): INIT only
         * reacts to MW_KS_EV_ARMED in the raw state machine, so this must
         * raise that first instead of being silently dropped. */
        MW_CHECK(mw_fw_open("mock", &lfw) == MW_OK);
        MW_CHECK(mw_ksctl_init(&lctl, lfw, &cfg, &expected, 0) == MW_OK);
        gw_match_pin(&lctl);
        MW_CHECK(mw_ksctl_state(&lctl) == MW_KS_INIT);
        MW_CHECK(mw_ksctl_applied(&lctl) == 1);
        MW_CHECK(fw_armed(lfw) == 1);

        MW_CHECK(mw_ksctl_connection_lost(&lctl, 2000, &lres) == MW_OK);
        MW_CHECK(mw_ksctl_state(&lctl) == MW_KS_BLOCKED_NO_CONNECTION);
        MW_CHECK(mw_ksctl_applied(&lctl) == 1);
        MW_CHECK(fw_armed(lfw) == 1);
        mw_fw_close(lfw);
    }

    mw_fw_close(fw5);
    mw_fw_close(fw4);
    mw_fw_close(fw3);
    mw_fw_close(fw2);
    mw_fw_close(fw);

    /* D5d-2: mw_ksctl_ruleset_truth() -- never trusts applied/rules_applied
     * alone, diffs an independent live read against cfg. */
    {
        mw_fw_backend *fw6 = NULL;
        /* Stack-allocated, like every other rec_fw instance in this file --
         * rec_destroy() is deliberately a no-op (ctx is never heap-owned by
         * mw_fw_close() here), so this must not be calloc'd or it leaks. */
        struct rec_fw rec6_storage;
        struct rec_fw *rec6 = &rec6_storage;
        mw_ksctl ctl6;
        mw_ks_result obs6;
        mw_nft_config cfg6;
        mw_nft_config other6;
        mw_public_ip expected6 = ip_of("203.0.113.9");
        char other_text[REC_MAX];

        memset(&ctl6, 0, sizeof ctl6);
        /* Not yet initialized: no ruleset is supposed to be installed at
         * all, so this must say nothing, not "unknown". */
        MW_CHECK(mw_ksctl_ruleset_truth(&ctl6) == NULL);
        MW_CHECK(mw_ksctl_ruleset_truth(NULL) == NULL);

        memset(&cfg6, 0, sizeof cfg6);
        MW_CHECK(mw_nft_pin_parse("203.0.113.9:51820", &cfg6.pins[0]) ==
                 MW_OK);
        cfg6.pin_count = 1;
        MW_CHECK(mw_nft_ifname_valid("tun0"));
        memcpy(cfg6.exempt[0], "tun0", 5);
        cfg6.exempt_count = 1;

        memset(rec6, 0, sizeof *rec6);
        MW_CHECK(mw_fw_open("mock", &fw6) == MW_OK);
        free(fw6->ctx);
        fw6->ops = &rec_ops;
        fw6->ctx = rec6;

        MW_CHECK(mw_ksctl_init(&ctl6, fw6, &cfg6, &expected6, 0) == MW_OK);
        gw_match_pin(&ctl6);

        /* The blocking ruleset is installed at init (fail-closed INIT), and
         * the fake backend's read_live() echoes back exactly what was
         * applied by default -- an independent read agreeing with itself. */
        MW_CHECK(mw_ksctl_applied(&ctl6) == 1);
        MW_CHECK(strcmp(mw_ksctl_ruleset_truth(&ctl6), "match") == 0);

        /* Something else changed the live table: render a different
         * ruleset (an extra exempt interface) and make read_live() return
         * that text instead of what was actually applied. */
        memset(&other6, 0, sizeof other6);
        MW_CHECK(mw_nft_pin_parse("203.0.113.9:51820", &other6.pins[0]) ==
                 MW_OK);
        other6.pin_count = 1;
        memcpy(other6.exempt[0], "tun0", 5);
        memcpy(other6.exempt[1], "eth9", 5);
        other6.exempt_count = 2;
        MW_CHECK(mw_nft_ruleset(&other6, other_text, sizeof other_text) ==
                 MW_OK);
        memcpy(rec6->live_override, other_text, strlen(other_text) + 1);
        MW_CHECK(strcmp(mw_ksctl_ruleset_truth(&ctl6), "mismatch") == 0);

        /* Arm the baseline (rules_applied path) and check the same truth
         * semantics; then flip LAN and pin facts to exercise those mismatch
         * branches too. */
        rec6->live_override[0] = '\0';
        MW_CHECK(mw_ksctl_observe(&ctl6, &expected6, 1, &obs6) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl6) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_rules_applied(&ctl6) == 1);
        MW_CHECK(strcmp(mw_ksctl_ruleset_truth(&ctl6), "match") == 0);

        memset(&other6, 0, sizeof other6);
        MW_CHECK(mw_nft_pin_parse("203.0.113.9:51820", &other6.pins[0]) ==
                 MW_OK);
        other6.pin_count = 1;
        memcpy(other6.exempt[0], "tun0", 5);
        other6.exempt_count = 1;
        other6.allow_lan = 1;
        MW_CHECK(mw_nft_ruleset_armed(&other6, "", other_text,
                                      sizeof other_text) == MW_OK);
        memcpy(rec6->live_override, other_text, strlen(other_text) + 1);
        MW_CHECK(strcmp(mw_ksctl_ruleset_truth(&ctl6), "mismatch") == 0);

        memset(&other6, 0, sizeof other6);
        MW_CHECK(mw_nft_pin_parse("203.0.113.9:51821", &other6.pins[0]) ==
                 MW_OK);
        other6.pin_count = 1;
        memcpy(other6.exempt[0], "tun0", 5);
        other6.exempt_count = 1;
        MW_CHECK(mw_nft_ruleset_armed(&other6, "", other_text,
                                      sizeof other_text) == MW_OK);
        memcpy(rec6->live_override, other_text, strlen(other_text) + 1);
        MW_CHECK(strcmp(mw_ksctl_ruleset_truth(&ctl6), "mismatch") == 0);

        /* Missing DNS-takeover drop lines in the live table are a mismatch
         * even when every other fact still agrees. */
        memset(&other6, 0, sizeof other6);
        MW_CHECK(mw_nft_pin_parse("203.0.113.9:51820", &other6.pins[0]) ==
                 MW_OK);
        other6.pin_count = 1;
        memcpy(other6.exempt[0], "tun0", 5);
        other6.exempt_count = 1;
        other6.dns_takeover = 1;
        MW_CHECK(mw_nft_ruleset_armed(&other6, "", other_text,
                                      sizeof other_text) == MW_OK);
        memcpy(rec6->live_override, other_text, strlen(other_text) + 1);
        MW_CHECK(strcmp(mw_ksctl_ruleset_truth(&ctl6), "mismatch") == 0);

        /* Unexpected IPv6 tunnel pass-through is a mismatch too. */
        memset(&other6, 0, sizeof other6);
        MW_CHECK(mw_nft_pin_parse("203.0.113.9:51820", &other6.pins[0]) ==
                 MW_OK);
        other6.pin_count = 1;
        memcpy(other6.exempt[0], "tun0", 5);
        other6.exempt_count = 1;
        other6.ipv6_allow_tunnel = 1;
        MW_CHECK(mw_nft_ruleset_armed(&other6, "", other_text,
                                      sizeof other_text) == MW_OK);
        memcpy(rec6->live_override, other_text, strlen(other_text) + 1);
        MW_CHECK(strcmp(mw_ksctl_ruleset_truth(&ctl6), "mismatch") == 0);
        rec6->live_override[0] = '\0';

        /* Armed state must reject the blocked ruleset (missing IPv4 tunnel
         * pass-through), and a missing blanket IPv6 drop is a mismatch. */
        MW_CHECK(mw_nft_ruleset(&cfg6, other_text, sizeof other_text) ==
                 MW_OK);
        memcpy(rec6->live_override, other_text, strlen(other_text) + 1);
        MW_CHECK(strcmp(mw_ksctl_ruleset_truth(&ctl6), "mismatch") == 0);
        rec6->live_override[0] = '\0';
        MW_CHECK(mw_nft_ruleset_armed(&cfg6, "", other_text,
                                      sizeof other_text) == MW_OK);
        {
            char *drop = strstr(other_text,
                                "        meta nfproto ipv6 drop\n");

            MW_CHECK(drop != NULL);
            if (drop)
                *drop = '\0';
        }
        memcpy(rec6->live_override, other_text, strlen(other_text) + 1);
        MW_CHECK(strcmp(mw_ksctl_ruleset_truth(&ctl6), "mismatch") == 0);
        rec6->live_override[0] = '\0';

        /* Blocked state must reject an armed baseline (unexpected IPv4
         * tunnel pass-through). */
        MW_CHECK(mw_ksctl_connection_lost(&ctl6, 1000, &obs6) == MW_OK);
        MW_CHECK(mw_nft_ruleset_armed(&cfg6, "", other_text,
                                      sizeof other_text) == MW_OK);
        memcpy(rec6->live_override, other_text, strlen(other_text) + 1);
        MW_CHECK(strcmp(mw_ksctl_ruleset_truth(&ctl6), "mismatch") == 0);
        rec6->live_override[0] = '\0';

        /* A live read that cannot be confidently recognized as this
         * product's table (mw_nft_parse_live() leaves parsed == 0) must
         * report "unknown", never guess a match or mismatch. */
        memcpy(rec6->live_override, "not an nft table at all\n", 25);
        MW_CHECK(strcmp(mw_ksctl_ruleset_truth(&ctl6), "unknown") == 0);

        /* A read/probe failure itself (BUG-133 precedent: tool missing,
         * permission, transient failure) must also report "unknown", never
         * be treated as an absent or matching ruleset. */
        rec6->live_override[0] = '\0';
        rec6->fail_read_live = 1;
        MW_CHECK(strcmp(mw_ksctl_ruleset_truth(&ctl6), "unknown") == 0);
        rec6->fail_read_live = 0;

        /* Backends without a text live read (e.g. WFP) report unsupported:
         * hide the card rather than claiming unknown/mismatch. */
        rec6->unsupported_read_live = 1;
        MW_CHECK(mw_ksctl_ruleset_truth(&ctl6) == NULL);
        rec6->unsupported_read_live = 0;

        /* A pending resync target still counts as a ruleset that is supposed
         * to be installed even when applied/rules_applied were cleared by a
         * failed restore. */
        MW_CHECK(mw_nft_ruleset(&cfg6, other_text, sizeof other_text) ==
                 MW_OK);
        memcpy(rec6->live_override, other_text, strlen(other_text) + 1);
        ctl6.applied = 0;
        ctl6.rules_applied = 0;
        ctl6.resync_pending = 1;
        ctl6.resync_target = MW_KS_RESYNC_BLOCKED;
        MW_CHECK(mw_ksctl_ruleset_truth(&ctl6) != NULL);
        MW_CHECK(strcmp(mw_ksctl_ruleset_truth(&ctl6), "match") == 0);
        ctl6.resync_target = MW_KS_RESYNC_CLEAR;
        MW_CHECK(mw_ksctl_ruleset_truth(&ctl6) == NULL);
        ctl6.resync_pending = 0;
        rec6->live_override[0] = '\0';

        mw_fw_close(fw6);
    }

    /* D5e-1: mw_ksctl_app_rules_truth() -- the embedded user cgroup rule
     * region, independently diffed against c->rules; mirrors the D5d-2
     * ruleset_truth fixture pattern above. */
    {
        mw_fw_backend *fw7 = NULL;
        struct rec_fw rec7_storage;
        struct rec_fw *rec7 = &rec7_storage;
        mw_ksctl ctl7;
        mw_ks_result obs7;
        mw_nft_config cfg7;
        mw_public_ip expected7 = ip_of("203.0.113.9");
        mw_fw_user_rules block7 = rules_with("test.slice/a.scope", 0);
        mw_fw_user_rules direct7 = rules_with("test.slice/a.scope", 1);
        const char *compiled_drop =
            "        socket cgroupv2 level 2"
            " \"test.slice/a.scope\" drop\n";
        char live_text[REC_MAX];

        memset(&ctl7, 0, sizeof ctl7);
        /* Not yet initialized, and no cgroup rules configured: nothing to
         * check, not "unknown". */
        MW_CHECK(mw_ksctl_app_rules_truth(&ctl7) == NULL);
        MW_CHECK(mw_ksctl_app_rules_truth(NULL) == NULL);

        memset(&cfg7, 0, sizeof cfg7);
        MW_CHECK(mw_nft_pin_parse("203.0.113.9:51820", &cfg7.pins[0]) ==
                 MW_OK);
        cfg7.pin_count = 1;

        memset(rec7, 0, sizeof *rec7);
        MW_CHECK(mw_fw_open("mock", &fw7) == MW_OK);
        free(fw7->ctx);
        fw7->ops = &rec_ops;
        fw7->ctx = rec7;

        MW_CHECK(mw_ksctl_init(&ctl7, fw7, &cfg7, &expected7, 0) == MW_OK);
        gw_match_pin(&ctl7);

        /* Still no cgroup rules configured even once ARMED_OK: NULL, not
         * "match". */
        MW_CHECK(mw_ksctl_observe(&ctl7, &expected7, 1, &obs7) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl7) == MW_KS_ARMED_OK);
        MW_CHECK(mw_ksctl_rules_applied(&ctl7) == 1);
        MW_CHECK(mw_ksctl_app_rules_truth(&ctl7) == NULL);

        /* Configure one cgroup block rule; set_user_rules re-renders the
         * armed baseline with it embedded, and the fake backend's
         * read_live() echoes back exactly what was applied by default -- an
         * independent read agreeing with itself. */
        MW_CHECK(mw_ksctl_set_user_rules(&ctl7, &block7) == MW_OK);
        MW_CHECK(mw_ksctl_rules_applied(&ctl7) == 1);
        MW_CHECK(strcmp(mw_ksctl_app_rules_truth(&ctl7), "match") == 0);
        {
            const char *pair_ruleset = NULL;
            const char *pair_app = NULL;

            mw_ksctl_rules_truth_pair(&ctl7, &pair_ruleset, &pair_app);
            MW_CHECK_STR(pair_ruleset, "match");
            MW_CHECK_STR(pair_app, "match");
            mw_ksctl_rules_truth_pair(NULL, &pair_ruleset, &pair_app);
            MW_CHECK(pair_ruleset == NULL && pair_app == NULL);
        }

        /* Something else changed the live table: the embedded region now
         * carries a different cgroup statement than c->rules. */
        MW_CHECK(mw_nft_ruleset_armed(&cfg7,
                                      "        socket cgroupv2 level 2"
                                      " \"other.slice/b.scope\" drop\n",
                                      live_text, sizeof live_text) == MW_OK);
        memcpy(rec7->live_override, live_text, strlen(live_text) + 1);
        MW_CHECK(strcmp(mw_ksctl_app_rules_truth(&ctl7), "mismatch") == 0);
        rec7->live_override[0] = '\0';

        /* A direct rule round-trips the same way. */
        MW_CHECK(mw_ksctl_set_user_rules(&ctl7, &direct7) == MW_OK);
        MW_CHECK(strcmp(mw_ksctl_app_rules_truth(&ctl7), "match") == 0);

        /* A live read that cannot be confidently recognized as this
         * product's table must report "unknown", never guess. */
        memcpy(rec7->live_override, "not an nft table at all\n", 25);
        MW_CHECK(strcmp(mw_ksctl_app_rules_truth(&ctl7), "unknown") == 0);
        rec7->live_override[0] = '\0';

        /* A read/probe failure itself must also report "unknown". */
        rec7->fail_read_live = 1;
        MW_CHECK(strcmp(mw_ksctl_app_rules_truth(&ctl7), "unknown") == 0);
        rec7->fail_read_live = 0;

        /* Backends without a text live read (e.g. WFP) report unsupported:
         * hide the card rather than claiming unknown/mismatch. */
        rec7->unsupported_read_live = 1;
        MW_CHECK(mw_ksctl_app_rules_truth(&ctl7) == NULL);
        rec7->unsupported_read_live = 0;

        /* Clearing user rules back to empty is NULL again (nothing
         * configured to check), even though the armed baseline stays
         * installed. */
        MW_CHECK(set_rule(&ctl7, NULL, 0) == MW_OK);
        MW_CHECK(mw_ksctl_rules_applied(&ctl7) == 1);
        MW_CHECK(mw_ksctl_app_rules_truth(&ctl7) == NULL);

        /* Re-configure non-empty rules, then trigger BLOCKED (kill switch
         * tripped): the blocked ruleset never embeds cgroup statements by
         * design, so the live region being empty there is still "match",
         * not "mismatch", even though c->rules is non-empty. */
        MW_CHECK(mw_ksctl_set_user_rules(&ctl7, &block7) == MW_OK);
        {
            mw_public_ip other_ip7 = ip_of("198.51.100.5");

            MW_CHECK(mw_ksctl_observe(&ctl7, &other_ip7, 2, &obs7) == MW_OK);
        }
        MW_CHECK(mw_ksctl_state(&ctl7) == MW_KS_BLOCKED_IP_CHANGED);
        MW_CHECK(mw_ksctl_applied(&ctl7) == 1);
        MW_CHECK(strcmp(mw_ksctl_app_rules_truth(&ctl7), "match") == 0);

        /* A leaked direct/block statement surviving into the blocked
         * ruleset would be a real bug (the kill switch must always win
         * over a "direct" rule, F8) and must still be reported, not waved
         * away as "match" just because the controller is logically
         * blocked. */
        MW_CHECK(mw_nft_ruleset_armed(&cfg7, compiled_drop, live_text,
                                      sizeof live_text) == MW_OK);
        memcpy(rec7->live_override, live_text, strlen(live_text) + 1);
        MW_CHECK(strcmp(mw_ksctl_app_rules_truth(&ctl7), "mismatch") == 0);
        rec7->live_override[0] = '\0';

        mw_fw_close(fw7);
    }

    /* BUG-159: unchanged compiled user rules must not re-sync the armed
     * baseline on every periodic apply_rules() call, or a CLI disarm would
     * be overwritten within one check interval; changing rules still syncs. */
    {
        mw_ksctl ctl9 = {0};
        mw_fw_backend *fw9 = NULL;
        mw_nft_config empty9;
        mw_public_ip exp9 = ip_of("198.51.100.7");
        mw_ks_result res9;
        mw_fw_user_rules rule_a = rules_with("a/b", 0);

        memset(&empty9, 0, sizeof empty9);
        MW_CHECK(mw_fw_open("mock", &fw9) == MW_OK);
        MW_CHECK(mw_ksctl_init(&ctl9, fw9, &empty9, &exp9, 0) == MW_OK);
        MW_CHECK(mw_ksctl_observe(&ctl9, &exp9, 1, &res9) == MW_OK);
        MW_CHECK(mw_ksctl_state(&ctl9) == MW_KS_ARMED_OK);
        MW_CHECK(fw_armed(fw9) == 1);

        /* Emergency CLI disarm clears the backend; unchanged periodic rules
         * sync must not reinstall the armed baseline. */
        MW_CHECK(mw_fw_clear(fw9) == MW_OK);
        MW_CHECK(fw_armed(fw9) == 0);
        MW_CHECK(set_rule(&ctl9, NULL, 0) == MW_OK);
        MW_CHECK(fw_armed(fw9) == 0);

        /* A real rule change still applies (and then unchanged repeats skip). */
        MW_CHECK(mw_ksctl_set_user_rules(&ctl9, &rule_a) == MW_OK);
        MW_CHECK(fw_armed(fw9) == 1);
        MW_CHECK(mw_fw_clear(fw9) == MW_OK);
        MW_CHECK(mw_ksctl_set_user_rules(&ctl9, &rule_a) == MW_OK);
        MW_CHECK(fw_armed(fw9) == 0);
        mw_fw_close(fw9);
    }

    return mw_test_failures ? 1 : 0;
}
