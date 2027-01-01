#include <mw/ksctl.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
#include <stdlib.h>
#include <string.h>

static int same_ip(const mw_public_ip *a, const mw_public_ip *b)
{
    return a->family == b->family && strcmp(a->address, b->address) == 0;
}

/* Pin text is validated on parse but kept as entered, so a valid
 * noncanonical IPv6 literal (uppercase/zero-padded) must compare equal to
 * the canonical text inet_ntop produces for a kernel peer endpoint. */
static int same_pin_addr(const char *a, const char *b)
{
    unsigned char x[16];
    unsigned char y[16];

    if (inet_pton(AF_INET, a, x) == 1 && inet_pton(AF_INET, b, y) == 1)
        return memcmp(x, y, 4) == 0;
    if (inet_pton(AF_INET6, a, x) == 1 && inet_pton(AF_INET6, b, y) == 1)
        return memcmp(x, y, 16) == 0;
    return 0;
}

/* BUG-139 Fix-X: true when at least one configured pin's address matches
 * the resolved tunnel gateway. gw.known == 0 is never a match, fail-closed,
 * whether that means no default route, a lookup error, or an owning
 * interface that is not a recognized tunnel.
 *
 * BUG-145/BUG-147: gw.known == 1 with an empty gw.gw.address means gwmon
 * resolved a tunnel-owned default route with no RTA_GATEWAY at all -- a
 * gateway-less, point-to-point tunnel (WireGuard's `dev wg0`, no `via`).
 * There is no gateway IP to compare against, so verify every configured
 * pin's address (binary/canonical compare) and port against the interface's
 * actual WireGuard peer endpoint(s) read from the kernel by gwmon. If the
 * tunnel is not WireGuard
 * or no peer endpoints could be read, gw.peers.count is 0 and this fails
 * closed. Requiring all pins to be verified (rather than any one) also
 * refuses arming when an unreachable extra pin is configured alongside a
 * matching one, which is the lab group 3 pinned-to-a-different-server case. */
static int pin_matches_gateway(const mw_ksctl *c)
{
    size_t i;
    size_t j;

    if (!c->gw.policy_routed && !c->gw.known)
        return 0;
    if (!c->gw.known) {
        /* BUG-158: policy-routed tunnel (non-main tunnel route, main
         * default route physical). There is no kernel gateway/peer list to
         * compare against; the configured pins are an explicit user
         * allowlist, while expected-IP observation still gates arming. */
        return 1;
    }
    if (c->gw.gw.address[0] == '\0') {
        if (c->gw.peers.count == 0)
            return 0;
        for (i = 0; i < c->cfg.pin_count; i++) {
            int verified = 0;

            for (j = 0; j < c->gw.peers.count; j++) {
                const mw_gw_endpoint *ep = &c->gw.peers.peers[j];

                if (ep->port == c->cfg.pins[i].port &&
                    same_pin_addr(c->cfg.pins[i].addr, ep->ip.address)) {
                    verified = 1;
                    break;
                }
            }
            if (!verified)
                return 0;
        }
        return 1;
    }
    for (i = 0; i < c->cfg.pin_count; i++) {
        if (same_pin_addr(c->cfg.pins[i].addr, c->gw.gw.address))
            return 1;
    }
    return 0;
}

/* Overrides a just-computed ARMED_OK into BLOCKED_IP_CHANGED when pins are
 * configured and none matches the resolved tunnel gateway (BUG-139 Fix-X).
 * pin_count == 0 is a total no-op: arms exactly as before this fix. Reuses
 * the existing IP_CHANGED path instead of adding a new killswitch.c state;
 * c->pin_blocked lets the daemon log a reason distinguishable from an
 * ordinary expected-IP mismatch. Must run after the caller's own mw_ks_step
 * call(s) and before out->to/out->changed are finalized. */
static mw_err gate_armed_ok_on_pin(mw_ksctl *c, unsigned long long now)
{
    mw_ks_result pin_step;
    mw_err rc;

    c->pin_blocked = 0;
    if (c->ks.state != MW_KS_ARMED_OK || c->cfg.pin_count == 0)
        return MW_OK;
    if (pin_matches_gateway(c))
        return MW_OK;
    rc = mw_ks_step(&c->ks, MW_KS_EV_IP_CHANGED, now, &pin_step);
    if (rc != MW_OK)
        return rc;
    c->pin_blocked = 1;
    return MW_OK;
}

/* INIT is included: until the first check verifies the expected IP, the
 * blocking ruleset stays installed. Blocked states filter fully, ARMED_OK
 * installs the persistent baseline, and PAUSED_BY_USER is the only clear
 * state. */
static int state_blocks(mw_ks_state state)
{
    return state == MW_KS_INIT || state == MW_KS_BLOCKED_IP_CHANGED ||
           state == MW_KS_BLOCKED_NO_CONNECTION;
}

static void set_resync_pending(mw_ksctl *c, mw_ks_resync_target target)
{
    c->resync_pending = 1;
    c->resync_target = target;
}

static void clear_resync_pending(mw_ksctl *c)
{
    c->resync_pending = 0;
    c->resync_target = MW_KS_RESYNC_NONE;
}

static mw_ks_resync_target target_for_snapshot(int applied, int rules_applied)
{
    if (applied)
        return MW_KS_RESYNC_BLOCKED;
    if (rules_applied)
        return MW_KS_RESYNC_USER_RULES;
    return MW_KS_RESYNC_CLEAR;
}

static int resync_target_valid(mw_ks_resync_target target)
{
    return target == MW_KS_RESYNC_CLEAR ||
           target == MW_KS_RESYNC_BLOCKED ||
           target == MW_KS_RESYNC_USER_RULES;
}

static mw_ks_resync_target target_for_controller(const mw_ksctl *c)
{
    if (state_blocks(c->ks.state))
        return MW_KS_RESYNC_BLOCKED;
    /* BUG-140/141 fix: ARMED_OK always gets the persistent baseline ruleset
     * now, whether or not any user cgroup rules are configured, so nothing
     * persists through a crash only when PAUSED_BY_USER (handled below by
     * MW_KS_RESYNC_CLEAR, the one state deliberately left fully open). */
    if (c->ks.state == MW_KS_ARMED_OK)
        return MW_KS_RESYNC_USER_RULES;
    return MW_KS_RESYNC_CLEAR;
}

static mw_err apply_fw_target(mw_ksctl *c, mw_ks_resync_target target,
                              int force)
{
    mw_err rc;

    if (!resync_target_valid(target))
        return MW_ERR_INVALID;
    /* A triggered kill switch always replaces any user-rules ruleset in one
     * atomic apply, so a "direct" rule can never be read while blocked. */
    if (target == MW_KS_RESYNC_BLOCKED) {
        if (!force && c->applied)
            return MW_OK;
        rc = mw_fw_apply_policy(c->fw, &c->cfg, 0, NULL);
        if (rc != MW_OK)
            return rc;
        c->applied = 1;
        c->rules_applied = 0;
        clear_resync_pending(c);
        return MW_OK;
    }
    /* Healthy and armed: the persistent baseline (BUG-140/141 fix) is always
     * installed, with any compiled user cgroup rules embedded -- empty
     * rules still render the baseline, never an empty/missing table. */
    if (target == MW_KS_RESYNC_USER_RULES) {
        if (!force && c->rules_applied)
            return MW_OK;
        rc = mw_fw_apply_policy(c->fw, &c->cfg, 1, &c->rules);
        if (rc != MW_OK)
            return rc;
        c->rules_applied = 1;
        c->applied = 0;
        clear_resync_pending(c);
        return MW_OK;
    }
    /* Paused (explicitly allowed): the one state left fully open by design. */
    if (!force && !c->applied && !c->rules_applied)
        return MW_OK;
    rc = mw_fw_clear(c->fw);
    if (rc != MW_OK)
        return rc;
    c->applied = 0;
    c->rules_applied = 0;
    clear_resync_pending(c);
    return MW_OK;
}

/* transitioned is true only when the caller actually changed ks.state, so a
 * config-only or unchanged sync cannot replace a disabled controller's
 * explicit pending CLEAR target from stale state. */
static mw_err sync_fw_apply(mw_ksctl *c, int force, int transitioned)
{
    mw_ks_resync_target target;

    if (c->resync_pending) {
        if (transitioned) {
            target = target_for_controller(c);
            c->resync_target = target;
        } else {
            target = c->resync_target;
            if (!resync_target_valid(target))
                return MW_ERR_INVALID;
        }
        force = 1;
    } else {
        target = target_for_controller(c);
    }
    return apply_fw_target(c, target, force);
}

static mw_err sync_fw(mw_ksctl *c, int transitioned)
{
    return sync_fw_apply(c, 0, transitioned);
}

static mw_err apply_backend_snapshot(mw_fw_backend *fw,
                                     const mw_fw_policy *cfg,
                                     const mw_fw_user_rules *rules, int applied,
                                     int rules_applied);
static void logical_snapshot_flags(const mw_ksctl *c, int *applied,
                                   int *rules_applied);
static void rollback_snapshot(mw_ksctl *c, const mw_ksctl *old,
                              int old_applied, int old_rules);

mw_err mw_ksctl_init(mw_ksctl *c, mw_fw_backend *fw, const mw_fw_policy *cfg,
                     const mw_public_ip *expected, unsigned auto_resume_secs)
{
    mw_ksctl old;
    int old_applied;
    int old_rules;
    mw_err rc;

    if (!c || !fw || !cfg || !expected)
        return MW_ERR_INVALID;
    if (cfg->pin_count > MW_FW_MAX_PINS ||
        cfg->exempt_count > MW_FW_MAX_EXEMPT)
        return MW_ERR_INVALID;
    /* An empty expected (zeroed family/address) is fail-closed startup with
     * no expected IP yet (BUG-152): INIT installs the blocking ruleset, but
     * observations cannot arm until reconfigure_observe supplies one. */
    if (expected->address[0] == '\0') {
        if (expected->family != 0)
            return MW_ERR_INVALID;
    } else if (expected->family != MW_IP_V4 &&
               expected->family != MW_IP_V6) {
        return MW_ERR_INVALID;
    }
    if (auto_resume_secs > MW_KS_AUTO_RESUME_MAX)
        return MW_ERR_INVALID;

    old = *c;
    logical_snapshot_flags(c, &old_applied, &old_rules);
    memset(c, 0, sizeof *c);
    c->fw = fw;
    c->cfg = *cfg;
    c->expected = *expected;

    rc = mw_ks_init(&c->ks, auto_resume_secs);
    if (rc != MW_OK) {
        if (old.fw)
            rollback_snapshot(c, &old, old_applied, old_rules);
        else
            memset(c, 0, sizeof *c);
        return rc;
    }
    c->startup_wait = 1;
    rc = sync_fw(c, 0);
    if (rc != MW_OK) {
        if (old.fw) {
            rollback_snapshot(c, &old, old_applied, old_rules);
        } else {
            mw_err clear_rc = mw_fw_clear(fw);

            if (clear_rc == MW_OK) {
                memset(c, 0, sizeof *c);
            } else {
                /* Fresh init had no old table; clear failed, so keep
                 * fail-closed INIT with pending retry instead of pretending
                 * an empty backend is verified. */
                c->applied = 0;
                c->rules_applied = 0;
                set_resync_pending(c, MW_KS_RESYNC_BLOCKED);
            }
        }
        return rc;
    }
    return MW_OK;
}

/* A failed transition sync may have mutated the backend before returning an
 * error, so restoring the state machine and pending target alone is not
 * enough: the backend snapshot and applied flags must be restored too
 * (BUG-120), exactly like rollback_snapshot does for config changes. The
 * target is the logical pre-call snapshot even when no resync was pending,
 * because the failed apply may have left a table behind. */
static void restore_failed_transition(mw_ksctl *c, const mw_ksctl *old,
                                      int old_applied, int old_rules)
{
    mw_err restore;

    *c = *old;
    if (!c->fw)
        return;
    restore = apply_backend_snapshot(c->fw, &old->cfg, &old->rules,
                                     old_applied, old_rules);
    if (restore == MW_OK) {
        c->applied = old_applied;
        c->rules_applied = old_rules;
        /* Keep an explicit old pending target for daemon retry bookkeeping;
         * a transition only replaces it when state actually changed. */
        if (old->resync_pending) {
            c->resync_pending = 1;
            c->resync_target = old->resync_target;
        } else {
            clear_resync_pending(c);
        }
    } else {
        /* Could not restore: fail closed with an explicit retry target. */
        c->applied = 0;
        c->rules_applied = 0;
        set_resync_pending(c, target_for_snapshot(old_applied, old_rules));
    }
}

/* A failed sync rolled the controller/backend back to the old state; callers
 * must not see/log/act on the attempted transition as if it had committed. */
static void reset_failed_result(const mw_ksctl *old, mw_ks_result *out)
{
    if (!out)
        return;
    out->from = old->ks.state;
    out->to = old->ks.state;
    out->changed = 0;
}

/* Startup waiting for the VPN/network is not a runtime IP change: before
 * the first ARMED_OK, observing the expected IP may arm without auto-resume
 * or a manual resume. A panic latch still wins. */
static int startup_can_arm(const mw_ksctl *c, const mw_public_ip *observed)
{
    return c->startup_wait && !c->resync_pending &&
           c->expected.address[0] != '\0' &&
           !mw_ks_panic_latched(&c->ks) &&
           (c->ks.state == MW_KS_BLOCKED_IP_CHANGED ||
            c->ks.state == MW_KS_BLOCKED_NO_CONNECTION) &&
           same_ip(&c->expected, observed);
}

mw_err mw_ksctl_observe(mw_ksctl *c, const mw_public_ip *ip,
                        unsigned long long now, mw_ks_result *out)
{
    mw_ksctl old;
    mw_ks_result step;
    mw_public_ip observed;
    int old_applied;
    int old_rules;
    mw_err rc;

    if (!c || !ip || !out)
        return MW_ERR_INVALID;
    observed = *ip; /* copy before out writes in case ip aliases out */

    old = *c;
    logical_snapshot_flags(c, &old_applied, &old_rules);
    out->from = old.ks.state;
    out->to = old.ks.state;
    out->changed = 0;

    /* INIT only leaves on ARMED; monitoring starting is that signal. */
    if (c->ks.state == MW_KS_INIT) {
        rc = mw_ks_step(&c->ks, MW_KS_EV_ARMED, now, &step);
        if (rc != MW_OK)
            return rc;
    }
    if (startup_can_arm(c, &observed)) {
        rc = mw_ks_step(&c->ks, MW_KS_EV_USER_RESUME, now, &step);
    } else {
        int matches = c->expected.address[0] != '\0' &&
                      same_ip(&c->expected, &observed);

        rc = mw_ks_step(&c->ks,
                        matches ? MW_KS_EV_CONNECTION_OK
                                : MW_KS_EV_IP_CHANGED,
                        now, &step);
    }
    if (rc != MW_OK)
        return rc;

    rc = gate_armed_ok_on_pin(c, now);
    if (rc != MW_OK)
        return rc;

    out->to = c->ks.state;
    out->changed = out->from != out->to;
    rc = sync_fw(c, c->ks.state != old.ks.state);
    if (rc != MW_OK) {
        restore_failed_transition(c, &old, old_applied, old_rules);
        reset_failed_result(&old, out);
    } else if (c->ks.state == MW_KS_ARMED_OK) {
        c->startup_wait = 0;
    }
    return rc;
}

mw_err mw_ksctl_connection_lost(mw_ksctl *c, unsigned long long now,
                                mw_ks_result *out)
{
    mw_ksctl old;
    mw_ks_result step;
    int old_applied;
    int old_rules;
    mw_err rc;

    if (!c || !out)
        return MW_ERR_INVALID;

    old = *c;
    logical_snapshot_flags(c, &old_applied, &old_rules);
    out->from = old.ks.state;
    out->to = old.ks.state;
    out->changed = 0;

    /* INIT only leaves on ARMED; monitoring starting is that signal, exactly
     * like observe(). Without this, a connection lost before the first
     * successful check would be silently dropped by the state machine
     * (INIT reacts only to MW_KS_EV_ARMED). */
    if (c->ks.state == MW_KS_INIT) {
        rc = mw_ks_step(&c->ks, MW_KS_EV_ARMED, now, &step);
        if (rc != MW_OK)
            return rc;
    }
    rc = mw_ks_step(&c->ks, MW_KS_EV_CONNECTION_LOST, now, &step);
    if (rc != MW_OK)
        return rc;

    rc = gate_armed_ok_on_pin(c, now);
    if (rc != MW_OK)
        return rc;

    out->to = c->ks.state;
    out->changed = out->from != out->to;
    rc = sync_fw(c, c->ks.state != old.ks.state);
    if (rc != MW_OK) {
        restore_failed_transition(c, &old, old_applied, old_rules);
        reset_failed_result(&old, out);
    }
    return rc;
}

mw_err mw_ksctl_pause(mw_ksctl *c, unsigned seconds, unsigned long long now,
                      mw_ks_result *out)
{
    mw_ksctl old;
    int old_applied;
    int old_rules;
    mw_err rc;

    if (!c || !out)
        return MW_ERR_INVALID;
    old = *c;
    logical_snapshot_flags(c, &old_applied, &old_rules);
    rc = mw_ks_pause(&c->ks, seconds, now, out);
    if (rc != MW_OK)
        return rc;
    rc = sync_fw(c, c->ks.state != old.ks.state);
    if (rc != MW_OK) {
        restore_failed_transition(c, &old, old_applied, old_rules);
        reset_failed_result(&old, out);
    }
    return rc;
}

mw_err mw_ksctl_resume(mw_ksctl *c, unsigned long long now,
                       mw_ks_result *out)
{
    mw_ksctl old;
    int old_applied;
    int old_rules;
    mw_err rc;

    if (!c || !out)
        return MW_ERR_INVALID;
    /* Empty expected (BUG-152 fail-closed startup) can never arm: a user
     * resume must not install the traffic-allowing baseline without one. */
    if (c->ks.state == MW_KS_INIT || c->expected.address[0] == '\0')
        return MW_ERR_INVALID;
    old = *c;
    logical_snapshot_flags(c, &old_applied, &old_rules);
    rc = mw_ks_step(&c->ks, MW_KS_EV_USER_RESUME, now, out);
    if (rc != MW_OK)
        return rc;
    rc = gate_armed_ok_on_pin(c, now);
    if (rc != MW_OK)
        return rc;
    out->to = c->ks.state;
    out->changed = out->from != out->to;
    rc = sync_fw(c, c->ks.state != old.ks.state);
    if (rc != MW_OK) {
        restore_failed_transition(c, &old, old_applied, old_rules);
        reset_failed_result(&old, out);
    } else if (c->ks.state == MW_KS_ARMED_OK) {
        c->startup_wait = 0;
    }
    return rc;
}

mw_err mw_ksctl_panic(mw_ksctl *c, unsigned long long now,
                      mw_ks_result *out)
{
    mw_ksctl old;
    int old_applied;
    int old_rules;
    mw_err rc;

    if (!c || !out)
        return MW_ERR_INVALID;
    old = *c;
    logical_snapshot_flags(c, &old_applied, &old_rules);
    rc = mw_ks_step(&c->ks, MW_KS_EV_PANIC, now, out);
    if (rc != MW_OK)
        return rc;
    rc = sync_fw(c, c->ks.state != old.ks.state);
    if (rc != MW_OK) {
        restore_failed_transition(c, &old, old_applied, old_rules);
        reset_failed_result(&old, out);
    }
    return rc;
}

mw_err mw_ksctl_expire_pause(mw_ksctl *c, unsigned long long now,
                              mw_ks_result *out)
{
    mw_ksctl old;
    int old_applied;
    int old_rules;
    mw_err rc;

    if (!c || !out)
        return MW_ERR_INVALID;
    out->from = c->ks.state;
    out->to = c->ks.state;
    out->changed = 0;
    if (c->ks.state != MW_KS_PAUSED_BY_USER ||
        now < mw_ks_pause_until(&c->ks))
        return MW_OK;
    old = *c;
    logical_snapshot_flags(c, &old_applied, &old_rules);
    rc = mw_ks_step(&c->ks, MW_KS_EV_PAUSE_EXPIRED, now, out);
    if (rc != MW_OK)
        return rc;
    rc = gate_armed_ok_on_pin(c, now);
    if (rc != MW_OK)
        return rc;
    out->to = c->ks.state;
    out->changed = out->from != out->to;
    rc = sync_fw(c, c->ks.state != old.ks.state);
    if (rc != MW_OK) {
        restore_failed_transition(c, &old, old_applied, old_rules);
        reset_failed_result(&old, out);
    }
    return rc;
}

mw_err mw_ksctl_set_user_rules(mw_ksctl *c,
                               const mw_fw_user_rules *rules)
{
    mw_ksctl old;
    int old_applied;
    int old_rules;
    mw_err rc;

    if (!c || !rules || !mw_fw_user_rules_valid(rules))
        return MW_ERR_INVALID;
    /* Unchanged user rules need no sync: periodic IP checks call apply_rules
     * with the same compiled rules, and re-syncing there would overwrite an
     * emergency CLI disarm (BUG-159). A pending resync still retries. */
    if (!c->resync_pending && c->rules_applied &&
        mw_fw_user_rules_equal(&c->rules, rules))
        return MW_OK;
    old = *c;
    logical_snapshot_flags(c, &old_applied, &old_rules);
    c->rules = *rules;
    /* Force the next sync_fw to re-render the armed baseline. Even clearing
     * rules back to empty changes what is rendered (baseline without cgroup
     * rules), so always invalidate rules_applied. On failure roll back both
     * the controller snapshot and backend ruleset (or set a pending restore
     * target if that also fails). While blocked the blocked ruleset stays
     * (applied is untouched, so no "direct" rule can leak through); while
     * paused the table stays clear and rules wait for ARMED_OK. */
    c->rules_applied = 0;
    if (c->ks.state == MW_KS_ARMED_OK) {
        rc = sync_fw(c, 0);
        if (rc != MW_OK) {
            rollback_snapshot(c, &old, old_applied, old_rules);
            return rc;
        }
    }
    return MW_OK;
}

/* Installs one previously-known logical backend snapshot explicitly. Used by
 * mw_ksctl_set_config() after a failed resync because an apply error does not
 * prove the backend left the old ruleset intact. applied/rules_applied are
 * the caller's logical snapshot, with a pending resync normalized from the
 * current state first, so (0, 0) means "no product table" only when that
 * logical state is actually empty. */
static mw_err apply_backend_snapshot(mw_fw_backend *fw,
                                     const mw_fw_policy *cfg,
                                     const mw_fw_user_rules *rules, int applied,
                                     int rules_applied)
{
    if (applied)
        return mw_fw_apply_policy(fw, cfg, 0, NULL);
    if (rules_applied) {
        /* The ARMED_OK baseline is always installed here too (BUG-140/141
         * fix): empty rules still render and apply the baseline, never a
         * clear, so a restore can never silently leave the table empty. */
        return mw_fw_apply_policy(fw, cfg, 1, rules);
    }
    /* The old snapshot was "no product table" (PAUSED_BY_USER only). A
     * failed new apply may have mutated the backend, so explicitly clear our
     * table to restore it. */
    return mw_fw_clear(fw);
}

/* Logical backend snapshot for rollback: a failed restore cleared the
 * applied flags, so when a resync is pending 0/0 does not mean "no table". */
static void logical_snapshot_flags(const mw_ksctl *c, int *applied,
                                   int *rules_applied)
{
    *applied = c->applied;
    *rules_applied = c->rules_applied;
    if (c->resync_pending) {
        *applied = c->resync_target == MW_KS_RESYNC_BLOCKED;
        /* BUG-140/141 fix: the ARMED_OK baseline is the pending target's
         * logical state on its own now, regardless of whether any user
         * rules text is set -- empty rules no longer collapse this to "no
         * table" the way MW_KS_RESYNC_CLEAR does for PAUSED_BY_USER. */
        *rules_applied = c->resync_target == MW_KS_RESYNC_USER_RULES;
    }
}

static void rollback_snapshot(mw_ksctl *c, const mw_ksctl *old,
                              int old_applied, int old_rules)
{
    mw_err restore;

    *c = *old;
    if (!c->fw)
        return;
    restore = apply_backend_snapshot(c->fw, &old->cfg, &old->rules,
                                     old_applied, old_rules);
    if (restore == MW_OK) {
        c->applied = old_applied;
        c->rules_applied = old_rules;
        clear_resync_pending(c);
    } else {
        c->applied = 0;
        c->rules_applied = 0;
        set_resync_pending(c, target_for_snapshot(old_applied, old_rules));
    }
}

mw_err mw_ksctl_set_config(mw_ksctl *c, const mw_fw_policy *cfg)
{
    mw_fw_policy old;
    int old_applied;
    int old_rules;
    mw_err rc;
    mw_err restore;

    if (!c || !cfg || cfg->pin_count > MW_FW_MAX_PINS ||
        cfg->exempt_count > MW_FW_MAX_EXEMPT)
        return MW_ERR_INVALID;
    old = c->cfg;
    logical_snapshot_flags(c, &old_applied, &old_rules);
    c->cfg = *cfg;
    rc = sync_fw_apply(c, 1, 0);
    if (rc == MW_OK)
        return MW_OK;
    /* The failed apply may have mutated the backend before returning an
     * error, so save the controller fields is not enough: reapply the old
     * snapshot explicitly. If even that fails, clear our applied flags so a
     * later sync retries instead of claiming unverified rules are installed. */
    c->cfg = old;
    restore = apply_backend_snapshot(c->fw, &old, &c->rules, old_applied,
                                     old_rules);
    if (restore == MW_OK) {
        c->applied = old_applied;
        c->rules_applied = old_rules;
        clear_resync_pending(c);
    } else {
        c->applied = 0;
        c->rules_applied = 0;
        set_resync_pending(c, target_for_snapshot(old_applied, old_rules));
    }
    return rc;
}

mw_err mw_ksctl_reconfigure(mw_ksctl *c, const mw_fw_policy *cfg,
                            const mw_public_ip *expected,
                            unsigned auto_resume_secs)
{
    return mw_ksctl_reconfigure_observe(c, cfg, expected, auto_resume_secs,
                                        NULL, 0, NULL);
}

mw_err mw_ksctl_reconfigure_observe(mw_ksctl *c, const mw_fw_policy *cfg,
                                    const mw_public_ip *expected,
                                    unsigned auto_resume_secs,
                                    const mw_public_ip *observed,
                                    unsigned long long now,
                                    mw_ks_result *out)
{
    mw_ksctl old;
    mw_public_ip observed_copy;
    mw_ks_result obs;
    int old_applied;
    int old_rules;
    mw_err rc;

    if (!c)
        return MW_ERR_INVALID;
    if (observed && !out)
        return MW_ERR_INVALID;
    if (observed)
        observed_copy = *observed; /* copy before any out/state writes */
    if (out) {
        out->from = c->ks.state;
        out->to = c->ks.state;
        out->changed = 0;
    }
    if (!cfg || !expected || !c->fw)
        return MW_ERR_INVALID;
    if (cfg->pin_count > MW_FW_MAX_PINS ||
        cfg->exempt_count > MW_FW_MAX_EXEMPT)
        return MW_ERR_INVALID;
    if (expected->address[0] == '\0' ||
        (expected->family != MW_IP_V4 && expected->family != MW_IP_V6))
        return MW_ERR_INVALID;
    if (auto_resume_secs > MW_KS_AUTO_RESUME_MAX)
        return MW_ERR_INVALID;

    old = *c;
    logical_snapshot_flags(c, &old_applied, &old_rules);
    c->cfg = *cfg;
    c->expected = *expected;
    c->ks.auto_resume_secs = auto_resume_secs;
    rc = sync_fw_apply(c, 1, 0);
    if (rc != MW_OK) {
        rollback_snapshot(c, &old, old_applied, old_rules);
        return rc;
    }
    if (observed) {
        /* Keep the old nontransition target through an unchanged observation
         * inside this transaction; a real state change still replaces it. */
        if (old.resync_pending && !c->resync_pending) {
            c->resync_pending = 1;
            c->resync_target = old.resync_target;
        }
        rc = mw_ksctl_observe(c, &observed_copy, now, &obs);
        if (rc != MW_OK) {
            rollback_snapshot(c, &old, old_applied, old_rules);
            return rc;
        }
        *out = obs;
    }
    return MW_OK;
}

mw_err mw_ksctl_retry_sync(mw_ksctl *c)
{
    if (!c || !c->fw)
        return MW_ERR_INVALID;
    if (!c->resync_pending)
        return MW_OK;
    if (!resync_target_valid(c->resync_target))
        return MW_ERR_INVALID;
    return apply_fw_target(c, c->resync_target, 1);
}

int mw_ksctl_rules_applied(const mw_ksctl *c)
{
    return c ? c->rules_applied : 0;
}

mw_ks_state mw_ksctl_state(const mw_ksctl *c)
{
    return c ? c->ks.state : MW_KS_INIT;
}

int mw_ksctl_applied(const mw_ksctl *c)
{
    return c ? c->applied : 0;
}

const mw_public_ip *mw_ksctl_expected(const mw_ksctl *c)
{
    return c ? &c->expected : NULL;
}

void mw_ksctl_set_gateway(mw_ksctl *c, const mw_gw_state *gw)
{
    if (!c)
        return;
    if (gw)
        c->gw = *gw;
    else
        memset(&c->gw, 0, sizeof c->gw);
}

int mw_ksctl_pin_blocked(const mw_ksctl *c)
{
    return c ? c->pin_blocked : 0;
}

/* D5d-2: exempt-interface sets compare as unordered sets, not ordered lists
 * -- live backend facts come from an interface allowlist whose member order
 * is not part of the contract either renderer promises to preserve. */
static int ifname_equal(const char *a, const char *b)
{
#ifdef _WIN32
    size_t i;

    for (i = 0;; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];

        if (ca >= 'A' && ca <= 'Z')
            ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb)
            return 0;
        if (ca == '\0')
            return 1;
    }
#else
    return strcmp(a, b) == 0;
#endif
}

static int exempt_sets_equal(const mw_fw_policy *cfg, const mw_fw_live *live)
{
    size_t i, j;

    for (i = 0; i < cfg->exempt_count; i++) {
        int found = 0;

        for (j = 0; j < live->exempt_count; j++) {
            if (ifname_equal(cfg->exempt[i], live->exempt[j])) {
                found = 1;
                break;
            }
        }
        if (!found)
            return 0;
    }
    for (j = 0; j < live->exempt_count; j++) {
        int found = 0;

        for (i = 0; i < cfg->exempt_count; i++) {
            if (ifname_equal(cfg->exempt[i], live->exempt[j])) {
                found = 1;
                break;
            }
        }
        if (!found)
            return 0;
    }
    return 1;
}

/* D5d-2: compare pin addresses canonically (a valid noncanonical IPv6 text
 * equals the canonical form the live backend prints). */
static int truth_pin_addr_equal(const char *a, const char *b)
{
    unsigned char x[16];
    unsigned char y[16];

    if (inet_pton(AF_INET, a, x) == 1 && inet_pton(AF_INET, b, y) == 1)
        return memcmp(x, y, 4) == 0;
    if (inet_pton(AF_INET6, a, x) == 1 && inet_pton(AF_INET6, b, y) == 1)
        return memcmp(x, y, 16) == 0;
    return 0;
}

/* D5d-2: pin sets likewise compare as unordered sets (ignoring duplicate
 * config entries, since the parser dedups tcp+udp pairs for one pin), by
 * canonical address and exact port. */
static int pin_sets_equal(const mw_fw_policy *cfg, const mw_fw_live *live)
{
    size_t i, j;

    for (i = 0; i < cfg->pin_count; i++) {
        int found = 0;

        for (j = 0; j < live->pin_count; j++) {
            if (cfg->pins[i].port == live->pins[j].port &&
                truth_pin_addr_equal(cfg->pins[i].addr,
                                     live->pins[j].addr)) {
                found = 1;
                break;
            }
        }
        if (!found)
            return 0;
    }
    for (j = 0; j < live->pin_count; j++) {
        int found = 0;

        for (i = 0; i < cfg->pin_count; i++) {
            if (cfg->pins[i].port == live->pins[j].port &&
                truth_pin_addr_equal(cfg->pins[i].addr,
                                     live->pins[j].addr)) {
                found = 1;
                break;
            }
        }
        if (!found)
            return 0;
    }
    return 1;
}

/* D5d-2/D5e-2: evaluate both live-ruleset truth checks from a single
 * backend read + parse. Ruleset facts and embedded cgroup rules come from
 * the same live read, so status polling does not query the backend twice. */
void mw_ksctl_rules_truth_pair(const mw_ksctl *c, const char **ruleset_truth,
                               const char **app_rules_truth)
{
    mw_fw_live live;
    mw_err rc;
    int logical_applied, logical_rules, want_ruleset, want_app;

    if (ruleset_truth)
        *ruleset_truth = NULL;
    if (app_rules_truth)
        *app_rules_truth = NULL;
    if (!c || !c->fw)
        return;
    logical_snapshot_flags(c, &logical_applied, &logical_rules);
    want_ruleset = logical_applied || logical_rules;
    want_app = c->rules.count != 0 && want_ruleset;
    if (!want_ruleset && !want_app)
        return;
    rc = mw_fw_read_live_facts(c->fw, &live);
    if (rc == MW_ERR_UNSUPPORTED)
        return;
    if (rc != MW_OK || !live.parsed) {
        if (want_ruleset && ruleset_truth)
            *ruleset_truth = "unknown";
        if (want_app && app_rules_truth)
            *app_rules_truth = "unknown";
        return;
    }
    if (ruleset_truth && want_ruleset) {
        int expect_v4_tunnel = logical_rules ? 1 : 0;

        if (live.allow_lan != c->cfg.allow_lan ||
            live.dns_takeover != c->cfg.dns_takeover ||
            live.ipv4_tunnel != expect_v4_tunnel ||
            live.ipv6_allow_tunnel != c->cfg.ipv6_allow_tunnel ||
            !live.ipv6_drop ||
            strcmp(live.local_dns4,
                   (logical_rules || !logical_applied)
                       ? ""
                       : c->cfg.local_dns4) != 0 ||
            !exempt_sets_equal(&c->cfg, &live) ||
            !pin_sets_equal(&c->cfg, &live))
            *ruleset_truth = "mismatch";
        else
            *ruleset_truth = "match";
    }
    if (app_rules_truth && want_app) {
        /* The blocked ruleset never embeds user cgroup rules by design --
         * the kill switch must always override a "direct" rule (F8) -- so
         * while only the blocking ruleset is logically installed (not the
         * armed baseline), the live list is expected to be empty regardless
         * of c->rules; a non-empty list there would itself be a real leak
         * and must still be reported as a mismatch. */
        if (!logical_rules)
            *app_rules_truth = live.user_rules.count == 0 ? "match"
                                                          : "mismatch";
        else
            *app_rules_truth = mw_fw_user_rules_equal(&live.user_rules,
                                                      &c->rules)
                                   ? "match"
                                   : "mismatch";
    }
}

const char *mw_ksctl_ruleset_truth(const mw_ksctl *c)
{
    const char *ruleset_truth;
    const char *app_rules_truth;

    mw_ksctl_rules_truth_pair(c, &ruleset_truth, &app_rules_truth);
    return ruleset_truth;
}

const char *mw_ksctl_app_rules_truth(const mw_ksctl *c)
{
    const char *ruleset_truth;
    const char *app_rules_truth;

    mw_ksctl_rules_truth_pair(c, &ruleset_truth, &app_rules_truth);
    return app_rules_truth;
}
