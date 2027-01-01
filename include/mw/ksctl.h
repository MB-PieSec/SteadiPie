#ifndef MW_KSCTL_H
#define MW_KSCTL_H

#include <mw/err.h>
#include <mw/fw.h>
#include <mw/fw_policy.h>
#include <mw/gwmon.h>
#include <mw/ipcheck.h>
#include <mw/killswitch.h>

/* Glue between the kill-switch state machine (M3.3) and a firewall backend
 * (M3.1/M3.2). It turns each observed public IP into one event, keeps the
 * backend in step with the resulting state, and never touches the network
 * itself. The expected IP is explicit: nothing is adopted silently. */
typedef enum mw_ks_resync_target {
    MW_KS_RESYNC_NONE = 0,
    MW_KS_RESYNC_CLEAR,
    MW_KS_RESYNC_BLOCKED,
    MW_KS_RESYNC_USER_RULES
} mw_ks_resync_target;

typedef struct mw_ksctl {
    mw_ks ks;
    mw_fw_backend *fw; /* not owned */
    mw_fw_policy cfg;
    mw_public_ip expected;
    int applied;       /* 1 while our blocking ruleset is applied */
    int resync_pending; /* a prior restore failed; retry even in clear states */
    /* Authoritative restore target while resync_pending is set. Config-only,
     * unchanged and other non-transition syncs honor it (so a disabled
     * controller retries CLEAR even with stale state); an actual state
     * transition replaces it. */
    mw_ks_resync_target resync_target;
    /* Backend-neutral user cgroup block/direct rules (from
     * mw_rules_compile_fw), embedded by the backend in the persistent armed
     * baseline while ARMED_OK. Empty means no user rules; the baseline is
     * still installed. They never appear in the blocked ruleset, so a
     * triggered kill switch always wins over a "direct" rule. */
    mw_fw_user_rules rules;
    int rules_applied; /* 1 while the armed baseline is installed */
    /* Resolved default-route gateway for the active tunnel interface
     * (BUG-139 Fix-X, F18 pin-matching gap): updated by the caller once per
     * poll via mw_ksctl_set_gateway(), consulted only when cfg.pin_count > 0
     * to gate the ARMED_OK transition. known == 0 (no such route, a lookup
     * error, or a non-tunnel owner) is never treated as a match. For a
     * gateway-less tunnel route, gw.peers must also verify every pin against
     * the kernel-reported WireGuard peer endpoint(s) (BUG-147). A
     * policy-routed tunnel (BUG-158, gw.policy_routed and no main-table
     * tunnel gateway) accepts the configured pins as the explicit endpoint
     * allowlist; expected-IP observation still gates arming. */
    mw_gw_state gw;
    /* 1 when the most recent observe()/resume()/expire_pause() call withheld
     * or forced a block specifically because no configured pin matched gw;
     * 0 otherwise, including when cfg.pin_count == 0. Lets the daemon log a
     * reason distinguishable from an ordinary expected-IP mismatch. */
    int pin_blocked;
    /* 1 until this controller first reaches ARMED_OK after init. Startup
     * blocks while the network/VPN is still coming up are not runtime IP
     * changes: observing the expected IP once may arm without auto-resume or
     * manual resume. Panic still latches against it. Cleared on ARMED_OK. */
    int startup_wait;
} mw_ksctl;

/* Installs the blocking ruleset immediately (INIT is fail-closed) and returns
 * an error if it cannot, so a daemon that cannot protect must not keep running.
 * STORAGE CONTRACT: fresh caller storage must be zero-initialized before the
 * first init (or previously initialized by this module); re-init snapshots
 * that storage transactionally. fw stays owned by the caller.
 * auto_resume_secs = 0 disables auto-resume.
 * A zeroed expected (empty address, family 0) is accepted for a fail-closed
 * startup with no expected IP yet: the blocking ruleset is installed and the
 * state stays INIT/BLOCKED (never ARMED_OK) until reconfigure_observe
 * supplies a real expected IP. A non-empty address must have family V4/V6.
 * Transactional on failure: restores the previous controller snapshot and
 * explicitly restores its previous backend ruleset when a backend existed.
 * For a zeroed fresh controller the previous logical snapshot has no product
 * table, so failure explicitly clears the attempted backend; if that clear fails,
 * retained attempted cfg/expected/fw state keeps INIT with
 * resync_target=BLOCKED and resync_pending=1 for a fail-closed retry. */
mw_err mw_ksctl_init(mw_ksctl *c, mw_fw_backend *fw, const mw_fw_policy *cfg,
                     const mw_public_ip *expected, unsigned auto_resume_secs);

/* Live-updates an already-enabled controller without reinitializing its
 * state: replaces cfg/expected/auto_resume and forces a firewall resync.
 * On backend failure restores the old in-memory snapshot and explicitly
 * restores the old backend ruleset; if that restore also fails, clears the
 * applied flags and sets resync_pending for a later retry. */
mw_err mw_ksctl_reconfigure(mw_ksctl *c, const mw_fw_policy *cfg,
                            const mw_public_ip *expected,
                            unsigned auto_resume_secs);

/* Transactional reconfigure plus optional current-IP observation: when
 * observed is non-NULL the observation (and its state transition/backend
 * apply) is part of the same transaction. Any failure rolls back to the old
 * controller snapshot and old backend ruleset (or pending retry state) and
 * returns an error. observed non-NULL with out NULL is invalid. When out is
 * non-NULL it receives the pre-call unchanged state, including validation
 * errors after c is valid; on success with observed it receives the
 * observation result (safe if out aliases observed input storage only, not
 * c, cfg, or expected). */
mw_err mw_ksctl_reconfigure_observe(mw_ksctl *c, const mw_fw_policy *cfg,
                                    const mw_public_ip *expected,
                                    unsigned auto_resume_secs,
                                    const mw_public_ip *observed,
                                    unsigned long long now,
                                    mw_ks_result *out);

/* Retries a pending firewall resync (resync_pending=1) with its explicit
 * resync_target: clear (PAUSED_BY_USER/disabled only), blocking, or armed
 * baseline (installed even with empty user rules). Does not depend on
 * endpoints or IP checks; returns MW_OK and clears pending when sync succeeds,
 * or the backend error while keeping target and pending set. When
 * resync_pending was already set and an actual ks.state
 * transition occurs, that transition replaces the pending target; if its sync
 * fails and the transition is not rolled back, the pending target follows the
 * new current state, while rolled-back transitions restore their prior pending
 * target. Config-only and other non-transition syncs keep the existing pending
 * target. Returns MW_ERR_INVALID when c or c->fw is NULL, or when pending is
 * set with NONE/unknown target; returns MW_OK without backend I/O when pending
 * is clear. */
mw_err mw_ksctl_retry_sync(mw_ksctl *c);

/* Feeds one observation. The first observation also arms the machine when it
 * is still in INIT. Applies the blocking/armed-baseline/clear target as
 * needed. On a
 * backend error the state machine and backend snapshot are rolled back to the
 * pre-call state (restoring its ruleset, or setting resync_pending with an
 * explicit target when that restore also fails), so the next observation
 * retries from a consistent state. out is always filled. */
mw_err mw_ksctl_observe(mw_ksctl *c, const mw_public_ip *ip,
                        unsigned long long now, mw_ks_result *out);

/* Feeds a connection-lost event directly, with no observed IP (BUG-138):
 * for when the caller could not complete an IP check at all (every
 * configured endpoint was unreachable), as opposed to observe() completing
 * one and seeing a different/same address. The first event also arms the
 * machine when still in INIT, exactly like observe(). Same transactional
 * contract as observe(): out is always filled, and a backend error rolls
 * the state machine and backend snapshot back to the pre-call state. */
mw_err mw_ksctl_connection_lost(mw_ksctl *c, unsigned long long now,
                                mw_ks_result *out);

/* User actions always synchronize the firewall before returning. A failed
 * sync is transactional: the controller (state, pending target, flags) and
 * the backend ruleset are restored to their pre-call snapshot, or pending is
 * set with an explicit restore target if that restore fails. Panic stays
 * blocked until an explicit resume, even when automatic resume is configured.
 * Resume is refused while expected is empty (BUG-152 fail-closed startup has
 * no expected IP yet); pause expiry can only return to the pre-pause blocked
 * state in that case. */
mw_err mw_ksctl_pause(mw_ksctl *c, unsigned seconds, unsigned long long now,
                      mw_ks_result *out);
mw_err mw_ksctl_resume(mw_ksctl *c, unsigned long long now,
                       mw_ks_result *out);
mw_err mw_ksctl_panic(mw_ksctl *c, unsigned long long now,
                      mw_ks_result *out);
/* Completes a pause only when its monotonic deadline has passed. */
mw_err mw_ksctl_expire_pause(mw_ksctl *c, unsigned long long now,
                              mw_ks_result *out);

/* Replaces the neutral user cgroup rules and re-syncs the firewall: applied
 * by the backend inside the armed baseline while ARMED_OK, held out of the
 * active table otherwise (blocked ruleset stays while blocked; table stays
 * clear while paused), and remembered so a later ARMED_OK
 * transition/install renders them into the persistent baseline. ARMED_OK
 * apply failure is transactional: the previous controller snapshot and
 * backend ruleset are restored (including an empty-rules armed baseline); if
 * that restore also fails, resync_pending is set with an explicit restore
 * target. An empty update re-renders the baseline without user rules (it
 * does not clear the armed table). */
mw_err mw_ksctl_set_user_rules(mw_ksctl *c,
                               const mw_fw_user_rules *rules);

/* Replaces the active firewall configuration (pins, LAN/IPv6, DNS takeover)
 * and resynchronizes the installed ruleset immediately, so runtime DNS
 * takeover changes cannot leave stale 53/853 rules in the active table. On a
 * backend failure the previous configuration is restored from the old logical
 * snapshot (a pending resync is normalized to the blocked or ARMED_OK
 * baseline ruleset instead of "no table"), then resync_pending is cleared on
 * a successful restore or new sync; if the restore also fails, the applied
 * flags are cleared and resync_pending is set so a later sync retries. */
mw_err mw_ksctl_set_config(mw_ksctl *c, const mw_fw_policy *cfg);

/* Updates the resolved default-route gateway for the active tunnel
 * interface (BUG-139 Fix-X). Pure state update, no firewall I/O: it only
 * takes effect on the next observe()/resume()/expire_pause() call. Pass a
 * zeroed/known=0 state when the lookup found nothing or there is no tunnel
 * right now -- never skip the call and leave stale data behind. No-op when
 * c is NULL. gw == NULL is NOT a no-op: it clears the stored gateway to
 * unknown (known=0), the same fail-closed default as passing an explicit
 * zeroed state, so a caller that has no fresh reading this cycle can never
 * leave a stale, possibly now-wrong match in place. */
void mw_ksctl_set_gateway(mw_ksctl *c, const mw_gw_state *gw);

/* 1 while the armed baseline ruleset is installed (always in ARMED_OK,
 * including with empty user rules). */
int mw_ksctl_rules_applied(const mw_ksctl *c);

/* 1 when the last observe()/resume()/expire_pause() call withheld or forced
 * a block specifically because no configured pin matched the resolved
 * tunnel gateway (BUG-139 Fix-X); 0 otherwise, including when
 * cfg.pin_count == 0. False for NULL. */
int mw_ksctl_pin_blocked(const mw_ksctl *c);

/* D5d-2: independent live-ruleset check, mirroring the fw_truth/dns_truth/
 * tz_truth precedent (BUG-133, D5a-D5c): never trusts c->applied/
 * c->rules_applied alone. Asks the backend for parsed live facts
 * (mw_fw_read_live_facts) and diffs the baseline facts (exempt interfaces,
 * pins, LAN/DNS/tunnel presence) against c->cfg. Returns "match",
 * "mismatch", or "unknown" (a read or parse failure -- never guesses).
 * Returns NULL when neither the blocking nor the armed-baseline ruleset is
 * currently supposed to be installed, counting a pending resync target as
 * the logical installed state, so its mere presence on the dashboard means
 * "this applies to you" (DESIGN 5.2), matching dns_truth/tz_truth's own
 * "only when relevant" convention. NULL for a NULL c or a NULL/fw-less c as
 * well, and for a backend whose live-fact reader reports
 * MW_ERR_UNSUPPORTED (e.g. WFP until WP9b). */
const char *mw_ksctl_ruleset_truth(const mw_ksctl *c);

/* D5e-1: like mw_ksctl_ruleset_truth(), but for the embedded user cgroup
 * block/direct rules (c->rules, compiled by mw_rules_compile_fw and stored
 * by mw_ksctl_set_user_rules) instead of the baseline facts. Reads and
 * parses the live facts the same way and compares live.user_rules against
 * c->rules as an ordered list. "match"/"mismatch"/"unknown" carry the same
 * read/parse-failure meaning as mw_ksctl_ruleset_truth, which this does not
 * change. Returns NULL when c->rules.count == 0 (no cgroup rules
 * configured) or when neither the blocking nor the armed-baseline ruleset
 * is the logically-installed state right now (the same applicability gate
 * as mw_ksctl_ruleset_truth). Design note: the blocked ruleset never embeds
 * user cgroup rules by design -- the kill switch must always override a
 * "direct" rule (F8) -- so while only the blocking ruleset is logically
 * installed (not the armed baseline), this checks that the live user-rule
 * list is empty rather than diffing it against c->rules: an unexpected
 * non-empty list there is still reported as "mismatch" (a real leak), but
 * the ordinary, intentionally-empty case while BLOCKED is "match". */
const char *mw_ksctl_app_rules_truth(const mw_ksctl *c);

/* D5e-2: evaluates both live-ruleset truth checks above from ONE backend
 * live-facts call, avoiding two reads per status poll. Either output pointer
 * may be NULL; each receives the same value its singular function would
 * return. */
void mw_ksctl_rules_truth_pair(const mw_ksctl *c,
                               const char **ruleset_truth,
                               const char **app_rules_truth);

mw_ks_state mw_ksctl_state(const mw_ksctl *c);

/* 1 while the blocking ruleset is applied (the daemon must not silently
 * remove it on shutdown). */
int mw_ksctl_applied(const mw_ksctl *c);

/* Never NULL. */
const mw_public_ip *mw_ksctl_expected(const mw_ksctl *c);

#endif /* MW_KSCTL_H */
