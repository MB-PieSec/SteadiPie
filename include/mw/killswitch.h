#ifndef MW_KILLSWITCH_H
#define MW_KILLSWITCH_H

#include <mw/err.h>
#include <mw/ipc_proto.h>

/* Kill switch state machine (AGENTS.md F8). Pure logic: it never touches the
 * firewall. The daemon feeds it events and applies rules when a transition
 * happens (M3.4).
 *
 *   INIT         --ARMED-->           ARMED_OK
 *   ARMED_OK     --IP_CHANGED-->      BLOCKED_IP_CHANGED
 *                --CONNECTION_LOST--> BLOCKED_NO_CONNECTION
 *   BLOCKED_*    --USER_RESUME-->     ARMED_OK
 *                --CONNECTION_OK-->   ARMED_OK only inside the auto-resume
 *                                     window (auto_resume_secs > 0)
 *   any armed/blocked state --pause()--> PAUSED_BY_USER
 *   PAUSED_BY_USER --PAUSE_EXPIRED--> state before the pause, or a blocked
 *                                     state if the IP changed meanwhile
 *   any state     --PANIC-->          BLOCKED_NO_CONNECTION until user resume
 *
 * CONNECTION_OK means the expected IP is reachable again, not merely that some
 * connection exists. The caller decides that by comparing the observed IP.
 */

#define MW_KS_PAUSE_MAX MW_IPC_KS_PAUSE_MAX
#define MW_KS_AUTO_RESUME_MAX MW_IPC_KS_AUTO_RESUME_MAX

typedef enum mw_ks_state {
    MW_KS_INIT = 0,
    MW_KS_ARMED_OK,
    MW_KS_BLOCKED_IP_CHANGED,
    MW_KS_BLOCKED_NO_CONNECTION,
    MW_KS_PAUSED_BY_USER
} mw_ks_state;

typedef enum mw_ks_event {
    MW_KS_EV_ARMED,           /* firewall rules applied successfully */
    MW_KS_EV_IP_CHANGED,      /* observed IP differs from the expected one */
    MW_KS_EV_CONNECTION_LOST, /* no public IP could be determined */
    MW_KS_EV_CONNECTION_OK,   /* the expected IP is reachable again */
    MW_KS_EV_USER_RESUME,     /* explicit user confirmation */
    MW_KS_EV_PAUSE_EXPIRED,
    MW_KS_EV_PANIC             /* force block until explicit user resume */
} mw_ks_event;

typedef struct mw_ks_result {
    mw_ks_state from;
    mw_ks_state to;
    int changed; /* 0 when the state stayed the same (event ignored) */
} mw_ks_result;

/* Fields are private to killswitch.c; treat the struct as a value type. */
typedef struct mw_ks {
    mw_ks_state state;
    unsigned auto_resume_secs;
    unsigned long long blocked_since;
    unsigned long long paused_until;
    mw_ks_state paused_from;
    int dirty_while_paused;
    int panic_latched;
    mw_ks_state dirty_state;
} mw_ks;

/* auto_resume_secs = 0 disables auto-resume (the safe default). */
mw_err mw_ks_init(mw_ks *ks, unsigned auto_resume_secs);

/* Feeds one event. out is always filled (from/to/changed). */
mw_err mw_ks_step(mw_ks *ks, mw_ks_event ev, unsigned long long now,
                  mw_ks_result *out);

/* Explicit pause. 1..MW_KS_PAUSE_MAX seconds; pausing again keeps the later
 * of the existing deadline and now+seconds (never shortens). MW_ERR_INVALID
 * when called from INIT. */
mw_err mw_ks_pause(mw_ks *ks, unsigned seconds, unsigned long long now,
                   mw_ks_result *out);

/* Never NULL. Unknown values return "unknown". */
const char *mw_ks_state_name(mw_ks_state state);

/* 0 when not paused. */
unsigned long long mw_ks_pause_until(const mw_ks *ks);
/* True after panic until explicit resume; false for NULL. */
int mw_ks_panic_latched(const mw_ks *ks);

#endif /* MW_KILLSWITCH_H */
