#ifndef MW_LEAKCHECK_H
#define MW_LEAKCHECK_H

#include <mw/ipc_proto.h>
#include <mw/ipcheck.h>
#include <mw/ksctl.h>
#include <mw/netmon.h>
#include <mw/profile.h>
#include <mw/tz.h>
#include <stddef.h>

/* Leak self-test (F13, M11.1). Pure logic: the daemon gathers what it knows
 * (public IP, IPv6 addresses, resolver state, timezone, kill switch, extension
 * activity) into mw_leak_input, and this module turns it into checks with a
 * plain explanation and a fix step. Nothing here probes the network.
 *
 * Browser-only facts (ICE candidates, the Accept-Language header) cannot be
 * observed from the daemon and no browser-side probe exists yet; those checks
 * report SKIP instead of pretending. The screen shows the same result. */

#define MW_LEAK_MAX MW_IPC_LEAK_MAX
#define MW_LEAK_NAME_MAX MW_IPC_LEAK_NAME_MAX
#define MW_LEAK_TITLE_MAX MW_IPC_LEAK_TITLE_MAX
#define MW_LEAK_DETAIL_MAX MW_IPC_LEAK_DETAIL_MAX
#define MW_LEAK_FIX_MAX MW_IPC_LEAK_FIX_MAX

typedef enum mw_leak_status {
    MW_LEAK_PASS = 0,
    MW_LEAK_FAIL,
    MW_LEAK_WARN,
    MW_LEAK_SKIP
} mw_leak_status;

typedef struct mw_leak_check {
    char name[MW_LEAK_NAME_MAX];
    mw_leak_status status;
    char title[MW_LEAK_TITLE_MAX];
    char detail[MW_LEAK_DETAIL_MAX];
    char fix[MW_LEAK_FIX_MAX];
} mw_leak_check;

typedef struct mw_leak_input {
    int ip_known;
    char ip[MW_IP_TEXT_MAX];
    int ip_family;
    int via_tunnel;
    char expected[MW_IP_TEXT_MAX]; /* empty = no pinned expectation */

    int ipv6_found; /* a global-scope address outside loopback */
    char ipv6_addr[MW_IP_TEXT_MAX];
    char ipv6_iface[MW_IFNAME_MAX];
    int ipv6_tunnel;

    int ks_enabled;
    const char *ks_state; /* mw_ks_state_name() value */
    int fw_armed;         /* backend reports a ruleset installed */
    int fw_probe_error;   /* backend could not determine armed state */

    int dns_up;
    int dns_takeover_requested;
    int dns_takeover_active;
    int dns_degraded;
    char dns_state[192];
    char dns_upstream[256];

    char tz_current[MW_TZ_ID_MAX];
    char tz_expected[MW_TZ_ID_MAX]; /* empty = this identity expects nothing */

    char profile_name[MW_PROFILE_NAME_MAX];
    char profile_locale[MW_PROFILE_LOCALE_MAX];

    int browser_mode; /* 0 off, 1 extension, 2 hardened, 3 both */
    unsigned long long ext_last_seen;
    unsigned long long now;
} mw_leak_input;

/* Fills up to max checks and stores how many were written. */
void mw_leakcheck_run(const mw_leak_input *in, mw_leak_check *out, size_t max,
                      size_t *count);

/* "pass" / "fail" / "warn" / "skip"; never NULL. */
const char *mw_leak_status_name(mw_leak_status status);

/* Kill switch drill (F13): proves a triggered kill switch would block, using
 * a throwaway mock backend and a copy of the state machine. It never touches
 * the real firewall or the daemon's state, so it is safe on any host. A
 * missing expected IP yields a skip. */
void mw_leakcheck_drill(const mw_nft_config *cfg,
                        const mw_public_ip *expected, mw_leak_check *out);

#endif /* MW_LEAKCHECK_H */
