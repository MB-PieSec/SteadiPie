#ifndef MW_REPUTATION_H
#define MW_REPUTATION_H

#include <mw/err.h>
#include <mw/http.h>
#include <mw/ipc_proto.h>
#include <mw/ipcheck.h>
#include <stddef.h>

/* IP reputation check (F19, M11.4 revision 2). Optional and off by default.
 * The owner enables it and lists one or more https:// URL templates
 * containing {ip} (suggested: ipfighter.com and scamalytics.com lookup
 * pages). The daemon sends only the current public IP to each listed
 * service, when the IP changes or on request, reads each answer, and
 * aggregates: any source reporting "flagged" flags the result.
 *
 * Answers are read by shape, not by address: an IPFighter lookup page
 * (score block), a Scamalytics page (fraud score and risk label), or a
 * plain-text reply whose first line starts with "clean" or "flagged" from
 * the owner's own endpoint. Anything else is unknown, never guessed. */

#define MW_REPUTATION_SOURCES_MAX MW_IPC_REPUTATION_SOURCES_MAX
#define MW_REPUTATION_URL_MAX MW_IPC_REPUTATION_URL_MAX
#define MW_REPUTATION_DETAIL_MAX MW_IPC_REPUTATION_DETAIL_MAX

typedef enum mw_reputation_state {
    MW_REPUTATION_OFF = 0, /* checks are disabled */
    MW_REPUTATION_UNKNOWN, /* enabled, but no verdict (never ran or failed) */
    MW_REPUTATION_CLEAN,
    MW_REPUTATION_FLAGGED
} mw_reputation_state;

typedef struct mw_reputation_result {
    mw_reputation_state state;
    char detail[MW_REPUTATION_DETAIL_MAX]; /* per-source summary, sanitized */
    char ip[MW_IP_TEXT_MAX];               /* address that was checked */
    unsigned long long at; /* monotonic seconds; the caller stamps it */
} mw_reputation_result;

/* 1 when url is a bounded https:// template containing {ip} and nothing that
 * would break the JSON or config text it travels in. */
int mw_reputation_url_valid(const char *url);

/* Never NULL: "off", "unknown", "clean" or "flagged". */
const char *mw_reputation_state_name(mw_reputation_state state);

/* Reads one verdict from one service's reply body, by shape (see the file
 * comment). The detail is a short sanitized summary such as
 * "IPFighter 90%" or "Scamalytics fraud 50 (Medium Risk)". */
mw_err mw_reputation_parse(const char *body, size_t len,
                           mw_reputation_result *out);

/* Fetches every template with ip expanded, aggregates the verdicts (any
 * flagged wins; otherwise clean when at least one source answered), and
 * joins the per-source details. Returns MW_OK when at least one source
 * answered; otherwise the last fetch error, with out filled as unknown. */
mw_err mw_reputation_check(const char *const *templates, size_t count,
                           const char *ip, mw_reputation_result *out);
/* Cancellable form used by the Windows daemon workers. */
mw_err mw_reputation_check_cancel(const char *const *templates, size_t count,
                                  const char *ip, mw_reputation_result *out,
                                  mw_cancel_fn cancelled, void *cancel_ctx);

#endif /* MW_REPUTATION_H */
