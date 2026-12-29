/* glibc hides MAP_ANONYMOUS behind _DEFAULT_SOURCE under strict C99. */
#ifndef _WIN32
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#endif

/* Every IPC call the UI makes. The UI never holds a connection: each call
 * opens one, sends one request and closes. */
#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/killswitch.h>
#include <mw/mem.h>
#include <mw/mono.h>
#include <mw/version.h>
#ifdef _WIN32
#include <mw/win_path.h>
#include <windows.h>
#define MW_UI_TLS __thread
#else
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#define MW_UI_TLS
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "daemon_client.h"
#include "ui.h"

/* Covers the daemon's bounded helper timeout (5 s) plus margin; actions run
 * off the frame loop, so a slow action never freezes the UI. */
#define MW_UI_ACTION_TIMEOUT_MS 6000
#define MW_UI_RECONNECT_TIMEOUT_MS 16000
#define MW_UI_HISTORY_TIMEOUT_MS 10000
#ifdef _WIN32
#define MW_UI_DISARM_CMD MW_PRODUCT_SLUG "-win-fw.exe disarm"
#else
#define MW_UI_DISARM_CMD MW_PRODUCT_SLUG "ctl disarm"
#endif

static MW_UI_TLS int cycle_active;
static MW_UI_TLS int cycle_timeout_ms = MW_UI_ACTION_TIMEOUT_MS;
static MW_UI_TLS uint64_t cycle_deadline_ms;
static MW_UI_TLS mw_err last_error = MW_OK;
static MW_UI_TLS char last_daemon_code[MW_IPC_MAX_CODE];
static MW_UI_TLS char last_daemon_message[MW_IPC_MAX_ERROR];
static char error_notice_buf[512];

/* D6: one plain-language reason + fix for every daemon error code, plus
 * contextual overrides for the handler detail messages. */
typedef struct msg_fix {
    const char *needle;
    const char *reason;
    const char *fix;
} msg_fix;

static const msg_fix message_fixes[] = {
    { "profile is still used by a rule or app",
      "That profile is still used by a rule or an app.",
      "Change or delete that rule or app first, then remove or rename the profile." },
    { "unknown profile",
      "The request names a profile that does not exist.",
      "Choose an existing profile in the rule or app." },
    { "no such profile",
      "That profile does not exist.",
      "Refresh the list and choose an existing profile." },
    { "missing profile",
      "No profile was chosen.",
      "Choose a profile before saving or launching." },
    { "profile cannot have a cgroup",
      "A profile cannot use a cgroup path.",
      "Remove the cgroup path or use a cgroup rule/app instead." },
    { "app match rules are not supported",
      "App match rules are not supported.",
      "Use a cgroup rule or the per-app launcher instead." },
    { "history locked",
      "The site history list or store is locked.",
      "Unlock the history list with your passphrase or saved key first." },
    { "wrong passphrase",
      "The history passphrase is wrong.",
      "Re-enter the passphrase and try again." },
    { "bad passphrase encoding",
      "The passphrase contains an unsupported character.",
      "Use printable characters and try again." },
    { "cannot create history",
      "The history file could not be created.",
      "Check the daemon's data directory permissions and the event log." },
    { "cannot unlock history",
      "The saved history key could not unlock the history file.",
      "Unlock with your passphrase to save a new key, or check the daemon log." },
    { "cannot save",
      "The daemon could not save the change.",
      "Check disk space, file permissions and the event log, then retry." },
    { "cannot apply profiles",
      "The daemon could not apply the profile change.",
      "Check the event log and firewall permissions, then retry." },
    { "cannot apply rules",
      "The daemon could not apply the rule change.",
      "Check the event log and firewall permissions, then retry." },
    { "cannot apply the block rule",
      "The daemon could not apply the new block rule.",
      "Check the event log and firewall permissions, then retry." },
    { "cannot apply site action",
      "The daemon could not apply that site action.",
      "Check the event log and firewall permissions, then retry." },
    { "cannot format",
      "The daemon could not format the stored list.",
      "Check the saved file and the event log for corrupt data." },
    { "cannot forget",
      "The daemon could not remove that remembered site.",
      "Unlock the history, check the event log, then retry." },
    { "cannot wipe history",
      "The daemon could not wipe the history file.",
      "Check disk permissions and the event log, then retry." },
    { "cannot remember",
      "The daemon could not remember that site.",
      "Unlock the history and check the event log before retrying." },
    { "cannot prepare cgroup",
      "The launcher could not prepare the cgroup.",
      "Check cgroup v2 is mounted and the daemon can write the cgroup root." },
    { "cannot arm kill switch",
      "The kill switch could not be armed.",
      "Check the event log and firewall permissions, then retry." },
    { "cannot update kill switch",
      "The kill switch firewall update failed.",
      "Check the event log and firewall permissions, then retry." },
    { "cannot disable kill switch",
      "The kill switch could not be disabled safely.",
      "Check the event log; disarm locally with `" MW_UI_DISARM_CMD
      "` if needed." },
    { "kill switch action failed",
      "The kill switch action failed.",
      "Check the event log and kill-switch state, then retry." },
    { "kill switch is not enabled",
      "The kill switch is not armed.",
      "Arm the kill switch in Settings before using pause/resume." },
    { "local disarm in progress",
      "A local disarm was detected while applying the change.",
      "The kill switch was disabled locally; check the event log and re-arm"
      " it when ready." },
    { "service stop already requested",
      "The background service is already stopping.",
      "Wait for it to finish, then use Start service if needed." },
    { "cannot set timezone",
      "The timezone change failed.",
      "Check that the timezone service is available and retry." },
    { "cannot restore timezone",
      "The original timezone could not be restored.",
      "Check the timezone service and restore it manually if needed." },
    { "invalid timezone setting",
      "The timezone setting was rejected.",
      "Check the timezone options and retry." },
    { "cannot change geo source",
      "The location source could not be changed.",
      "Check the online URL or offline database path and retry." },
    { "no public IP known yet",
      "No public IP is known yet.",
      "Configure an IP-check endpoint and wait for a successful check." },
    { "no IP check endpoints",
      "No IP-check endpoint is configured.",
      "Add an https:// endpoint and apply before checking." },
    { "reputation check is off",
      "The reputation check is disabled.",
      "Enable the reputation check and save its service list first." },
    { "reconnect command is disabled",
      "The reconnect command is disabled.",
      "Enable it in Settings -> Reconnect and save a command first." },
    { "no reconnect command is set",
      "No reconnect command is configured.",
      "Enter and save a reconnect command first." },
    { "rule list is full",
      "The rule list has reached its limit.",
      "Remove an unused rule, then add the new one." },
    { "too many allowed sites",
      "The allow-once list is full.",
      "Choose Remember or Block for this site, or restart the daemon." },
    { "too large",
      "The daemon reply was too large to send.",
      "Update the app/daemon to matching versions and retry." },
    { "cannot read event log",
      "The daemon could not read its event log.",
      "Check the log file permissions and path in the event log." },
    { "missing export offset",
      "The event-log export request had no position.",
      "Retry the export; restart the app if it persists." },
    { "no such check",
      "The requested self-test check does not exist.",
      "Run the self-test again from the Leak test screen." },
    { "no such mismatch",
      "The site mismatch is no longer pending.",
      "Refresh the site list; the warning was already handled." },
    { "missing zone",
      "No timezone was entered.",
      "Enter an IANA timezone such as Europe/Berlin." },
    { "interval out of range",
      "The check interval is outside the allowed range.",
      "Enter a whole number of seconds between 1 and 3600." },
    { "bad endpoint count",
      "The number of IP endpoints is invalid.",
      "Remove extra endpoint rows and use at most 4." },
    { "endpoint must be an https:// URL",
      "An IP endpoint is not an https:// URL.",
      "Use an https:// URL without spaces or quotes." },
    { "pause seconds must be 1..86400",
      "The pause length is out of range.",
      "Choose a pause from 1 second to 24 hours." },
    { "cgroup path too long",
      "The cgroup path is too long.",
      "Use a shorter cgroup path relative to the cgroup root." },
    { "missing apps",
      "The app list is missing from the request.",
      "Retry saving; restart the app if the error repeats." },
    { "bad app list",
      "The app list is malformed.",
      "Check the app fields and save again." },
    { "missing profiles",
      "The profile list is missing from the request.",
      "Retry saving; restart the app if the error repeats." },
    { "bad profile list",
      "The profile list is malformed.",
      "Check the profile fields and save again." },
    { "missing rules",
      "The rule list is missing from the request.",
      "Retry saving; restart the app if the error repeats." },
    { "bad rule list",
      "The rule list is malformed.",
      "Check the rule fields and save again." },
    { "missing reconnect argument",
      "A reconnect argument is missing.",
      "Save 1 to 8 command lines again." },
    { "invalid reconnect command",
      "The reconnect command is invalid.",
      "Save 1 to 8 command lines, each under 128 characters." },
    { "invalid reconnect settings",
      "The reconnect settings are invalid.",
      "Check the enable switch, command lines and save again." },
    { "bad host",
      "The site hostname is invalid.",
      "Use a normal hostname without spaces or quotes." },
    { "invalid site action",
      "The site action is invalid.",
      "Refresh the warning and choose Allow once, Remember or Block." },
    { "bad pinned endpoint count",
      "The pinned endpoint count is invalid.",
      "Use at most 4 IP:port endpoints." },
    { "invalid pinned endpoint",
      "A pinned VPN endpoint is invalid.",
      "Enter an IP address and port, for example 203.0.113.5:51820." },
    { "bad exempt interface count",
      "The interface exemption count is invalid.",
      "Use at most 16 interface names." },
    { "invalid exempt interface",
      "An exempt interface name is invalid.",
      "Use an interface name from the list on the Kill switch tab." },
    { "invalid expected IP",
      "The expected IP address is invalid.",
      "Enter one IPv4 or IPv6 address, or leave it empty while disarmed." },
    { "invalid LAN setting",
      "The allow-LAN setting is invalid.",
      "Toggle allow-LAN again and save." },
    { "invalid IPv6 setting",
      "The allow-IPv6 setting is invalid.",
      "Toggle allow-IPv6 in tunnel again and save." },
    { "invalid stop setting",
      "The block-on-stop setting is invalid.",
      "Toggle block-on-stop again and save." },
    { "invalid startup setting",
      "The arm-at-startup setting is invalid.",
      "Toggle arm-at-startup again and save." },
    { "invalid kill switch settings",
      "The kill-switch settings are invalid.",
      "Recheck the expected IP, pins, limits and save again." },
    { "invalid firewall pin",
      "A firewall pinned endpoint is invalid.",
      "Re-enter each pinned IP address and port." },
    { "invalid dns settings",
      "The DNS settings are invalid.",
      "Check the listen address, mode, upstream/DoH/DoT fields and save again." },
    { "invalid geo settings",
      "The location source settings are invalid.",
      "Check the https:// template (with {ip}) or database path." },
    { "invalid reputation settings",
      "The reputation settings are invalid.",
      "Check the enable switch and service list, then save again." },
    { "invalid reputation source",
      "A reputation service address is invalid.",
      "Use an https:// address containing {ip}, one per line." },
    { "invalid appearance settings",
      "The appearance settings are invalid.",
      "Choose a valid theme, accent and motion option and save again." },
    { "invalid browser mode",
      "The browser protection mode is invalid.",
      "Choose Off, Extension, Hardened or Both and save again." },
    { "browser context too large",
      "The browser-context reply was too large.",
      "Update app and daemon to matching versions." },
    { "browser status too large",
      "The browser-status reply was too large.",
      "Update app and daemon to matching versions." },
    { "dns settings reply too large",
      "The DNS settings reply was too large.",
      "Update app and daemon to matching versions." },
    { "geo settings reply too large",
      "The location reply was too large.",
      "Update app and daemon to matching versions." },
    { "hello reply too large",
      "The version handshake reply was too large.",
      "Restart app and daemon; update them to matching versions." },
    { "history reply too large",
      "The history reply was too large.",
      "Update app and daemon to matching versions." },
    { "launch-prep reply too large",
      "The launch preparation reply was too large.",
      "Update app and daemon to matching versions." },
    { "mismatch reply too large",
      "The site-mismatch reply was too large.",
      "Update app and daemon to matching versions." },
    { "profiles reply too large",
      "The profiles reply was too large.",
      "Update app and daemon to matching versions." },
    { "reconnect reply too large",
      "The reconnect reply was too large.",
      "Update app and daemon to matching versions." },
    { "reconnect settings reply too large",
      "The reconnect settings reply was too large.",
      "Update app and daemon to matching versions." },
    { "reputation reply too large",
      "The reputation reply was too large.",
      "Update app and daemon to matching versions." },
    { "reputation settings reply too large",
      "The reputation settings reply was too large.",
      "Update app and daemon to matching versions." },
    { "rules reply too large",
      "The rules reply was too large.",
      "Update app and daemon to matching versions." },
    { "self-test reply too large",
      "The self-test reply was too large.",
      "Update app and daemon to matching versions." },
    { "settings reply too large",
      "The settings reply was too large.",
      "Update app and daemon to matching versions." },
    { "site visit reply too large",
      "The site-visit reply was too large.",
      "Update app and daemon to matching versions." },
    { "sites reply too large",
      "The history sites reply was too large.",
      "Update app and daemon to matching versions." },
    { "status reply too large",
      "The status reply was too large.",
      "Update app and daemon to matching versions." },
    { "subscribe reply too large",
      "The subscription reply was too large.",
      "Update app and daemon to matching versions." },
    { "timezone reply too large",
      "The timezone reply was too large.",
      "Update app and daemon to matching versions." },
    { "unsafe periods reply too large",
      "The unsafe-periods reply was too large.",
      "Update app and daemon to matching versions." },
    { "event log reply too large",
      "The event log reply was too large.",
      "Update app and daemon to matching versions." },
    { "apps reply too large",
      "The apps reply was too large.",
      "Update app and daemon to matching versions." },
    { "reply too large",
      "The daemon reply was too large.",
      "Update app and daemon to matching versions." },
};

#define UI_ACTION_PATH_MAX 512
#define UI_ACTION_SLOTS 8
#ifndef _WIN32
#define UI_ACTION_MAGIC 0x55494143u /* result header valid marker */
typedef struct action_result_hdr {
    uint32_t magic;
    char code[MW_IPC_MAX_CODE];
    char message[MW_IPC_MAX_ERROR];
} action_result_hdr;
/* Pending UI actions (D2). Each child only runs one daemon client function and
 * reports its int result over a pipe; a shared mapping carries back any
 * worker-mutated arg (for paged loaders) and the child wipes its private arg
 * copy before exiting. The parent keeps drawing frames and reaps completed
 * actions on poll. Multiple actions may overlap so Panic is never dropped
 * behind a long history/selftest action. */
typedef struct ui_pending_action {
    int active;
    pid_t pid;
    int read_fd;
    char socket_path[UI_ACTION_PATH_MAX];
    void *arg;
    size_t arg_size;
    void *result;
    ui_action_done_fn done;
} ui_pending_action;
#else
/* Windows has no fork: worker threads use their own TLS daemon-client
 * context and report completion through a manual-reset event. */
typedef struct ui_pending_action {
    int active;
    HANDLE thread;
    HANDLE done_event;
    char socket_path[UI_ACTION_PATH_MAX];
    void *arg;
    size_t arg_size;
    ui_action_worker_fn worker;
    int rc;
    char code[MW_IPC_MAX_CODE];
    char message[MW_IPC_MAX_ERROR];
    ui_action_done_fn done;
} ui_pending_action;
#endif

static ui_pending_action pending_actions[UI_ACTION_SLOTS];
static int action_async;

void ui_action_set_async(int enabled)
{
    action_async = enabled != 0;
}

int ui_action_async_enabled(void)
{
    return action_async;
}

int ui_action_busy(void)
{
    size_t i;

    for (i = 0; i < UI_ACTION_SLOTS; i++)
        if (pending_actions[i].active)
            return 1;
    return 0;
}

static void action_release(void *arg, size_t size)
{
    if (arg && size > 0)
        mw_memzero(arg, size);
    free(arg);
}

#ifdef _WIN32
static DWORD WINAPI action_thread_main(LPVOID arg)
{
    ui_pending_action *slot = arg;

    last_daemon_code[0] = '\0';
    last_daemon_message[0] = '\0';
    slot->rc = slot->worker(slot->socket_path, slot->arg);
    (void)snprintf(slot->code, sizeof slot->code, "%s", last_daemon_code);
    (void)snprintf(slot->message, sizeof slot->message, "%s",
                   last_daemon_message);
    SetEvent(slot->done_event);
    return 0;
}

int ui_action_submit(cui_ctx *ui, dashboard_state *d,
                     const char *socket_path, ui_action_worker_fn worker,
                     const void *arg, size_t arg_size,
                     ui_action_done_fn done)
{
    void *copy = NULL;
    ui_pending_action *slot = NULL;
    size_t i;

    if (!socket_path || !worker || strlen(socket_path) >= UI_ACTION_PATH_MAX ||
        (arg_size > 0 && !arg))
        return 0;
    last_daemon_code[0] = '\0';
    last_daemon_message[0] = '\0';
    if (arg_size > 0) {
        copy = malloc(arg_size);
        if (!copy)
            return 0;
        memcpy(copy, arg, arg_size);
    }
    if (!action_async) {
        int rc = worker(socket_path, copy);

        if (done)
            done(ui, d, rc, copy, socket_path);
        action_release(copy, arg_size);
        return 1;
    }
    for (i = 0; i < UI_ACTION_SLOTS; i++) {
        if (!pending_actions[i].active) {
            slot = &pending_actions[i];
            break;
        }
    }
    if (!slot) {
        action_release(copy, arg_size);
        return 0;
    }
    memset(slot, 0, sizeof *slot);
    slot->done_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!slot->done_event) {
        action_release(copy, arg_size);
        return 0;
    }
    slot->arg = copy;
    slot->arg_size = arg_size;
    slot->worker = worker;
    slot->done = done;
    (void)snprintf(slot->socket_path, sizeof slot->socket_path, "%s",
                   socket_path);
    slot->active = 1;
    slot->thread = CreateThread(NULL, 0, action_thread_main, slot, 0, NULL);
    if (!slot->thread) {
        slot->active = 0;
        CloseHandle(slot->done_event);
        slot->done_event = NULL;
        action_release(copy, arg_size);
        slot->arg = NULL;
        return 0;
    }
    return 1;
}

void ui_action_poll(cui_ctx *ui, dashboard_state *d)
{
    size_t i;

    for (i = 0; i < UI_ACTION_SLOTS; i++) {
        ui_pending_action *slot = &pending_actions[i];
        int rc;

        if (!slot->active)
            continue;
        if (WaitForSingleObject(slot->done_event, 0) != WAIT_OBJECT_0)
            continue;
        (void)WaitForSingleObject(slot->thread, INFINITE);
        CloseHandle(slot->thread);
        CloseHandle(slot->done_event);
        slot->thread = NULL;
        slot->done_event = NULL;
        last_daemon_code[0] = '\0';
        last_daemon_message[0] = '\0';
        (void)snprintf(last_daemon_code, sizeof last_daemon_code, "%s",
                       slot->code);
        (void)snprintf(last_daemon_message, sizeof last_daemon_message, "%s",
                       slot->message);
        rc = slot->rc;
        if (slot->done)
            slot->done(ui, d, rc, slot->arg, slot->socket_path);
        action_release(slot->arg, slot->arg_size);
        slot->active = 0;
        slot->arg = NULL;
        slot->arg_size = 0;
        slot->worker = NULL;
        slot->done = NULL;
        slot->rc = 0;
        slot->code[0] = '\0';
        slot->message[0] = '\0';
    }
}
#else
int ui_action_submit(cui_ctx *ui, dashboard_state *d,
                     const char *socket_path, ui_action_worker_fn worker,
                     const void *arg, size_t arg_size,
                     ui_action_done_fn done)
{
    void *copy = NULL;
    void *result = NULL;
    int pair[2];
    ui_pending_action *slot = NULL;
    size_t i;

    if (!socket_path || !worker || strlen(socket_path) >= UI_ACTION_PATH_MAX ||
        (arg_size > 0 && !arg))
        return 0;
    last_daemon_code[0] = '\0';
    last_daemon_message[0] = '\0';
    if (arg_size > 0) {
        copy = malloc(arg_size);
        if (!copy)
            return 0;
        memcpy(copy, arg, arg_size);
    }
    if (!action_async) {
        int rc = worker(socket_path, copy);

        if (done)
            done(ui, d, rc, copy, socket_path);
        action_release(copy, arg_size);
        return 1;
    }
    for (i = 0; i < UI_ACTION_SLOTS; i++) {
        if (!pending_actions[i].active) {
            slot = &pending_actions[i];
            break;
        }
    }
    if (!slot) {
        action_release(copy, arg_size);
        return 0;
    }
    result = mmap(NULL, sizeof(action_result_hdr) + arg_size,
                  PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (result == MAP_FAILED) {
        action_release(copy, arg_size);
        return 0;
    }
    memset(result, 0, sizeof(action_result_hdr) + arg_size);
    if (pipe(pair) != 0) {
        (void)munmap(result, sizeof(action_result_hdr) + arg_size);
        action_release(copy, arg_size);
        return 0;
    }
    (void)fcntl(pair[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pair[1], F_SETFD, FD_CLOEXEC);
    slot->pid = fork();
    if (slot->pid < 0) {
        (void)close(pair[0]);
        (void)close(pair[1]);
        (void)munmap(result, sizeof(action_result_hdr) + arg_size);
        action_release(copy, arg_size);
        return 0;
    }
    if (slot->pid == 0) {
        action_result_hdr *hdr = result;
        int rc;
        ssize_t off = 0;

        (void)close(pair[0]);
        rc = worker(socket_path, copy);
        (void)snprintf(hdr->code, sizeof hdr->code, "%s", last_daemon_code);
        (void)snprintf(hdr->message, sizeof hdr->message, "%s",
                       last_daemon_message);
        if (arg_size > 0) {
            memcpy((char *)result + sizeof(action_result_hdr), copy,
                   arg_size);
            mw_memzero(copy, arg_size);
        }
        hdr->magic = UI_ACTION_MAGIC;
        while (off < (ssize_t)sizeof rc) {
            ssize_t n = write(pair[1], ((char *)&rc) + off,
                              sizeof rc - (size_t)off);

            if (n < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            if (n == 0)
                break;
            off += n;
        }
        _exit(0);
    }
    (void)close(pair[1]);
    slot->active = 1;
    slot->read_fd = pair[0];
    slot->arg = copy;
    slot->arg_size = arg_size;
    slot->result = result;
    slot->done = done;
    (void)snprintf(slot->socket_path, sizeof slot->socket_path, "%s",
                   socket_path);
    return 1;
}

void ui_action_poll(cui_ctx *ui, dashboard_state *d)
{
    size_t i;

    for (i = 0; i < UI_ACTION_SLOTS; i++) {
        ui_pending_action *slot = &pending_actions[i];
        int status = 0;
        pid_t r;
        int rc = 0;
        ssize_t got;

        if (!slot->active)
            continue;
        r = waitpid(slot->pid, &status, WNOHANG);
        if (r == 0 || (r < 0 && errno == EINTR))
            continue;
        last_daemon_code[0] = '\0';
        last_daemon_message[0] = '\0';
        if (r == slot->pid) {
            int exited_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
            action_result_hdr *hdr = slot->result;

            got = read(slot->read_fd, &rc, sizeof rc);
            if (!exited_ok || got != (ssize_t)sizeof rc)
                rc = 0;
            if (exited_ok && hdr && hdr->magic == UI_ACTION_MAGIC) {
                (void)snprintf(last_daemon_code, sizeof last_daemon_code,
                               "%s", hdr->code);
                (void)snprintf(last_daemon_message,
                               sizeof last_daemon_message, "%s",
                               hdr->message);
                if (slot->arg_size > 0)
                    memcpy(slot->arg,
                           (char *)slot->result + sizeof(action_result_hdr),
                           slot->arg_size);
            } else {
                rc = 0;
            }
        } else {
            rc = 0;
        }
        (void)close(slot->read_fd);
        if (slot->result) {
            size_t map_size = sizeof(action_result_hdr) + slot->arg_size;

            mw_memzero(slot->result, map_size);
            (void)munmap(slot->result, map_size);
            slot->result = NULL;
        }
        if (slot->done)
            slot->done(ui, d, rc, slot->arg, slot->socket_path);
        action_release(slot->arg, slot->arg_size);
        slot->active = 0;
        slot->arg = NULL;
        slot->arg_size = 0;
        slot->done = NULL;
        slot->pid = -1;
        slot->read_fd = -1;
    }
}
#endif

void daemon_client_begin_cycle(int timeout_ms, unsigned budget_ms)
{
    cycle_active = 1;
    cycle_timeout_ms = timeout_ms > 0 ? timeout_ms : MW_UI_ACTION_TIMEOUT_MS;
    cycle_deadline_ms = mw_mono_ms() + (uint64_t)budget_ms;
    last_error = MW_OK;
}

void daemon_client_end_cycle(void)
{
    cycle_active = 0;
}

mw_err daemon_client_last_error(void)
{
    return last_error;
}

static const char *error_reason;
static const char *error_fix;

static void pick_error_text(const char *code, const char *message)
{
    size_t i, best = 0;

    error_reason = NULL;
    error_fix = NULL;
    if (!code || !code[0])
        code = MW_IPC_CODE_FAILED;
    if (strcmp(code, MW_IPC_CODE_FAILED) == 0) {
        if (message)
            for (i = 0; i < sizeof message_fixes / sizeof message_fixes[0];
                 i++) {
                size_t n = strlen(message_fixes[i].needle);

                if (strstr(message, message_fixes[i].needle) != NULL &&
                    n > best) {
                    best = n;
                    error_reason = message_fixes[i].reason;
                    error_fix = message_fixes[i].fix;
                }
            }
        if (!error_reason && message && message[0])
            error_reason = message;
        if (!error_reason)
            error_reason = "The daemon rejected the request.";
        if (!error_fix)
            error_fix = "Correct the highlighted field or check the event log, then try again.";
    } else if (strcmp(code, MW_IPC_CODE_BAD_REQUEST) == 0 ||
               strcmp(code, MW_IPC_CODE_MISSING_CMD) == 0 ||
               strcmp(code, MW_IPC_CODE_INVALID_MESSAGE) == 0) {
        error_reason = "The daemon could not understand the app's request.";
        error_fix = "Restart the app; update app and daemon to matching versions if it repeats.";
    } else if (strcmp(code, MW_IPC_CODE_UNKNOWN_COMMAND) == 0 ||
               strcmp(code, MW_IPC_CODE_VERSION_MISMATCH) == 0) {
        error_reason = "The app and daemon versions do not match.";
        error_fix = "Restart both, or update them to the same version.";
    } else if (strcmp(code, MW_IPC_CODE_TOO_MANY_SUBSCRIBERS) == 0) {
        error_reason = "The daemon has too many open clients.";
        error_fix = "Close extra app windows or restart the daemon.";
    } else if (strcmp(code, MW_IPC_CODE_DAEMON_UNREACHABLE) == 0) {
        error_reason = "The daemon is not running or its socket is unreachable.";
        error_fix = "Start the daemon service and check the socket permissions.";
    } else if (strcmp(code, MW_IPC_CODE_DAEMON_NO_ANSWER) == 0) {
        error_reason = "The daemon did not answer in time.";
        error_fix = "Check the event log for a busy or hung daemon, then retry.";
    } else if (strcmp(code, MW_IPC_CODE_BAD_REPLY) == 0) {
        error_reason = "The daemon sent a reply the app could not read.";
        error_fix = "Restart app and daemon; update them to matching versions.";
    } else if (strcmp(code, MW_IPC_CODE_COMMAND_NOT_ALLOWED) == 0) {
        error_reason = "The browser native host is not allowed to send that command.";
        error_fix = "Use the desktop UI or CLI for that action.";
    } else {
        error_reason = "The daemon rejected the request.";
        error_fix = "Check the event log, correct the input or service state, then try again.";
    }
}

static int has_error_reply(const char *code, const char *message)
{
    if (!code || !code[0])
        return 0;
    if (strcmp(code, MW_IPC_CODE_FAILED) == 0 &&
        (!message || !message[0]))
        return 0;
    return 1;
}

static void format_error_into(char *out, size_t cap, const char *code,
                              const char *message)
{
    if (!out || cap == 0)
        return;
    pick_error_text(code, message);
    (void)snprintf(out, cap, "%s Fix: %s", error_reason, error_fix);
}

const char *daemon_client_explain_error(const char *code, const char *message)
{
    if (!has_error_reply(code, message))
        code = MW_IPC_CODE_FAILED;
    format_error_into(error_notice_buf, sizeof error_notice_buf, code,
                      message ? message : "unknown daemon error");
    return error_notice_buf;
}

const char *daemon_client_error_into(char *buf, size_t cap,
                                     const char *fallback)
{
    if (!has_error_reply(last_daemon_code, last_daemon_message))
        return fallback;
    format_error_into(buf, cap, last_daemon_code, last_daemon_message);
    return buf && cap > 0 ? buf : fallback;
}

const char *daemon_client_format_error(const char *code, const char *message,
                                       char *buf, size_t cap,
                                       const char *fallback)
{
    if (!has_error_reply(code, message))
        return fallback;
    format_error_into(buf, cap, code, message);
    return buf && cap > 0 ? buf : fallback;
}

const char *daemon_client_last_reply_code(void)
{
    return last_daemon_code;
}

const char *daemon_client_last_reply_message(void)
{
    return last_daemon_message;
}

void daemon_client_clear_error_reply(void)
{
    last_daemon_code[0] = '\0';
    last_daemon_message[0] = '\0';
}

const char *daemon_client_error_notice(void)
{
    if (!last_daemon_code[0] && !last_daemon_message[0])
        return NULL;
    if (!last_daemon_message[0] &&
        strcmp(last_daemon_code, MW_IPC_CODE_FAILED) == 0)
        return NULL;
    return daemon_client_explain_error(last_daemon_code, last_daemon_message);
}


/* Per-stage timeout for the next IPC operation, capped by the active cycle's
 * per-stage limit and remaining whole-cycle budget. Returns -1 once the
 * budget is exhausted so no further daemon work starts after that. */
static int call_timeout(int limit_ms)
{
    int timeout = limit_ms > 0 ? limit_ms : MW_UI_ACTION_TIMEOUT_MS;
    uint64_t now, remain;

    if (!cycle_active)
        return timeout;
    now = mw_mono_ms();
    if (now >= cycle_deadline_ms) {
        last_error = MW_ERR_TIMEOUT;
        return -1;
    }
    remain = cycle_deadline_ms - now;
    if (cycle_timeout_ms < timeout)
        timeout = cycle_timeout_ms;
    if (remain < (uint64_t)timeout)
        timeout = (int)remain;
    if (timeout <= 0) {
        last_error = MW_ERR_TIMEOUT;
        return -1;
    }
    return timeout;
}

/* Sends one request over a fresh connection and parses the reply. Returns 1
 * when the daemon said ok, -1 when it rejected the command, and 0 when it could
 * not be reached or the reply was malformed. */
static int call_daemon_timeout(const char *socket_path, const char *request,
                               uint64_t expected_id, int limit_ms,
                               mw_json_obj *reply)
{
    const void *body = NULL;
    size_t len = 0;
    mw_ipc_conn *conn = NULL;
    uint64_t id, ok;
    mw_err rc;
    int timeout;

    if (!cycle_active)
        last_error = MW_OK;
    else if (last_error != MW_OK)
        return 0;
    last_daemon_code[0] = '\0';
    last_daemon_message[0] = '\0';
    timeout = call_timeout(limit_ms);
    if (timeout < 0)
        return 0;
    rc = mw_ipc_client_connect_timeout(socket_path, timeout, &conn);
    if (rc != MW_OK) {
        last_error = rc;
        return 0;
    }
    timeout = call_timeout(limit_ms);
    if (timeout < 0) {
        mw_ipc_conn_close(conn);
        return 0;
    }
    (void)mw_ipc_conn_set_timeout_ms(conn, timeout);
    rc = mw_ipc_conn_send(conn, request, strlen(request));
    if (rc == MW_OK) {
        timeout = call_timeout(limit_ms);
        if (timeout < 0) {
            mw_ipc_conn_close(conn);
            return 0;
        }
        (void)mw_ipc_conn_set_timeout_ms(conn, timeout);
        rc = mw_ipc_conn_recv(conn, &body, &len);
    }
    if (rc == MW_OK)
        rc = mw_json_parse(body, len, reply);
    mw_ipc_conn_close(conn);
    if (rc != MW_OK) {
        last_error = rc;
        return 0;
    }
    if (!mw_json_uint(reply, MW_IPC_F_ID, &id) || id != expected_id ||
        !mw_json_uint(reply, MW_IPC_F_OK, &ok)) {
        last_error = MW_ERR_PARSE;
        return 0;
    }
    if (ok != 1) {
        const char *code = mw_json_str(reply, MW_IPC_F_CODE);
        const char *msg = mw_json_str(reply, MW_IPC_F_ERROR);

        (void)snprintf(last_daemon_code, sizeof last_daemon_code, "%s",
                       code && code[0] ? code : MW_IPC_CODE_FAILED);
        (void)snprintf(last_daemon_message, sizeof last_daemon_message, "%s",
                       msg ? msg : "");
    }
    return ok == 1 ? 1 : -1;
}

static int call_daemon(const char *socket_path, const char *request,
                       uint64_t expected_id, mw_json_obj *reply)
{
    return call_daemon_timeout(socket_path, request, expected_id, 0, reply);
}

ui_link_state ui_link_state_of(const dashboard_state *d)
{
    if (!d)
        return UI_LINK_CHECKING;
    if (!d->status_checked)
        return d->link_state == UI_LINK_CONNECTING ? UI_LINK_CONNECTING
                                                   : UI_LINK_CHECKING;
    if (d->version_mismatch || d->link_state == UI_LINK_VERSION_MISMATCH)
        return UI_LINK_VERSION_MISMATCH;
    if (d->connected)
        return UI_LINK_CONNECTED;
    switch (d->link_state) {
    case UI_LINK_PERMISSION_DENIED:
    case UI_LINK_UNRESPONSIVE:
    case UI_LINK_CONNECTION_FAILED:
    case UI_LINK_NOT_RUNNING:
        return d->link_state;
    default:
        /* Legacy/demo disconnected state, or a failure before status. */
        return UI_LINK_NOT_RUNNING;
    }
}

int ui_link_is_due(const dashboard_state *d, double now)
{
    if (!d || d->connected)
        return 1;
    if (d->link_state <= UI_LINK_CONNECTING)
        return 1;
    return d->link_retry_at <= 0.0 || now + 1e-9 >= d->link_retry_at;
}

double ui_updated_age(const dashboard_state *d, double now)
{
    double age;

    if (!d || !d->have_updated)
        return 0.0;
    age = now - d->last_updated;
    return age > 0.0 ? age : 0.0;
}

int ui_data_stale(const dashboard_state *d, double now)
{
    return d && d->have_updated &&
           ui_updated_age(d, now) >= MW_UI_STALE_AFTER_SEC;
}

/* Copies src into dst only if it fits (including the NUL). */
static int copy_text(char *dst, size_t cap, const char *src)
{
    int n;

    if (!dst || cap == 0 || !src)
        return 0;
    n = snprintf(dst, cap, "%s", src);
    return n >= 0 && (size_t)n < cap;
}

/* True when FLAG appears as one comma-separated token in the status reply's
 * flag_overrides field (D4). Exact token match so --allow does not match
 * --allow-lan. */
int flag_overridden(const mw_json_obj *status, const char *flag)
{
    const char *list, *p;
    size_t flen;

    if (!status || !flag || !flag[0])
        return 0;
    list = mw_json_str(status, MW_IPC_F_FLAG_OVERRIDES);
    if (!list)
        return 0;
    flen = strlen(flag);
    p = list;
    while (*p) {
        const char *end = strchr(p, ',');
        size_t n = end ? (size_t)(end - p) : strlen(p);

        if (n == flen && strncmp(p, flag, flen) == 0)
            return 1;
        if (!end)
            break;
        p = end + 1;
    }
    return 0;
}

/* Version handshake (D1): sends the client's protocol version and compares
 * the daemon's protocol and product version with this build. Returns 1 when
 * compatible, -1 when versions differ, and 0 when the daemon is unreachable
 * or the reply is malformed. When non-NULL, daemon_version receives the
 * reported version on a readable reply. */
int read_hello(const char *socket_path, char *daemon_version, size_t cap)
{
    char request[128];
    mw_json_obj reply;
    uint64_t protocol = 0;
    const char *version;
    int rc;
    int n;

    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":51,\"" MW_IPC_F_CMD "\":\""
                 MW_IPC_CMD_HELLO "\",\"" MW_IPC_F_PROTOCOL "\":%d}",
                 (int)MW_IPC_PROTO_VERSION);
    if (n < 0 || (size_t)n >= sizeof request)
        return 0;
    rc = call_daemon(socket_path, request, 51, &reply);
    if (rc == 0)
        return 0;
    version = mw_json_str(&reply, MW_IPC_F_VERSION);
    if (!version || !mw_json_uint(&reply, MW_IPC_F_PROTOCOL, &protocol)) {
        const char *err = mw_json_str(&reply, MW_IPC_F_ERROR);

        /* A daemon predating the handshake answers "unknown command"; that
         * is a version mismatch, not an unreachable daemon. */
        if (rc < 0 && err && strcmp(err, MW_IPC_ERR_UNKNOWN_COMMAND) == 0)
            return -1;
        return 0;
    }
    if (daemon_version && cap > 0)
        (void)copy_text(daemon_version, cap, version);
    if (protocol != (uint64_t)MW_IPC_PROTO_VERSION ||
        strcmp(version, mw_version()) != 0)
        return -1;
    return rc == 1 ? 1 : 0;
}

int read_status(const char *socket_path, mw_json_obj *status)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":1,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_STATUS "\"}";
    uint64_t pid;
    const char *state, *version;

    if (call_daemon(socket_path, request, 1, status) != 1 ||
        !mw_json_uint(status, MW_IPC_F_PID, &pid) || pid == 0)
        return 0;

    state = mw_json_str(status, MW_IPC_F_STATUS);
    version = mw_json_str(status, MW_IPC_F_VERSION);
    if (!state || strcmp(state, "running") != 0 || !version || !version[0])
        return 0;
    return 1;
}

int read_events(const char *socket_path, char *events, size_t capacity)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":3,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_EVENTS "\"}";
    mw_json_obj parsed;
    const char *value;

    if (!events || capacity == 0)
        return 0;
    if (call_daemon(socket_path, request, 3, &parsed) != 1)
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_EVENTS);
    if (!value || strlen(value) >= capacity)
        return 0;
    memcpy(events, value, strlen(value) + 1);
    return 1;
}

/* The unsafe-moments list (M5.11) is plain text, one period per line:
 * "<start>|<end>|<cause>" in epoch seconds, end 0 while ongoing. Same shape
 * as the event tail, so the page parses it the same way. */
int read_unsafe_periods(const char *socket_path, char *periods,
                        size_t capacity)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":11,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_UNSAFE_PERIODS "\"}";
    mw_json_obj parsed;
    const char *value;

    if (!periods || capacity == 0)
        return 0;
    if (call_daemon(socket_path, request, 11, &parsed) != 1)
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_PERIODS);
    if (!value || strlen(value) >= capacity)
        return 0;
    memcpy(periods, value, strlen(value) + 1);
    return 1;
}

/* Upper bound on pages, so a broken daemon can never loop forever. Each page
 * carries at least one complete line, so this allows ~a million lines. */
#define MW_EXPORT_MAX_PAGES 100000
#ifdef _WIN32
#define MW_UI_EXPORT_MAX_BYTES (64u * 1024u * 1024u)

struct win_export_buf {
    char *data;
    size_t len;
    size_t cap;
};

static int export_buf_append(struct win_export_buf *b, const char *s,
                             size_t n)
{
    size_t need;
    char *next;

    if (n > MW_UI_EXPORT_MAX_BYTES || b->len > MW_UI_EXPORT_MAX_BYTES - n)
        return 0;
    need = b->len + n + 1;
    if (need > b->cap) {
        size_t cap = b->cap ? b->cap : 4096;

        while (cap < need)
            cap *= 2;
        if (cap > MW_UI_EXPORT_MAX_BYTES + 1)
            cap = MW_UI_EXPORT_MAX_BYTES + 1;
        next = realloc(b->data, cap);
        if (!next)
            return 0;
        b->data = next;
        b->cap = cap;
    }
    if (n > 0)
        memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 1;
}

static int export_buf_init(struct win_export_buf *b)
{
    memset(b, 0, sizeof *b);
    return export_buf_append(b, "", 0);
}

static int win_export_write_file(const char *out_path,
                                 const struct win_export_buf *b)
{
    static volatile LONG temp_seq;
    wchar_t wout[1400], wtmp[1450];
    char tmp[1400];
    HANDLE h = INVALID_HANDLE_VALUE;
    size_t off = 0;
    int attempt, ok = 0;

    if (!out_path || !out_path[0])
        return 0;
    if (mw_win_utf8_to_wide(out_path, wout,
                            sizeof wout / sizeof wout[0]) != MW_OK)
        return 0;
    {
        DWORD attrs = GetFileAttributesW(wout);

        if (attrs != INVALID_FILE_ATTRIBUTES &&
            (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            return 0;
    }
    for (attempt = 0; attempt < 16; attempt++) {
        LONG n = InterlockedIncrement(&temp_seq);

        if (snprintf(tmp, sizeof tmp, "%s.tmp.%lu.%lu.%ld", out_path,
                     (unsigned long)GetCurrentProcessId(),
                     (unsigned long)GetCurrentThreadId(), (long)n) >=
            (int)sizeof tmp)
            return 0;
        if (mw_win_utf8_to_wide(tmp, wtmp,
                                sizeof wtmp / sizeof wtmp[0]) != MW_OK)
            return 0;
        h = CreateFileW(wtmp, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                        FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE)
            break;
        if (GetLastError() != ERROR_FILE_EXISTS)
            return 0;
    }
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    while (off < b->len) {
        size_t left = b->len - off;
        DWORD want = left > 0x40000000u ? 0x40000000u : (DWORD)left;
        DWORD wrote = 0;

        if (!WriteFile(h, b->data + off, want, &wrote, NULL) || wrote == 0)
            goto done;
        off += wrote;
    }
    if (!FlushFileBuffers(h))
        goto done;
    CloseHandle(h);
    h = INVALID_HANDLE_VALUE;
    if (!MoveFileExW(wtmp, wout,
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        goto done;
    ok = 1;
done:
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    if (!ok) {
        wchar_t wtmp2[1450];

        if (mw_win_utf8_to_wide(tmp, wtmp2,
                                sizeof wtmp2 / sizeof wtmp2[0]) == MW_OK)
            (void)DeleteFileW(wtmp2);
    }
    return ok;
}

int export_events(const char *socket_path, const char *out_path)
{
    struct win_export_buf b;
    char request[128];
    uint64_t offset = 0;
    int pages = 0;
    int ok = 0;

    if (!socket_path || !out_path || !out_path[0])
        return 0;
    if (!export_buf_init(&b))
        return 0;
    for (;;) {
        mw_json_obj parsed;
        const char *chunk;
        uint64_t next;
        size_t clen;
        int n;

        if (pages++ >= MW_EXPORT_MAX_PAGES)
            goto done;
        n = snprintf(request, sizeof request,
                     "{\"" MW_IPC_F_ID "\":10,\"" MW_IPC_F_CMD "\":\""
                     MW_IPC_CMD_EVENTS_EXPORT "\",\"" MW_IPC_F_OFFSET
                     "\":%llu}",
                     (unsigned long long)offset);
        if (n < 0 || (size_t)n >= sizeof request)
            goto done;
        if (call_daemon(socket_path, request, 10, &parsed) != 1)
            goto done;
        chunk = mw_json_str(&parsed, MW_IPC_F_CHUNK);
        if (!chunk || !mw_json_uint(&parsed, MW_IPC_F_NEXT, &next) ||
            next < offset || next > offset + MW_JSON_STR_MAX)
            goto done;
        clen = strlen(chunk);
        if (clen == 0) {
            if (next != offset)
                goto done;
            break;
        }
        if (next != offset + clen)
            goto done;
        if (!export_buf_append(&b, chunk, clen))
            goto done;
        offset = next;
    }
    if (!win_export_write_file(out_path, &b))
        goto done;
    ok = 1;
done:
    if (b.data) {
        mw_memzero(b.data, b.cap);
        free(b.data);
    }
    return ok;
}

int export_sites(const history_state *history, const char *out_path)
{
    struct win_export_buf b;
    size_t i;
    int ok = 0;

    if (!history || !out_path || !out_path[0])
        return 0;
    if (!export_buf_init(&b))
        return 0;
    for (i = 0; i < history->sites_count; i++) {
        char line[MW_HISTORY_HOST_MAX + MW_HISTORY_IP_MAX + 8];
        int n = snprintf(line, sizeof line, "%s\t%s\n",
                         history->sites[i].host, history->sites[i].ip);

        if (n < 0 || (size_t)n >= sizeof line ||
            !export_buf_append(&b, line, (size_t)n))
            goto done;
    }
    if (!win_export_write_file(out_path, &b))
        goto done;
    ok = 1;
done:
    if (b.data) {
        mw_memzero(b.data, b.cap);
        free(b.data);
    }
    return ok;
}
#else

static int write_all_ui(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, buf, len);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return 0;
        }
        if (n == 0)
            return 0;
        buf += (size_t)n;
        len -= (size_t)n;
    }
    return 1;
}

int export_events(const char *socket_path, const char *out_path)
{
    char tmp[1024];
    char request[128];
    uint64_t offset = 0;
    int pages = 0;
    int fd = -1;
    int ok = 0;

    if (!socket_path || !out_path || !out_path[0])
        return 0;
    if (snprintf(tmp, sizeof tmp, "%s.tmp.%ld", out_path,
                 (long)getpid()) >= (int)sizeof tmp)
        return 0;
    /* Fresh O_EXCL file at mode 0600; no chmod needed. A stale temp from a
     * crashed run (same pid) would block exports forever, so one retry
     * after removing it. */
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0 && errno == EEXIST) {
        (void)unlink(tmp);
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    }
    if (fd < 0)
        return 0;

    for (;;) {
        mw_json_obj parsed;
        const char *chunk;
        uint64_t next;
        size_t clen;
        int n;

        if (pages++ >= MW_EXPORT_MAX_PAGES)
            goto done;
        n = snprintf(request, sizeof request,
                     "{\"" MW_IPC_F_ID "\":10,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_EVENTS_EXPORT "\","
                     "\"" MW_IPC_F_OFFSET "\":%llu}",
                     (unsigned long long)offset);
        if (n < 0 || (size_t)n >= sizeof request)
            goto done;
        if (call_daemon(socket_path, request, 10, &parsed) != 1)
            goto done;
        chunk = mw_json_str(&parsed, MW_IPC_F_CHUNK);
        if (!chunk || !mw_json_uint(&parsed, MW_IPC_F_NEXT, &next) ||
            next < offset || next > offset + MW_JSON_STR_MAX)
            goto done;
        clen = strlen(chunk);
        /* Only an empty page means EOF: a short page also happens when the
         * daemon's window ends mid-line, so treating one as the tail would
         * silently truncate the export. */
        if (clen == 0) {
            if (next != offset)
                goto done;
            break;
        }
        if (next != offset + clen)
            goto done; /* daemon's cursor must match what it sent us */
        if (!write_all_ui(fd, chunk, clen))
            goto done;
        offset = next;
    }
    if (fsync(fd) != 0)
        goto done;
    if (close(fd) != 0) {
        fd = -1;
        goto done;
    }
    fd = -1;
    if (rename(tmp, out_path) != 0)
        goto done;
    ok = 1;

 done:
    if (fd >= 0)
        close(fd);
    if (!ok)
        (void)unlink(tmp);
    return ok;
}

int export_sites(const history_state *history, const char *out_path)
{
    char tmp[1024];
    int fd = -1;
    int ok = 0;
    size_t i;

    if (!history || !out_path || !out_path[0])
        return 0;
    if (snprintf(tmp, sizeof tmp, "%s.tmp.%ld", out_path,
                 (long)getpid()) >= (int)sizeof tmp)
        return 0;
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0 && errno == EEXIST) {
        (void)unlink(tmp);
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    }
    if (fd < 0)
        return 0;
    for (i = 0; i < history->sites_count; i++) {
        char line[MW_HISTORY_HOST_MAX + MW_HISTORY_IP_MAX + 8];
        int n = snprintf(line, sizeof line, "%s\t%s\n",
                         history->sites[i].host, history->sites[i].ip);

        if (n < 0 || (size_t)n >= sizeof line ||
            !write_all_ui(fd, line, (size_t)n))
            goto done;
    }
    if (fsync(fd) != 0)
        goto done;
    if (close(fd) != 0) {
        fd = -1;
        goto done;
    }
    fd = -1;
    if (rename(tmp, out_path) != 0)
        goto done;
    ok = 1;

 done:
    if (fd >= 0)
        close(fd);
    if (!ok)
        (void)unlink(tmp);
    return ok;
}

#endif

/* Returns 1 when the daemon accepted the command, -1 when it rejected it, and
 * 0 when the daemon could not be reached or the reply was malformed. */
int send_control(const char *socket_path, const char *request,
                 uint64_t expected_id)
{
    mw_json_obj reply;

    return call_daemon(socket_path, request, expected_id, &reply);
}

int stop_background_service(const char *socket_path)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":50,\"" MW_IPC_F_CMD
                                  "\":\"" MW_IPC_CMD_SERVICE_STOP "\"}";

    return send_control(socket_path, request, 50);
}

/* load_form copies the editable settings; without it only the interface list
 * is refreshed, so typing in the form is not overwritten every second. */
int read_settings(const char *socket_path, settings_state *settings,
                  int load_form)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":4,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SETTINGS "\"}";
    mw_json_obj parsed;
    settings_state tmp;
    uint64_t interval = 0, count = 0, i;
    const char *value;

    if (!settings)
        return 0;
    if (call_daemon(socket_path, request, 4, &parsed) != 1)
        return 0;

    value = mw_json_str(&parsed, MW_IPC_F_INTERFACES);
    if (!value)
        return 0;
    tmp = *settings;
    if (!copy_text(tmp.interfaces, sizeof tmp.interfaces, value))
        return 0;
    if (!mw_json_uint(&parsed, MW_IPC_F_ENDPOINT_COUNT, &count) ||
        count > MW_ENDPOINT_MAX)
        return 0;
    tmp.endpoint_count = (int)count;
    if (!load_form) {
        *settings = tmp;
        return 1;
    }
    if (!mw_json_uint(&parsed, MW_IPC_F_INTERVAL, &interval) ||
        interval < MW_POLL_MIN_S || interval > MW_POLL_MAX_S)
        return 0;
    tmp.interval = (double)interval;
    for (i = 0; i < MW_ENDPOINT_MAX; i++) {
        const char *url = NULL;

        if (i < count) {
            char key[24];

            (void)snprintf(key, sizeof key, MW_IPC_F_ENDPOINT_PREFIX "%u", (unsigned)i);
            url = mw_json_str(&parsed, key);
            if (!url || strlen(url) >= MW_ENDPOINT_URL_MAX)
                return 0;
        }
        if (!copy_text(tmp.endpoints[i], sizeof tmp.endpoints[i],
                       url ? url : ""))
            return 0;
    }
    *settings = tmp;
    return 1;
}

int save_settings(const char *socket_path,
                  const settings_state *settings)
{
    char request[MW_UI_SETTINGS_REQUEST_MAX];
    const char *urls[MW_ENDPOINT_MAX];
    size_t count = 0, used, i, j;
    int n;

    for (i = 0; i < MW_ENDPOINT_MAX; i++) {
        const char *url = settings->endpoints[i];
        size_t len = strlen(url);

        if (len == 0)
            continue;
        if (strncmp(url, "https://", 8) != 0 || len >= MW_ENDPOINT_URL_MAX)
            return -1;
        for (j = 0; j < len; j++) {
            unsigned char ch = (unsigned char)url[j];

            if (ch <= 0x20 || ch >= 0x7f || ch == '"' || ch == '\\')
                return -1;
        }
        urls[count++] = url;
    }

    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":40,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SET_SETTINGS "\",\"" MW_IPC_F_INTERVAL "\":%d,"
                 "\"" MW_IPC_F_ENDPOINT_COUNT "\":%llu",
                 (int)settings->interval, (unsigned long long)count);
    if (n < 0 || (size_t)n >= sizeof request)
        return 0;
    used = (size_t)n;
    for (i = 0; i < count; i++) {
        n = snprintf(request + used, sizeof request - used,
                     ",\"" MW_IPC_F_ENDPOINT_PREFIX "%llu\":\"%s\"",
                     (unsigned long long)i, urls[i]);
        if (n < 0 || (size_t)n >= sizeof request - used)
            return 0;
        used += (size_t)n;
    }
    if (used + 2 > sizeof request)
        return 0;
    request[used++] = '}';
    request[used] = '\0';
    return send_control(socket_path, request, 40);
}

int first_run_needed(const dashboard_state *d)
{
    return d && d->connected && d->settings.ok &&
           d->settings.endpoint_count == 0;
}

int exempted(const kill_switch_settings_state *settings,
             const char *name)
{
    size_t i;

    for (i = 0; i < settings->exempt_count; i++) {
        if (strcmp(settings->exempt[i], name) == 0)
            return 1;
    }
    return 0;
}

void set_exempt(kill_switch_settings_state *settings, const char *name,
                int exempt)
{
    size_t i;

    for (i = 0; i < settings->exempt_count; i++) {
        if (strcmp(settings->exempt[i], name) != 0)
            continue;
        if (!exempt) {
            settings->exempt_count--;
            memcpy(settings->exempt[i], settings->exempt[settings->exempt_count],
                   MW_NFT_IFNAME_MAX);
            settings->exempt[settings->exempt_count][0] = '\0';
        }
        return;
    }
    if (exempt && settings->exempt_count < MW_NFT_MAX_EXEMPT) {
        (void)snprintf(settings->exempt[settings->exempt_count],
                       MW_NFT_IFNAME_MAX, "%s", name);
        settings->exempt_count++;
    }
}

int read_kill_switch_settings(const char *socket_path,
                              kill_switch_settings_state *settings,
                              int load_form)
{
    static const char request[] =
        "{\"" MW_IPC_F_ID "\":6,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_KILL_SWITCH_SETTINGS "\"}";
    mw_json_obj parsed;
    kill_switch_settings_state tmp;
    uint64_t enabled, allow_lan, allow_ipv6, count, auto_resume, i;
    uint64_t exempt_count, block_on_stop, arm_at_startup;
    const char *value;

    if (!settings)
        return 0;
    if (call_daemon(socket_path, request, 6, &parsed) != 1)
        return 0;
    if (!mw_json_uint(&parsed, MW_IPC_F_ENABLED, &enabled) || enabled > 1 ||
        !mw_json_uint(&parsed, MW_IPC_F_ALLOW_LAN, &allow_lan) || allow_lan > 1 ||
        !mw_json_uint(&parsed, MW_IPC_F_ALLOW_IPV6_TUNNEL, &allow_ipv6) ||
        allow_ipv6 > 1 || !mw_json_uint(&parsed, MW_IPC_F_PIN_COUNT, &count) ||
        count > MW_NFT_MAX_PINS ||
        !mw_json_uint(&parsed, MW_IPC_F_EXEMPT_COUNT, &exempt_count) ||
        exempt_count > MW_NFT_MAX_EXEMPT ||
        !mw_json_uint(&parsed, MW_IPC_F_AUTO_RESUME, &auto_resume) ||
        auto_resume > MW_KS_AUTO_RESUME_MAX)
        return 0;
    if (mw_json_str(&parsed, MW_IPC_F_BLOCK_ON_STOP) != NULL)
        return 0;
    if (!mw_json_uint(&parsed, MW_IPC_F_BLOCK_ON_STOP, &block_on_stop))
        block_on_stop = 0;
    if (block_on_stop > 1)
        return 0;
    if (mw_json_str(&parsed, MW_IPC_F_ARM_AT_STARTUP) != NULL)
        return 0;
    if (!mw_json_uint(&parsed, MW_IPC_F_ARM_AT_STARTUP, &arm_at_startup))
        arm_at_startup = 0;
    if (arm_at_startup > 1)
        return 0;
    if (!load_form) {
        settings->ok = 1;
        return 1;
    }
    tmp = *settings;
    tmp.ok = 1;
    tmp.enabled = (int)enabled;
    tmp.arm_at_startup = (int)arm_at_startup;
    tmp.block_on_stop = (int)block_on_stop;
    tmp.allow_lan = (int)allow_lan;
    tmp.allow_ipv6_tunnel = (int)allow_ipv6;
    tmp.pin_count = (size_t)count;
    tmp.auto_resume = (double)auto_resume;
    value = mw_json_str(&parsed, MW_IPC_F_EXPECTED);
    if (!value || !copy_text(tmp.expected, sizeof tmp.expected, value))
        return 0;
    for (i = 0; i < MW_NFT_MAX_PINS; i++) {
        char key[16];

        tmp.pins[i][0] = '\0';
        if (i < count) {
            (void)snprintf(key, sizeof key, MW_IPC_F_PIN_PREFIX "%llu", (unsigned long long)i);
            value = mw_json_str(&parsed, key);
            if (!value ||
                !copy_text(tmp.pins[i], sizeof tmp.pins[i], value))
                return 0;
        }
    }
    tmp.exempt_count = (size_t)exempt_count;
    for (i = 0; i < MW_NFT_MAX_EXEMPT; i++) {
        char key[16];

        tmp.exempt[i][0] = '\0';
        if (i < exempt_count) {
            (void)snprintf(key, sizeof key, MW_IPC_F_EXEMPT_PREFIX "%llu",
                           (unsigned long long)i);
            value = mw_json_str(&parsed, key);
            if (!value || !mw_nft_ifname_valid(value) ||
                !copy_text(tmp.exempt[i], sizeof tmp.exempt[i], value))
                return 0;
        }
    }
    *settings = tmp;
    return 1;
}

int write_kill_switch_settings(const char *socket_path,
                               const kill_switch_settings_state *settings)
{
    char request[1024];
    size_t used;
    size_t i;
    int n;

    if (settings->enabled) {
        mw_public_ip ip;
        if (mw_ip_parse(settings->expected, strlen(settings->expected), &ip) != MW_OK)
            return -1;
    }
    for (i = 0; i < settings->pin_count; i++) {
        mw_nft_pin pin;
        if (mw_nft_pin_parse(settings->pins[i], &pin) != MW_OK)
            return -1;
    }
    for (i = 0; i < settings->exempt_count; i++) {
        if (!mw_nft_ifname_valid(settings->exempt[i]))
            return -1;
    }

    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":41,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SET_KILL_SWITCH "\","
                 "\"" MW_IPC_F_ENABLED "\":%d,\"" MW_IPC_F_EXPECTED "\":\"%s\","
                 "\"" MW_IPC_F_ARM_AT_STARTUP "\":%d,"
                 "\"" MW_IPC_F_ALLOW_LAN "\":%d,\"" MW_IPC_F_ALLOW_IPV6_TUNNEL "\":%d,"
                 "\"" MW_IPC_F_BLOCK_ON_STOP "\":%d,"
                 "\"" MW_IPC_F_PIN_COUNT "\":%llu,\"" MW_IPC_F_EXEMPT_COUNT "\":%llu,\"" MW_IPC_F_AUTO_RESUME "\":%d",
                 settings->enabled, settings->expected,
                 settings->arm_at_startup ? 1 : 0,
                 settings->allow_lan, settings->allow_ipv6_tunnel,
                 settings->block_on_stop ? 1 : 0,
                 (unsigned long long)settings->pin_count,
                 (unsigned long long)settings->exempt_count,
                 (int)settings->auto_resume);
    if (n < 0 || (size_t)n >= sizeof request)
        return 0;
    used = (size_t)n;
    for (i = 0; i < settings->pin_count; i++) {
        n = snprintf(request + used, sizeof request - used,
                     ",\"" MW_IPC_F_PIN_PREFIX "%llu\":\"%s\"",
                     (unsigned long long)i, settings->pins[i]);
        if (n < 0 || (size_t)n >= sizeof request - used)
            return 0;
        used += (size_t)n;
    }
    for (i = 0; i < settings->exempt_count; i++) {
        n = snprintf(request + used, sizeof request - used,
                     ",\"" MW_IPC_F_EXEMPT_PREFIX "%llu\":\"%s\"",
                     (unsigned long long)i, settings->exempt[i]);
        if (n < 0 || (size_t)n >= sizeof request - used)
            return 0;
        used += (size_t)n;
    }
    if (used + 2 > sizeof request)
        return 0;
    request[used++] = '}';
    request[used] = '\0';
    return send_control(socket_path, request, 41);
}

/* The reconnect form is one argument per line, so a line break is kept
 * exactly and spaces inside a line stay in that argument. */
static int split_args(char *text, char *args[], size_t max)
{
    size_t count = 0;
    char *line = text;

    while (line && *line) {
        char *nl = strchr(line, '\n');
        char *start = line;
        size_t len, i;

        if (nl)
            *nl = '\0';
        while (*start == ' ' || *start == '\t')
            start++;
        len = strlen(start);
        while (len > 0 && (start[len - 1] == ' ' || start[len - 1] == '\t' ||
                           start[len - 1] == '\r'))
            start[--len] = '\0';
        if (len > 0) {
            for (i = 0; i < len; i++) {
                unsigned char ch = (unsigned char)start[i];

                /* Same rule as the other writers: this keeps JSON
                 * metacharacters out, and the daemon validates again. */
                if (ch < 0x20 || ch >= 0x7f || ch == '"' || ch == '\\')
                    return -1;
            }
            if (count == max || len >= MW_RECONNECT_ARG_MAX)
                return -1;
            args[count++] = start;
        }
        line = nl ? nl + 1 : NULL;
    }
    return (int)count;
}

int read_reconnect_settings(const char *socket_path,
                            reconnect_settings_state *s, int load_form)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":35,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_RECONNECT_SETTINGS "\"}";
    mw_json_obj parsed;
    reconnect_settings_state tmp;
    uint64_t enabled, argc, attempts, last_ok, last_age, i;
    const char *value;

    if (!s)
        return 0;
    if (call_daemon(socket_path, request, 35, &parsed) != 1)
        return 0;
    if (!mw_json_uint(&parsed, MW_IPC_F_ENABLED, &enabled) || enabled > 1 ||
        !mw_json_uint(&parsed, MW_IPC_F_ARGC, &argc) ||
        argc > MW_RECONNECT_MAX_ARGS ||
        !mw_json_uint(&parsed, MW_IPC_F_ATTEMPTS, &attempts) ||
        !mw_json_uint(&parsed, MW_IPC_F_LAST_OK, &last_ok) || last_ok > 1 ||
        !mw_json_uint(&parsed, MW_IPC_F_LAST_AGE, &last_age))
        return 0;
    if (!load_form) {
        s->ok = 1;
        return 1;
    }
    tmp = *s;
    tmp.ok = 1;
    tmp.enabled = (int)enabled;
    tmp.attempts = (unsigned)attempts;
    tmp.last_ok = (int)last_ok;
    tmp.last_age = last_age;
    tmp.command[0] = '\0';
    for (i = 0; i < argc; i++) {
        char key[24];
        size_t used = strlen(tmp.command);
        int n;

        (void)snprintf(key, sizeof key, MW_IPC_F_ARG_PREFIX "%llu", (unsigned long long)i);
        value = mw_json_str(&parsed, key);
        if (!value)
            return 0;
        n = snprintf(tmp.command + used, sizeof tmp.command - used, "%s%s",
                     i == 0 ? "" : "\n", value);
        if (n < 0 || (size_t)n >= sizeof tmp.command - used)
            return 0;
    }
    *s = tmp;
    return 1;
}

int write_reconnect_settings(const char *socket_path,
                             const reconnect_settings_state *s)
{
    char text[sizeof s->command];
    char request[2048];
    char *args[MW_RECONNECT_MAX_ARGS];
    size_t used;
    size_t i;
    int count, n;

    if (!s || strlen(s->command) >= sizeof text)
        return -1;
    memcpy(text, s->command, strlen(s->command) + 1);
    count = split_args(text, args, MW_RECONNECT_MAX_ARGS);
    if (count < 0 || (s->enabled && count == 0))
        return -1;
    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":42,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SET_RECONNECT "\",\"" MW_IPC_F_ENABLED "\":%d,"
                 "\"" MW_IPC_F_ARGC "\":%d",
                 s->enabled, count);
    if (n < 0 || (size_t)n >= sizeof request)
        return 0;
    used = (size_t)n;
    for (i = 0; i < (size_t)count; i++) {
        n = snprintf(request + used, sizeof request - used,
                     ",\"" MW_IPC_F_ARG_PREFIX "%llu\":\"%s\"",
                     (unsigned long long)i, args[i]);
        if (n < 0 || (size_t)n >= sizeof request - used)
            return 0;
        used += (size_t)n;
    }
    if (used + 2 > sizeof request)
        return 0;
    request[used++] = '}';
    request[used] = '\0';
    return send_control(socket_path, request, 42);
}

int run_reconnect(const char *socket_path)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":36,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_RECONNECT_RUN "\"}";
    mw_json_obj reply;
    uint64_t exit_ok;

    if (call_daemon_timeout(socket_path, request, 36,
                            MW_UI_RECONNECT_TIMEOUT_MS, &reply) != 1 ||
        !mw_json_uint(&reply, MW_IPC_F_EXIT_OK, &exit_ok) || exit_ok > 1)
        return -1;
    return exit_ok == 1 ? 1 : 0;
}

int read_dns_settings(const char *socket_path, dns_settings_state *s,
                      int load_form)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":7,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_DNS_SETTINGS "\"}";
    mw_json_obj parsed;
    dns_settings_state tmp;
    uint64_t enabled, mode, listening, takeover;
    uint64_t num;
    const char *value;

    if (!s)
        return 0;
    if (call_daemon(socket_path, request, 7, &parsed) != 1)
        return 0;
    if (!mw_json_uint(&parsed, MW_IPC_F_ENABLED, &enabled) || enabled > 1 ||
        !mw_json_uint(&parsed, MW_IPC_F_MODE, &mode) || mode > 2 ||
        !mw_json_uint(&parsed, MW_IPC_F_LISTENING, &listening) || listening > 1 ||
        !mw_json_uint(&parsed, MW_IPC_F_TAKEOVER, &takeover) || takeover > 1)
        return 0;
    tmp = *s;
    tmp.ok = 1;
    tmp.listening = (int)listening;
    if (mw_json_uint(&parsed, MW_IPC_F_RESOLVCONF_STATE, &num) && num <= 2)
        tmp.resolvconf_state = (int)num;
    if (mw_json_uint(&parsed, MW_IPC_F_NM_STATE, &num) && num <= 4)
        tmp.nm_state = (int)num;
    if (mw_json_uint(&parsed, MW_IPC_F_RESOLVED_STATE, &num) && num <= 4)
        tmp.resolved_state = (int)num;
    if (mw_json_uint(&parsed, MW_IPC_F_TAKEOVER_ACTIVE, &num) && num <= 1)
        tmp.takeover_active = (int)num;
    value = mw_json_str(&parsed, MW_IPC_F_TAKEOVER_STATE);
    if (!value)
        value = "ok";
    if (!copy_text(tmp.takeover_state, sizeof tmp.takeover_state, value))
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_ACTIVE_CONFIG);
    if (!copy_text(tmp.active_config, sizeof tmp.active_config,
                   value ? value : ""))
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_LAST_ERROR);
    if (!copy_text(tmp.last_error, sizeof tmp.last_error, value ? value : ""))
        return 0;
    if (!load_form) {
        *s = tmp;
        return 1;
    }
    tmp.enabled = (int)enabled;
    tmp.mode = (int)mode;
    tmp.takeover = (int)takeover;
    if (mw_json_uint(&parsed, MW_IPC_F_REQUESTED_TAKEOVER, &num) && num <= 1)
        tmp.requested_takeover = (int)num;
    else
        tmp.requested_takeover = (int)takeover;
    value = mw_json_str(&parsed, MW_IPC_F_LISTEN);
    if (!value || !copy_text(tmp.listen, sizeof tmp.listen, value))
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_UPSTREAM);
    if (!value || !copy_text(tmp.upstream, sizeof tmp.upstream, value))
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_DOH);
    if (!value || !copy_text(tmp.doh, sizeof tmp.doh, value))
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_DOT);
    if (!value || !copy_text(tmp.dot, sizeof tmp.dot, value))
        return 0;
    *s = tmp;
    return 1;
}

static int dns_field_unsafe(const char *text)
{
    const unsigned char *p = (const unsigned char *)text;

    if (!p)
        return 1;
    for (; *p; p++) {
        if (*p < 0x20 || *p == 0x7f || *p == '"' || *p == '\\')
            return 1;
    }
    return 0;
}

int write_dns_settings(const char *socket_path,
                       const dns_settings_state *s)
{
    char request[1200];
    int n;

    /* The daemon validates too; this keeps JSON metacharacters and controls
     * out before building the request string. */
    if (dns_field_unsafe(s->listen) || dns_field_unsafe(s->upstream) ||
        dns_field_unsafe(s->doh) || dns_field_unsafe(s->dot))
        return -1;
    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":43,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SET_DNS "\",\"" MW_IPC_F_ENABLED "\":%d,\"" MW_IPC_F_MODE "\":%d,"
                 "\"" MW_IPC_F_TAKEOVER "\":%d,\"" MW_IPC_F_LISTEN "\":\"%s\",\"" MW_IPC_F_UPSTREAM "\":\"%s\","
                 "\"" MW_IPC_F_DOH "\":\"%s\",\"" MW_IPC_F_DOT "\":\"%s\"}",
                 s->enabled, s->mode, s->requested_takeover, s->listen,
                 s->upstream, s->doh, s->dot);
    if (n < 0 || (size_t)n >= sizeof request)
        return 0;
    return send_control(socket_path, request, 43);
}

int read_geo_settings(const char *socket_path, geo_settings_state *s,
                      int load_form)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":8,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_GEO_SETTINGS "\"}";
    mw_json_obj parsed;
    geo_settings_state tmp;
    uint64_t mode;
    const char *value;

    if (!s)
        return 0;
    if (call_daemon(socket_path, request, 8, &parsed) != 1)
        return 0;
    if (!mw_json_uint(&parsed, MW_IPC_F_MODE, &mode) || mode > 2)
        return 0;
    if (!load_form) {
        s->ok = 1;
        return 1;
    }
    tmp = *s;
    tmp.ok = 1;
    tmp.mode = (int)mode;
    value = mw_json_str(&parsed, MW_IPC_F_URL);
    if (!value || !copy_text(tmp.url, sizeof tmp.url, value))
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_PATH);
    if (!value || !copy_text(tmp.path, sizeof tmp.path, value))
        return 0;
    *s = tmp;
    return 1;
}

int write_geo_settings(const char *socket_path,
                       const geo_settings_state *s)
{
    char request[1400];
    int n;

    /* The daemon validates too; this only keeps JSON metacharacters out. */
    if (strchr(s->url, '"') || strchr(s->path, '"') ||
        strchr(s->url, '\\') || strchr(s->path, '\\'))
        return -1;
    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":44,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SET_GEO "\",\"" MW_IPC_F_MODE "\":%d,"
                 "\"" MW_IPC_F_URL "\":\"%s\",\"" MW_IPC_F_PATH "\":\"%s\"}",
                 s->mode, s->url, s->path);
    if (n < 0 || (size_t)n >= sizeof request)
        return 0;
    return send_control(socket_path, request, 44);
}

static int reputation_state_from_name(const char *name)
{
    if (!name)
        return -1;
    if (strcmp(name, "off") == 0)
        return MW_REPUTATION_OFF;
    if (strcmp(name, "unknown") == 0)
        return MW_REPUTATION_UNKNOWN;
    if (strcmp(name, "clean") == 0)
        return MW_REPUTATION_CLEAN;
    if (strcmp(name, "flagged") == 0)
        return MW_REPUTATION_FLAGGED;
    return -1;
}

int read_reputation_settings(const char *socket_path,
                             reputation_settings_state *s, int load_form)
{
    static const char request[] =
        "{\"" MW_IPC_F_ID "\":37,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_REPUTATION_SETTINGS "\"}";
    mw_json_obj parsed;
    reputation_settings_state tmp;
    uint64_t enabled, checked, age, at, count, i, running = 0;
    const char *value;
    int result;

    if (!s)
        return 0;
    if (call_daemon(socket_path, request, 37, &parsed) != 1 ||
        !mw_json_uint(&parsed, MW_IPC_F_ENABLED, &enabled) || enabled > 1 ||
        !mw_json_uint(&parsed, MW_IPC_F_COUNT, &count) ||
        count > MW_REPUTATION_SOURCES_MAX ||
        !mw_json_uint(&parsed, MW_IPC_F_CHECKED, &checked) || checked > 1 ||
        !mw_json_uint(&parsed, MW_IPC_F_AGE, &age) ||
        !mw_json_uint(&parsed, MW_IPC_F_AT, &at) ||
        (result = reputation_state_from_name(
                      mw_json_str(&parsed, MW_IPC_F_RESULT))) < 0)
        return 0;
    tmp = *s;
    tmp.ok = 1;
    /* Result fields are read-only in the form: always refresh them so an IP
     * change or endpoint wipe clears a cached verdict, without clobbering
     * unsaved edits to enabled/sources. */
    tmp.result = (mw_reputation_state)result;
    tmp.checked = (int)checked;
    tmp.last_age = age;
    tmp.at = at;
    if (mw_json_uint(&parsed, MW_IPC_F_RUNNING, &running) && running > 1)
        return 0;
    tmp.running = running != 0;
    if (load_form) {
        tmp.enabled = (int)enabled;
        tmp.sources[0] = '\0';
        for (i = 0; i < count; i++) {
            char key[24];
            size_t used = strlen(tmp.sources);
            int n;

            (void)snprintf(key, sizeof key, MW_IPC_F_URL_PREFIX "%llu", (unsigned long long)i);
            value = mw_json_str(&parsed, key);
            if (!value)
                return 0;
            n = snprintf(tmp.sources + used, sizeof tmp.sources - used,
                         "%s%s", i == 0 ? "" : "\n", value);
            if (n < 0 || (size_t)n >= sizeof tmp.sources - used)
                return 0;
        }
    }
    value = mw_json_str(&parsed, MW_IPC_F_DETAIL);
    if (!value || !copy_text(tmp.detail, sizeof tmp.detail, value))
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_IP);
    if (!value || !copy_text(tmp.ip, sizeof tmp.ip, value))
        return 0;
    *s = tmp;
    return 1;
}

int write_reputation_settings(const char *socket_path,
                              const reputation_settings_state *s)
{
    char text[sizeof s->sources];
    char request[2048];
    char *args[MW_REPUTATION_SOURCES_MAX];
    size_t used, i;
    int count, n;

    if (!s || strlen(s->sources) >= sizeof text)
        return -1;
    memcpy(text, s->sources, strlen(s->sources) + 1);
    count = split_args(text, args, MW_REPUTATION_SOURCES_MAX);
    if (count < 0 || (s->enabled && count == 0))
        return -1;
    for (i = 0; i < (size_t)count; i++) {
        if (!mw_reputation_url_valid(args[i]))
            return -1;
    }
    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":45,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SET_REPUTATION "\",\"" MW_IPC_F_ENABLED "\":%d,"
                 "\"" MW_IPC_F_COUNT "\":%d",
                 s->enabled, count);
    if (n < 0 || (size_t)n >= sizeof request)
        return 0;
    used = (size_t)n;
    for (i = 0; i < (size_t)count; i++) {
        n = snprintf(request + used, sizeof request - used,
                     ",\"" MW_IPC_F_URL_PREFIX "%llu\":\"%s\"",
                     (unsigned long long)i, args[i]);
        if (n < 0 || (size_t)n >= sizeof request - used)
            return 0;
        used += (size_t)n;
    }
    if (used + 2 > sizeof request)
        return 0;
    request[used++] = '}';
    request[used] = '\0';
    return send_control(socket_path, request, 45);
}

int run_reputation_check(const char *socket_path)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":46,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_REPUTATION_RUN "\"}";
    mw_json_obj reply;
    const char *result;

    /* The daemon answers "started" immediately and fetches afterwards; the
     * verdict arrives through the regular settings refresh, so the window
     * never waits on the network. */
    if (call_daemon(socket_path, request, 46, &reply) != 1)
        return -1;
    result = mw_json_str(&reply, MW_IPC_F_RESULT);
    return result && strcmp(result, "started") == 0 ? 1 : -1;
}

int run_ip_check(const char *socket_path)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":52,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_IP_CHECK "\"}";
    mw_json_obj reply;
    const char *result;

    /* The daemon schedules the fetch and replies immediately, so the window
     * never waits on the network; the public IP lands via refresh. */
    if (call_daemon(socket_path, request, 52, &reply) != 1)
        return -1;
    result = mw_json_str(&reply, MW_IPC_F_RESULT);
    return result && strcmp(result, "started") == 0 ? 1 : -1;
}

int read_appearance_settings(const char *socket_path,
                             appearance_settings_state *s, int load_form)
{
    static const char request[] =
        "{\"" MW_IPC_F_ID "\":9,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_APPEARANCE_SETTINGS "\"}";
    mw_json_obj parsed;
    uint64_t theme, accent, motion;

    if (!s)
        return 0;
    if (call_daemon(socket_path, request, 9, &parsed) != 1)
        return 0;
    if (!mw_json_uint(&parsed, MW_IPC_F_THEME, &theme) ||
        theme > MW_IPC_THEME_MAX ||
        !mw_json_uint(&parsed, MW_IPC_F_ACCENT, &accent) ||
        accent > MW_IPC_ACCENT_MAX ||
        !mw_json_uint(&parsed, MW_IPC_F_REDUCE_MOTION, &motion) || motion > 1)
        return 0;
    s->ok = 1;
    if (!load_form)
        return 1;
    s->theme = (int)theme;
    s->accent = (int)accent;
    s->reduce_motion = (int)motion;
    return 1;
}

int write_appearance_settings(const char *socket_path,
                              const appearance_settings_state *s)
{
    char request[160];
    int n;

    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":47,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SET_APPEARANCE "\",\"" MW_IPC_F_THEME "\":%d,"
                 "\"" MW_IPC_F_ACCENT "\":%d,\"" MW_IPC_F_REDUCE_MOTION "\":%d}",
                 s->theme, s->accent, s->reduce_motion);
    if (n < 0 || (size_t)n >= sizeof request)
        return 0;
    return send_control(socket_path, request, 47);
}

int read_profiles(const char *socket_path, profiles_state *profiles)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":27,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_PROFILES "\"}";
    mw_json_obj parsed;
    const char *value;

    if (!profiles)
        return 0;
    if (call_daemon(socket_path, request, 27, &parsed) != 1)
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_PROFILES);
    if (!value)
        return 0;
    if (mw_profiles_parse(&profiles->set, value, strlen(value)) != MW_OK)
        return 0;
    {
        size_t i;

        for (i = 0; i < profiles->set.count; i++)
            profiles->row_id[i] = (unsigned)i;
        profiles->next_id = (unsigned)profiles->set.count;
        profiles->dirty = 0;
    }
    return 1;
}

/* Sends the whole set. Returns -1 when a field is invalid locally, 0 when the
 * daemon could not be reached, and 1 when it accepted the set. */
int write_profiles(const char *socket_path, const mw_profile_set *set)
{
    char blob[MW_PROFILE_TEXT_MAX];
    char escaped[MW_PROFILE_TEXT_MAX * 2];
    char request[MW_PROFILE_TEXT_MAX * 2 + 64];
    size_t used = 0;
    size_t i, j = 0;
    int n;

    if (mw_profiles_format(set, blob, sizeof blob, &used) != MW_OK)
        return -1;
    /* Fields cannot contain JSON metacharacters (the format rejects them), so
     * only the line breaks of the text itself need escaping. */
    for (i = 0; i < used; i++) {
        if (blob[i] == '\n') {
            escaped[j++] = '\\';
            escaped[j++] = 'n';
        } else {
            escaped[j++] = blob[i];
        }
    }
    escaped[j] = '\0';

    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":28,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SET_PROFILES "\",\"" MW_IPC_F_PROFILES "\":\"%s\"}",
                 escaped);
    if (n < 0 || (size_t)n >= sizeof request)
        return 0;
    return send_control(socket_path, request, 28);
}

int read_browser_status(const char *socket_path, browser_state *browser)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":34,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_BROWSER_STATUS "\"}";
    mw_json_obj parsed;
    uint64_t mode, last_seen, contexts, visits;

    if (!browser)
        return 0;
    if (call_daemon(socket_path, request, 34, &parsed) != 1)
        return 0;
    if (!mw_json_uint(&parsed, MW_IPC_F_MODE, &mode) || mode > 3 ||
        !mw_json_uint(&parsed, MW_IPC_F_LAST_SEEN, &last_seen) ||
        !mw_json_uint(&parsed, MW_IPC_F_CONTEXTS, &contexts) ||
        !mw_json_uint(&parsed, MW_IPC_F_VISITS, &visits))
        return 0;
    browser->mode = (int)mode;
    browser->form_mode = (int)mode;
    browser->dirty = 0;
    browser->last_seen = last_seen;
    browser->contexts = contexts;
    browser->visits = visits;
    return 1;
}

int write_browser_mode(const char *socket_path, int mode)
{
    char request[96];
    int n;

    if (mode < 0 || mode > 3)
        return -1;
    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":49,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SET_BROWSER_MODE "\",\"" MW_IPC_F_MODE "\":%d}", mode);
    if (n < 0 || (size_t)n >= sizeof request)
        return 0;
    return send_control(socket_path, request, 49);
}

int read_selftest_check(const char *socket_path, uint64_t index, int drill,
                        mw_leak_check *check, uint64_t *count)
{
    char request[112];
    mw_json_obj parsed;
    const char *name, *status, *title, *detail, *fix;
    uint64_t got_index, total;
    mw_leak_check tmp;
    mw_leak_status st;
    int n;

    if (!check || !count || index > MW_LEAK_MAX)
        return 0;
    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":39,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SELFTEST "\",\"" MW_IPC_F_INDEX "\":%llu%s}",
                 (unsigned long long)index,
                 drill ? ",\"" MW_IPC_F_DRILL "\":1" : "");
    if (n < 0 || (size_t)n >= sizeof request)
        return 0;
    if (call_daemon(socket_path, request, 39, &parsed) != 1 ||
        !mw_json_uint(&parsed, MW_IPC_F_INDEX, &got_index) || got_index != index ||
        !mw_json_uint(&parsed, MW_IPC_F_COUNT, &total) || total == 0 ||
        total > MW_LEAK_MAX + 1)
        return 0;
    name = mw_json_str(&parsed, MW_IPC_F_NAME);
    status = mw_json_str(&parsed, MW_IPC_F_STATUS);
    title = mw_json_str(&parsed, MW_IPC_F_TITLE);
    detail = mw_json_str(&parsed, MW_IPC_F_DETAIL);
    fix = mw_json_str(&parsed, MW_IPC_F_FIX);
    if (!name || !status || !title || !detail || !fix)
        return 0;
    if (strcmp(status, "pass") == 0)
        st = MW_LEAK_PASS;
    else if (strcmp(status, "fail") == 0)
        st = MW_LEAK_FAIL;
    else if (strcmp(status, "warn") == 0)
        st = MW_LEAK_WARN;
    else if (strcmp(status, "skip") == 0)
        st = MW_LEAK_SKIP;
    else
        return 0;
    memset(&tmp, 0, sizeof tmp);
    if (!copy_text(tmp.name, sizeof tmp.name, name) ||
        !copy_text(tmp.title, sizeof tmp.title, title) ||
        !copy_text(tmp.detail, sizeof tmp.detail, detail) ||
        !copy_text(tmp.fix, sizeof tmp.fix, fix))
        return 0;
    tmp.status = st;
    *check = tmp;
    *count = total;
    return 1;
}

int read_apps(const char *socket_path, apps_state *apps)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":26,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_APPS "\"}";
    mw_json_obj parsed;
    const char *value;
    size_t i;

    if (!apps)
        return 0;
    if (call_daemon(socket_path, request, 26, &parsed) != 1)
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_APPS);
    if (!value)
        return 0;
    if (mw_apps_parse(&apps->set, value, strlen(value)) != MW_OK)
        return 0;
    /* Running children are kept per slot: the daemon list only changes from
     * this UI, so the order still matches while an app is running. */
    for (i = 0; i < apps->set.count; i++)
        apps->row_id[i] = (unsigned)i;
    apps->next_id = (unsigned)apps->set.count;
    apps->dirty = 0;
    return 1;
}

/* Sends the whole set. Returns -1 when a field is invalid locally, 0 when the
 * daemon could not be reached or refused the set, and 1 when it accepted. */
int write_apps(const char *socket_path, const mw_app_set *set)
{
    char blob[MW_APP_TEXT_MAX];
    char escaped[MW_APP_TEXT_MAX * 2];
    char request[MW_APP_TEXT_MAX * 2 + 64];
    size_t used = 0;
    size_t i, j = 0;
    int n;

    if (mw_apps_format(set, blob, sizeof blob, &used) != MW_OK)
        return -1;
    /* Fields cannot contain JSON metacharacters (the format rejects them), so
     * only the line breaks of the text itself need escaping. */
    for (i = 0; i < used; i++) {
        if (blob[i] == '\n') {
            escaped[j++] = '\\';
            escaped[j++] = 'n';
        } else {
            escaped[j++] = blob[i];
        }
    }
    escaped[j] = '\0';

    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":30,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SET_APPS "\",\"" MW_IPC_F_APPS "\":\"%s\"}",
                 escaped);
    if (n < 0 || (size_t)n >= sizeof request)
        return 0;
    return send_control(socket_path, request, 30);
}

int read_rules(const char *socket_path, rules_state *rules)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":12,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_RULES "\"}";
    mw_json_obj parsed;
    const char *value;
    size_t i;

    if (!rules)
        return 0;
    if (call_daemon(socket_path, request, 12, &parsed) != 1)
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_RULES);
    if (!value)
        return 0;
    if (mw_rules_parse(&rules->set, value, strlen(value)) != MW_OK)
        return 0;
    /* row ids only need to be stable within one visit; the daemon order is
     * the rule order, so index ids are enough and keep reorder simple. */
    for (i = 0; i < rules->set.count; i++)
        rules->row_id[i] = (unsigned)i;
    rules->next_id = (unsigned)rules->set.count;
    rules->dirty = 0;
    return 1;
}

/* Sends the whole set. Returns -1 when a field is invalid locally, 0 when the
 * daemon could not be reached or refused the set, and 1 when it accepted. */
int write_rules(const char *socket_path, const mw_rule_set *set)
{
    char blob[MW_RULE_TEXT_MAX];
    char escaped[MW_RULE_TEXT_MAX * 2];
    char request[MW_RULE_TEXT_MAX * 2 + 64];
    size_t used = 0;
    size_t i, j = 0;
    int n;

    if (mw_rules_format(set, blob, sizeof blob, &used) != MW_OK)
        return -1;
    /* Fields cannot contain JSON metacharacters (the format rejects them), so
     * only the line breaks of the text itself need escaping. */
    for (i = 0; i < used; i++) {
        if (blob[i] == '\n') {
            escaped[j++] = '\\';
            escaped[j++] = 'n';
        } else {
            escaped[j++] = blob[i];
        }
    }
    escaped[j] = '\0';

    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":48,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SET_RULES "\",\"" MW_IPC_F_RULES "\":\"%s\"}",
                 escaped);
    if (n < 0 || (size_t)n >= sizeof request)
        return 0;
    return send_control(socket_path, request, 48);
}

int read_history(const char *socket_path, history_state *history)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":13,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_HISTORY_STATUS "\"}";
    mw_json_obj reply;
    uint64_t locked, exists, count, has_key = 0, checks_on;

    if (call_daemon(socket_path, request, 13, &reply) != 1 ||
        !mw_json_uint(&reply, MW_IPC_F_LOCKED, &locked) ||
        !mw_json_uint(&reply, MW_IPC_F_EXISTS, &exists) ||
        !mw_json_uint(&reply, MW_IPC_F_COUNT, &count))
        return 0;
    (void)mw_json_uint(&reply, MW_IPC_F_HAS_KEY, &has_key);
    checks_on = locked ? 0 : 1;
    (void)mw_json_uint(&reply, MW_IPC_F_CHECKS_ON, &checks_on);
    history->locked = locked != 0;
    history->exists = exists != 0;
    history->has_key = has_key != 0;
    history->checks_on = checks_on != 0;
    history->count = (size_t)count;
    return 1;
}

int read_mismatch(const char *socket_path, site_mismatch *mismatch)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":17,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SITE_MISMATCHES "\"}";
    mw_json_obj reply;
    const char *site, *seen_ip, *seen_where, *now_ip, *now_where;
    uint64_t seq;

    if (call_daemon(socket_path, request, 17, &reply) != 1 ||
        !mw_json_uint(&reply, MW_IPC_F_SEQ, &seq))
        return 0;
    site = mw_json_str(&reply, MW_IPC_F_SITE);
    seen_ip = mw_json_str(&reply, MW_IPC_F_SEEN_IP);
    seen_where = mw_json_str(&reply, MW_IPC_F_SEEN_WHERE);
    now_ip = mw_json_str(&reply, MW_IPC_F_NOW_IP);
    now_where = mw_json_str(&reply, MW_IPC_F_NOW_WHERE);
    {
        site_mismatch tmp = *mismatch;

        tmp.seq = seq;
        if (!copy_text(tmp.site, sizeof tmp.site, site ? site : "") ||
            !copy_text(tmp.seen_ip, sizeof tmp.seen_ip,
                       seen_ip ? seen_ip : "") ||
            !copy_text(tmp.seen_where, sizeof tmp.seen_where,
                       seen_where ? seen_where : "") ||
            !copy_text(tmp.now_ip, sizeof tmp.now_ip, now_ip ? now_ip : "") ||
            !copy_text(tmp.now_where, sizeof tmp.now_where,
                       now_where ? now_where : ""))
            return 0;
        *mismatch = tmp;
    }
    return 1;
}

/* The passphrase is hex-encoded, matching the daemon's decoder, so it needs
 * no JSON escaping and any printable byte survives the trip. */
static int history_call(const char *socket_path, const char *cmd,
                        const char *passphrase, uint64_t id)
{
    static const char digits[] = "0123456789abcdef";
    char hex[2 * MW_HISTORY_PASS_MAX + 1];
    char request[2 * MW_HISTORY_PASS_MAX + 96];
    mw_json_obj reply;
    size_t len, i;
    int n;

    if (!passphrase)
        return -1;
    len = strlen(passphrase);
    if (len == 0 || len > MW_HISTORY_PASS_MAX)
        return -1;
    for (i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)passphrase[i];

        hex[2 * i] = digits[ch >> 4];
        hex[2 * i + 1] = digits[ch & 0x0f];
    }
    hex[2 * len] = '\0';
    n = snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":%llu,\"" MW_IPC_F_CMD "\":\"%s\",\"" MW_IPC_F_PASSPHRASE_HEX "\":\"%s\"}",
                 (unsigned long long)id, cmd, hex);
    if (n < 0 || (size_t)n >= sizeof request)
        n = 0;
    else
        n = call_daemon_timeout(socket_path, request, id,
                                MW_UI_HISTORY_TIMEOUT_MS, &reply);
    /* The encoded passphrase is still on this stack frame; do not leave it
     * behind for a core dump or a later reuse of the memory. Every path
     * after hex encoding reaches this single cleanup. */
    mw_memzero(request, sizeof request);
    mw_memzero(hex, sizeof hex);
    return n;
}

int history_unlock(const char *socket_path, const char *passphrase)
{
    return history_call(socket_path, MW_IPC_CMD_UNLOCK_HISTORY, passphrase,
                        14);
}

int history_unlock_key(const char *socket_path)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":14,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_UNLOCK_HISTORY "\",\"" MW_IPC_F_USE_KEY "\":1}";
    mw_json_obj reply;

    return call_daemon_timeout(socket_path, request, 14,
                               MW_UI_HISTORY_TIMEOUT_MS, &reply);
}

int history_create(const char *socket_path, const char *passphrase)
{
    return history_call(socket_path, MW_IPC_CMD_CREATE_HISTORY, passphrase,
                        15);
}

int history_lock(const char *socket_path)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":16,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_LOCK_HISTORY "\"}";

    return send_control(socket_path, request, 16);
}

/* A host or site name as the store keeps it; anything else would need JSON
 * escaping, and no DNS name contains it. */
static int name_ok(const char *name)
{
    size_t i;

    if (!name || !name[0] || strlen(name) >= MW_HISTORY_HOST_MAX)
        return 0;
    for (i = 0; name[i]; i++) {
        char c = name[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'))
            return 0;
    }
    return 1;
}

/* One page is "host<TAB>ip\n" per record; see reply_sites in the daemon.
 * Parses into caller-owned scratch storage so a mid-transfer timeout cannot
 * clear or mix the last complete site list. */
static int add_sites_chunk(const char *chunk, mw_history_site *sites,
                           size_t *count)
{
    const char *p = chunk;

    while (*p) {
        const char *nl = strchr(p, '\n');
        const char *tab = strchr(p, '\t');
        size_t hlen, ilen;

        if (!nl || !tab || tab > nl)
            return 0;
        hlen = (size_t)(tab - p);
        ilen = (size_t)(nl - tab - 1);
        if (hlen == 0 || hlen >= MW_HISTORY_HOST_MAX ||
            ilen >= MW_HISTORY_IP_MAX || *count >= MW_HISTORY_MAX)
            return 0;
        memcpy(sites[*count].host, p, hlen);
        sites[*count].host[hlen] = '\0';
        memcpy(sites[*count].ip, tab + 1, ilen);
        sites[*count].ip[ilen] = '\0';
        (*count)++;
        p = nl + 1;
    }
    return 1;
}

int read_sites(const char *socket_path, history_state *history)
{
    char request[128];
    mw_history_site *tmp;
    size_t count = 0;
    uint64_t offset = 0, total = 0;
    int pages = 0;

    if (!history)
        return 0;
    tmp = calloc(MW_HISTORY_MAX, sizeof *tmp);
    if (!tmp)
        return 0;
    for (;;) {
        mw_json_obj reply;
        const char *chunk;
        uint64_t next;
        int n;

        n = snprintf(request, sizeof request,
                     "{\"" MW_IPC_F_ID "\":18,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_HISTORY_SITES "\",\"" MW_IPC_F_OFFSET "\":%llu}",
                     (unsigned long long)offset);
        if (n < 0 || (size_t)n >= sizeof request) {
            free(tmp);
            return 0;
        }
        if (call_daemon(socket_path, request, 18, &reply) != 1) {
            free(tmp);
            return 0;
        }
        chunk = mw_json_str(&reply, MW_IPC_F_CHUNK);
        if (!chunk || !mw_json_uint(&reply, MW_IPC_F_TOTAL, &total) ||
            !mw_json_uint(&reply, MW_IPC_F_NEXT, &next) ||
            total > MW_HISTORY_MAX || next < offset || next > total) {
            free(tmp);
            return 0;
        }
        if (!add_sites_chunk(chunk, tmp, &count)) {
            free(tmp);
            return 0;
        }
        if (next == offset && next != total) {
            free(tmp);
            return 0; /* no progress: a broken daemon must not spin us */
        }
        offset = next;
        if (offset >= total)
            break;
        if (++pages > (int)MW_HISTORY_MAX) {
            free(tmp);
            return 0;
        }
    }
    if ((uint64_t)count != total) {
        free(tmp);
        return 0;
    }
    memcpy(history->sites, tmp, count * sizeof *tmp);
    history->sites_count = count;
    free(tmp);
    return 1;
}

int forget_site(const char *socket_path, const char *host)
{
    char request[256];

    if (!name_ok(host))
        return 0;
    if (snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":19,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_FORGET_SITE "\",\"" MW_IPC_F_HOST "\":\"%s\"}",
                 host) >= (int)sizeof request)
        return 0;
    return send_control(socket_path, request, 19);
}

int wipe_history(const char *socket_path)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":20,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_WIPE_HISTORY "\"}";

    return send_control(socket_path, request, 20);
}

int site_action(const char *socket_path, const char *site, int mode)
{
    char request[320];

    if (mode < 0 || mode > 2 || !name_ok(site))
        return 0;
    if (snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":21,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_SITE_ACTION "\",\"" MW_IPC_F_SITE "\":\"%s\","
                 "\"" MW_IPC_F_MODE "\":%d}",
                 site, mode) >= (int)sizeof request)
        return 0;
    return send_control(socket_path, request, 21);
}

int read_tz_status(const char *socket_path, tz_state *s, int load_form)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":22,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_TZ_STATUS "\"}";
    mw_json_obj parsed;
    tz_state tmp;
    uint64_t readable, changed, revert_on_exit, follow_profile;
    const char *value;

    if (!s)
        return 0;
    if (call_daemon(socket_path, request, 22, &parsed) != 1)
        return 0;
    if (!mw_json_uint(&parsed, MW_IPC_F_READABLE, &readable) || readable > 1 ||
        !mw_json_uint(&parsed, MW_IPC_F_CHANGED, &changed) || changed > 1 ||
        !mw_json_uint(&parsed, MW_IPC_F_REVERT_ON_EXIT, &revert_on_exit) ||
        revert_on_exit > 1 ||
        !mw_json_uint(&parsed, MW_IPC_F_FOLLOW_PROFILE, &follow_profile) ||
        follow_profile > 1)
        return 0;
    tmp = *s;
    tmp.ok = 1;
    tmp.readable = (int)readable;
    tmp.changed = (int)changed;
    value = mw_json_str(&parsed, MW_IPC_F_ORIGINAL);
    if (!value || !copy_text(tmp.original, sizeof tmp.original, value))
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_APPLIED);
    if (!value || !copy_text(tmp.applied, sizeof tmp.applied, value))
        return 0;
    value = mw_json_str(&parsed, MW_IPC_F_CURRENT);
    if (!value || !copy_text(tmp.current, sizeof tmp.current, value))
        return 0;
    if (load_form) {
        tmp.revert_on_exit = (int)revert_on_exit;
        tmp.follow_profile = (int)follow_profile;
    }
    *s = tmp;
    return 1;
}

int tz_set_zone(const char *socket_path, const char *zone)
{
    char request[160];

    if (!zone || mw_tz_validate(zone) != MW_OK)
        return -1; /* refused before it reaches the daemon */
    if (snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":23,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_TZ_SET "\",\"" MW_IPC_F_ZONE "\":\"%s\"}",
                 zone) >= (int)sizeof request)
        return 0;
    return send_control(socket_path, request, 23);
}

int tz_restore_zone(const char *socket_path)
{
    static const char request[] = "{\"" MW_IPC_F_ID "\":24,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_TZ_RESTORE "\"}";

    return send_control(socket_path, request, 24);
}

int tz_write_settings(const char *socket_path, int revert_on_exit,
                      int follow_profile)
{
    char request[160];

    if (snprintf(request, sizeof request,
                 "{\"" MW_IPC_F_ID "\":25,\"" MW_IPC_F_CMD "\":\"" MW_IPC_CMD_TZ_SETTINGS "\","
                 "\"" MW_IPC_F_REVERT_ON_EXIT "\":%d,\"" MW_IPC_F_FOLLOW_PROFILE "\":%d}",
                 revert_on_exit ? 1 : 0, follow_profile ? 1 : 0) >=
        (int)sizeof request)
        return 0;
    return send_control(socket_path, request, 25);
}
