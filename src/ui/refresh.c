#include <mw/branding.h>
#include <mw/ipc_proto.h>
#include <mw/json.h>
#include <mw/mem.h>
#include <stdio.h>
#include <string.h>

#include <stdint.h>

#include "daemon_client.h"
#include "refresh.h"
#include "shell.h"
#include "ui.h"

/* Forget everything that came from the daemon while preserving purely local
 * UI state (open tab, form section, launcher children, dialogs/notices are
 * cleared because they may refer to stale daemon state). */
static void clear_remote_data(dashboard_state *d, int offline_checked)
{
    int tab = d->tab;
    int eventlog_section = d->eventlog_section;
    int section = d->settings.section;
    int drill = d->leak.drill;
    int refresh_now = d->refresh_now;
    int hotkey_pid = d->hotkey_pid;
    pid_t app_pid[MW_APP_MAX];
    int app_running[MW_APP_MAX];
    char app_profile[MW_APP_MAX][MW_APP_PROFILE_MAX];
    pid_t browser_pid = d->browser.pid;
    int browser_running = d->browser.running;
    char browser_label[sizeof d->browser.running_label];
    size_t i;

    for (i = 0; i < MW_APP_MAX; i++) {
        app_pid[i] = d->apps.pid[i];
        app_running[i] = d->apps.running[i];
        memcpy(app_profile[i], d->apps.running_profile[i],
               sizeof app_profile[i]);
    }
    memcpy(browser_label, d->browser.running_label, sizeof browser_label);

    memset(&d->status, 0, sizeof d->status);
    d->events[0] = '\0';
    d->unsafe_periods[0] = '\0';
    memset(&d->settings, 0, sizeof d->settings);
    memset(&d->kill_switch, 0, sizeof d->kill_switch);
    memset(&d->reconnect, 0, sizeof d->reconnect);
    memset(&d->dns, 0, sizeof d->dns);
    memset(&d->geo, 0, sizeof d->geo);
    memset(&d->reputation, 0, sizeof d->reputation);
    memset(&d->appearance, 0, sizeof d->appearance);
    memset(&d->tz, 0, sizeof d->tz);
    memset(&d->profiles, 0, sizeof d->profiles);
    memset(&d->rules, 0, sizeof d->rules);
    memset(&d->apps, 0, sizeof d->apps);
    memset(&d->browser, 0, sizeof d->browser);
    memset(&d->leak, 0, sizeof d->leak);
    mw_memzero(&d->history, sizeof d->history);

    d->settings.section = section;
    for (i = 0; i < MW_APP_MAX; i++) {
        d->apps.pid[i] = app_pid[i];
        d->apps.running[i] = app_running[i];
        memcpy(d->apps.running_profile[i], app_profile[i],
               sizeof app_profile[i]);
    }
    d->browser.pid = browser_pid;
    d->browser.running = browser_running;
    memcpy(d->browser.running_label, browser_label, sizeof browser_label);
    d->leak.drill = drill;
    d->tab = tab;
    d->eventlog_section = eventlog_section;
    d->refresh_now = refresh_now;
    d->hotkey_pid = hotkey_pid;

    d->connected = 0;
    d->version_mismatch = 0;
    d->daemon_pid = 0;
    d->status_checked = 1;
    d->events_ok = 0;
    d->unsafe_ok = 0;
    d->events_checked = offline_checked;
    d->unsafe_checked = offline_checked;
    d->settings_checked = offline_checked;
    d->profiles.checked = offline_checked;
    d->rules.checked = offline_checked;
    d->apps.checked = offline_checked;
    d->browser.checked = offline_checked;
    d->history.checked = offline_checked;
    d->leak.checked = offline_checked;
    d->pause_dialog = false;
    d->resume_dialog = false;
    d->notice = NULL;
    d->notice_tone = CUI_TONE_NEUTRAL;
}

static ui_link_state last_error_state(void)
{
    switch (daemon_client_last_error()) {
    case MW_ERR_PERM:
        return UI_LINK_PERMISSION_DENIED;
    case MW_ERR_NOTFOUND:
        return UI_LINK_NOT_RUNNING;
    case MW_ERR_TIMEOUT:
        return UI_LINK_UNRESPONSIVE;
    default:
        return UI_LINK_CONNECTION_FAILED;
    }
}

/* A prompt daemon rejection/crash/close before a reply all arrive as IO;
 * only an OS connect EACCES/EPERM is an explicit permission-denied state. */
static ui_link_state hello_error_state(void)
{
    return last_error_state();
}

static void fail_refresh(dashboard_state *d, double now, ui_link_state state)
{
    clear_remote_data(d, 1);
    d->link_state = state;
    d->version_mismatch = state == UI_LINK_VERSION_MISMATCH;
    if (d->link_backoff_ms < MW_UI_BACKOFF_MIN_MS)
        d->link_backoff_ms = MW_UI_BACKOFF_MIN_MS;
    else if (d->link_backoff_ms < MW_UI_BACKOFF_MAX_MS) {
        d->link_backoff_ms *= 2;
        if (d->link_backoff_ms > MW_UI_BACKOFF_MAX_MS)
            d->link_backoff_ms = MW_UI_BACKOFF_MAX_MS;
    }
    d->link_retry_at = now + (double)d->link_backoff_ms / 1000.0;
}

void dashboard_refresh(const char *socket_path, dashboard_state *d, double now)
{
    char daemon_version[MW_IPC_MAX_VERSION];
    mw_json_obj status;
    uint64_t pid = 0;
    int hello;
    int all_ok = 1;

    if (!socket_path || !d || !ui_link_is_due(d, now))
        return;
    d->link_state = UI_LINK_CONNECTING;
    daemon_client_begin_cycle(MW_UI_IPC_TIMEOUT_MS, MW_UI_REFRESH_BUDGET_MS);

    hello = read_hello(socket_path, daemon_version, sizeof daemon_version);
    if (hello < 0) {
        fail_refresh(d, now, UI_LINK_VERSION_MISMATCH);
        goto out;
    }
    if (hello != 1) {
        fail_refresh(d, now, hello_error_state());
        goto out;
    }
    if (!read_status(socket_path, &status)) {
        fail_refresh(d, now, last_error_state());
        goto out;
    }
    (void)mw_json_uint(&status, MW_IPC_F_PID, &pid);
    if (!d->connected || d->daemon_pid == 0 || pid != d->daemon_pid) {
        /* First connection or a restarted daemon: drop all old daemon data
         * before loading the new instance so stale fields cannot linger. */
        clear_remote_data(d, 0);
        d->daemon_pid = pid;
    }
    d->status = status;
    d->status_checked = 1;
    d->events_ok = read_events(socket_path, d->events, sizeof d->events);
    d->events_checked = 1;
    if (!d->events_ok)
        all_ok = 0;
    d->unsafe_ok =
        read_unsafe_periods(socket_path, d->unsafe_periods,
                            sizeof d->unsafe_periods);
    d->unsafe_checked = 1;
    if (!d->unsafe_ok)
        all_ok = 0;
    d->appearance.ok =
        read_appearance_settings(socket_path, &d->appearance,
                                 !d->appearance.loaded);
    if (d->appearance.ok)
        d->appearance.loaded = 1;
    else
        all_ok = 0;
    if (d->tab == 2) {
        d->settings.ok = read_settings(socket_path, &d->settings,
                                       !d->settings.loaded);
        d->kill_switch.ok = read_kill_switch_settings(
            socket_path, &d->kill_switch, !d->kill_switch.loaded);
        d->reconnect.ok = read_reconnect_settings(
            socket_path, &d->reconnect, !d->reconnect.loaded);
        d->dns.ok = read_dns_settings(socket_path, &d->dns,
                                      !d->dns.loaded);
        d->geo.ok = read_geo_settings(socket_path, &d->geo,
                                      !d->geo.loaded);
        d->reputation.ok = read_reputation_settings(
            socket_path, &d->reputation,
            !d->reputation.loaded || d->reputation.checking);
        d->tz.ok = read_tz_status(socket_path, &d->tz, !d->tz.loaded);
        if (d->settings.ok)
            d->settings.loaded = 1;
        else
            all_ok = 0;
        if (d->kill_switch.ok)
            d->kill_switch.loaded = 1;
        else
            all_ok = 0;
        if (d->reconnect.ok)
            d->reconnect.loaded = 1;
        else
            all_ok = 0;
        if (d->dns.ok)
            d->dns.loaded = 1;
        else
            all_ok = 0;
        if (d->geo.ok)
            d->geo.loaded = 1;
        else
            all_ok = 0;
        if (d->reputation.ok)
            d->reputation.loaded = 1;
        else
            all_ok = 0;
        if (d->tz.ok)
            d->tz.loaded = 1;
        else
            all_ok = 0;
        d->settings_checked = 1;
    } else {
        /* The dashboard first-run screen needs the endpoint count without
         * loading the edit form; read the non-form view cheaply each cycle. */
        d->settings.ok = read_settings(socket_path, &d->settings, 0);
        if (!d->settings.ok)
            all_ok = 0;
        d->settings.loaded = 0;
        d->kill_switch.loaded = 0;
        d->reconnect.loaded = 0;
        d->dns.loaded = 0;
        d->geo.loaded = 0;
        d->reputation.loaded = 0;
        d->tz.loaded = 0;
        d->appearance.loaded = 0;
        d->settings_checked = 0;
    }
    if (d->tab == 3 && !d->profiles.loaded) {
        d->profiles.ok = read_profiles(socket_path, &d->profiles);
        d->profiles.loaded = d->profiles.ok;
        d->profiles.checked = 1;
        if (!d->profiles.ok)
            all_ok = 0;
    } else if (d->tab != 3) {
        d->profiles.loaded = 0;
        d->profiles.checked = 0;
    }
    if (d->tab == MW_PAGE_APPS) {
        if (!d->apps.loaded) {
            d->apps.ok = read_apps(socket_path, &d->apps);
            d->apps.loaded = d->apps.ok;
            d->apps.checked = 1;
            if (!d->apps.ok)
                all_ok = 0;
        }
    } else {
        d->apps.loaded = 0;
        d->apps.checked = 0;
    }
    if (d->tab == MW_PAGE_BROWSER) {
        if (!d->browser.loaded) {
            d->browser.ok = read_browser_status(socket_path, &d->browser);
            d->browser.loaded = d->browser.ok;
            d->browser.checked = 1;
            d->browser.profiles.ok = read_profiles(
                socket_path, &d->browser.profiles);
            if (!d->browser.ok || !d->browser.profiles.ok)
                all_ok = 0;
            if (d->browser.profiles.ok &&
                d->browser.profiles.set.count > 0 &&
                !d->browser.launch_profile[0])
                (void)snprintf(
                    d->browser.launch_profile,
                    sizeof d->browser.launch_profile, "%s",
                    d->browser.profiles.set.items[0].name);
        }
    } else {
        d->browser.loaded = 0;
        d->browser.checked = 0;
    }
    /* Leak selftest pages are loaded by their own off-frame action
     * (leak_request) so its multi-call/nft chain is not inside the refresh
     * budget. Main clears leak.checked when entering the page. */
    if (d->tab == 4) {
        if (!d->rules.loaded) {
            d->rules.ok = read_rules(socket_path, &d->rules);
            d->rules.loaded = d->rules.ok;
            d->rules.checked = 1;
            if (!d->rules.ok)
                all_ok = 0;
        }
        d->rules.profiles_ok = read_profiles(
            socket_path, &d->rules.profiles);
        if (!d->rules.profiles_ok)
            all_ok = 0;
    } else {
        d->rules.loaded = 0;
        d->rules.checked = 0;
    }
    d->history.ok = read_history(socket_path, &d->history);
    d->history.checked = 1;
    if (!d->history.ok)
        all_ok = 0;
    if (d->tab == 5 && d->history.ok && !d->history.locked) {
        if (!d->history.sites_loaded ||
            d->history.sites_count != d->history.count) {
            d->history.sites_loaded =
                read_sites(socket_path, &d->history);
            if (!d->history.sites_loaded)
                all_ok = 0;
        }
    } else {
        d->history.sites_loaded = 0;
    }
    if (d->history.ok && !d->history.locked) {
        if (!read_mismatch(socket_path, &d->history.mismatch)) {
            all_ok = 0;
        } else {
            if (d->history.mismatch.seq < d->history.mismatch_seen)
                d->history.mismatch_seen = 0;
            if (d->history.mismatch.seq > d->history.mismatch_seen) {
                d->history.mismatch_seen = d->history.mismatch.seq;
                d->history.mismatch_dialog = true;
            }
        }
    }

    if (daemon_client_last_error() != MW_OK) {
        fail_refresh(d, now, last_error_state());
        goto out;
    }
    if (!all_ok) {
        fail_refresh(d, now, UI_LINK_CONNECTION_FAILED);
        goto out;
    }
    d->connected = 1;
    d->version_mismatch = 0;
    d->link_state = UI_LINK_CONNECTED;
    d->link_backoff_ms = 0;
    d->link_retry_at = 0.0;
    d->last_updated = now;
    d->have_updated = 1;
    d->status_checked = 1;
out:
    daemon_client_end_cycle();
}
