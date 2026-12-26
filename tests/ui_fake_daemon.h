/* Shared UI-tier fake daemon (BUG-090). One scripted reply table covers the
 * commands every page reads; tests load real state through daemon_client.c
 * instead of hand-forging parsed fields. The software renderer is driven with
 * the loaded state so a blank draw or broken reader fails the test. */
#ifndef MW_UI_FAKE_DAEMON_H
#define MW_UI_FAKE_DAEMON_H

#include <cui/cui.h>
#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* Some UI tests compile under strict C99 without POSIX feature macros. */
extern int kill(pid_t pid, int sig);

typedef struct ui_fake_reply {
    const char *cmd;
    const char *fields;
} ui_fake_reply;

typedef struct ui_fake_daemon {
    pid_t pid;
    char path[256];
} ui_fake_daemon;

static const ui_fake_reply ui_fake_defaults[] = {
    { "hello", "\"ok\":1,\"protocol\":1,\"version\":\"" MW_VERSION_STRING "\"" },
    { "status",
      "\"ok\":1,\"pid\":1234,\"version\":\"0.1.0\",\"status\":\"running\","
      "\"killswitch\":\"armed-ok\",\"ip\":\"203.0.113.7\",\"family\":4,"
      "\"tunnel\":0,\"since\":0,\"country\":\"DE\",\"region\":\"Berlin\","
      "\"city\":\"Berlin\",\"timezone\":\"Europe/Berlin\","
      "\"expected\":\"203.0.113.7\",\"reputation\":\"clean\","
      "\"reputation_detail\":\"\",\"pause_seconds\":0,\"panic\":0" },
    { "events",
      "\"ok\":1,\"events\":\"2026-03-14T09:12:04Z INFO  daemon started\\n\"" },
    { "unsafe-periods", "\"ok\":1,\"periods\":\"\"" },
    { "appearance-settings", "\"ok\":1,\"theme\":1,\"accent\":2,"
      "\"reduce_motion\":0" },
    { "settings",
      "\"ok\":1,\"interval\":30,\"endpoint_count\":1,"
      "\"endpoint0\":\"https://ip.example/check\","
      "\"interfaces\":\"eth0 0\\nwg0 1\\n\"" },
    { "kill-switch-settings",
      "\"ok\":1,\"enabled\":1,\"arm_at_startup\":0,\"allow_lan\":1,"
      "\"allow_ipv6_tunnel\":0,\"block_on_stop\":1,"
      "\"pin_count\":1,\"pin0\":\"203.0.113.5:51820\","
      "\"exempt_count\":1,\"exempt0\":\"wg0\",\"auto_resume\":30,"
      "\"expected\":\"203.0.113.7\"" },
    { "reconnect-settings",
      "\"ok\":1,\"enabled\":1,\"argc\":2,\"attempts\":1,\"last_ok\":1,"
      "\"last_age\":5,\"arg0\":\"/bin/true\",\"arg1\":\"wg0\"" },
    { "dns-settings",
      "\"ok\":1,\"enabled\":1,\"mode\":1,\"listening\":1,\"takeover\":0,"
      "\"listen\":\"127.0.0.1:53\",\"upstream\":\"\","
      "\"doh\":\"https://resolver.example/dns\",\"dot\":\"\","
      "\"requested_takeover\":0,\"resolvconf_state\":2,\"nm_state\":3,"
      "\"resolved_state\":2,\"takeover_active\":1,"
      "\"takeover_state\":\"ok\",\"active_config\":\"\",\"last_error\":\"\"" },
    { "geo-settings",
      "\"ok\":1,\"mode\":1,\"url\":\"https://geo.example/{ip}\",\"path\":\"\"" },
    { "reputation-settings",
      "\"ok\":1,\"enabled\":0,\"count\":0,\"checked\":0,\"age\":0,\"at\":0,"
      "\"result\":\"off\",\"detail\":\"\",\"ip\":\"\",\"running\":0" },
    { "tz-status",
      "\"ok\":1,\"readable\":1,\"changed\":0,\"revert_on_exit\":1,"
      "\"follow_profile\":0,\"original\":\"UTC\",\"applied\":\"\","
      "\"current\":\"UTC\"" },
    { "profiles",
      "\"ok\":1,\"profiles\":\"home|203.0.113.7|DE|follow-ip||\\n"
      "work||US|custom|America/New_York|en_US.UTF-8\\n\"" },
    { "rules", "\"ok\":1,\"rules\":\"site|bank.example|profile|home\\n\"" },
    { "apps",
      "\"ok\":1,\"apps\":\"browser|/usr/bin/firefox|--new-instance|home|0\\n\"" },
    { "browser-status",
      "\"ok\":1,\"mode\":3,\"last_seen\":1765700000,\"contexts\":4,"
      "\"visits\":9" },
    { "history-status",
      "\"ok\":1,\"locked\":0,\"exists\":1,\"count\":2" },
    { "history-sites",
      "\"ok\":1,\"chunk\":\"bank.example\\t203.0.113.7\\n"
      "shop.example.co.uk\\t198.51.100.4\\n\",\"total\":2,\"next\":2" },
    { "site-mismatches",
      "\"ok\":1,\"seq\":0,\"site\":\"\",\"seen_ip\":\"\",\"seen_where\":\"\","
      "\"now_ip\":\"\",\"now_where\":\"\"" },
    { "service-stop", "\"ok\":1" },
    { "selftest",
      "\"ok\":1,\"index\":0,\"count\":1,\"name\":\"public-ip\","
      "\"status\":\"pass\",\"title\":\"Public IP\",\"detail\":\"ok\","
      "\"fix\":\"\"" },
};

static void ui_fake_child(const char *path, int ready_fd,
                          const ui_fake_reply *replies, size_t count)
{
    mw_ipc_server *server = NULL;
    char ready = '1';
    static char reply[8192];

    if (mw_ipc_server_open(path, &server) != MW_OK)
        _exit(1);
    if (write(ready_fd, &ready, 1) != 1)
        _exit(1);
    (void)close(ready_fd);
    for (;;) {
        mw_ipc_conn *conn = NULL;
        const void *body = NULL;
        size_t len = 0;
        mw_json_obj req;
        uint64_t id = 0;
        const char *cmd;
        const char *fields = NULL;
        size_t i;
        int n;

        if (mw_ipc_server_accept(server, &conn) != MW_OK)
            _exit(2);
        if (mw_ipc_conn_recv(conn, &body, &len) == MW_OK &&
            mw_json_parse(body, len, &req) == MW_OK &&
            mw_json_uint(&req, "id", &id)) {
            cmd = mw_json_str(&req, "cmd");
            if (cmd) {
                for (i = 0; i < count; i++) {
                    if (strcmp(cmd, replies[i].cmd) == 0) {
                        fields = replies[i].fields;
                        break;
                    }
                }
            }
            if (fields)
                n = snprintf(reply, sizeof reply, "{\"id\":%llu,%s}",
                             (unsigned long long)id, fields);
            else
                n = snprintf(reply, sizeof reply,
                             "{\"id\":%llu,\"ok\":0}",
                             (unsigned long long)id);
            if (n > 0 && (size_t)n < sizeof reply)
                (void)mw_ipc_conn_send(conn, reply, (size_t)n);
        }
        mw_ipc_conn_close(conn);
    }
}

static int ui_fake_start(ui_fake_daemon *d, const char *tag)
{
    int ready[2];
    pid_t pid;
    char ch = 0;
    ssize_t got;

    if (!d)
        return 0;
    d->pid = -1;
    d->path[0] = '\0';
#ifdef MW_TEST_TMP_DIR
    if (snprintf(d->path, sizeof d->path, "%s/ui-fake-%s-%ld.sock",
                 MW_TEST_TMP_DIR, tag, (long)getpid()) >=
        (int)sizeof d->path)
        return 0;
#else
    if (snprintf(d->path, sizeof d->path, "/tmp/mw-ui-fake-%s-%ld.sock",
                 tag, (long)getpid()) >= (int)sizeof d->path)
        return 0;
#endif
    (void)unlink(d->path);
    if (pipe(ready) != 0)
        return 0;
    pid = fork();
    if (pid < 0) {
        (void)close(ready[0]);
        (void)close(ready[1]);
        return 0;
    }
    if (pid == 0) {
        (void)close(ready[0]);
        ui_fake_child(d->path, ready[1], ui_fake_defaults,
                      sizeof ui_fake_defaults / sizeof ui_fake_defaults[0]);
    }
    (void)close(ready[1]);
    do {
        got = read(ready[0], &ch, 1);
    } while (got < 0 && errno == EINTR);
    (void)close(ready[0]);
    if (got != 1 || ch != '1') {
        (void)kill(pid, SIGTERM);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
            ;
        (void)unlink(d->path);
        return 0;
    }
    d->pid = pid;
    return 1;
}

static void ui_fake_stop(ui_fake_daemon *d)
{
    if (!d || d->pid <= 0)
        return;
    (void)kill(d->pid, SIGTERM);
    while (waitpid(d->pid, NULL, 0) < 0 && errno == EINTR)
        ;
    (void)unlink(d->path);
    d->pid = -1;
}

/* Loads every state group through the real UI reader functions. */
static int ui_fake_load_all(dashboard_state *d, const char *path)
{
    int ok = 1;

    {
        int hello = read_hello(path, NULL, 0);

        d->version_mismatch = hello < 0;
        d->connected = hello == 1 && read_status(path, &d->status);
    }
    d->status_checked = 1;
    d->events_ok = read_events(path, d->events, sizeof d->events);
    d->events_checked = 1;
    d->unsafe_ok = read_unsafe_periods(path, d->unsafe_periods,
                                       sizeof d->unsafe_periods);
    d->unsafe_checked = 1;
    d->appearance.ok = read_appearance_settings(path, &d->appearance, 1);
    if (d->appearance.ok)
        d->appearance.loaded = 1;
    d->settings.ok = read_settings(path, &d->settings, 1);
    if (d->settings.ok)
        d->settings.loaded = 1;
    d->kill_switch.ok = read_kill_switch_settings(path, &d->kill_switch, 1);
    if (d->kill_switch.ok)
        d->kill_switch.loaded = 1;
    d->reconnect.ok = read_reconnect_settings(path, &d->reconnect, 1);
    if (d->reconnect.ok)
        d->reconnect.loaded = 1;
    d->dns.ok = read_dns_settings(path, &d->dns, 1);
    if (d->dns.ok)
        d->dns.loaded = 1;
    d->geo.ok = read_geo_settings(path, &d->geo, 1);
    if (d->geo.ok)
        d->geo.loaded = 1;
    d->reputation.ok = read_reputation_settings(path, &d->reputation, 1);
    if (d->reputation.ok)
        d->reputation.loaded = 1;
    d->tz.ok = read_tz_status(path, &d->tz, 1);
    if (d->tz.ok)
        d->tz.loaded = 1;
    d->settings_checked = 1;
    d->profiles.ok = read_profiles(path, &d->profiles);
    if (d->profiles.ok) {
        d->profiles.loaded = 1;
        d->profiles.checked = 1;
    }
    d->apps.ok = read_apps(path, &d->apps);
    if (d->apps.ok) {
        d->apps.loaded = 1;
        d->apps.checked = 1;
    }
    d->browser.ok = read_browser_status(path, &d->browser);
    if (d->browser.ok) {
        d->browser.loaded = 1;
        d->browser.checked = 1;
        d->browser.profiles.ok = read_profiles(path, &d->browser.profiles);
        if (d->browser.profiles.ok &&
            d->browser.profiles.set.count > 0)
            (void)snprintf(d->browser.launch_profile,
                           sizeof d->browser.launch_profile, "%s",
                           d->browser.profiles.set.items[0].name);
    }
    d->rules.ok = read_rules(path, &d->rules);
    if (d->rules.ok) {
        d->rules.loaded = 1;
        d->rules.checked = 1;
    }
    d->rules.profiles_ok = read_profiles(path, &d->rules.profiles);
    d->history.ok = read_history(path, &d->history);
    d->history.checked = 1;
    if (d->history.ok && !d->history.locked) {
        d->history.sites_loaded = read_sites(path, &d->history);
        (void)read_mismatch(path, &d->history.mismatch);
    }
    ok = d->connected && d->events_ok && d->unsafe_ok &&
         d->appearance.ok && d->settings.ok && d->kill_switch.ok &&
         d->reconnect.ok && d->dns.ok && d->geo.ok && d->reputation.ok &&
         d->tz.ok && d->profiles.ok && d->apps.ok && d->browser.ok &&
         d->rules.ok && d->rules.profiles_ok && d->history.ok &&
         d->history.sites_loaded;
    return ok;
}

/* Non-empty draw smoke oracle: after cui_end_frame the frame must contain
 * at least one command and vertices/indices, not just a clear. */
static int ui_draw_nonempty(cui_ctx *ui)
{
    const cui_draw_data *dd = cui_get_draw_data(ui);

    return dd && dd->command_count > 0 && dd->vertex_count > 0 &&
           dd->index_count > 0;
}

#endif /* MW_UI_FAKE_DAEMON_H */
