/* Daemon DNS takeover partial-state and rollback-failure regressions. Uses
 * private namespaces, temp files, loopback port 53, and fake nmcli/resolvectl
 * on PATH only; no host DNS/firewall/timezone/service state is touched. */

#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/json.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MW_DAEMON_PATH
#error MW_DAEMON_PATH must name the daemon executable
#endif
#ifndef MW_TEST_TMP_DIR
#error MW_TEST_TMP_DIR must name a writable test directory
#endif

static void rm_tree(const char *path);
static int run_ip(char *const argv[]);

static void wait_ms(long ms)
{
    struct timespec ts;

    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static int wait_listen(const char *socket_path)
{
    int i;

    for (i = 0; i < 300; i++) {
        mw_ipc_conn *probe = NULL;

        if (mw_ipc_client_connect(socket_path, &probe) == MW_OK) {
            mw_ipc_conn_close(probe);
            return 1;
        }
        wait_ms(10);
    }
    return 0;
}

static int send_json(const char *socket_path, const char *request,
                     uint64_t expected_id, mw_json_obj *reply)
{
    mw_ipc_conn *conn = NULL;
    const void *body = NULL;
    size_t len = 0;
    uint64_t id = 0, ok = 0;
    mw_err rc;

    rc = mw_ipc_client_connect(socket_path, &conn);
    if (rc != MW_OK)
        return 0;
    rc = mw_ipc_conn_send(conn, request, strlen(request));
    if (rc == MW_OK)
        rc = mw_ipc_conn_recv(conn, &body, &len);
    if (rc == MW_OK)
        rc = mw_json_parse(body, len, reply);
    mw_ipc_conn_close(conn);
    if (rc != MW_OK || !mw_json_uint(reply, "id", &id) || id != expected_id ||
        !mw_json_uint(reply, "ok", &ok))
        return 0;
    return ok == 1 ? 1 : -1;
}

static int write_text_file(const char *path, const char *text, mode_t mode)
{
    FILE *fp = fopen(path, "w");

    if (!fp)
        return 0;
    if (fputs(text, fp) < 0) {
        (void)fclose(fp);
        return 0;
    }
    if (fclose(fp) != 0)
        return 0;
    return chmod(path, mode) == 0;
}

static int file_contains(const char *path, const char *needle)
{
    char buf[4096];
    FILE *fp = fopen(path, "r");
    size_t n;

    if (!fp)
        return 0;
    n = fread(buf, 1, sizeof buf - 1, fp);
    (void)fclose(fp);
    buf[n] = '\0';
    return strstr(buf, needle) != NULL;
}

static int path_at(char *out, size_t cap, const char *dir, const char *name)
{
    int n = snprintf(out, cap, "%s/%s", dir, name);

    return n > 0 && (size_t)n < cap;
}

static int dns_settings(const char *socket_path, mw_json_obj *reply)
{
    return send_json(socket_path, "{\"id\":7,\"cmd\":\"dns-settings\"}", 7,
                     reply);
}

/* D5b: the ordinary status poll the dashboard already does. Used to confirm
 * its new "dns_truth" field tracks dns-settings' "takeover_state" exactly,
 * and is absent entirely when no takeover was ever requested. */
static int daemon_status(const char *socket_path, mw_json_obj *reply)
{
    return send_json(socket_path, "{\"id\":9,\"cmd\":\"status\"}", 9, reply);
}

static int set_dns(const char *socket_path, int enabled, int takeover,
                   const char *listen, const char *upstream, mw_json_obj *reply)
{
    char req[1024];
    int n = snprintf(req, sizeof req,
                     "{\"id\":43,\"cmd\":\"set-dns\",\"enabled\":%d,"
                     "\"mode\":0,\"takeover\":%d,\"listen\":\"%s\","
                     "\"upstream\":\"%s\",\"doh\":\"\",\"dot\":\"\"}",
                     enabled, takeover, listen, upstream);

    if (n <= 0 || (size_t)n >= sizeof req)
        return 0;
    return send_json(socket_path, req, 43, reply);
}

static int get_uint(const mw_json_obj *reply, const char *key, uint64_t want)
{
    uint64_t v = 0;

    return mw_json_uint(reply, key, &v) && v == want;
}

static int write_fake_cli(const char *path, const char *log_path,
                          const char *counter_path, const char *seq,
                          int with_counter)
{
    char script[4096];
    int pos;
    size_t i;

    if (with_counter) {
        pos = snprintf(script, sizeof script,
                       "#!/bin/sh\n"
                       "if [ \"$1\" = dns ] && [ \"$#\" -eq 2 ]; then "
                       "printf 'Link 1 (%%s):\\n' \"$2\"; exit 0; fi\n"
                       "printf '%%s\\n' \"$*\" >> '%s'\n"
                       "c=0\n[ -r '%s' ] && read c < '%s'\n"
                       "c=$((c + 1))\necho \"$c\" > '%s'\n"
                       "case \"$c\" in\n",
                       log_path, counter_path, counter_path, counter_path);
    } else {
        pos = snprintf(script, sizeof script,
                       "#!/bin/sh\n"
                       "if [ \"$1\" = dns ] && [ \"$#\" -eq 2 ]; then "
                       "printf 'Link 1 (%%s):\\n' \"$2\"; exit 0; fi\n"
                       "printf '%%s\\n' \"$*\" >> '%s'\n"
                       "exit 0\n",
                       log_path);
    }
    if (pos < 0 || (size_t)pos >= sizeof script)
        return 0;
    if (with_counter) {
        for (i = 0; seq[i] != '\0'; i++) {
            int n = snprintf(script + pos, sizeof script - (size_t)pos,
                             "%zu) exit %d ;;\n", i + 1,
                             seq[i] == '1' ? 1 : 0);

            if (n < 0 || (size_t)n >= sizeof script - (size_t)pos)
                return 0;
            pos += n;
        }
        {
            int n = snprintf(script + pos, sizeof script - (size_t)pos,
                             "*) exit 0 ;;\nesac\n");

            if (n < 0 || (size_t)n >= sizeof script - (size_t)pos)
                return 0;
        }
    }
    return write_text_file(path, script, 0755);
}

static void setup_env(const char *bin_dir)
{
    char path_env[512];
    int n = snprintf(path_env, sizeof path_env, "%s:/usr/bin:/bin", bin_dir);

    if (n > 0 && (size_t)n < sizeof path_env)
        (void)setenv("PATH", path_env, 1);
}

static pid_t start_dns_daemon(const char *socket_path, const char *log_path,
                              const char *profiles_path, const char *rules_path,
                              const char *apps_path, const char *history_path,
                              const char *config_path,
                              const char *resolv_path, const char *nm_path)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    if (nm_path)
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path, "--log",
              log_path, "--profiles", profiles_path, "--rules", rules_path,
              "--apps", apps_path, "--history", history_path, "--config",
              config_path, "--kill-switch", "--expect-ip", "198.51.100.7",
              "--auto-resume", "30", "--fw-backend", "mock", "--dns-listen",
              "127.0.0.1:53", "--dns-upstream", "127.0.0.1:9", "--dns-takeover",
              "--resolvconf", resolv_path, "--nm-conf", nm_path, (char *)NULL);
    else
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path, "--log",
              log_path, "--profiles", profiles_path, "--rules", rules_path,
              "--apps", apps_path, "--history", history_path, "--config",
              config_path, "--kill-switch", "--expect-ip", "198.51.100.7",
              "--auto-resume", "30", "--fw-backend", "mock", "--dns-listen",
              "127.0.0.1:53", "--dns-upstream", "127.0.0.1:9", "--dns-takeover",
              "--resolvconf", resolv_path, (char *)NULL);
    _exit(127);
}

static pid_t start_dns_daemon_listen(const char *socket_path,
                                     const char *log_path,
                                     const char *profiles_path,
                                     const char *rules_path,
                                     const char *apps_path,
                                     const char *history_path,
                                     const char *config_path,
                                     const char *resolv_path,
                                     const char *nm_path,
                                     const char *listen)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path, "--log",
          log_path, "--profiles", profiles_path, "--rules", rules_path,
          "--apps", apps_path, "--history", history_path, "--config",
          config_path, "--kill-switch", "--expect-ip", "198.51.100.7",
          "--auto-resume", "30", "--fw-backend", "mock", "--dns-listen",
          listen, "--dns-upstream", "127.0.0.1:9", "--dns-takeover",
          "--resolvconf", resolv_path, "--nm-conf", nm_path, (char *)NULL);
    _exit(127);
}

static int stop_daemon(pid_t pid)
{
    int status = 0;
    pid_t r;

    if (pid <= 0)
        return 0;
    (void)kill(pid, SIGTERM);
    do {
        r = waitpid(pid, &status, 0);
    } while (r < 0 && errno == EINTR);
    return r == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

struct paths {
    char root[256];
    char socket[300], log[300], profiles[300], rules[300], apps[300];
    char history[300], config[300], resolv[300], nm[300], fwstate[300];
    char bin[300], nmcli[320], resolvectl[320], logcli[320], counter[320];
};

static int setup_paths(struct paths *p, const char *name)
{
    if (snprintf(p->root, sizeof p->root, MW_TEST_TMP_DIR "/dns-partial-%s-XXXXXX",
                 name) < 0 || !mkdtemp(p->root))
        return 0;
    if (!path_at(p->socket, sizeof p->socket, p->root, "daemon.sock") ||
        !path_at(p->log, sizeof p->log, p->root, "events.log") ||
        !path_at(p->profiles, sizeof p->profiles, p->root, "profiles.conf") ||
        !path_at(p->rules, sizeof p->rules, p->root, "rules.conf") ||
        !path_at(p->apps, sizeof p->apps, p->root, "apps.conf") ||
        !path_at(p->history, sizeof p->history, p->root, "history.bin") ||
        !path_at(p->config, sizeof p->config, p->root, "settings.conf") ||
        !path_at(p->resolv, sizeof p->resolv, p->root, "resolv.conf") ||
        !path_at(p->nm, sizeof p->nm, p->root, "nm-dns.conf") ||
        !path_at(p->fwstate, sizeof p->fwstate, p->root, "fw.state") ||
        !path_at(p->bin, sizeof p->bin, p->root, "bin") ||
        !path_at(p->nmcli, sizeof p->nmcli, p->bin, "nmcli") ||
        !path_at(p->resolvectl, sizeof p->resolvectl, p->bin, "resolvectl") ||
        !path_at(p->logcli, sizeof p->logcli, p->root, "cli.log") ||
        !path_at(p->counter, sizeof p->counter, p->root, "cli.count"))
        return 0;
    if (mkdir(p->bin, 0755) != 0)
        return 0;
    if (!write_text_file(p->resolv, "nameserver 192.0.2.53\n", 0644))
        return 0;
    if (!write_text_file(p->nm, "[main]\n# original nm\n", 0644))
        return 0;
    return 1;
}

static int install_clis(struct paths *p, const char *seq)
{
    setup_env(p->bin);
    return write_fake_cli(p->nmcli, p->logcli, p->counter, seq, seq != NULL) &&
           write_fake_cli(p->resolvectl, p->logcli, p->counter, NULL, 0);
}

/* Fake nmcli that always refuses reload, for persistent startup refusal. */
static int install_clis_nm_always_fail(struct paths *p)
{
    char script[1024];
    int n;

    setup_env(p->bin);
    n = snprintf(script, sizeof script,
                 "#!/bin/sh\nprintf '%%s\\n' \"$*\" >> '%s'\nexit 1\n",
                 p->logcli);
    if (n <= 0 || (size_t)n >= sizeof script)
        return 0;
    return write_text_file(p->nmcli, script, 0755) &&
           write_fake_cli(p->resolvectl, p->logcli, p->counter, NULL, 0);
}

/* Clean startup failure: roll back all components, continue degraded, then
 * recover automatically via the daemon's startup takeover retry (BUG-150). */
static void test_startup_clean_rollback(void)
{
    struct paths p;
    mw_json_obj reply;
    pid_t pid;
    const char *active;

    MW_CHECK(setup_paths(&p, "clean"));
    MW_CHECK(install_clis(&p, "0000"));
    MW_CHECK(unlink(p.resolv) == 0);
    MW_CHECK(mkdir(p.resolv, 0700) == 0);
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, p.nm);
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 0));
    MW_CHECK(get_uint(&reply, "nm_state", 0));
    MW_CHECK(get_uint(&reply, "resolved_state", 0));
    MW_CHECK(get_uint(&reply, "takeover_active", 0));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "degraded");
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             mw_json_str(&reply, "last_error")[0] != '\0');
    active = mw_json_str(&reply, "active_config");
    MW_CHECK(active && strstr(active, "127.0.0.1:9") != NULL);
    MW_CHECK(file_contains(p.nm, "original nm"));
    /* D5b: the ordinary status poll must carry the same honest signal,
     * not only the dedicated dns-settings reply. */
    MW_CHECK(daemon_status(p.socket, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "dns_truth"), "degraded");
    MW_CHECK(rmdir(p.resolv) == 0);
    MW_CHECK(write_text_file(p.resolv, "nameserver 192.0.2.53\n", 0644));
    /* Wait for the daemon's own retry; no set-dns request is sent. */
    {
        int recovered = 0;
        int try;

        for (try = 0; try < 100; try++) {
            const char *state;

            if (dns_settings(p.socket, &reply) == 1 &&
                (state = mw_json_str(&reply, "takeover_state")) != NULL &&
                strcmp(state, "ok") == 0) {
                recovered = 1;
                break;
            }
            wait_ms(50);
        }
        MW_CHECK(recovered);
    }
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 1));
    MW_CHECK(get_uint(&reply, "nm_state", 1));
    MW_CHECK(get_uint(&reply, "resolved_state", 4));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    active = mw_json_str(&reply, "active_config");
    MW_CHECK(active && strstr(active, "127.0.0.1:9") != NULL);
    MW_CHECK(daemon_status(p.socket, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "dns_truth"), "ok");
    MW_CHECK(file_contains(p.log, "startup takeover retry succeeded"));
    /* A later runtime change still works after automatic recovery. */
    MW_CHECK(set_dns(p.socket, 1, 1, "127.0.0.1:53", "127.0.0.1:10", &reply) ==
             1);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 1));
    MW_CHECK(get_uint(&reply, "nm_state", 1));
    MW_CHECK(get_uint(&reply, "resolved_state", 4));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    active = mw_json_str(&reply, "active_config");
    MW_CHECK(mw_json_str(&reply, "upstream") &&
             strcmp(mw_json_str(&reply, "upstream"), "127.0.0.1:10") == 0);
    MW_CHECK(active && strstr(active, "127.0.0.1:10") != NULL);
    MW_CHECK(stop_daemon(pid));
    MW_CHECK(file_contains(p.resolv, "192.0.2.53"));
    MW_CHECK(file_contains(p.nm, "original nm"));
    rm_tree(p.root);
}

/* Missing NetworkManager config parent: NM is skipped cleanly, not fatal. */
static void test_startup_nm_absent(void)
{
    struct paths p;
    char missing[340];
    mw_json_obj reply;
    pid_t pid;

    MW_CHECK(setup_paths(&p, "nmabsent"));
    MW_CHECK(install_clis(&p, "0000"));
    if (!path_at(missing, sizeof missing, p.root, "missing-nm-dir/nm.conf"))
        MW_CHECK(0);
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, missing);
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 1));
    MW_CHECK(get_uint(&reply, "nm_state", 4));
    MW_CHECK(get_uint(&reply, "resolved_state", 4));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK(access(missing, F_OK) != 0);
    MW_CHECK(!file_contains(p.logcli, "general reload"));
    MW_CHECK(stop_daemon(pid));
    MW_CHECK(file_contains(p.resolv, "192.0.2.53"));
    rm_tree(p.root);
}

/* A refusing resolvectl is a warning, not a fatal takeover error: the
 * resolv.conf takeover stays active (BUG-142), status reports resolved=2 and
 * partial, and a clean stop still restores the original file. */
static void test_startup_resolved_refused(void)
{
    struct paths p;
    mw_json_obj reply;
    pid_t pid;
    char script[1024];
    int n;
    char *add_link[] = { (char *)"ip", (char *)"link", (char *)"add",
                         (char *)"mwtest0", (char *)"type", (char *)"dummy",
                         NULL };
    char *set_up[] = { (char *)"ip", (char *)"link", (char *)"set",
                       (char *)"mwtest0", (char *)"up", NULL };
    char *add_route[] = { (char *)"ip", (char *)"route", (char *)"add",
                          (char *)"default", (char *)"dev",
                          (char *)"mwtest0", NULL };
    char *del_route[] = { (char *)"ip", (char *)"route", (char *)"del",
                          (char *)"default", (char *)"dev",
                          (char *)"mwtest0", NULL };
    char *del_link[] = { (char *)"ip", (char *)"link", (char *)"del",
                         (char *)"mwtest0", NULL };

    if (access("/usr/sbin/ip", X_OK) != 0 && access("/sbin/ip", X_OK) != 0)
        return;
    MW_CHECK(setup_paths(&p, "resrefuse"));
    setup_env(p.bin);
    MW_CHECK(write_fake_cli(p.nmcli, p.logcli, NULL, NULL, 0));
    n = snprintf(script, sizeof script,
                 "#!/bin/sh\nprintf '%%s\\n' \"$*\" >> '%s'\nexit 1\n",
                 p.logcli);
    MW_CHECK(n > 0 && (size_t)n < sizeof script);
    MW_CHECK(write_text_file(p.resolvectl, script, 0755));
    MW_CHECK(run_ip(add_link));
    MW_CHECK(run_ip(set_up));
    MW_CHECK(run_ip(add_route));
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, p.nm);
    MW_CHECK(pid > 0);
    if (pid <= 0) {
        (void)run_ip(del_route);
        (void)run_ip(del_link);
        return;
    }
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 1));
    MW_CHECK(get_uint(&reply, "nm_state", 1));
    MW_CHECK(get_uint(&reply, "resolved_state", 2));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "partial");
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "resolved") != NULL);
    MW_CHECK(file_contains(p.resolv, "nameserver 127.0.0.1"));
    MW_CHECK(file_contains(p.log,
                           "resolvectl could not make the forwarder its DNS"
                           " server"));
    MW_CHECK(stop_daemon(pid));
    MW_CHECK(file_contains(p.resolv, "192.0.2.53"));
    (void)run_ip(del_route);
    (void)run_ip(del_link);
    rm_tree(p.root);
}

/* Startup failure whose cleanup rollback also fails: retain NM retry state,
 * report rollback_failed, and allow a later disable retry to converge. */
static void test_startup_rollback_failure(void)
{
    struct paths p;
    mw_json_obj reply;
    pid_t pid;

    MW_CHECK(setup_paths(&p, "startfail"));
    MW_CHECK(install_clis(&p, "01"));
    MW_CHECK(unlink(p.resolv) == 0);
    MW_CHECK(mkdir(p.resolv, 0700) == 0);
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, p.nm);
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(get_uint(&reply, "nm_state", 3));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             mw_json_str(&reply, "last_error")[0] != '\0');
    /* D5b: a rollback failure -- the daemon's own "I genuinely don't know
     * the real state anymore" signal -- must reach the ordinary status
     * poll too, not only someone who opens Settings -> DNS. */
    MW_CHECK(daemon_status(p.socket, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "dns_truth"), "rollback_failed");
    MW_CHECK(set_dns(p.socket, 0, 0, "", "", &reply) == 1);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 0));
    MW_CHECK(get_uint(&reply, "listening", 0));
    MW_CHECK(get_uint(&reply, "nm_state", 0));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    /* D5b: once takeover is turned off, dns_truth must disappear from the
     * status poll entirely rather than keep reporting a stale "ok" --
     * absence is itself the honest signal that no takeover applies. */
    MW_CHECK(daemon_status(p.socket, &reply) == 1);
    MW_CHECK(mw_json_str(&reply, "dns_truth") == NULL);
    MW_CHECK(stop_daemon(pid));
    MW_CHECK(rmdir(p.resolv) == 0);
    (void)write_text_file(p.resolv, "nameserver 192.0.2.53\n", 0644);
    rm_tree(p.root);
}

/* Runtime takeover failure whose rollback fails: new listener stays active,
 * requested config stays old, caller gets rollback/residual fields, retry
 * converges. */
static void test_runtime_rollback_failure(void)
{
    struct paths p;
    mw_json_obj reply;
    const char *active;
    pid_t pid;

    MW_CHECK(setup_paths(&p, "runfail"));
    MW_CHECK(install_clis(&p, "00010"));
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, p.nm);
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    /* Stop takeover while keeping the listener and requested config. */
    MW_CHECK(set_dns(p.socket, 1, 0, "127.0.0.1:53", "127.0.0.1:10", &reply) ==
             1);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 0));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 0));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(file_contains(p.config, "dns_upstream = 127.0.0.1:10"));
    MW_CHECK(file_contains(p.config, "dns_takeover = 0"));
    /* Runtime takeover fails at resolv.conf capture; rollback nmcli fails. */
    MW_CHECK(unlink(p.resolv) == 0);
    MW_CHECK(mkdir(p.resolv, 0700) == 0);
    MW_CHECK(set_dns(p.socket, 1, 1, "127.0.0.1:53", "127.0.0.1:11", &reply) ==
             -1);
    MW_CHECK(get_uint(&reply, "rollback_failed", 1));
    MW_CHECK(get_uint(&reply, "listener_active", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK(get_uint(&reply, "requested_takeover", 0));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             mw_json_str(&reply, "last_error")[0] != '\0');
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 0));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(get_uint(&reply, "nm_state", 3));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK(mw_json_str(&reply, "upstream") &&
             strcmp(mw_json_str(&reply, "upstream"), "127.0.0.1:10") == 0);
    active = mw_json_str(&reply, "active_config");
    MW_CHECK(active && strstr(active, "127.0.0.1:11") != NULL);
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             mw_json_str(&reply, "last_error")[0] != '\0');
    MW_CHECK(file_contains(p.config, "dns_upstream = 127.0.0.1:10"));
    MW_CHECK(file_contains(p.config, "dns_takeover = 0"));
    MW_CHECK(!file_contains(p.config, "127.0.0.1:11"));
    /* Retry disable converges after the single failed reload. */
    MW_CHECK(set_dns(p.socket, 0, 0, "", "", &reply) == 1);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 0));
    MW_CHECK(get_uint(&reply, "listening", 0));
    MW_CHECK(get_uint(&reply, "nm_state", 0));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 0));
    MW_CHECK(get_uint(&reply, "resolved_state", 0));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(stop_daemon(pid));
    (void)rmdir(p.resolv);
    (void)write_text_file(p.resolv, "nameserver 192.0.2.53\n", 0644);
    rm_tree(p.root);
}

static void rm_tree(const char *path)
{
    struct stat st;

    if (lstat(path, &st) != 0)
        return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        struct dirent *ent;

        if (d) {
            while ((ent = readdir(d)) != NULL) {
                char child[1024];
                int n;

                if (strcmp(ent->d_name, ".") == 0 ||
                    strcmp(ent->d_name, "..") == 0)
                    continue;
                n = snprintf(child, sizeof child, "%s/%s", path, ent->d_name);
                if (n > 0 && (size_t)n < sizeof child)
                    rm_tree(child);
            }
            (void)closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

/* A present nmcli refusing reload is an error/partial, not skipped absent. */
static void test_startup_nm_refusal(void)
{
    struct paths p;
    mw_json_obj reply;
    pid_t pid;

    MW_CHECK(setup_paths(&p, "nmrefuse"));
    /* Persistent refusal: startup clean rollback stays degraded while the
     * daemon's automatic retry also keeps failing. */
    MW_CHECK(install_clis_nm_always_fail(&p));
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, p.nm);
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 0));
    MW_CHECK(!get_uint(&reply, "nm_state", 4));
    MW_CHECK(get_uint(&reply, "nm_state", 0));
    MW_CHECK(get_uint(&reply, "resolved_state", 0));
    MW_CHECK(get_uint(&reply, "takeover_active", 0));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "degraded");
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "NetworkManager") !=
                 NULL);
    MW_CHECK(file_contains(p.log, "cannot make NetworkManager leave DNS alone"));
    MW_CHECK(file_contains(p.nm, "original nm"));
    MW_CHECK(!file_contains(p.nm, "dns=none"));
    /* Let at least one automatic retry run; it must fail cleanly and keep
     * the honest degraded state without flipping to ok. Poll rather than
     * assuming a fixed wall-clock slack under sanitizer/parallel load. */
    {
        int saw_retry = 0;
        int try;

        for (try = 0; try < 100; try++) {
            if (file_contains(p.log, "startup takeover retry failed")) {
                saw_retry = 1;
                break;
            }
            wait_ms(50);
        }
        MW_CHECK(saw_retry);
    }
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 0));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "degraded");
    MW_CHECK(stop_daemon(pid));
    rm_tree(p.root);
}

/* Runtime apply_nm refusal fails the transaction, restores the previous
 * listener/takeover, and reports the NM cause rather than skipping it. */
static void test_runtime_nm_refusal(void)
{
    struct paths p;
    mw_json_obj reply;
    pid_t pid;

    MW_CHECK(setup_paths(&p, "nmrun"));
    /* call1 startup apply ok, call2 old restore ok, call3 new apply fails,
     * call4 old takeover restart ok. */
    MW_CHECK(install_clis(&p, "0010"));
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, p.nm);
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(set_dns(p.socket, 1, 1, "127.0.0.1:53", "127.0.0.1:10", &reply) ==
             -1);
    MW_CHECK(get_uint(&reply, "rollback_failed", 0));
    MW_CHECK(get_uint(&reply, "listener_active", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "NetworkManager") !=
                 NULL);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(mw_json_str(&reply, "upstream") &&
             strcmp(mw_json_str(&reply, "upstream"), "127.0.0.1:9") == 0);
    MW_CHECK(get_uint(&reply, "resolvconf_state", 1));
    MW_CHECK(get_uint(&reply, "nm_state", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK(file_contains(p.log, "cannot make NetworkManager leave DNS alone"));
    MW_CHECK(stop_daemon(pid));
    rm_tree(p.root);
}

/* If the previous listener reopens but restarting its takeover fails, the
 * old listener stays active, the partial old takeover is cleaned up, and
 * rollback_failed is reported. */
static void test_old_takeover_restart_failure(void)
{
    struct paths p;
    mw_json_obj reply;
    const char *active;
    pid_t pid;

    MW_CHECK(setup_paths(&p, "oldrestart"));
    /* call1 startup apply ok, call2 old restore ok, call3 new apply fails,
     * call4 old restart apply fails. */
    MW_CHECK(install_clis(&p, "0011"));
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, p.nm);
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(set_dns(p.socket, 1, 1, "127.0.0.1:53", "127.0.0.1:10", &reply) ==
             -1);
    MW_CHECK(get_uint(&reply, "rollback_failed", 1));
    MW_CHECK(get_uint(&reply, "listener_active", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 0));
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "NetworkManager") !=
                 NULL);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 0));
    MW_CHECK(get_uint(&reply, "nm_state", 0));
    MW_CHECK(get_uint(&reply, "takeover_active", 0));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:9");
    active = mw_json_str(&reply, "active_config");
    MW_CHECK(active && strstr(active, "127.0.0.1:9") != NULL);
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             mw_json_str(&reply, "last_error")[0] != '\0');
    MW_CHECK(file_contains(p.resolv, "192.0.2.53"));
    MW_CHECK(file_contains(p.nm, "original nm"));
    MW_CHECK(!file_contains(p.config, "dns_upstream = 127.0.0.1:10"));
    /* A later disable retry converges. */
    MW_CHECK(set_dns(p.socket, 0, 0, "", "", &reply) == 1);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 0));
    MW_CHECK(get_uint(&reply, "listening", 0));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 0));
    MW_CHECK(get_uint(&reply, "nm_state", 0));
    MW_CHECK(get_uint(&reply, "resolved_state", 0));
    MW_CHECK(get_uint(&reply, "takeover_active", 0));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(file_contains(p.resolv, "192.0.2.53"));
    MW_CHECK(file_contains(p.nm, "original nm"));
    MW_CHECK(file_contains(p.config, "dns_takeover = 0"));
    MW_CHECK(!file_contains(p.config, "dns_upstream = 127.0.0.1:10"));
    MW_CHECK(stop_daemon(pid));
    rm_tree(p.root);
}

/* Runtime change to a DoH hostname is committed before resolver rules are
 * reapplied and persisted; status exposes the active DoH URL. */
static void test_runtime_doh_change(void)
{
    struct paths p;
    mw_json_obj reply;
    pid_t pid;
    uint64_t value;

    MW_CHECK(setup_paths(&p, "dohchange"));
    MW_CHECK(install_clis(&p, "0000"));
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, p.nm);
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(send_json(p.socket,
                       "{\"id\":43,\"cmd\":\"set-dns\",\"enabled\":1,"
                       "\"mode\":1,\"takeover\":1,"
                       "\"listen\":\"127.0.0.1:53\",\"upstream\":\"\","
                       "\"doh\":\"https://dns.example.test/dns-query\","
                       "\"dot\":\"\"}", 43, &reply) == 1);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(mw_json_uint(&reply, "mode", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "requested_takeover", &value) && value == 1);
    MW_CHECK(mw_json_uint(&reply, "takeover_active", &value) && value == 1);
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "");
    MW_CHECK_STR(mw_json_str(&reply, "doh"),
                 "https://dns.example.test/dns-query");
    MW_CHECK(mw_json_str(&reply, "active_config") &&
             strstr(mw_json_str(&reply, "active_config"),
                    "https://dns.example.test/dns-query") != NULL);
    MW_CHECK(file_contains(p.config, "dns_mode = 1"));
    MW_CHECK(file_contains(p.config,
                           "dns_doh = https://dns.example.test/dns-query"));
    MW_CHECK(stop_daemon(pid));
    rm_tree(p.root);
}

static int run_ip(char *const argv[])
{
    const char *ip = access("/usr/sbin/ip", X_OK) == 0 ? "/usr/sbin/ip" :
                     (access("/sbin/ip", X_OK) == 0 ? "/sbin/ip" : NULL);
    pid_t pid;
    int status = 0;
    pid_t r;

    if (!ip)
        return 0;
    pid = fork();
    if (pid < 0)
        return 0;
    if (pid == 0) {
        execv(ip, argv);
        _exit(127);
    }
    do {
        r = waitpid(pid, &status, 0);
    } while (r < 0 && errno == EINTR);
    return r == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* Daemon-level resolved failure/retry: a default-route link makes the fake
 * resolvectl call visible; failing its revert keeps resolved_state=3 and the
 * takeover partial until a retry succeeds. Runs in the private network
 * namespace only. */
static void test_daemon_resolved_retry(void)
{
    struct paths p;
    mw_json_obj reply;
    pid_t pid;
    char *add_link[] = { (char *)"ip", (char *)"link", (char *)"add",
                         (char *)"mwtest0", (char *)"type", (char *)"dummy",
                         NULL };
    char *set_up[] = { (char *)"ip", (char *)"link", (char *)"set",
                       (char *)"mwtest0", (char *)"up", NULL };
    char *add_route[] = { (char *)"ip", (char *)"route", (char *)"add",
                          (char *)"default", (char *)"dev",
                          (char *)"mwtest0", NULL };
    char *del_route[] = { (char *)"ip", (char *)"route", (char *)"del",
                          (char *)"default", (char *)"dev",
                          (char *)"mwtest0", NULL };
    char *del_link[] = { (char *)"ip", (char *)"link", (char *)"del",
                         (char *)"mwtest0", NULL };

    if (access("/usr/sbin/ip", X_OK) != 0 && access("/sbin/ip", X_OK) != 0)
        return; /* ip tool unavailable: backend-level resolved tests cover it */
    MW_CHECK(setup_paths(&p, "resolved"));
    {
        char res_counter[320];

        if (!path_at(res_counter, sizeof res_counter, p.root, "res.count"))
            MW_CHECK(0);
        setup_env(p.bin);
        /* nmcli always succeeds; resolvectl call1 dns ok, call2 revert fails,
         * call3 retry succeeds. */
        MW_CHECK(write_fake_cli(p.nmcli, p.logcli, NULL, NULL, 0));
        MW_CHECK(write_fake_cli(p.resolvectl, p.logcli, res_counter, "010",
                                 1));
    }
    MW_CHECK(run_ip(add_link));
    MW_CHECK(run_ip(set_up));
    MW_CHECK(run_ip(add_route));
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, p.nm);
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "resolved_state", 1));
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK(file_contains(p.logcli, "dns mwtest0 127.0.0.1"));

    MW_CHECK(set_dns(p.socket, 0, 0, "", "", &reply) == -1);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 0));
    MW_CHECK(get_uint(&reply, "nm_state", 0));
    MW_CHECK(get_uint(&reply, "resolved_state", 3));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "partial");
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "resolved") != NULL);
    MW_CHECK(file_contains(p.log, "could not revert every interface"));

    MW_CHECK(set_dns(p.socket, 0, 0, "", "", &reply) == 1);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 0));
    MW_CHECK(get_uint(&reply, "listening", 0));
    MW_CHECK(get_uint(&reply, "resolved_state", 0));
    MW_CHECK(get_uint(&reply, "takeover_active", 0));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(file_contains(p.logcli, "dns mwtest0 \n"));
    MW_CHECK(stop_daemon(pid));
    (void)run_ip(del_route);
    (void)run_ip(del_link);
    rm_tree(p.root);
}

/* Firewall removal failure during disable happens before stop_takeover, so
 * the takeover/listener remain active and a later retry converges. */
static void test_disable_firewall_failure(void)
{
    struct paths p;
    mw_json_obj reply;
    char failfile[340];
    pid_t pid;

    MW_CHECK(setup_paths(&p, "fwdisfail"));
    MW_CHECK(install_clis(&p, "0000"));
    if (!path_at(failfile, sizeof failfile, p.root, "fw.fail"))
        MW_CHECK(0);
    (void)unlink(failfile);
    MW_CHECK(setenv("MW_FW_MOCK_FAIL_FILE", failfile, 1) == 0);
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, p.nm);
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(write_text_file(failfile, "fail\n", 0644));
    MW_CHECK(set_dns(p.socket, 0, 0, "", "", &reply) == -1);
    MW_CHECK(get_uint(&reply, "rollback_failed", 1));
    MW_CHECK(get_uint(&reply, "listener_active", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "firewall") != NULL);
    /* The failed disable did not stop DNS takeover or remove the listener. */
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 1));
    MW_CHECK(get_uint(&reply, "nm_state", 1));
    MW_CHECK(get_uint(&reply, "resolved_state", 4));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:9");
    MW_CHECK(mw_json_str(&reply, "active_config") &&
             strstr(mw_json_str(&reply, "active_config"),
                    "127.0.0.1:53\n127.0.0.1:9") != NULL);
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "firewall") != NULL);
    MW_CHECK(file_contains(p.resolv, "nameserver 127.0.0.1"));
    MW_CHECK(file_contains(p.nm, "dns=none"));
    MW_CHECK(file_contains(p.log, "cannot remove firewall takeover rules"));

    MW_CHECK(unlink(failfile) == 0);
    MW_CHECK(set_dns(p.socket, 0, 0, "", "", &reply) == 1);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 0));
    MW_CHECK(get_uint(&reply, "listening", 0));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 0));
    MW_CHECK(get_uint(&reply, "nm_state", 0));
    MW_CHECK(get_uint(&reply, "takeover_active", 0));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(file_contains(p.resolv, "192.0.2.53"));
    MW_CHECK(file_contains(p.nm, "original nm"));
    MW_CHECK(file_contains(p.config, "dns_takeover = 0"));
    MW_CHECK(stop_daemon(pid));
    MW_CHECK(unsetenv("MW_FW_MOCK_FAIL_FILE") == 0);
    rm_tree(p.root);
}

/* If the previous listener cannot be reopened, the fallback new listener
 * becomes the active snapshot; the persisted requested takeover is restarted
 * on it and firewall config is reconciled to that requested snapshot. */
static void test_fallback_new_listener_takeover(void)
{
    struct paths p;
    mw_json_obj reply;
    pid_t pid;
    char *addr_add[] = { (char *)"ip", (char *)"addr", (char *)"add",
                         (char *)"198.18.0.1/24", (char *)"dev",
                         (char *)"lo", NULL };
    char *addr_del[] = { (char *)"ip", (char *)"addr", (char *)"del",
                         (char *)"198.18.0.1/24", (char *)"dev",
                         (char *)"lo", NULL };

    if (access("/usr/sbin/ip", X_OK) != 0 && access("/sbin/ip", X_OK) != 0)
        return;
    MW_CHECK(setup_paths(&p, "fallback"));
    /* nmcli call1 startup ok, call2 old stop reload ok, call3 new apply
     * fails, call4 fallback requested takeover restart ok. */
    MW_CHECK(install_clis(&p, "0010"));
    MW_CHECK(run_ip(addr_add));
    pid = start_dns_daemon_listen(p.socket, p.log, p.profiles, p.rules,
                                  p.apps, p.history, p.config, p.resolv,
                                  p.nm, "198.18.0.1:53");
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK(mw_json_str(&reply, "active_config") &&
             strstr(mw_json_str(&reply, "active_config"),
                    "198.18.0.1:53") != NULL);
    MW_CHECK(file_contains(p.resolv, "nameserver 198.18.0.1"));

    /* Removing the old listen address makes previous-listener rebind fail;
     * the new listener on 127.0.0.1:53 opens as the fallback. */
    MW_CHECK(run_ip(addr_del));
    MW_CHECK(set_dns(p.socket, 1, 1, "127.0.0.1:53", "127.0.0.1:10",
                     &reply) == -1);
    MW_CHECK(get_uint(&reply, "rollback_failed", 1));
    MW_CHECK(get_uint(&reply, "listener_active", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "NetworkManager") !=
                 NULL);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 1));
    MW_CHECK(get_uint(&reply, "nm_state", 1));
    MW_CHECK(get_uint(&reply, "resolved_state", 4));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:9");
    MW_CHECK(mw_json_str(&reply, "active_config") &&
             strstr(mw_json_str(&reply, "active_config"),
                    "0\n127.0.0.1:53\n127.0.0.1:10\n") != NULL);
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "NetworkManager") !=
                 NULL);
    MW_CHECK(file_contains(p.resolv, "nameserver 127.0.0.1"));
    MW_CHECK(file_contains(p.nm, "dns=none"));
    MW_CHECK(file_contains(p.log,
                           "requested takeover restarted on the fallback"
                           " listener"));
    MW_CHECK(file_contains(p.log, "firewall takeover config reconciled to 1"));
    MW_CHECK(stop_daemon(pid));
    (void)run_ip(addr_del);
    rm_tree(p.root);
}

static int wait_takeover_ok(const char *socket)
{
    int i;

    for (i = 0; i < 200; i++) {
        mw_json_obj reply;

        if (dns_settings(socket, &reply) == 1 &&
            get_uint(&reply, "takeover_active", 1) &&
            mw_json_str(&reply, "takeover_state") &&
            strcmp(mw_json_str(&reply, "takeover_state"), "ok") == 0)
            return 1;
        wait_ms(20);
    }
    return 0;
}

static int wait_resolved_status(const char *socket, uint64_t want)
{
    int i;

    for (i = 0; i < 200; i++) {
        mw_json_obj reply;

        if (dns_settings(socket, &reply) == 1 &&
            get_uint(&reply, "resolved_state", want))
            return 1;
        wait_ms(20);
    }
    return 0;
}

/* A route/link-triggered resolved apply failure is reported as retained
 * resolved_state=2 without dropping the handle, and a later event recovers. */
static void test_daemon_resolved_apply_error(void)
{
    struct paths p;
    mw_json_obj reply;
    pid_t pid;
    char failfile[340], script[1024];
    int n;
    char *add_link[] = { (char *)"ip", (char *)"link", (char *)"add",
                         (char *)"mwtest0", (char *)"type", (char *)"dummy",
                         NULL };
    char *set_up[] = { (char *)"ip", (char *)"link", (char *)"set",
                       (char *)"mwtest0", (char *)"up", NULL };
    char *add_route[] = { (char *)"ip", (char *)"route", (char *)"add",
                          (char *)"default", (char *)"dev",
                          (char *)"mwtest0", NULL };
    char *route_fail[] = { (char *)"ip", (char *)"route", (char *)"replace",
                           (char *)"default", (char *)"dev",
                           (char *)"mwtest0", (char *)"metric", (char *)"10",
                           NULL };
    char *route_ok[] = { (char *)"ip", (char *)"route", (char *)"replace",
                         (char *)"default", (char *)"dev", (char *)"mwtest0",
                         (char *)"metric", (char *)"20", NULL };
    char *del_route[] = { (char *)"ip", (char *)"route", (char *)"del",
                          (char *)"default", (char *)"dev",
                          (char *)"mwtest0", NULL };
    char *del_link[] = { (char *)"ip", (char *)"link", (char *)"del",
                         (char *)"mwtest0", NULL };

    if (access("/usr/sbin/ip", X_OK) != 0 && access("/sbin/ip", X_OK) != 0)
        return;
    MW_CHECK(setup_paths(&p, "resapply"));
    if (!path_at(failfile, sizeof failfile, p.root, "res.fail"))
        MW_CHECK(0);
    (void)unlink(failfile);
    setup_env(p.bin);
    MW_CHECK(write_fake_cli(p.nmcli, p.logcli, NULL, NULL, 0));
    n = snprintf(script, sizeof script,
                 "#!/bin/sh\n"
                 "if [ \"$1\" = dns ] && [ \"$#\" -eq 2 ]; then "
                 "printf 'Link 1 (%%s):\\n' \"$2\"; exit 0; fi\n"
                 "printf '%%s\\n' \"$*\" >> '%s'\n"
                 "[ -f '%s' ] && exit 1\nexit 0\n",
                 p.logcli, failfile);
    MW_CHECK(n > 0 && (size_t)n < sizeof script);
    MW_CHECK(write_text_file(p.resolvectl, script, 0755));
    MW_CHECK(run_ip(add_link));
    MW_CHECK(run_ip(set_up));
    MW_CHECK(run_ip(add_route));
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, p.nm);
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(wait_resolved_status(p.socket, 1));
    MW_CHECK(write_text_file(failfile, "fail\n", 0644));
    MW_CHECK(run_ip(route_fail));
    MW_CHECK(wait_resolved_status(p.socket, 2));
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "resolved") != NULL);
    MW_CHECK(file_contains(p.log,
                           "resolvectl could not make the forwarder its DNS"
                           " server"));
    MW_CHECK(unlink(failfile) == 0);
    MW_CHECK(run_ip(route_ok));
    MW_CHECK(wait_resolved_status(p.socket, 1));
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK(stop_daemon(pid));
    (void)run_ip(del_route);
    (void)run_ip(del_link);
    rm_tree(p.root);
}

/* Runtime firewall-update failure rolls the new listener/takeover back to
 * the previous snapshot and reports rollback_failed; retry converges. */
static void test_runtime_firewall_update_failure(void)
{
    struct paths p;
    mw_json_obj reply;
    char failfile[340];
    pid_t pid;

    MW_CHECK(setup_paths(&p, "fwupfail"));
    MW_CHECK(install_clis(&p, "0000"));
    if (!path_at(failfile, sizeof failfile, p.root, "fw.fail"))
        MW_CHECK(0);
    (void)unlink(failfile);
    MW_CHECK(setenv("MW_FW_MOCK_FAIL_FILE", failfile, 1) == 0);
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, p.nm);
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(write_text_file(failfile, "fail\n", 0644));
    MW_CHECK(set_dns(p.socket, 1, 1, "127.0.0.1:53", "127.0.0.1:10",
                     &reply) == -1);
    MW_CHECK(get_uint(&reply, "rollback_failed", 1));
    MW_CHECK(get_uint(&reply, "listener_active", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "firewall") != NULL);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 1));
    MW_CHECK(get_uint(&reply, "nm_state", 1));
    MW_CHECK(get_uint(&reply, "resolved_state", 4));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:9");
    MW_CHECK(mw_json_str(&reply, "active_config") &&
             strstr(mw_json_str(&reply, "active_config"),
                    "127.0.0.1:53\n127.0.0.1:9") != NULL);
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "firewall") != NULL);
    MW_CHECK(file_contains(p.resolv, "nameserver 127.0.0.1"));
    MW_CHECK(file_contains(p.nm, "dns=none"));
    MW_CHECK(file_contains(p.log, "cannot update firewall takeover rules"));
    MW_CHECK(unlink(failfile) == 0);
    MW_CHECK(set_dns(p.socket, 1, 1, "127.0.0.1:53", "127.0.0.1:10",
                     &reply) == 1);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:10");
    MW_CHECK(file_contains(p.config, "dns_upstream = 127.0.0.1:10"));
    MW_CHECK(stop_daemon(pid));
    MW_CHECK(unsetenv("MW_FW_MOCK_FAIL_FILE") == 0);
    rm_tree(p.root);
}

/* Stop-takeover failure during disable followed by firewall-restore failure:
 * daemon fields track the controller/backend snapshot it actually restored,
 * status reports rollback_failed, and a later retry converges. */
static void test_disable_stop_and_fw_restore_failure(void)
{
    struct paths p;
    mw_json_obj reply;
    char arm[340], failfile[340], script[1200];
    int n;
    pid_t pid;

    MW_CHECK(setup_paths(&p, "stopfwfail"));
    MW_CHECK(install_clis(&p, "0000"));
    if (!path_at(arm, sizeof arm, p.root, "arm") ||
        !path_at(failfile, sizeof failfile, p.root, "fw.fail"))
        MW_CHECK(0);
    (void)unlink(arm);
    (void)unlink(failfile);
    (void)unlink(p.fwstate);
    MW_CHECK(setenv("MW_FW_MOCK_FAIL_FILE", failfile, 1) == 0);
    MW_CHECK(setenv("MW_FW_MOCK_STATE_FILE", p.fwstate, 1) == 0);
    n = snprintf(script, sizeof script,
                 "#!/bin/sh\nprintf '%%s\\n' \"$*\" >> '%s'\n"
                 "if [ -f '%s' ]; then : > '%s'; exit 1; fi\nexit 0\n",
                 p.logcli, arm, failfile);
    MW_CHECK(n > 0 && (size_t)n < sizeof script);
    MW_CHECK(write_text_file(p.nmcli, script, 0755));
    pid = start_dns_daemon(p.socket, p.log, p.profiles, p.rules, p.apps,
                           p.history, p.config, p.resolv, p.nm);
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(wait_takeover_ok(p.socket));
    MW_CHECK(file_contains(p.fwstate, "policy drop"));
    MW_CHECK(file_contains(p.fwstate, "udp dport 53 drop"));
    MW_CHECK(write_text_file(arm, "arm\n", 0644));
    MW_CHECK(set_dns(p.socket, 0, 0, "", "", &reply) == -1);
    MW_CHECK(get_uint(&reply, "rollback_failed", 1));
    MW_CHECK(get_uint(&reply, "listener_active", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "NetworkManager") !=
                 NULL);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 0));
    MW_CHECK(get_uint(&reply, "nm_state", 3));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK_STR(mw_json_str(&reply, "listen"), "127.0.0.1:53");
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:9");
    MW_CHECK(mw_json_str(&reply, "active_config") &&
             strstr(mw_json_str(&reply, "active_config"),
                    "127.0.0.1:53\n127.0.0.1:9") != NULL);
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "NetworkManager") !=
                 NULL);
    MW_CHECK(file_contains(p.fwstate, "policy drop"));
    MW_CHECK(!file_contains(p.fwstate, "udp dport 53 drop"));
    MW_CHECK(!file_contains(p.config, "dns_takeover = 0"));
    MW_CHECK(file_contains(p.log,
                           "cannot release the takeover; the forwarder stays up"));
    MW_CHECK(file_contains(p.log,
                           "cannot restore firewall takeover rules after"
                           " failed disable"));
    MW_CHECK(unlink(arm) == 0);
    MW_CHECK(unlink(failfile) == 0);
    MW_CHECK(set_dns(p.socket, 0, 0, "", "", &reply) == 1);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 0));
    MW_CHECK(get_uint(&reply, "listening", 0));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 0));
    MW_CHECK(get_uint(&reply, "nm_state", 0));
    MW_CHECK(get_uint(&reply, "takeover_active", 0));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK(file_contains(p.resolv, "192.0.2.53"));
    MW_CHECK(file_contains(p.nm, "original nm"));
    MW_CHECK(file_contains(p.config, "dns_takeover = 0"));
    MW_CHECK(file_contains(p.fwstate, "policy drop"));
    MW_CHECK(!file_contains(p.fwstate, "udp dport 53 drop"));
    MW_CHECK(stop_daemon(pid));
    MW_CHECK(unsetenv("MW_FW_MOCK_FAIL_FILE") == 0);
    MW_CHECK(unsetenv("MW_FW_MOCK_STATE_FILE") == 0);
    rm_tree(p.root);
}

/* Fallback reconcile failure is reported without overwriting the first
 * specific backend error, and the fallback listener/takeover snapshot stays
 * truthful. */
static void test_fallback_reconcile_failure(void)
{
    struct paths p;
    mw_json_obj reply;
    char failfile[340], counter[340], script[1200];
    pid_t pid;
    int n;
    char *addr_add[] = { (char *)"ip", (char *)"addr", (char *)"add",
                         (char *)"198.18.0.2/24", (char *)"dev",
                         (char *)"lo", NULL };
    char *addr_del[] = { (char *)"ip", (char *)"addr", (char *)"del",
                         (char *)"198.18.0.2/24", (char *)"dev",
                         (char *)"lo", NULL };

    if (access("/usr/sbin/ip", X_OK) != 0 && access("/sbin/ip", X_OK) != 0)
        return;
    MW_CHECK(setup_paths(&p, "fallbackfail"));
    MW_CHECK(install_clis(&p, "0000"));
    if (!path_at(failfile, sizeof failfile, p.root, "fw.fail") ||
        !path_at(counter, sizeof counter, p.root, "nm.count"))
        MW_CHECK(0);
    (void)unlink(failfile);
    (void)unlink(counter);
    (void)unlink(p.fwstate);
    MW_CHECK(setenv("MW_FW_MOCK_FAIL_FILE", failfile, 1) == 0);
    MW_CHECK(setenv("MW_FW_MOCK_STATE_FILE", p.fwstate, 1) == 0);
    n = snprintf(script, sizeof script,
                 "#!/bin/sh\nprintf '%%s\\n' \"$*\" >> '%s'\n"
                 "c=0\n[ -r '%s' ] && read c < '%s'\n"
                 "c=$((c + 1))\necho \"$c\" > '%s'\n"
                 "case \"$c\" in\n"
                 "1) exit 0 ;;\n"
                 "2) exit 0 ;;\n"
                 "3) exit 1 ;;\n"
                 "4) : > '%s'; exit 0 ;;\n"
                 "*) exit 0 ;;\nesac\n",
                 p.logcli, counter, counter, counter, failfile);
    MW_CHECK(n > 0 && (size_t)n < sizeof script);
    MW_CHECK(write_text_file(p.nmcli, script, 0755));
    MW_CHECK(run_ip(addr_add));
    pid = start_dns_daemon_listen(p.socket, p.log, p.profiles, p.rules,
                                  p.apps, p.history, p.config, p.resolv,
                                  p.nm, "198.18.0.2:53");
    MW_CHECK(pid > 0);
    MW_CHECK(wait_listen(p.socket));
    MW_CHECK(wait_takeover_ok(p.socket));
    MW_CHECK(file_contains(p.fwstate, "policy drop"));
    MW_CHECK(file_contains(p.fwstate, "udp dport 53 drop"));
    MW_CHECK(run_ip(addr_del));
    MW_CHECK(set_dns(p.socket, 1, 1, "127.0.0.1:53", "127.0.0.1:10",
                     &reply) == -1);
    MW_CHECK(get_uint(&reply, "rollback_failed", 1));
    MW_CHECK(get_uint(&reply, "listener_active", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "NetworkManager") !=
                 NULL);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 1));
    MW_CHECK(get_uint(&reply, "nm_state", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "rollback_failed");
    MW_CHECK_STR(mw_json_str(&reply, "listen"), "198.18.0.2:53");
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:9");
    MW_CHECK(mw_json_str(&reply, "active_config") &&
             strstr(mw_json_str(&reply, "active_config"),
                    "0\n127.0.0.1:53\n127.0.0.1:10\n") != NULL);
    MW_CHECK(mw_json_str(&reply, "last_error") &&
             strstr(mw_json_str(&reply, "last_error"), "NetworkManager") !=
                 NULL);
    MW_CHECK(file_contains(p.resolv, "nameserver 127.0.0.1"));
    MW_CHECK(file_contains(p.fwstate, "policy drop"));
    MW_CHECK(file_contains(p.fwstate, "udp dport 53 drop"));
    MW_CHECK(!file_contains(p.config, "dns_upstream = 127.0.0.1:10"));
    MW_CHECK(file_contains(p.log,
                           "cannot reconcile firewall takeover rules for the"
                           " fallback listener"));
    MW_CHECK(!file_contains(p.log, "firewall takeover config reconciled to 1"));
    MW_CHECK(unlink(failfile) == 0);
    MW_CHECK(set_dns(p.socket, 1, 1, "127.0.0.1:53", "127.0.0.1:10",
                     &reply) == 1);
    MW_CHECK(dns_settings(p.socket, &reply) == 1);
    MW_CHECK(get_uint(&reply, "requested_takeover", 1));
    MW_CHECK(get_uint(&reply, "listening", 1));
    MW_CHECK(get_uint(&reply, "resolvconf_state", 1));
    MW_CHECK(get_uint(&reply, "nm_state", 1));
    MW_CHECK(get_uint(&reply, "takeover_active", 1));
    MW_CHECK_STR(mw_json_str(&reply, "takeover_state"), "ok");
    MW_CHECK_STR(mw_json_str(&reply, "last_error"), "");
    MW_CHECK_STR(mw_json_str(&reply, "upstream"), "127.0.0.1:10");
    MW_CHECK_STR(mw_json_str(&reply, "listen"), "127.0.0.1:53");
    MW_CHECK(mw_json_str(&reply, "active_config") &&
             strstr(mw_json_str(&reply, "active_config"),
                    "127.0.0.1:53\n127.0.0.1:10") != NULL);
    MW_CHECK(file_contains(p.config, "dns_upstream = 127.0.0.1:10"));
    MW_CHECK(file_contains(p.config, "dns_listen = 127.0.0.1:53"));
    MW_CHECK(file_contains(p.fwstate, "policy drop"));
    MW_CHECK(file_contains(p.fwstate, "udp dport 53 drop"));
    MW_CHECK(stop_daemon(pid));
    (void)run_ip(addr_del);
    MW_CHECK(unsetenv("MW_FW_MOCK_FAIL_FILE") == 0);
    MW_CHECK(unsetenv("MW_FW_MOCK_STATE_FILE") == 0);
    rm_tree(p.root);
}

int main(int argc, char **argv)
{
    mw_test_sandbox_enter(argc, argv);
    test_startup_clean_rollback();
    test_startup_nm_absent();
    test_startup_resolved_refused();
    test_startup_rollback_failure();
    test_runtime_rollback_failure();
    test_startup_nm_refusal();
    test_runtime_nm_refusal();
    test_old_takeover_restart_failure();
    test_runtime_doh_change();
    test_daemon_resolved_retry();
    test_disable_firewall_failure();
    test_fallback_new_listener_takeover();
    test_daemon_resolved_apply_error();
    test_runtime_firewall_update_failure();
    test_disable_stop_and_fw_restore_failure();
    test_fallback_reconcile_failure();
    return mw_test_failures ? 1 : 0;
}
