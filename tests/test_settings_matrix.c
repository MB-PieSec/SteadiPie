/* D4 settings matrix round-trip and CLI precedence test. Sets every
 * persisted user setting through IPC, checks settings.conf and the data
 * files, restarts the daemon with no setting flags and reads each value
 * back, then checks disable persistence and CLI-over-file precedence
 * (including status.flag_overrides). */
#define _GNU_SOURCE
#define _DEFAULT_SOURCE

#include "mw_test.h"
#include "test_sandbox.h"
#include <mw/branding.h>
#include <mw/ipc.h>
#include <mw/ipc_proto.h>
#include <mw/json.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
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

static char g_dir[256], g_sock[320], g_log[320], g_prof[320], g_rules[320];
static char g_apps[320], g_hist[320], g_cfg[320], g_resolv[320], g_nm[320];
static char g_cg[320], g_tz[320], g_tzfail[320];

static void wait_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };

    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static int wait_socket(const char *path)
{
    int i;

    for (i = 0; i < 500; i++) {
        mw_ipc_conn *probe = NULL;

        if (mw_ipc_client_connect(path, &probe) == MW_OK) {
            mw_ipc_conn_close(probe);
            return 1;
        }
        wait_ms(10);
    }
    return 0;
}

static int send_json(const char *socket_path, const char *body,
                     mw_json_obj *reply)
{
    mw_ipc_conn *conn = NULL;
    const void *rb = NULL;
    size_t rlen = 0;
    uint64_t id = 0, echo = 0, ok = 0;
    mw_err rc;

    rc = mw_ipc_client_connect(socket_path, &conn);
    if (rc != MW_OK)
        return 0;
    rc = mw_ipc_conn_send(conn, body, strlen(body));
    if (rc == MW_OK)
        rc = mw_ipc_conn_recv(conn, &rb, &rlen);
    if (rc == MW_OK)
        rc = mw_json_parse(rb, rlen, reply);
    mw_ipc_conn_close(conn);
    if (rc != MW_OK || !mw_json_uint(reply, "id", &echo) ||
        !mw_json_uint(reply, "ok", &ok))
        return 0;
    (void)mw_json_uint(reply, "id", &id);
    if (!mw_json_uint(reply, "ok", &ok))
        return 0;
    return ok == 1 ? 1 : -1;
}

static void expect_ok(const char *label, const char *body)
{
    mw_json_obj reply;
    int rc = send_json(g_sock, body, &reply);

    if (rc != 1) {
        fprintf(stderr, "settings matrix: %s failed: %s\n", label,
                rc == 0 && mw_json_str(&reply, "error") ?
                    mw_json_str(&reply, "error") : "(no reply)");
    }
    MW_CHECK(rc == 1);
}

static int write_text(const char *path, const char *text)
{
    FILE *fp = fopen(path, "w");

    if (!fp)
        return 0;
    if (fputs(text, fp) < 0 || fclose(fp) != 0)
        return 0;
    return chmod(path, 0600) == 0;
}

static int file_has(const char *path, const char *needle)
{
    char buf[16384];
    size_t got;
    FILE *fp = fopen(path, "r");

    if (!fp)
        return 0;
    got = fread(buf, 1, sizeof buf - 1, fp);
    (void)fclose(fp);
    buf[got] = '\0';
    return strstr(buf, needle) != NULL;
}

static int file_lacks(const char *path, const char *needle)
{
    return !file_has(path, needle);
}

static pid_t start_daemon(int mode)
{
    pid_t pid = fork();

    if (pid != 0)
        return pid;
    if (mode == 0) {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", g_sock, "--log",
              g_log, "--profiles", g_prof, "--rules", g_rules, "--apps",
              g_apps, "--history", g_hist, "--config", g_cfg, "--fw-backend",
              "mock", "--tz-backend", "mock", "--cgroup-root", g_cg,
              "--kill-switch", "--expect-ip", "198.51.100.7",
              "--auto-resume", "30", "--dns-listen", "127.0.0.1:53",
              "--dns-upstream", "127.0.0.1:9", "--dns-takeover",
              "--resolvconf", g_resolv, "--nm-conf", g_nm, (char *)NULL);
    } else if (mode == 1) {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", g_sock, "--log",
              g_log, "--profiles", g_prof, "--rules", g_rules, "--apps",
              g_apps, "--history", g_hist, "--config", g_cfg, "--fw-backend",
              "mock", "--tz-backend", "mock", "--cgroup-root", g_cg,
              "--kill-switch", "--resolvconf", g_resolv, "--nm-conf", g_nm,
              (char *)NULL);
    } else if (mode == 2) {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", g_sock, "--log",
              g_log, "--profiles", g_prof, "--rules", g_rules, "--apps",
              g_apps, "--history", g_hist, "--config", g_cfg, "--fw-backend",
              "mock", "--tz-backend", "mock", "--cgroup-root", g_cg,
              "--kill-switch", (char *)NULL);
    } else if (mode == 5) {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", g_sock, "--log",
              g_log, "--profiles", g_prof, "--rules", g_rules, "--apps",
              g_apps, "--history", g_hist, "--config", g_cfg, "--fw-backend",
              "mock", "--tz-backend", "mock", "--cgroup-root", g_cg,
              "--dns-doh", "https://127.0.0.1:3/dns-query", (char *)NULL);
    } else if (mode == 6) {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", g_sock, "--log",
              g_log, "--profiles", g_prof, "--rules", g_rules, "--apps",
              g_apps, "--history", g_hist, "--config", g_cfg, "--fw-backend",
              "mock", "--tz-backend", "mock", "--cgroup-root", g_cg,
              "--resolvconf", g_resolv, "--nm-conf", g_nm, (char *)NULL);
    } else {
        execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", g_sock, "--log",
              g_log, "--profiles", g_prof, "--rules", g_rules, "--apps",
              g_apps, "--history", g_hist, "--config", g_cfg, "--fw-backend",
              "mock", "--tz-backend", "mock", "--cgroup-root", g_cg,
              "--kill-switch", "--expect-ip", "198.51.100.8",
              "--auto-resume", "5", "--allow-lan", "--allow-ipv6-tunnel",
              "--block-on-stop", "--pin", "198.51.100.5:51820",
              "--interval", "2", "--endpoint", "https://127.0.0.1:3/ip",
              "--geo-url", "https://cli.example/{ip}", "--dns-listen",
              "127.0.0.1:53", "--dns-upstream", "127.0.0.1:8",
              "--dns-takeover", "--resolvconf", g_resolv, "--nm-conf", g_nm,
              (char *)NULL);
    }
    _exit(127);
}

static void stop_daemon(pid_t pid)
{
    int wst = 0;

    (void)kill(pid, SIGTERM);
    MW_CHECK(waitpid(pid, &wst, 0) == pid);
    MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
    (void)unlink(g_sock);
}

static int get_str(const char *body, const char *field, const char *want,
                   const char *label)
{
    mw_json_obj reply;
    int rc = send_json(g_sock, body, &reply);
    const char *got = rc == 1 ? mw_json_str(&reply, field) : NULL;

    MW_CHECK(rc == 1);
    if (!got || strcmp(got, want) != 0)
        fprintf(stderr, "settings matrix: %s.%s: got \"%s\", want \"%s\"\n",
                label, field, got ? got : "(null)", want);
    MW_CHECK(got && strcmp(got, want) == 0);
    return rc == 1 && got && strcmp(got, want) == 0;
}

static void get_contains(const char *body, const char *field,
                         const char *needle, const char *label)
{
    mw_json_obj reply;
    int rc = send_json(g_sock, body, &reply);
    const char *got = rc == 1 ? mw_json_str(&reply, field) : NULL;

    MW_CHECK(rc == 1);
    if (!got || strstr(got, needle) == NULL)
        fprintf(stderr, "settings matrix: %s.%s missing \"%s\"\n",
                label, field, needle);
    MW_CHECK(got && strstr(got, needle) != NULL);
}

static void get_uint_eq(const char *body, const char *field, uint64_t want,
                        const char *label)
{
    mw_json_obj reply;
    uint64_t got = 0;
    int rc = send_json(g_sock, body, &reply);

    MW_CHECK(rc == 1);
    if (rc != 1 || !mw_json_uint(&reply, field, &got) || got != want)
        fprintf(stderr, "settings matrix: %s.%s: got %llu, want %llu\n",
                label, field, (unsigned long long)got,
                (unsigned long long)want);
    MW_CHECK(rc == 1 && mw_json_uint(&reply, field, &got) && got == want);
}

static void check_after_restart(void)
{
    static const char *const preset_bits[] = {
        "endpoint_count = 2",
        "endpoint0 = https://127.0.0.1:1/ip",
        "endpoint1 = https://127.0.0.1:2/ip",
        "interval = 7",
        "ui_theme = 0", "ui_accent = 5", "ui_reduce_motion = 1",
        "geo_mode = 1", "geo_url = https://geo.example/{ip}",
        "geo_db = ",
        "reputation_enabled = 1", "reputation_count = 2",
        "reputation_url0 = https://rep1.example/ip/{ip}",
        "reputation_url1 = https://rep2.example/ip/{ip}",
        "dns_mode = 0", "dns_listen = 127.0.0.1:53",
        "dns_upstream = 127.0.0.1:9", "dns_doh = ", "dns_dot = ",
        "dns_takeover = 1",
        "tz_revert_on_exit = 0", "tz_follow_profile = 1",
        "browser_mode = 2",
        "ks_enabled = 1", "ks_expected = 203.0.113.7",
        "ks_arm_at_startup = 1",
        "ks_auto_resume = 17", "ks_allow_lan = 1",
        "ks_allow_ipv6_tunnel = 1", "ks_block_on_stop = 1",
        "ks_pin_count = 2", "ks_pin0 = 198.51.100.1:51820",
        "ks_pin1 = [2001:db8::5]:443",
        "ks_exempt_count = 2", "ks_exempt0 = eth9", "ks_exempt1 = wg9",
        "reconnect_authorized = 1",
        "reconnect_enabled = 1", "reconnect_argc = 2",
        "reconnect_arg0 = /bin/true", "reconnect_arg1 = arg-one",
    };
    size_t i;

    for (i = 0; i < sizeof preset_bits / sizeof preset_bits[0]; i++) {
        if (!file_has(g_cfg, preset_bits[i]))
            fprintf(stderr, "settings matrix: missing config line %s\n",
                    preset_bits[i]);
        MW_CHECK(file_has(g_cfg, preset_bits[i]));
    }
    MW_CHECK(file_lacks(g_cfg, "dns_enabled"));

    /* Run the daemon and read every persisted value back over IPC. */
    {
        const char *ks = "{\"id\":6,\"cmd\":\"kill-switch-settings\"}";
        const char *dns = "{\"id\":7,\"cmd\":\"dns-settings\"}";
        const char *app = "{\"id\":9,\"cmd\":\"appearance-settings\"}";
        const char *geo = "{\"id\":8,\"cmd\":\"geo-settings\"}";
        const char *rep = "{\"id\":37,\"cmd\":\"reputation-settings\"}";
        const char *rc = "{\"id\":35,\"cmd\":\"reconnect-settings\"}";
        const char *tz = "{\"id\":22,\"cmd\":\"tz-status\"}";

        get_uint_eq("{\"id\":4,\"cmd\":\"settings\"}", "interval", 7,
                    "settings");
        get_uint_eq("{\"id\":4,\"cmd\":\"settings\"}", "endpoint_count", 2,
                    "settings");
        get_str("{\"id\":4,\"cmd\":\"settings\"}", "endpoint0",
                "https://127.0.0.1:1/ip", "settings");
        get_str("{\"id\":4,\"cmd\":\"settings\"}", "endpoint1",
                "https://127.0.0.1:2/ip", "settings");
        get_uint_eq(app, "theme", 0, "appearance");
        get_uint_eq(app, "accent", 5, "appearance");
        get_uint_eq(app, "reduce_motion", 1, "appearance");
        get_uint_eq(geo, "mode", 1, "geo");
        get_str(geo, "url", "https://geo.example/{ip}", "geo");
        get_str(geo, "path", "", "geo");
        get_uint_eq(rep, "enabled", 1, "reputation");
        get_uint_eq(rep, "count", 2, "reputation");
        get_str(rep, "url0", "https://rep1.example/ip/{ip}", "reputation");
        get_str(rep, "url1", "https://rep2.example/ip/{ip}", "reputation");
        get_uint_eq(dns, "enabled", 1, "dns");
        get_uint_eq(dns, "mode", 0, "dns");
        get_str(dns, "listen", "127.0.0.1:53", "dns");
        get_str(dns, "upstream", "127.0.0.1:9", "dns");
        get_str(dns, "doh", "", "dns");
        get_str(dns, "dot", "", "dns");
        get_uint_eq(dns, "requested_takeover", 1, "dns");
        get_uint_eq(ks, "enabled", 1, "kill switch");
        get_uint_eq(ks, "arm_at_startup", 1, "kill switch");
        get_str(ks, "expected", "203.0.113.7", "kill switch");
        get_uint_eq(ks, "auto_resume", 17, "kill switch");
        get_uint_eq(ks, "allow_lan", 1, "kill switch");
        get_uint_eq(ks, "allow_ipv6_tunnel", 1, "kill switch");
        get_uint_eq(ks, "block_on_stop", 1, "kill switch");
        get_uint_eq(ks, "pin_count", 2, "kill switch");
        get_str(ks, "pin0", "198.51.100.1:51820", "kill switch");
        get_str(ks, "pin1", "[2001:db8::5]:443", "kill switch");
        get_uint_eq(ks, "exempt_count", 2, "kill switch");
        get_str(ks, "exempt0", "eth9", "kill switch");
        get_str(ks, "exempt1", "wg9", "kill switch");
        get_uint_eq(rc, "enabled", 1, "reconnect");
        get_uint_eq(rc, "argc", 2, "reconnect");
        get_str(rc, "arg0", "/bin/true", "reconnect");
        get_str(rc, "arg1", "arg-one", "reconnect");
        get_uint_eq(tz, "revert_on_exit", 0, "timezone");
        get_uint_eq(tz, "follow_profile", 1, "timezone");
        get_str(tz, "original", "UTC", "timezone");
        get_uint_eq("{\"id\":34,\"cmd\":\"browser-status\"}", "mode", 2,
                    "browser");
        get_contains("{\"id\":27,\"cmd\":\"profiles\"}", "profiles",
                     "home|||system||de_DE.UTF-8", "profiles");
        get_contains("{\"id\":12,\"cmd\":\"rules\"}", "rules",
                     "site|bank.example|profile|home", "rules");
        get_contains("{\"id\":26,\"cmd\":\"apps\"}", "apps",
                     "browser|/bin/true||home|0", "apps");
        if (!file_has(g_prof, "home|||system||de_DE.UTF-8"))
            fprintf(stderr, "settings matrix: profile file not persisted\n");
        MW_CHECK(file_has(g_prof, "home|||system||de_DE.UTF-8"));
        MW_CHECK(file_has(g_rules, "site|bank.example|profile|home"));
        MW_CHECK(file_has(g_apps, "browser|/bin/true||home|0"));
    }
}

static void check_precedence(void)
{
    static const char *const flags[] = {
        "--interval", "--endpoint", "--geo-url", "--expect-ip", "--pin",
        "--allow-lan", "--allow-ipv6-tunnel", "--auto-resume",
        "--block-on-stop", "--dns-listen", "--dns-upstream",
        "--dns-takeover",
    };
    mw_json_obj reply;
    const char *ov;
    size_t i;

    get_uint_eq("{\"id\":4,\"cmd\":\"settings\"}", "interval", 2,
                "precedence settings");
    get_uint_eq("{\"id\":4,\"cmd\":\"settings\"}", "endpoint_count", 1,
                "precedence settings");
    get_str("{\"id\":4,\"cmd\":\"settings\"}", "endpoint0",
            "https://127.0.0.1:3/ip", "precedence settings");
    get_uint_eq("{\"id\":8,\"cmd\":\"geo-settings\"}", "mode", 1,
                "precedence geo");
    get_str("{\"id\":8,\"cmd\":\"geo-settings\"}", "url",
            "https://cli.example/{ip}", "precedence geo");
    get_str("{\"id\":6,\"cmd\":\"kill-switch-settings\"}", "expected",
            "198.51.100.8", "precedence ks");
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                "auto_resume", 5, "precedence ks");
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                "allow_lan", 1, "precedence ks");
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                "allow_ipv6_tunnel", 1, "precedence ks");
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                "block_on_stop", 1, "precedence ks");
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                "pin_count", 1, "precedence ks");
    get_str("{\"id\":6,\"cmd\":\"kill-switch-settings\"}", "pin0",
            "198.51.100.5:51820", "precedence ks");
    /* Config-only exemption still loads when value flags win (BUG-030). */
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                "exempt_count", 1, "precedence ks");
    get_str("{\"id\":6,\"cmd\":\"kill-switch-settings\"}", "exempt0",
            "eth9", "precedence ks");
    get_str("{\"id\":7,\"cmd\":\"dns-settings\"}", "listen",
            "127.0.0.1:53", "precedence dns");
    get_str("{\"id\":7,\"cmd\":\"dns-settings\"}", "upstream",
            "127.0.0.1:8", "precedence dns");
    get_uint_eq("{\"id\":7,\"cmd\":\"dns-settings\"}", "mode", 0,
                "precedence dns");

    MW_CHECK(send_json(g_sock, "{\"id\":1,\"cmd\":\"status\"}", &reply) == 1);
    ov = mw_json_str(&reply, "flag_overrides");
    MW_CHECK(ov != NULL);
    if (!ov)
        return;
    for (i = 0; i < sizeof flags / sizeof flags[0]; i++) {
        if (!strstr(ov, flags[i]))
            fprintf(stderr, "settings matrix: flag_overrides missing %s "
                            "(got \"%s\")\n", flags[i], ov);
        MW_CHECK(strstr(ov, flags[i]) != NULL);
    }
    MW_CHECK(strstr(ov, "--geo-db") == NULL);
    MW_CHECK(strstr(ov, "--dns-doh") == NULL);
    MW_CHECK(strstr(ov, "--dns-dot") == NULL);
}

int main(int argc, char **argv)
{
    char dir[] = MW_TEST_TMP_DIR "/settings-matrix-XXXXXX";
    int n;
    pid_t pid;

    mw_test_sandbox_enter(argc, argv);
    if (!mkdtemp(dir))
        return 1;
    (void)snprintf(g_dir, sizeof g_dir, "%s", dir);
    n = snprintf(g_sock, sizeof g_sock, "%s/daemon.sock", dir);
    if (n < 0 || (size_t)n >= sizeof g_sock)
        return 1;
    (void)snprintf(g_log, sizeof g_log, "%s/events.log", dir);
    (void)snprintf(g_prof, sizeof g_prof, "%s/profiles.conf", dir);
    (void)snprintf(g_rules, sizeof g_rules, "%s/rules.conf", dir);
    (void)snprintf(g_apps, sizeof g_apps, "%s/apps.conf", dir);
    (void)snprintf(g_hist, sizeof g_hist, "%s/history.bin", dir);
    (void)snprintf(g_cfg, sizeof g_cfg, "%s/settings.conf", dir);
    (void)snprintf(g_resolv, sizeof g_resolv, "%s/resolv.conf", dir);
    (void)snprintf(g_nm, sizeof g_nm, "%s/nm.conf", dir);
    (void)snprintf(g_cg, sizeof g_cg, "%s/cgroup", dir);
    (void)snprintf(g_tz, sizeof g_tz, "%s/tz.current", dir);
    (void)snprintf(g_tzfail, sizeof g_tzfail, "%s/tz.fail", dir);
    MW_CHECK(mkdir(g_cg, 0755) == 0);
    MW_CHECK(write_text(g_resolv, "nameserver 10.20.0.1\n"));
    MW_CHECK(write_text(g_nm, "[main]\n# original nm\n"));
    MW_CHECK(write_text(g_tz, "UTC"));
    {
        char bin[320], nmcli[360], resolvectl[380], logf[380];
        char path_env[480];
        static const char fake[] =
            "#!/bin/sh\nprintf '%%s\\n' \"$*\" >> '%s'\nexit 0\n";

        (void)snprintf(bin, sizeof bin, "%s/bin", dir);
        MW_CHECK(mkdir(bin, 0755) == 0);
        (void)snprintf(nmcli, sizeof nmcli, "%s/nmcli", bin);
        (void)snprintf(resolvectl, sizeof resolvectl, "%s/resolvectl", bin);
        (void)snprintf(logf, sizeof logf, "%s/fake-cli.log", dir);
        {
            char script[1024];
            int sn = snprintf(script, sizeof script, fake, logf);

            MW_CHECK(sn > 0 && (size_t)sn < sizeof script);
            if (sn > 0 && (size_t)sn < sizeof script) {
                MW_CHECK(write_text(nmcli, script));
                MW_CHECK(chmod(nmcli, 0755) == 0);
                MW_CHECK(write_text(resolvectl, script));
                MW_CHECK(chmod(resolvectl, 0755) == 0);
            }
        }
        (void)snprintf(path_env, sizeof path_env, "%s:/usr/bin:/bin", bin);
        MW_CHECK(setenv("PATH", path_env, 1) == 0);
    }
    MW_CHECK(write_text(g_log, ""));
    MW_CHECK(write_text(g_prof, "home||||system||\n"));
    MW_CHECK(write_text(g_rules, "site|bank.example|profile|home\n"));
    MW_CHECK(write_text(g_apps, "browser|/bin/true||home|0\n"));
    MW_CHECK(setenv("MW_TZ_MOCK_FILE", g_tz, 1) == 0);
    MW_CHECK(setenv("MW_TZ_MOCK_FAIL_FILE", g_tzfail, 1) == 0);

    /* Phase 1: set every persisted setting through IPC. */
    pid = start_daemon(0);
    MW_CHECK(pid > 0);
    if (pid <= 0)
        return 1;
    if (!wait_socket(g_sock)) {
        (void)kill(pid, SIGTERM);
        (void)waitpid(pid, NULL, 0);
        MW_CHECK(!"settings matrix daemon did not start");
        return 1;
    }
    expect_ok("set-settings",
              "{\"id\":40,\"cmd\":\"set-settings\",\"interval\":7,"
              "\"endpoint_count\":2,"
              "\"endpoint0\":\"https://127.0.0.1:1/ip\","
              "\"endpoint1\":\"https://127.0.0.1:2/ip\"}");
    expect_ok("set-kill-switch",
              "{\"id\":41,\"cmd\":\"set-kill-switch\",\"enabled\":1,"
              "\"expected\":\"203.0.113.7\",\"allow_lan\":1,"
              "\"allow_ipv6_tunnel\":1,\"block_on_stop\":1,"
              "\"arm_at_startup\":1,"
              "\"pin_count\":2,\"pin0\":\"198.51.100.1:51820\","
              "\"pin1\":\"[2001:db8::5]:443\",\"exempt_count\":2,"
              "\"exempt0\":\"eth9\",\"exempt1\":\"wg9\","
              "\"auto_resume\":17}");
    expect_ok("set-dns",
              "{\"id\":43,\"cmd\":\"set-dns\",\"enabled\":1,\"mode\":0,"
              "\"takeover\":1,\"listen\":\"127.0.0.1:53\","
              "\"upstream\":\"127.0.0.1:9\",\"doh\":\"\",\"dot\":\"\"}");
    expect_ok("set-geo",
              "{\"id\":44,\"cmd\":\"set-geo\",\"mode\":1,"
              "\"url\":\"https://geo.example/{ip}\",\"path\":\"\"}");
    expect_ok("set-reputation",
              "{\"id\":45,\"cmd\":\"set-reputation\",\"enabled\":1,"
              "\"count\":2,\"url0\":\"https://rep1.example/ip/{ip}\","
              "\"url1\":\"https://rep2.example/ip/{ip}\"}");
    expect_ok("set-reconnect",
              "{\"id\":42,\"cmd\":\"set-reconnect\",\"enabled\":1,"
              "\"argc\":2,\"arg0\":\"/bin/true\",\"arg1\":\"arg-one\"}");
    expect_ok("set-appearance",
              "{\"id\":47,\"cmd\":\"set-appearance\",\"theme\":0,"
              "\"accent\":5,\"reduce_motion\":1}");
    expect_ok("tz-settings",
              "{\"id\":25,\"cmd\":\"tz-settings\",\"revert_on_exit\":0,"
              "\"follow_profile\":1}");
    expect_ok("set-browser-mode",
              "{\"id\":49,\"cmd\":\"set-browser-mode\",\"mode\":2}");
    expect_ok("set-profiles",
              "{\"id\":28,\"cmd\":\"set-profiles\",\"profiles\":"
              "\"home|||system||de_DE.UTF-8\\n\"}");
    expect_ok("set-rules",
              "{\"id\":48,\"cmd\":\"set-rules\",\"rules\":"
              "\"site|bank.example|profile|home\\n\"}");
    expect_ok("set-apps",
              "{\"id\":30,\"cmd\":\"set-apps\",\"apps\":"
              "\"browser|/bin/true||home|0\\n\"}");
    expect_ok("tz-set",
              "{\"id\":23,\"cmd\":\"tz-set\",\"zone\":\"Europe/Berlin\"}");
    MW_CHECK(file_has(g_cfg, "tz_original = UTC"));
    MW_CHECK(file_has(g_cfg, "tz_applied = Europe/Berlin"));
    get_uint_eq("{\"id\":13,\"cmd\":\"history-status\"}", "locked", 0,
                "auto-unlocked history");
    get_uint_eq("{\"id\":13,\"cmd\":\"history-status\"}", "exists", 1,
                "auto-created history");
    {
        struct stat st;

        MW_CHECK(stat(g_hist, &st) == 0 && S_ISREG(st.st_mode) &&
                 st.st_size > 0);
    }
    check_after_restart(); /* file assertions before restart */
    expect_ok("lock history",
              "{\"id\":16,\"cmd\":\"lock-history\"}");
    MW_CHECK(file_has(g_cfg, "history_locked = 1"));
    stop_daemon(pid);

    /* Phase 2: restart from file with only --kill-switch as the KS gate (no
     * value flags); every setting must read back. */
    pid = start_daemon(1);
    MW_CHECK(pid > 0);
    if (pid <= 0)
        return 1;
    if (!wait_socket(g_sock)) {
        (void)kill(pid, SIGTERM);
        (void)waitpid(pid, NULL, 0);
        MW_CHECK(!"settings matrix restart did not start");
        return 1;
    }
    MW_CHECK(file_has(g_cfg, "tz_applied = \n"));
    check_after_restart();
    get_str("{\"id\":22,\"cmd\":\"tz-status\"}", "applied", "",
            "timezone restore");
    get_uint_eq("{\"id\":13,\"cmd\":\"history-status\"}", "locked", 1,
                "history list lock persisted");
    get_uint_eq("{\"id\":13,\"cmd\":\"history-status\"}", "checks_on", 1,
                "history checks stay on while list locked");
    get_uint_eq("{\"id\":13,\"cmd\":\"history-status\"}", "count", 0,
                "locked history count hidden");
    expect_ok("unlock history with saved key",
              "{\"id\":14,\"cmd\":\"unlock-history\",\"use_key\":1}");
    get_uint_eq("{\"id\":13,\"cmd\":\"history-status\"}", "locked", 0,
                "history list unlocked");
    get_uint_eq("{\"id\":13,\"cmd\":\"history-status\"}", "checks_on", 1,
                "history checks still on");
    get_uint_eq("{\"id\":13,\"cmd\":\"history-status\"}", "exists", 1,
                "history exists");
    MW_CHECK(file_has(g_cfg, "history_locked = 0"));
    /* No setting flags were passed on restart: override list is empty. */
    {
        mw_json_obj reply;

        MW_CHECK(send_json(g_sock, "{\"id\":1,\"cmd\":\"status\"}", &reply) == 1);
        MW_CHECK(mw_json_str(&reply, "flag_overrides") != NULL &&
                 mw_json_str(&reply, "flag_overrides")[0] == '\0');
    }

    /* Phase 3: disabling persists for both kill switch and DNS while the
     * kill-switch form values stay in the file/reply (D4 rework). */
    expect_ok("disable kill switch",
              "{\"id\":41,\"cmd\":\"set-kill-switch\",\"enabled\":0,"
              "\"expected\":\"203.0.113.7\",\"allow_lan\":1,"
              "\"allow_ipv6_tunnel\":1,\"block_on_stop\":1,"
              "\"arm_at_startup\":1,"
              "\"pin_count\":2,\"pin0\":\"198.51.100.1:51820\","
              "\"pin1\":\"[2001:db8::5]:443\",\"exempt_count\":2,"
              "\"exempt0\":\"eth9\",\"exempt1\":\"wg9\","
              "\"auto_resume\":17}");
    expect_ok("disable dns",
              "{\"id\":43,\"cmd\":\"set-dns\",\"enabled\":0,\"mode\":0,"
              "\"takeover\":0,\"listen\":\"\",\"upstream\":\"\","
              "\"doh\":\"\",\"dot\":\"\"}");
    MW_CHECK(file_has(g_cfg, "ks_enabled = 0"));
    MW_CHECK(file_has(g_cfg, "ks_arm_at_startup = 1"));
    MW_CHECK(file_has(g_cfg, "ks_expected = 203.0.113.7"));
    MW_CHECK(file_has(g_cfg, "ks_pin_count = 2"));
    MW_CHECK(file_has(g_cfg, "ks_auto_resume = 17"));
    MW_CHECK(file_has(g_cfg, "dns_listen = "));
    MW_CHECK(file_has(g_cfg, "dns_takeover = 0"));
    /* An unrelated save while disabled must not drop any KS value. */
    expect_ok("save after disable",
              "{\"id\":40,\"cmd\":\"set-settings\",\"interval\":8,"
              "\"endpoint_count\":0}");
    MW_CHECK(file_has(g_cfg, "interval = 8"));
    MW_CHECK(file_has(g_cfg, "ks_enabled = 0"));
    MW_CHECK(file_has(g_cfg, "ks_expected = 203.0.113.7"));
    MW_CHECK(file_has(g_cfg, "ks_pin_count = 2"));
    MW_CHECK(file_has(g_cfg, "ks_auto_resume = 17"));
    stop_daemon(pid);

    pid = start_daemon(2);
    MW_CHECK(pid > 0);
    if (pid <= 0)
        return 1;
    if (!wait_socket(g_sock)) {
        (void)kill(pid, SIGTERM);
        (void)waitpid(pid, NULL, 0);
        MW_CHECK(!"settings matrix disabled restart did not start");
        return 1;
    }
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}", "enabled", 0,
                "disabled kill switch");
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                "arm_at_startup", 1, "disabled kill switch");
    get_str("{\"id\":6,\"cmd\":\"kill-switch-settings\"}", "expected",
            "203.0.113.7", "disabled kill switch");
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                "pin_count", 2, "disabled kill switch");
    get_str("{\"id\":6,\"cmd\":\"kill-switch-settings\"}", "pin0",
            "198.51.100.1:51820", "disabled kill switch");
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                "allow_lan", 1, "disabled kill switch");
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}", "enabled",
                0, "disabled kill switch");
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                "auto_resume", 17, "disabled kill switch");
    get_uint_eq("{\"id\":7,\"cmd\":\"dns-settings\"}", "enabled", 0,
                "disabled dns");
    /* Re-enable after a disabled restart: the backend must already be open. */
    expect_ok("re-enable kill switch",
              "{\"id\":41,\"cmd\":\"set-kill-switch\",\"enabled\":1,"
              "\"expected\":\"203.0.113.7\",\"allow_lan\":0,"
              "\"allow_ipv6_tunnel\":0,\"block_on_stop\":0,"
              "\"arm_at_startup\":0,"
              "\"pin_count\":1,\"pin0\":\"198.51.100.9:51820\","
              "\"exempt_count\":1,\"exempt0\":\"eth9\","
              "\"auto_resume\":9}");
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}", "enabled", 1,
                "re-enabled kill switch");
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                "arm_at_startup", 0, "re-enabled kill switch");
    get_str("{\"id\":6,\"cmd\":\"kill-switch-settings\"}", "expected",
            "203.0.113.7", "re-enabled kill switch");
    get_uint_eq("{\"id\":6,\"cmd\":\"kill-switch-settings\"}",
                "auto_resume", 9, "re-enabled kill switch");
    stop_daemon(pid);

    /* Phase 4: CLI flags beat a populated file; status flag_overrides names
     * every flag the UI must label. */
    {
        char sock2[320], log2[320], cfg2[320];

        (void)snprintf(sock2, sizeof sock2, "%s/cli.sock", dir);
        (void)snprintf(log2, sizeof log2, "%s/cli.log", dir);
        (void)snprintf(cfg2, sizeof cfg2, "%s/cli-settings.conf", dir);
        (void)snprintf(g_sock, sizeof g_sock, "%s", sock2);
        (void)snprintf(g_log, sizeof g_log, "%s", log2);
        (void)snprintf(g_cfg, sizeof g_cfg, "%s", cfg2);
        MW_CHECK(write_text(g_cfg,
            "interval = 9\n"
            "endpoint_count = 1\n"
            "endpoint0 = https://127.0.0.1:4/ip\n"
            "geo_mode = 1\n"
            "geo_url = https://config.example/{ip}\n"
            "geo_db =\n"
            "dns_mode = 0\n"
            "dns_listen = 127.0.0.1:53\n"
            "dns_upstream = 127.0.0.1:9\n"
            "dns_doh =\n"
            "dns_dot =\n"
            "dns_takeover = 1\n"
            "ks_enabled = 1\n"
            "ks_expected = 203.0.113.9\n"
            "ks_auto_resume = 44\n"
            "ks_allow_lan = 0\n"
            "ks_allow_ipv6_tunnel = 0\n"
            "ks_block_on_stop = 0\n"
            "ks_pin_count = 1\n"
            "ks_pin0 = 198.51.100.9:51820\n"
            "ks_exempt_count = 1\n"
            "ks_exempt0 = eth9\n"));
        MW_CHECK(write_text(g_resolv, "nameserver 10.20.0.1\n"));
        pid = start_daemon(3);
        MW_CHECK(pid > 0);
        if (pid > 0) {
            if (!wait_socket(g_sock)) {
                (void)kill(pid, SIGTERM);
                (void)waitpid(pid, NULL, 0);
                MW_CHECK(!"precedence daemon did not start");
            } else {
                check_precedence();
                stop_daemon(pid);
            }
        }
        /* A partial DNS flag set over a populated file must fail loudly,
         * not be silently replaced by the config DNS block. */
        {
            int wst = 0;

            pid = start_daemon(5);
            MW_CHECK(pid > 0);
            if (pid > 0) {
                MW_CHECK(waitpid(pid, &wst, 0) == pid);
                MW_CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) != 0);
            }
        }
        /* Saving without the --kill-switch gate preserves every persisted KS
         * key in the file instead of overwriting them to zero/empty. */
        MW_CHECK(write_text(g_resolv, "nameserver 10.20.0.1\n"));
        pid = start_daemon(6);
        MW_CHECK(pid > 0);
        if (pid > 0) {
            if (!wait_socket(g_sock)) {
                (void)kill(pid, SIGTERM);
                (void)waitpid(pid, NULL, 0);
                MW_CHECK(!"no-gate daemon did not start");
            } else {
                expect_ok("save without gate",
                          "{\"id\":40,\"cmd\":\"set-settings\","
                          "\"interval\":12,\"endpoint_count\":0}");
                MW_CHECK(file_has(g_cfg, "interval = 12"));
                MW_CHECK(file_has(g_cfg, "ks_enabled = 1"));
                MW_CHECK(file_has(g_cfg, "ks_expected = 203.0.113.9"));
                MW_CHECK(file_has(g_cfg, "ks_pin_count = 1"));
                MW_CHECK(file_has(g_cfg, "ks_pin0 = 198.51.100.9:51820"));
                MW_CHECK(file_has(g_cfg, "ks_auto_resume = 44"));
                stop_daemon(pid);
            }
        }
    }

    if (mw_test_failures)
        return 1;
    printf("settings matrix: round-trip and precedence checks passed\n");
    return 0;
}
