/* D9 diagnostics: installation checks + redacted bundle. */
#define _POSIX_C_SOURCE 200809L
#include <mw/branding.h>
#include <mw/diagnostics.h>
#include <mw/ipc.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef MW_TEST_TMP_DIR
#error MW_TEST_TMP_DIR required
#endif

static int failed;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failed++; } } while (0)

static void put(const char *path, const char *text, mode_t mode)
{
    FILE *fp = fopen(path, "w");
    CHECK(fp != NULL);
    if (fp) {
        CHECK(fputs(text, fp) >= 0);
        CHECK(fclose(fp) == 0);
    }
    CHECK(chmod(path, mode) == 0);
}

static const mw_diag_check *find_check(const mw_diag_report *r, const char *name)
{
    size_t i;
    for (i = 0; i < r->count; i++)
        if (strcmp(r->checks[i].name, name) == 0)
            return &r->checks[i];
    return NULL;
}

static void drain_server(mw_ipc_server *server)
{
    if (!server)
        return;
    for (;;) {
        mw_ipc_conn *conn = NULL;

        if (mw_ipc_server_accept_timeout(server, 0, &conn) != MW_OK)
            break;
        mw_ipc_conn_close(conn);
    }
}

static void run_diag(mw_diag_report *r, mw_ipc_server *server)
{
    mw_diag_run(r);
    drain_server(server);
}

int main(void)
{
    char dir[512], sock[600], users[600], resolv[600], nm[600], dbus[600];
    char manifest[600], helper[600], config[600], helper_json[1200];
    char fake_nft[600];
    char uid[32], cmd[2048];
    size_t i;
    mw_ipc_server *server = NULL;
    mw_diag_report r;
    const mw_diag_check *c;

    snprintf(dir, sizeof dir, "%s/diag-%ld", MW_TEST_TMP_DIR, (long)getpid());
    CHECK(mkdir(dir, 0700) == 0);
    snprintf(sock, sizeof sock, "%s/daemon.sock", dir);
    snprintf(users, sizeof users, "%s/users.conf", dir);
    snprintf(resolv, sizeof resolv, "%s/resolv.conf", dir);
    snprintf(nm, sizeof nm, "%s/nm", dir);
    snprintf(dbus, sizeof dbus, "%s/dbus", dir);
    snprintf(manifest, sizeof manifest, "%s/manifest.json", dir);
    snprintf(helper, sizeof helper, "%s/helper", dir);
    snprintf(config, sizeof config, "%s/settings.conf", dir);
    snprintf(fake_nft, sizeof fake_nft, "%s/fake-nft", dir);
    put(fake_nft,
        "#!/bin/sh\nprintf '%s\\n' 'table inet filter' 'table inet steadipie'\n",
        0755);
    CHECK(mkdir(nm, 0700) == 0);
    put(dbus, "x", 0600);
    put(resolv, "nameserver 127.0.0.1\n", 0644);
    snprintf(uid, sizeof uid, "%u\n", (unsigned)geteuid());
    put(users, uid, 0644);
    put(helper, "#!/bin/sh\n", 0755);
    snprintf(helper_json, sizeof helper_json,
             "{\"name\":\"x\",\"path\":\"%s\",\"allowed_origins\":[\"chrome-extension://abcdefghijklmnopabcdefghijklmnop/\"]}",
             helper);
    put(manifest, helper_json, 0644);
    put(config, "interval = 30\n", 0600);
    CHECK(mw_ipc_server_open(sock, &server) == MW_OK);
    if (server)
        CHECK(chmod(sock, 0666) == 0);

    setenv("MW_DIAG_SOCKET", sock, 1);
    setenv("MW_DIAG_USERS", users, 1);
    setenv("MW_DIAG_RESOLV", resolv, 1);
    setenv("MW_DIAG_NET_DIR", nm, 1);
    setenv("MW_DIAG_RESOLVED_DIR", "/no/resolved", 1);
    setenv("MW_DIAG_DBUS", dbus, 1);
    setenv("MW_DIAG_NFT", fake_nft, 1);
    setenv("MW_DIAG_MANIFEST", manifest, 1);
    setenv("MW_DIAG_CONFIG", config, 1);
    setenv("MW_DIAG_DAEMON_UID", uid, 1);
    {
        char *nl = strchr(getenv("MW_DIAG_DAEMON_UID"), '\n');
        if (nl) *nl = '\0';
    }
    run_diag(&r, server);
    CHECK(r.count == 11);
    CHECK(r.failed == 0 && r.warned == 0 && r.passed == 11);
    c = find_check(&r, "Service active");
    CHECK(c && c->status == MW_DIAG_PASS);
    c = find_check(&r, "nft tables");
    CHECK(c && c->status == MW_DIAG_PASS &&
          strstr(c->detail, "product table present") != NULL &&
          strstr(c->detail, "inet steadipie") != NULL);
    c = find_check(&r, "Extension id set");
    CHECK(c && c->status == MW_DIAG_PASS);

    /* Fresh install: manifests exist, no daemon config files yet. The manifest
     * check's existence counter must not leak into the config-files check. */
    CHECK(unlink(config) == 0);
    run_diag(&r, server);
    c = find_check(&r, "Config files readable");
    CHECK(c && c->status == MW_DIAG_WARN);
    put(config, "interval = 30\n", 0600);

    /* BUG-164: absent product table with another (e.g. VPN) table warns and
     * points at the recovery triage instead of pretending nothing exists. */
    put(fake_nft,
        "#!/bin/sh\nprintf '%s\\n' 'table inet filter' 'table inet sing-box'\n",
        0755);
    run_diag(&r, server);
    c = find_check(&r, "nft tables");
    CHECK(c && c->status == MW_DIAG_WARN &&
          strstr(c->detail, "product table absent") != NULL &&
          strstr(c->detail, "inet sing-box") != NULL &&
          strstr(c->fix, "RECOVERY.md") != NULL);
    /* With the kill switch deliberately disabled, the absent product table
     * next to a VPN's own table is normal PASS, not the stale-VPN warning. */
    mw_diag_run_for_state(&r, sock, 0);
    drain_server(server);
    c = find_check(&r, "nft tables");
    CHECK(c && c->status == MW_DIAG_PASS &&
          strstr(c->detail, "product table absent") != NULL);
    mw_diag_run_for_state(&r, sock, 1);
    drain_server(server);
    c = find_check(&r, "nft tables");
    CHECK(c && c->status == MW_DIAG_WARN);
    put(fake_nft,
        "#!/bin/sh\nprintf '%s\\n' 'table inet filter' 'table inet steadipie'\n",
        0755);

    /* Failing branches: socket mode, unsafe/empty allow-list, resolv modes,
     * broken manifest/helper, missing/placeholder extension id. */
    CHECK(chmod(sock, 0600) == 0);
    run_diag(&r, server);
    c = find_check(&r, "Socket permissions");
    CHECK(c && c->status == MW_DIAG_FAIL);
    CHECK(chmod(sock, 0666) == 0);

    setenv("MW_DIAG_UID", "12345", 1);
    put(users, "", 0644);
    run_diag(&r, server);
    unsetenv("MW_DIAG_UID");
    c = find_check(&r, "Allow-list");
    CHECK(c && c->status == MW_DIAG_FAIL &&
          strstr(c->detail, "not listed") != NULL);
    put(users, uid, 0666);
    run_diag(&r, server);
    c = find_check(&r, "Allow-list");
    CHECK(c && c->status == MW_DIAG_FAIL);
    put(users, uid, 0644);

    /* Allow-list parser parity with the daemon grammar. */
    {
        char grammar[1600];
        char num[32];
        size_t gl;

        snprintf(num, sizeof num, "%u", (unsigned)geteuid());
        snprintf(grammar, sizeof grammar, "  %s   # current user\r\n", num);
        put(users, grammar, 0644);
        run_diag(&r, server);
        c = find_check(&r, "Allow-list");
        CHECK(c && c->status == MW_DIAG_PASS);

        snprintf(grammar, sizeof grammar, "%s\r\n", num);
        put(users, grammar, 0644);
        run_diag(&r, server);
        c = find_check(&r, "Allow-list");
        CHECK(c && c->status == MW_DIAG_PASS);

        snprintf(grammar, sizeof grammar, "%s\n%s\n", num, num);
        put(users, grammar, 0644);
        run_diag(&r, server);
        c = find_check(&r, "Allow-list");
        CHECK(c && c->status == MW_DIAG_FAIL &&
              strstr(c->detail, "invalid or duplicate") != NULL);

        memset(grammar, '1', 140);
        grammar[140] = '\n';
        grammar[141] = '\0';
        put(users, grammar, 0644);
        run_diag(&r, server);
        c = find_check(&r, "Allow-list");
        CHECK(c && c->status == MW_DIAG_FAIL &&
              strstr(c->detail, "invalid or duplicate") != NULL);

        gl = 0;
        for (i = 1; i <= 257; i++) {
            int gn = snprintf(grammar + gl, sizeof grammar - gl, "%u\n",
                              (unsigned)i);

            CHECK(gn > 0 && gl + (size_t)gn < sizeof grammar);
            gl += (size_t)gn;
        }
        put(users, grammar, 0644);
        run_diag(&r, server);
        c = find_check(&r, "Allow-list");
        CHECK(c && c->status == MW_DIAG_FAIL &&
              strstr(c->detail, "more than 256") != NULL);
    }
    put(users, uid, 0644);

    put(resolv, "", 0644);
    run_diag(&r, server);
    c = find_check(&r, "resolv.conf mode");
    CHECK(c && c->status == MW_DIAG_WARN);
    put(resolv, "nameserver 127.0.0.10\n", 0644);
    run_diag(&r, server);
    c = find_check(&r, "resolv.conf mode");
    CHECK(c && c->status == MW_DIAG_WARN);
    put(resolv, "nameserver 127.0.0.53:53\n", 0644);
    run_diag(&r, server);
    c = find_check(&r, "resolv.conf mode");
    CHECK(c && c->status == MW_DIAG_PASS);
    put(resolv, "nameserver 127.0.0.1\nnameserver 8.8.8.8\n", 0644);
    run_diag(&r, server);
    c = find_check(&r, "resolv.conf mode");
    CHECK(c && c->status == MW_DIAG_WARN);
    put(resolv, "nameserver 127.0.0.1\n", 0644);

    put(manifest, "{\"path\":\"/no/such/helper\",\"allowed_origins\":[\"chrome-extension://@MW_CHROMIUM_EXTENSION_ID@/\"]}", 0644);
    run_diag(&r, server);
    c = find_check(&r, "Native messaging manifests");
    CHECK(c && c->status == MW_DIAG_FAIL);
    c = find_check(&r, "Extension id set");
    CHECK(c && c->status == MW_DIAG_WARN);
    put(manifest, "{\"path\":\"/no/such/helper\",\"allowed_origins\":[],\"allowed_extensions\":[]}", 0644);
    run_diag(&r, server);
    c = find_check(&r, "Extension id set");
    CHECK(c && c->status == MW_DIAG_WARN);
    put(manifest, helper_json, 0644);

    /* Firefox manifest scanning: canonical <lib>/mozilla path passes;
     * Debian's multiarch directory alone is ignored (Firefox does not read
     * it). */
    {
        char lib[600], arch[700], canon[800];

        snprintf(lib, sizeof lib, "%s/lib", dir);
        CHECK(mkdir(lib, 0700) == 0);
        snprintf(arch, sizeof arch, "%s/x86_64-linux-gnu", lib);
        CHECK(mkdir(arch, 0700) == 0);
        snprintf(cmd, sizeof cmd, "%s/mozilla", arch);
        CHECK(mkdir(cmd, 0700) == 0);
        snprintf(cmd, sizeof cmd, "%s/mozilla/native-messaging-hosts", arch);
        CHECK(mkdir(cmd, 0700) == 0);
        snprintf(cmd, sizeof cmd,
                 "%s/mozilla/native-messaging-hosts/" MW_PRODUCT_SLUG
                 "_native_host.json", arch);
        put(cmd, helper_json, 0644);
        /* Ensure the temp library root has no real manifest yet. */
        unsetenv("MW_DIAG_MANIFEST");
        setenv("MW_DIAG_LIB_PARENT", lib, 1);
        run_diag(&r, server);
        c = find_check(&r, "Native messaging manifests");
        CHECK(c && c->status == MW_DIAG_WARN);
        snprintf(canon, sizeof canon, "%s/mozilla", lib);
        CHECK(mkdir(canon, 0700) == 0);
        snprintf(canon, sizeof canon, "%s/mozilla/native-messaging-hosts",
                 lib);
        CHECK(mkdir(canon, 0700) == 0);
        snprintf(canon, sizeof canon,
                 "%s/mozilla/native-messaging-hosts/" MW_PRODUCT_SLUG
                 "_native_host.json", lib);
        put(canon, helper_json, 0644);
        run_diag(&r, server);
        c = find_check(&r, "Native messaging manifests");
        CHECK(c && c->status == MW_DIAG_PASS);
        c = find_check(&r, "Extension id set");
        CHECK(c && c->status == MW_DIAG_PASS);
        setenv("MW_DIAG_MANIFEST", manifest, 1);
        unsetenv("MW_DIAG_LIB_PARENT");
    }

    /* Root-only state directory: stat fails with EACCES for a normal user,
     * which must be an explained warning rather than "no config files yet". */
    {
        char denied[600], cfg[700], saved_cfg[700];

        snprintf(denied, sizeof denied, "%s/denied", dir);
        CHECK(mkdir(denied, 0700) == 0);
        snprintf(cfg, sizeof cfg, "%s/settings.conf", denied);
        snprintf(saved_cfg, sizeof saved_cfg, "%s", config);
        CHECK(chmod(denied, 0000) == 0);
        setenv("MW_DIAG_CONFIG", cfg, 1);
        run_diag(&r, server);
        c = find_check(&r, "Config files readable");
        if (geteuid() != 0) {
            CHECK(c && c->status == MW_DIAG_WARN &&
                  strstr(c->detail, "root-only") != NULL);
        } else {
            CHECK(c && c->status == MW_DIAG_WARN);
        }
        setenv("MW_DIAG_CONFIG", saved_cfg, 1);
        CHECK(chmod(denied, 0700) == 0);
        CHECK(rmdir(denied) == 0);
    }

    /* Explicit socket argument overrides MW_DIAG_SOCKET (UI --socket path). */
    setenv("MW_DIAG_SOCKET", "/no/such/socket", 1);
    mw_diag_run_for(&r, sock);
    drain_server(server);
    c = find_check(&r, "Service active");
    CHECK(c && c->status == MW_DIAG_PASS);
    setenv("MW_DIAG_SOCKET", sock, 1);

    /* Missing socket is a failure with a plain-language fix. */
    setenv("MW_DIAG_SOCKET", "/no/such/daemon.sock", 1);
    run_diag(&r, server);
    c = find_check(&r, "Service active");
    CHECK(c && c->status == MW_DIAG_FAIL && c->fix[0] != '\0');
    CHECK(r.failed >= 1);

    /* Bundle: no IPs unless opted in; version/state/interfaces/log present; no history/secret content. */
    {
        mw_diag_bundle_input in;
        char bundle[MW_DIAG_BUNDLE_MAX];

        memset(&in, 0, sizeof in);
        in.ui_version = "1.2.3";
        in.daemon_version = "1.2.3";
        in.state_summary = "connected=1 killswitch=armed-ok ip=203.0.113.7 expected=203.0.113.7";
        in.interfaces = "eth0 0\nwg0 1\nbad 198.51.100.4";
        in.ruleset_summary = "ruleset_truth=match allow=198.51.100.9:443 key:203.0.113.8";
        in.log_tail = "line ip=203.0.113.7 v6=2001:db8::1. key:2001:db8::2 IP:198.51.100.7:51820 short=::1 fd=fd00::\n"
                      "site check: secret.example blocked\n"
                      "site history: forgot private.example\n"
                      "verylong: ............................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................................\n";
        in.include_ips = 0;
        CHECK(mw_diag_bundle_format(&in, bundle, sizeof bundle) == 1);
        CHECK(strstr(bundle, "1.2.3") != NULL);
        CHECK(strstr(bundle, "armed-ok") != NULL);
        CHECK(strstr(bundle, "<redacted-ip>") != NULL);
        CHECK(strstr(bundle, "203.0.113.7") == NULL);
        CHECK(strstr(bundle, "2001:db8::1") == NULL);
        CHECK(strstr(bundle, "198.51.100.4") == NULL);
        CHECK(strstr(bundle, "198.51.100.9") == NULL);
        CHECK(strstr(bundle, "203.0.113.8") == NULL);
        CHECK(strstr(bundle, "198.51.100.7") == NULL);
        CHECK(strstr(bundle, "::1") == NULL && strstr(bundle, "fd00::") == NULL);
        CHECK(strstr(bundle, "ruleset_truth=match") != NULL);
        CHECK(strstr(bundle, "wg0 1") != NULL);
        CHECK(strstr(bundle, "secret.example") == NULL);
        CHECK(strstr(bundle, "private.example") == NULL);
        in.include_ips = 1;
        CHECK(mw_diag_bundle_format(&in, bundle, sizeof bundle) == 1);
        CHECK(strstr(bundle, "203.0.113.7") != NULL);
        CHECK(strstr(bundle, "2001:db8::1") != NULL);
        CHECK(strstr(bundle, "198.51.100.4") != NULL);
        CHECK(strstr(bundle, "198.51.100.9") != NULL);
        CHECK(strstr(bundle, "203.0.113.8") != NULL);
        CHECK(strstr(bundle, "IPs included by user choice") != NULL);
        /* A very long log line (>2047) must not over-read/overflow. */
        {
            char lg[4096];
            size_t li;

            memcpy(lg, "long=", 5);
            for (li = 5; li + 2 < sizeof lg; li++)
                lg[li] = 'x';
            lg[li++] = '\n';
            lg[li] = '\0';
            in.log_tail = lg;
            in.include_ips = 0;
            CHECK(mw_diag_bundle_format(&in, bundle, sizeof bundle) == 1);
            CHECK(strstr(bundle, "long=") == NULL);
        }
    }

    /* Diagnostics report text round-trip (IPC payload) and malformed input. */
    {
        mw_diag_report sr, back;
        char enc[8192], tiny[8];

        memset(&sr, 0, sizeof sr);
        (void)snprintf(sr.checks[0].name, sizeof sr.checks[0].name,
                       "Check %d", 1);
        sr.checks[0].status = MW_DIAG_WARN;
        (void)snprintf(sr.checks[0].detail, sizeof sr.checks[0].detail,
                       "has\ttab and\nnewline");
        (void)snprintf(sr.checks[0].fix, sizeof sr.checks[0].fix, "do it");
        sr.checks[1].status = MW_DIAG_PASS;
        (void)snprintf(sr.checks[1].name, sizeof sr.checks[1].name, "Ok");
        sr.count = 2;
        sr.passed = 1;
        sr.warned = 1;
        CHECK(mw_diag_report_serialize(&sr, enc, sizeof enc) == 1);
        CHECK(strstr(enc, "WARN\tCheck 1\thas tab and newline\tdo it\n") !=
              NULL);
        CHECK(mw_diag_report_serialize(&sr, tiny, sizeof tiny) == 0);
        CHECK(mw_diag_report_parse(enc, &back) == 1);
        CHECK(back.count == 2 && back.passed == 1 && back.warned == 1 &&
              back.failed == 0);
        CHECK(strcmp(back.checks[0].name, "Check 1") == 0);
        CHECK(strcmp(back.checks[0].detail, "has tab and newline") == 0);
        CHECK(strcmp(back.checks[1].name, "Ok") == 0);
        CHECK(mw_diag_report_parse("NOTASTATUS\tx\ty\tz\n", &back) == 0);
        CHECK(mw_diag_report_parse("PASS\tonly\tthree\n", &back) == 0);
    }

    if (server)
        mw_ipc_server_close(server);
    (void)unlink(sock);
    (void)unlink(users);
    (void)unlink(resolv);
    (void)unlink(dbus);
    (void)unlink(manifest);
    (void)unlink(helper);
    (void)unlink(fake_nft);
    (void)unlink(config);
    (void)rmdir(nm);
    (void)rmdir(dir);
    if (failed) { printf("diagnostics: %d check(s) failed\n", failed); return 1; }
    printf("diagnostics: all checks passed\n");
    return 0;
}
