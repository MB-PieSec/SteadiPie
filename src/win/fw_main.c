/* Windows firewall control tool (M12.2): dry-run, armed apply with a revert
 * timer, status and disarm, mirroring the Linux `steadipiectl fw` safety
 * rules while there is no Windows daemon or CLI yet. Disarm is always local. */
#include <mw/branding.h>
#include <mw/err.h>
#include <mw/fw.h>
#include <mw/win_service.h>
#include <mw/wfp_rules.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static void usage(void)
{
    fprintf(stderr,
            "%s-win-fw dry-run [--armed] [--allow-lan] [--dns-takeover]"
            " [--allow-ipv6-tunnel]\n"
            "         [--pin IP:PORT]... [--allow-interface NAME]...\n"
            "         [--app-block PATH]... [--app-allow PATH]... [--app-only]\n"
            "%s-win-fw apply [same options] --dev-revert-after=<1..3600>\n"
            "%s-win-fw status | disarm\n"
            "  -h, --help  show this usage and exit.\n",
            MW_PRODUCT_SLUG, MW_PRODUCT_SLUG, MW_PRODUCT_SLUG);
}

static int parse_opts(int argc, char **argv, mw_wfp_config *cfg, int allow_timer,
                      long *timer)
{
    int i;

    memset(cfg, 0, sizeof *cfg);
    *timer = 0;
    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--allow-lan") == 0) {
            cfg->allow_lan = 1;
        } else if (strcmp(argv[i], "--armed") == 0) {
            cfg->armed = 1;
        } else if (strcmp(argv[i], "--dns-takeover") == 0) {
            cfg->dns_takeover = 1;
        } else if (strcmp(argv[i], "--allow-ipv6-tunnel") == 0) {
            cfg->ipv6_allow_tunnel = 1;
        } else if (strcmp(argv[i], "--pin") == 0) {
            if (i + 1 >= argc || cfg->pin_count == MW_WFP_MAX_PINS ||
                mw_wfp_pin_parse(argv[++i], &cfg->pins[cfg->pin_count]) !=
                    MW_OK) {
                fprintf(stderr, "%s-win-fw: bad or missing --pin\n",
                        MW_PRODUCT_SLUG);
                return 2;
            }
            cfg->pin_count++;
        } else if (strcmp(argv[i], "--allow-interface") == 0) {
            const char *name = i + 1 < argc ? argv[++i] : NULL;

            size_t len = name ? strlen(name) : 0;

            if (!name || cfg->exempt_count == MW_WFP_MAX_EXEMPT ||
                !mw_wfp_ifname_valid(name)) {
                fprintf(stderr, "%s-win-fw: bad or missing"
                        " --allow-interface\n", MW_PRODUCT_SLUG);
                return 2;
            }
            memcpy(cfg->exempt[cfg->exempt_count], name, len + 1);
            cfg->exempt_count++;
        } else if (strcmp(argv[i], "--app-block") == 0 ||
                   strcmp(argv[i], "--app-allow") == 0) {
            int allow = strcmp(argv[i], "--app-allow") == 0;
            const char *path = i + 1 < argc ? argv[++i] : NULL;

            if (!path || cfg->app_count == MW_WFP_MAX_APPS ||
                !mw_wfp_app_path_valid(path)) {
                fprintf(stderr, "%s-win-fw: bad or missing %s\n",
                        MW_PRODUCT_SLUG,
                        allow ? "--app-allow" : "--app-block");
                return 2;
            }
            cfg->apps[cfg->app_count].allow = allow;
            memcpy(cfg->apps[cfg->app_count].path, path, strlen(path) + 1);
            cfg->app_count++;
        } else if (strcmp(argv[i], "--app-only") == 0) {
            cfg->no_block = 1;
        } else if (allow_timer &&
                   strncmp(argv[i], "--dev-revert-after=", 19) == 0) {
            char *end;
            long secs;

            errno = 0;
            secs = strtol(argv[i] + 19, &end, 10);
            if (errno != 0 || *end != '\0' || secs < 1 || secs > 3600) {
                fprintf(stderr, "%s-win-fw: --dev-revert-after needs 1..3600"
                        " seconds\n", MW_PRODUCT_SLUG);
                return 2;
            }
            *timer = secs;
        } else {
            usage();
            return 2;
        }
    }
    return 0;
}

static int render(const mw_wfp_config *cfg, char *buf, size_t cap)
{
    mw_err rc;

    if (cfg->no_block && cfg->app_count == 0) {
        fprintf(stderr, "%s-win-fw: --app-only needs an app rule\n",
                MW_PRODUCT_SLUG);
        return 0;
    }
    rc = mw_wfp_ruleset(cfg, buf, cap);
    if (rc != MW_OK) {
        fprintf(stderr, "%s-win-fw: cannot render ruleset: %s\n",
                MW_PRODUCT_SLUG, mw_strerror(rc));
        return 0;
    }
    return 1;
}

static int revert_loop(long secs)
{
    mw_fw_backend *fw = NULL;
    mw_err rc;

    Sleep((DWORD)secs * 1000u);
    rc = mw_fw_open("wfp", &fw);
    if (rc != MW_OK) {
        fprintf(stderr, "%s-win-fw: revert timer cannot open wfp backend:"
                " %s\n", MW_PRODUCT_SLUG, mw_strerror(rc));
        return 1;
    }
    rc = mw_fw_clear(fw);
    mw_fw_close(fw);
    if (rc != MW_OK) {
        fprintf(stderr, "%s-win-fw: revert timer cannot remove rules: %s\n",
                MW_PRODUCT_SLUG, mw_strerror(rc));
        return 1;
    }
    return 0;
}

static int spawn_reverter(const char *self, long secs, PROCESS_INFORMATION *pi)
{
    char cmd[1024];
    STARTUPINFOA si;
    int n = snprintf(cmd, sizeof cmd, "\"%s\" _revert %ld", self, secs);

    if (n < 0 || (size_t)n >= sizeof cmd)
        return 0;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(pi, 0, sizeof *pi);
    return CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL,
                          NULL, &si, pi) != 0;
}

static int apply_cmd(const char *self, int argc, char **argv)
{
    mw_wfp_config cfg;
    char rules[MW_WFP_RULESET_MAX];
    long timer = 0;
    mw_fw_backend *fw = NULL;
    mw_err rc;
    PROCESS_INFORMATION pi;
    char line[32];

    if (parse_opts(argc, argv, &cfg, 1, &timer) != 0)
        return 2;
    if (timer == 0) {
        fprintf(stderr, "%s-win-fw: apply needs --dev-revert-after=<seconds>\n",
                MW_PRODUCT_SLUG);
        return 2;
    }
    if (!render(&cfg, rules, sizeof rules))
        return 2;
    rc = mw_fw_open("wfp", &fw);
    if (rc != MW_OK) {
        fprintf(stderr, "%s-win-fw: cannot open wfp backend (run elevated):"
                " %s\n", MW_PRODUCT_SLUG, mw_strerror(rc));
        return 1;
    }
    rc = mw_fw_apply(fw, rules);
    if (rc != MW_OK) {
        fprintf(stderr, "%s-win-fw: cannot apply rules: %s\n",
                MW_PRODUCT_SLUG, mw_strerror(rc));
        mw_fw_close(fw);
        return 1;
    }
    if (!spawn_reverter(self, timer, &pi)) {
        fprintf(stderr, "%s-win-fw: cannot start revert timer\n",
                MW_PRODUCT_SLUG);
        rc = mw_fw_clear(fw);
        mw_fw_close(fw);
        if (rc == MW_OK) {
            fprintf(stderr, "%s-win-fw: rules removed again\n",
                    MW_PRODUCT_SLUG);
        } else {
            fprintf(stderr,
                    "%s-win-fw: COULD NOT REMOVE rules: %s; run '%s-win-fw"
                    " disarm'\n", MW_PRODUCT_SLUG, mw_strerror(rc),
                    MW_PRODUCT_SLUG);
        }
        return 1;
    }
    fprintf(stderr, "%s-win-fw: rules applied; removed in %lds unless you type"
            " 'keep'\n", MW_PRODUCT_SLUG, timer);
    if (fgets(line, sizeof line, stdin) != NULL &&
        (strcmp(line, "keep\n") == 0 || strcmp(line, "keep") == 0)) {
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, INFINITE);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        fprintf(stderr, "%s-win-fw: kept; remove with '%s-win-fw disarm'\n",
                MW_PRODUCT_SLUG, MW_PRODUCT_SLUG);
        mw_fw_close(fw);
        return 0;
    }
    if (WaitForSingleObject(pi.hProcess, INFINITE) != WAIT_OBJECT_0) {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        fprintf(stderr,
                "%s-win-fw: cannot wait for revert timer; run '%s-win-fw"
                " disarm' if rules remain\n", MW_PRODUCT_SLUG, MW_PRODUCT_SLUG);
        mw_fw_close(fw);
        return 1;
    }
    {
        DWORD exit_code = 1;
        BOOL got = GetExitCodeProcess(pi.hProcess, &exit_code);

        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        if (!got || exit_code != 0) {
            fprintf(stderr,
                    "%s-win-fw: COULD NOT REMOVE rules: revert timer failed;"
                    " run '%s-win-fw disarm'\n", MW_PRODUCT_SLUG,
                    MW_PRODUCT_SLUG);
            mw_fw_close(fw);
            return 1;
        }
    }
    fprintf(stderr, "%s-win-fw: rules removed again\n", MW_PRODUCT_SLUG);
    mw_fw_close(fw);
    return 0;
}

int main(int argc, char **argv)
{
    mw_wfp_config cfg;
    char rules[MW_WFP_RULESET_MAX];
    mw_fw_backend *fw = NULL;
    mw_err rc;
    int armed = 0;
    int i;

    if (argc < 2) {
        usage();
        return 2;
    }
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage();
            return 0;
        }
    }
    if (strcmp(argv[1], "_revert") == 0 && argc == 3)
        return revert_loop(strtol(argv[2], NULL, 10));
    if (strcmp(argv[1], "dry-run") == 0) {
        long no_timer = 0;

        if (parse_opts(argc - 2, argv + 2, &cfg, 0, &no_timer) != 0)
            return 2;
        if (!render(&cfg, rules, sizeof rules))
            return 2;
        fputs(rules, stdout);
        return 0;
    }
    if (strcmp(argv[1], "apply") == 0)
        return apply_cmd(argv[0], argc - 2, argv + 2);
    if (strcmp(argv[1], "status") == 0 && argc == 2) {
        rc = mw_fw_open("wfp", &fw);
        if (rc != MW_OK) {
            fprintf(stderr, "%s-win-fw: cannot open wfp backend (run elevated):"
                    " %s\n", MW_PRODUCT_SLUG, mw_strerror(rc));
            return 1;
        }
        rc = mw_fw_is_armed(fw, &armed);
        mw_fw_close(fw);
        if (rc != MW_OK) {
            fprintf(stderr, "%s-win-fw: cannot read firewall state: %s\n",
                    MW_PRODUCT_SLUG, mw_strerror(rc));
            return 1;
        }
        printf("armed: %s\n", armed ? "yes" : "no");
        return 0;
    }
    if (strcmp(argv[1], "disarm") == 0 && argc == 2) {
        mw_err mrc = mw_win_local_disarm_mark();

        if (!mw_err_committed(mrc))
            fprintf(stderr,
                    "%s-win-fw: cannot write local-disarm marker (%s);"
                    " stop the service if it re-applies rules\n",
                    MW_PRODUCT_SLUG, mw_strerror(mrc));
        rc = mw_fw_open("wfp", &fw);
        if (rc != MW_OK) {
            fprintf(stderr, "%s-win-fw: cannot open wfp backend (run elevated):"
                    " %s\n", MW_PRODUCT_SLUG, mw_strerror(rc));
            return 1;
        }
        rc = mw_fw_clear(fw);
        mw_fw_close(fw);
        if (rc != MW_OK) {
            fprintf(stderr, "%s-win-fw: cannot remove rules: %s\n",
                    MW_PRODUCT_SLUG, mw_strerror(rc));
            return 1;
        }
        printf("disarmed\n");
        return 0;
    }
    usage();
    return 2;
}
