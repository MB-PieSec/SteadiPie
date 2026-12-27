#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mw_test.h"
#include <mw/apps.h>
#include <mw/config.h>
#include <mw/file_io.h>
#include <mw/history.h>
#include <mw/profile.h>
#include <mw/psl.h>
#include <mw/random.h>
#include <mw/rules.h>
#include <mw/win_path.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int to_wide(const char *path, wchar_t *wide, size_t cap)
{
    return mw_win_utf8_to_wide(path, wide, cap) == MW_OK;
}

static void remove_file(const char *path)
{
    wchar_t wide[1024];

    if (to_wide(path, wide, 1024))
        (void)DeleteFileW(wide);
}

static void remove_dir(const char *path)
{
    wchar_t wide[1024];

    if (to_wide(path, wide, 1024))
        (void)RemoveDirectoryW(wide);
}

static int file_exists(const char *path)
{
    wchar_t wide[1024];
    DWORD attrs;

    if (!to_wide(path, wide, 1024))
        return 0;
    attrs = GetFileAttributesW(wide);
    return attrs != INVALID_FILE_ATTRIBUTES;
}

static int copy_file(const char *from, const char *to)
{
    wchar_t wfrom[1024], wto[1024];

    if (!to_wide(from, wfrom, 1024) || !to_wide(to, wto, 1024))
        return 0;
    return CopyFileW(wfrom, wto, FALSE) ? 1 : 0;
}

static int flip_last_byte(const char *path)
{
    wchar_t wide[1024];
    HANDLE h;
    LARGE_INTEGER pos;
    unsigned char byte = 0;
    DWORD got = 0, wrote = 0;
    int ok = 0;

    if (!to_wide(path, wide, 1024))
        return 0;
    h = CreateFileW(wide, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    pos.QuadPart = -1;
    if (SetFilePointerEx(h, pos, NULL, FILE_END) &&
        ReadFile(h, &byte, 1, &got, NULL) && got == 1) {
        byte ^= 0x01;
        pos.QuadPart = -1;
        if (SetFilePointerEx(h, pos, NULL, FILE_END) &&
            WriteFile(h, &byte, 1, &wrote, NULL) && wrote == 1)
            ok = 1;
    }
    CloseHandle(h);
    return ok;
}

static int make_wide_empty(const char *path)
{
    wchar_t wide[1024];
    HANDLE h;

    if (!to_wide(path, wide, 1024))
        return 0;
    h = CreateFileW(wide, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    CloseHandle(h);
    return 1;
}

static void test_config(const char *path)
{
    mw_config *cfg = NULL;
    const char *v;

    remove_file(path);
    MW_CHECK(mw_config_load(path, &cfg) == MW_ERR_NOTFOUND);
    MW_CHECK(mw_config_new(&cfg) == MW_OK);
    MW_CHECK(mw_config_set(cfg, "alpha", "one") == MW_OK);
    MW_CHECK(mw_config_set(cfg, "beta", "two words") == MW_OK);
    MW_CHECK(mw_config_set(cfg, "alpha", "three") == MW_OK);
    MW_CHECK(mw_config_set(cfg, "bad\nkey", "x") == MW_ERR_INVALID);
    MW_CHECK(mw_config_save(path, cfg) == MW_OK);
    mw_config_free(cfg);
    cfg = NULL;
    MW_CHECK(mw_config_load(path, &cfg) == MW_OK);
    v = mw_config_get(cfg, "alpha");
    MW_CHECK(v != NULL && strcmp(v, "three") == 0);
    v = mw_config_get(cfg, "beta");
    MW_CHECK(v != NULL && strcmp(v, "two words") == 0);
    mw_config_free(cfg);
}

static void test_profiles(const char *path)
{
    static const char text[] =
        "# profiles\n"
        "work|203.0.113.7|DE|custom|Pacific Standard Time|de_DE.UTF-8\n"
        "home||US|system||en_US.UTF-8\n";
    mw_profile_set set, loaded;
    char out[MW_PROFILE_TEXT_MAX];
    size_t used = 0;

    MW_CHECK(mw_profiles_parse(&set, text, sizeof text - 1) == MW_OK);
    MW_CHECK(set.count == 2);
    MW_CHECK_STR(set.items[0].name, "work");
    MW_CHECK_STR(set.items[0].tz, "Pacific Standard Time");
    MW_CHECK(set.items[0].tz_mode == MW_TZ_CUSTOM);
    MW_CHECK_STR(set.items[1].expect_ip, "");
    MW_CHECK(set.items[1].tz_mode == MW_TZ_SYSTEM);
    MW_CHECK(mw_profiles_format(&set, out, sizeof out, &used) == MW_OK);
    MW_CHECK(used > 0 && out[used - 1] == '\n');
    remove_file(path);
    MW_CHECK(mw_profiles_load(path, &loaded) == MW_OK);
    MW_CHECK(loaded.count == 0);
    MW_CHECK(mw_profiles_save(path, &set) == MW_OK);
    MW_CHECK(mw_profiles_load(path, &loaded) == MW_OK);
    MW_CHECK(loaded.count == 2);
    MW_CHECK_STR(loaded.items[0].name, "work");
    MW_CHECK_STR(loaded.items[0].locale, "de_DE.UTF-8");
    MW_CHECK(loaded.items[0].tz_mode == MW_TZ_CUSTOM);
}

static void test_rules(const char *path)
{
    static const char text[] =
        "site|example.com|profile|work\n"
        "domain|*.bank.example|direct|\n"
        "cgroup|C:\\Program Files\\App\\blocked.exe|block|\n";
    mw_rule_set set, loaded;
    mw_profile_set profiles;
    static const char ptext[] =
        "work|203.0.113.7|DE|custom|Pacific Standard Time|de_DE.UTF-8\n";
    char out[MW_RULE_TEXT_MAX];
    char nft[1024];
    size_t used = 0;

    MW_CHECK(mw_rules_parse(&set, text, sizeof text - 1) == MW_OK);
    MW_CHECK(set.count == 3);
    MW_CHECK_STR(set.items[0].pattern, "example.com");
    MW_CHECK_STR(set.items[1].pattern, "*.bank.example");
    MW_CHECK(mw_rules_format(&set, out, sizeof out, &used) == MW_OK);
    MW_CHECK(mw_rules_compile_nft(&set, nft, sizeof nft, &used) == MW_OK);
    MW_CHECK(strstr(nft, "C:/Program Files/App/blocked.exe") != NULL);
    MW_CHECK(mw_profiles_parse(&profiles, ptext, sizeof ptext - 1) == MW_OK);
    MW_CHECK(mw_rules_dns_decide(&set, &profiles, "example.com",
                                 "203.0.113.7", "DE") ==
             MW_RULES_DNS_ALLOW);
    MW_CHECK(mw_rules_dns_decide(&set, &profiles, "example.com",
                                 "198.51.100.4", "DE") ==
             MW_RULES_DNS_REFUSE);
    MW_CHECK(mw_rules_dns_decide(&set, &profiles, "x.bank.example",
                                 "", "") == MW_RULES_DNS_ALLOW);
    remove_file(path);
    MW_CHECK(mw_rules_load(path, &loaded) == MW_OK);
    MW_CHECK(loaded.count == 0);
    MW_CHECK(mw_rules_save(path, &set) == MW_OK);
    MW_CHECK(mw_rules_load(path, &loaded) == MW_OK);
    MW_CHECK(loaded.count == 3);
    MW_CHECK_STR(loaded.items[2].pattern,
                 "C:/Program Files/App/blocked.exe");
    /* WP15: Windows executable paths may contain spaces and arrive with
     * backslashes; they are stored with '/' and compile as app rules. */
    {
        static const char wtext[] =
            "cgroup|C:\\Program Files\\App\\blocked.exe|block|\n";
        mw_rule_set wset;
        mw_fw_user_rules wr;
        static const char bad1[] = "cgroup|C:/a/../b.exe|block|\n";
        static const char bad2[] = "cgroup|C:/bad*.exe|block|\n";

        MW_CHECK(mw_rules_parse(&wset, wtext, sizeof wtext - 1) == MW_OK);
        MW_CHECK(wset.count == 1);
        MW_CHECK_STR(wset.items[0].pattern,
                     "C:/Program Files/App/blocked.exe");
        MW_CHECK(wset.items[0].action == MW_RULE_BLOCK);
        MW_CHECK(mw_rules_compile_fw(&wset, &wr) == MW_OK);
        MW_CHECK(wr.count == 1 && wr.items[0].direct == 0);
        MW_CHECK_STR(wr.items[0].cgroup,
                     "C:/Program Files/App/blocked.exe");
        MW_CHECK(mw_fw_user_rules_valid(&wr));
        MW_CHECK(mw_fw_win_exec_path_valid(wr.items[0].cgroup));
        MW_CHECK(mw_rules_parse(&wset, bad1, sizeof bad1 - 1) ==
                 MW_ERR_INVALID);
        MW_CHECK(mw_rules_parse(&wset, bad2, sizeof bad2 - 1) ==
                 MW_ERR_INVALID);
        /* Rules UI edits the pattern in place; format/compile normalize. */
        memset(&wset, 0, sizeof wset);
        wset.count = 1;
        wset.items[0].match = MW_RULE_CGROUP;
        wset.items[0].action = MW_RULE_BLOCK;
        strcpy(wset.items[0].pattern,
               "C:\\Program Files\\App\\blocked.exe");
        MW_CHECK(mw_rules_format(&wset, out, sizeof out, &used) == MW_OK);
        MW_CHECK(strstr(out,
                        "cgroup|C:/Program Files/App/blocked.exe|block|") !=
                 NULL);
        MW_CHECK(mw_rules_compile_fw(&wset, &wr) == MW_OK);
        MW_CHECK_STR(wr.items[0].cgroup,
                     "C:/Program Files/App/blocked.exe");
    }
}

static void test_apps(const char *path)
{
    static const char text[] =
        "browser|C:/Program Files/App/app.exe|--flag one|work|0\n";
    mw_app_set set, loaded;
    char out[MW_APP_TEXT_MAX];
    char args[] = "one  two three";
    char *argv[8];
    size_t used = 0, argc;

    MW_CHECK(mw_apps_parse(&set, text, sizeof text - 1) == MW_OK);
    MW_CHECK(set.count == 1);
    MW_CHECK_STR(set.items[0].command, "C:/Program Files/App/app.exe");
    MW_CHECK(mw_apps_format(&set, out, sizeof out, &used) == MW_OK);
    argc = mw_app_split_args(args, argv, 8);
    MW_CHECK(argc == 3);
    MW_CHECK(argc == 3 && strcmp(argv[2], "three") == 0);
    remove_file(path);
    MW_CHECK(mw_apps_load(path, &loaded) == MW_OK);
    MW_CHECK(loaded.count == 0);
    MW_CHECK(mw_apps_save(path, &set) == MW_OK);
    MW_CHECK(mw_apps_load(path, &loaded) == MW_OK);
    MW_CHECK(loaded.count == 1);
    MW_CHECK_STR(loaded.items[0].args, "--flag one");
    MW_CHECK(loaded.items[0].netns == 0);
    {
        static const char wtext[] =
            "browser|C:\\Program Files\\App\\app.exe|--flag one|work|0\n";

        MW_CHECK(mw_apps_parse(&set, wtext, sizeof wtext - 1) == MW_OK);
        MW_CHECK_STR(set.items[0].command,
                     "C:/Program Files/App/app.exe");
        MW_CHECK(mw_apps_format(&set, out, sizeof out, &used) == MW_OK);
        MW_CHECK(strstr(out, "C:/Program Files/App/app.exe") != NULL);
        /* Format normalizes a direct backslash edit (Rules/Apps UI path). */
        MW_CHECK(mw_apps_parse(&set, wtext, sizeof wtext - 1) == MW_OK);
        strcpy(set.items[0].command,
               "C:\\Program Files\\App\\app.exe");
        MW_CHECK(mw_apps_format(&set, out, sizeof out, &used) == MW_OK);
        MW_CHECK(strstr(out, "C:/Program Files/App/app.exe") != NULL);
        {
            static const char rel[] = "browser|browser.exe||work|0\n";
            static const char dot[] = "browser|C:/a/../b.exe||work|0\n";
            static const char wild[] = "browser|C:/a/*.exe||work|0\n";

            MW_CHECK(mw_apps_parse(&set, rel, sizeof rel - 1) ==
                     MW_ERR_INVALID);
            MW_CHECK(mw_apps_parse(&set, dot, sizeof dot - 1) ==
                     MW_ERR_INVALID);
            MW_CHECK(mw_apps_parse(&set, wild, sizeof wild - 1) ==
                     MW_ERR_INVALID);
        }
    }
}

static void test_psl(void)
{
    char out[128];

    MW_CHECK(mw_psl_registrable("a.b.co.uk", out, sizeof out) == MW_PSL_OK);
    MW_CHECK_STR(out, "b.co.uk");
    MW_CHECK(mw_psl_registrable("login.github.io", out, sizeof out) ==
             MW_PSL_OK);
    MW_CHECK_STR(out, "login.github.io");
    MW_CHECK(mw_psl_registrable("WWW.Example.COM", out, sizeof out) ==
             MW_PSL_OK);
    MW_CHECK_STR(out, "example.com");
    MW_CHECK(mw_psl_registrable("bad..example.com", out, sizeof out) ==
             MW_PSL_ERR);
    MW_CHECK(mw_psl_version() != NULL && mw_psl_version()[0] != '\0');
    MW_CHECK(mw_psl_rule_count() > 10000);
}

static void test_history(const char *path, const char *bad, const char *cut)
{
    static const char pass[] = "correct horse battery staple";
    static const char wrong[] = "incorrect horse battery staple";
    mw_history h;
    const mw_history_site *site;

    remove_file(path);
    remove_file(bad);
    remove_file(cut);
    MW_CHECK(mw_history_open(NULL, path) == MW_ERR_INVALID);
    MW_CHECK(mw_history_open(&h, NULL) == MW_ERR_INVALID);
    MW_CHECK(mw_history_open(&h, path) == MW_OK);
    MW_CHECK(h.locked == 1 && h.exists == 0);
    MW_CHECK(mw_history_unlock(&h, pass) == MW_ERR_NOTFOUND);
    MW_CHECK(mw_history_create(&h, "short") == MW_ERR_INVALID);
    MW_CHECK(mw_history_create(&h, pass) == MW_OK);
    MW_CHECK(mw_file_exists(path));
    MW_CHECK(mw_history_put(&h, "example.com", "203.0.113.7") == MW_OK);
    MW_CHECK(mw_history_put_save(&h, "bank.example", "203.0.113.9") == MW_OK);
    MW_CHECK(mw_history_count(&h) == 2);
    MW_CHECK(mw_history_lock(&h) == MW_OK);
    MW_CHECK(mw_history_open(&h, path) == MW_OK);
    MW_CHECK(h.exists == 1);
    MW_CHECK(mw_history_unlock(&h, wrong) == MW_ERR_INVALID);
    MW_CHECK(!mw_history_unlocked(&h));
    MW_CHECK(mw_history_unlock(&h, pass) == MW_OK);
    MW_CHECK(mw_history_count(&h) == 2);
    site = mw_history_find(&h, "bank.example");
    MW_CHECK(site != NULL && strcmp(site->ip, "203.0.113.9") == 0);
    MW_CHECK(mw_history_forget_save(&h, "bank.example") == MW_OK);
    MW_CHECK(mw_history_count(&h) == 1);
    MW_CHECK(mw_history_wipe_save(&h) == MW_OK);
    MW_CHECK(mw_history_count(&h) == 0);
    MW_CHECK(mw_history_lock(&h) == MW_OK);

    MW_CHECK(mw_history_open(&h, path) == MW_OK);
    MW_CHECK(mw_history_unlock(&h, pass) == MW_OK);
    MW_CHECK(mw_history_put(&h, "example.com", "203.0.113.7") == MW_OK);
    MW_CHECK(mw_history_save(&h) == MW_OK);
    MW_CHECK(mw_history_lock(&h) == MW_OK);
    MW_CHECK(copy_file(path, bad));
    MW_CHECK(flip_last_byte(bad));
    MW_CHECK(mw_history_open(&h, bad) == MW_OK);
    MW_CHECK(mw_history_unlock(&h, pass) == MW_ERR_INVALID);
    MW_CHECK(make_wide_empty(cut));
    MW_CHECK(mw_history_open(&h, cut) == MW_OK);
    MW_CHECK(mw_history_unlock(&h, pass) == MW_ERR_PARSE);
}

int main(void)
{
    char tmp[1024], leaf[128], root[1200];
    char conf[1200], uconf[1200], prof[1200], rules[1200], apps[1200];
    char hist[1200], bad[1200], cut[1200];
    char missing[1200];
    unsigned char *missing_buf = NULL;
    size_t missing_len = 0;
    uint64_t nonce = 0;

    MW_CHECK(mw_win_paths_temp(tmp, sizeof tmp) == MW_OK);
    MW_CHECK(mw_random_bytes(&nonce, sizeof nonce) == MW_OK);
    if (snprintf(leaf, sizeof leaf, "steadipie-wp3-%lu-%016llx",
                 (unsigned long)GetCurrentProcessId(),
                 (unsigned long long)nonce) >= (int)sizeof leaf)
        return 1;
    MW_CHECK(mw_win_path_join(tmp, leaf, root, sizeof root) == MW_OK);
    MW_CHECK(mw_win_path_mkdir_private(root) == MW_OK);
    if (snprintf(conf, sizeof conf, "%s\\config.conf", root) >=
            (int)sizeof conf ||
        snprintf(uconf, sizeof uconf,
                 "%s\\c\xC3\xB6" "nf.conf", root) >= (int)sizeof uconf ||
        snprintf(prof, sizeof prof, "%s\\profiles.conf", root) >=
            (int)sizeof prof ||
        snprintf(rules, sizeof rules, "%s\\rules.conf", root) >=
            (int)sizeof rules ||
        snprintf(apps, sizeof apps, "%s\\apps.conf", root) >=
            (int)sizeof apps ||
        snprintf(hist, sizeof hist, "%s\\history.bin", root) >=
            (int)sizeof hist ||
        snprintf(bad, sizeof bad, "%s\\history.bad", root) >=
            (int)sizeof bad ||
        snprintf(cut, sizeof cut, "%s\\history.cut", root) >=
            (int)sizeof cut ||
        snprintf(missing, sizeof missing, "%s\\missing.conf", root) >=
            (int)sizeof missing)
        return 1;

    test_config(conf);
    test_config(uconf);
    remove_file(uconf);
    MW_CHECK(!mw_file_exists(missing));
    MW_CHECK(mw_file_read_all(missing, &missing_buf, &missing_len, 100) ==
             MW_ERR_NOTFOUND);
    MW_CHECK(missing_buf == NULL && missing_len == 0);
    test_profiles(prof);
    test_rules(rules);
    test_apps(apps);
    test_psl();
    test_history(hist, bad, cut);

    remove_file(conf);
    remove_file(prof);
    remove_file(rules);
    remove_file(apps);
    remove_file(hist);
    remove_file(bad);
    remove_file(cut);
    MW_CHECK(!file_exists(hist));
    remove_dir(root);
    return mw_test_failures ? 1 : 0;
}
