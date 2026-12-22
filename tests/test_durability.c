/* C10 durability: kill a writer process at each atomic-save stage, fail writes
 * and fsyncs with ENOSPC, reject writes in a read-only directory, and verify
 * corrupt/truncated/newer-format files are rejected without touching data. */

#define _POSIX_C_SOURCE 200809L

#include "mw_test.h"
#include <mw/apps.h>
#include <mw/atomic_file.h>
#include <mw/config.h>
#include <mw/history.h>
#include <mw/profile.h>
#include <mw/rules.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MW_TEST_TMP_DIR
#error "MW_TEST_TMP_DIR must be defined by CMake"
#endif

enum fault_kind {
    FK_NONE = 0,
    FK_ENOSPC_WRITE,
    FK_ENOSPC_FSYNC,
    FK_KILL_MIDWRITE,
    FK_KILL_AFTER_FSYNC,
    FK_KILL_AFTER_RENAME
};

static enum fault_kind fault_mode = FK_NONE;

int __real_fsync(int fd);
ssize_t __real_write(int fd, const void *buf, size_t count);
int __real_renameat(int olddirfd, const char *oldpath, int newdirfd,
                    const char *newpath);

ssize_t __wrap_write(int fd, const void *buf, size_t count)
{
    if (fault_mode == FK_KILL_MIDWRITE && count > 0) {
        (void)__real_write(fd, buf, count > 8 ? 8 : count);
        kill(getpid(), SIGKILL);
        _exit(137);
    }
    if (fault_mode == FK_ENOSPC_WRITE) {
        if (count > 8) {
            ssize_t n = __real_write(fd, buf, 8);

            if (n < 0)
                return n;
        }
        errno = ENOSPC;
        return -1;
    }
    return __real_write(fd, buf, count);
}

int __wrap_fsync(int fd)
{
    struct stat st;
    int is_dir = fstat(fd, &st) == 0 && S_ISDIR(st.st_mode);

    if (!is_dir && fault_mode == FK_ENOSPC_FSYNC) {
        errno = ENOSPC;
        return -1;
    }
    if (fault_mode == FK_KILL_AFTER_FSYNC && !is_dir) {
        int rc = __real_fsync(fd);

        if (rc == 0) {
            kill(getpid(), SIGKILL);
            _exit(137);
        }
        return rc;
    }
    return __real_fsync(fd);
}

int __wrap_renameat(int olddirfd, const char *oldpath, int newdirfd,
                    const char *newpath)
{
    int rc = __real_renameat(olddirfd, oldpath, newdirfd, newpath);

    if (rc == 0 && fault_mode == FK_KILL_AFTER_RENAME) {
        kill(getpid(), SIGKILL);
        _exit(137);
    }
    return rc;
}

static int read_raw(const char *path, unsigned char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n;

    if (fd < 0)
        return -1;
    n = read(fd, buf, cap);
    (void)close(fd);
    return n < 0 ? -1 : (int)n;
}

static int write_raw_bytes(const char *path, const void *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    const unsigned char *p = data;
    size_t off = 0;

    if (fd < 0)
        return 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);

        if (n <= 0) {
            (void)close(fd);
            return 0;
        }
        off += (size_t)n;
    }
    return close(fd) == 0;
}

static int write_text(const char *path, const char *text)
{
    return write_raw_bytes(path, text, strlen(text));
}

static int has_temp(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    int found = 0;

    if (!d)
        return 1;
    while ((e = readdir(d)) != NULL) {
        if (strstr(e->d_name, ".tmp.") != NULL) {
            found = 1;
            break;
        }
    }
    (void)closedir(d);
    return found;
}

static void clean_temps(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *e;

    if (!d)
        return;
    while ((e = readdir(d)) != NULL) {
        if (strstr(e->d_name, ".tmp.") != NULL) {
            char path[1024];
            int n = snprintf(path, sizeof path, "%s/%s", dir, e->d_name);

            if (n > 0 && (size_t)n < sizeof path)
                (void)unlink(path);
        }
    }
    (void)closedir(d);
}

static const char *const passphrase = "correct horse battery staple";

static mw_err write_config_file(const char *path, int newer)
{
    mw_config *cfg = NULL;
    mw_err rc = mw_config_new(&cfg);

    if (rc == MW_OK)
        rc = mw_config_set(cfg, "interval", newer ? "20" : "10");
    if (rc == MW_OK)
        rc = mw_config_set(cfg, "future_probe", newer ? "new" : "old");
    if (rc == MW_OK)
        rc = mw_config_save(path, cfg);
    mw_config_free(cfg);
    return rc;
}

static mw_err write_profiles_file(const char *path, int newer)
{
    mw_profile_set set;
    const char *text = newer
        ? "home|203.0.113.7|DE|follow-ip||\n"
          "work||US|custom|America/New_York|en_US.UTF-8\n"
        : "home|203.0.113.7|DE|follow-ip||\n";
    mw_err rc = mw_profiles_parse(&set, text, strlen(text));

    if (rc != MW_OK)
        return rc;
    return mw_profiles_save(path, &set);
}

static mw_err write_rules_file(const char *path, int newer)
{
    mw_rule_set set;
    const char *text = newer ? "site|new.example|block|\n"
                             : "site|old.example|block|\n";
    mw_err rc = mw_rules_parse(&set, text, strlen(text));

    if (rc != MW_OK)
        return rc;
    return mw_rules_save(path, &set);
}

static mw_err write_apps_file(const char *path, int newer)
{
    mw_app_set set;
    const char *text = newer ? "browser|/usr/bin/firefox||home|1\n"
                             : "browser|/usr/bin/firefox||home|0\n";
    mw_err rc = mw_apps_parse(&set, text, strlen(text));

    if (rc != MW_OK)
        return rc;
    return mw_apps_save(path, &set);
}

typedef mw_err (*text_writer)(const char *, int);

static text_writer text_writer_for(int kind)
{
    switch (kind) {
    case 0: return write_config_file;
    case 1: return write_profiles_file;
    case 2: return write_rules_file;
    default: return write_apps_file;
    }
}

static const char *const kind_names[] = {
    "config", "profiles", "rules", "apps"
};

static int run_text_child(const char *path, text_writer fn, int newer,
                          enum fault_kind mode, int *killed, int *exited_ok)
{
    pid_t pid = fork();
    int status = 0;

    if (pid < 0)
        return 0;
    if (pid == 0) {
        mw_err rc;

        fault_mode = mode;
        rc = fn(path, newer);
        _exit(mode == FK_ENOSPC_WRITE || mode == FK_ENOSPC_FSYNC
                  ? (rc == MW_ERR_IO ? 0 : 2)
                  : 3);
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return 0;
    }
    *killed = WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
    *exited_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    return 1;
}

static mw_err create_history_old(const char *path)
{
    mw_history h;
    mw_err rc = mw_history_open(&h, path);

    if (rc == MW_OK)
        rc = mw_history_create(&h, passphrase);
    if (rc == MW_OK)
        rc = mw_history_put_save(&h, "old.example", "203.0.113.7");
    (void)mw_history_lock(&h);
    return rc;
}

static mw_err update_history_new(const char *path)
{
    mw_history h;
    mw_err rc = mw_history_open(&h, path);

    if (rc == MW_OK)
        rc = mw_history_unlock(&h, passphrase);
    if (rc == MW_OK)
        rc = mw_history_put_save(&h, "new.example", "203.0.113.8");
    (void)mw_history_lock(&h);
    return rc;
}

static int run_history_child(const char *path, enum fault_kind mode,
                             int *killed, int *exited_ok)
{
    pid_t pid = fork();
    int status = 0;

    if (pid < 0)
        return 0;
    if (pid == 0) {
        mw_err rc;

        fault_mode = mode;
        rc = update_history_new(path);
        _exit(mode == FK_ENOSPC_WRITE || mode == FK_ENOSPC_FSYNC
                  ? (rc == MW_ERR_IO ? 0 : 2)
                  : 3);
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            return 0;
    }
    *killed = WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
    *exited_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
    return 1;
}

static int history_unlock_ok(const char *path, int want_count,
                             const char *want_host)
{
    mw_history h;
    int ok;

    if (mw_history_open(&h, path) != MW_OK)
        return 0;
    if (mw_history_unlock(&h, passphrase) != MW_OK)
        return 0;
    ok = (int)mw_history_count(&h) == want_count;
    if (ok && want_host)
        ok = mw_history_find(&h, want_host) != NULL;
    (void)mw_history_lock(&h);
    return ok;
}

static void test_text_writers(const char *scratch)
{
    static const enum fault_kind kills[] = {
        FK_KILL_MIDWRITE, FK_KILL_AFTER_FSYNC, FK_KILL_AFTER_RENAME
    };
    static const int keep_old[] = { 1, 1, 0 };
    static const enum fault_kind disk_full[] = {
        FK_ENOSPC_WRITE, FK_ENOSPC_FSYNC
    };
    unsigned char old_bytes[8192], new_bytes[8192];
    int kind, i;

    for (kind = 0; kind < 4; kind++) {
        char path[700], expected_path[700];
        text_writer fn = text_writer_for(kind);
        int old_len, new_len;

        if (snprintf(path, sizeof path, "%s/%s.conf", scratch,
                     kind_names[kind]) >= (int)sizeof path ||
            snprintf(expected_path, sizeof expected_path,
                     "%s/expected-%s.conf", scratch, kind_names[kind]) >=
                (int)sizeof expected_path) {
            MW_CHECK(0);
            continue;
        }
        MW_CHECK(fn(path, 0) == MW_OK);
        MW_CHECK(fn(expected_path, 1) == MW_OK);
        old_len = read_raw(path, old_bytes, sizeof old_bytes);
        new_len = read_raw(expected_path, new_bytes, sizeof new_bytes);
        MW_CHECK(old_len > 0 && new_len > 0 &&
                 (old_len != new_len ||
                  memcmp(old_bytes, new_bytes,
                         (size_t)(old_len < new_len ? old_len : new_len)) !=
                      0));
        (void)unlink(expected_path);

        for (i = 0; i < 3; i++) {
            unsigned char got[8192];
            int killed = 0, exited_ok = 0, got_len;

            MW_CHECK(fn(path, 0) == MW_OK);
            MW_CHECK(run_text_child(path, fn, 1, kills[i], &killed,
                                    &exited_ok));
            MW_CHECK(killed && !exited_ok);
            got_len = read_raw(path, got, sizeof got);
            if (keep_old[i])
                MW_CHECK(got_len == old_len &&
                         memcmp(got, old_bytes, (size_t)old_len) == 0);
            else
                MW_CHECK(got_len == new_len &&
                         memcmp(got, new_bytes, (size_t)new_len) == 0);
            clean_temps(scratch);
        }

        for (i = 0; i < 2; i++) {
            unsigned char got[8192];
            int killed = 0, exited_ok = 0, got_len;

            MW_CHECK(fn(path, 0) == MW_OK);
            MW_CHECK(run_text_child(path, fn, 1, disk_full[i], &killed,
                                    &exited_ok));
            MW_CHECK(!killed && exited_ok);
            got_len = read_raw(path, got, sizeof got);
            MW_CHECK(got_len == old_len &&
                     memcmp(got, old_bytes, (size_t)old_len) == 0);
            MW_CHECK(!has_temp(scratch));
        }

        if (geteuid() != 0) {
            unsigned char got[8192];
            int got_len;

            MW_CHECK(fn(path, 0) == MW_OK);
            MW_CHECK(chmod(scratch, 0500) == 0);
            MW_CHECK(fn(path, 1) == MW_ERR_IO);
            MW_CHECK(chmod(scratch, 0700) == 0);
            got_len = read_raw(path, got, sizeof got);
            MW_CHECK(got_len == old_len &&
                     memcmp(got, old_bytes, (size_t)old_len) == 0);
            MW_CHECK(!has_temp(scratch));
        }
        (void)unlink(path);
        clean_temps(scratch);
    }
}

static void test_history_writer(const char *scratch)
{
    static const enum fault_kind kills[] = {
        FK_KILL_MIDWRITE, FK_KILL_AFTER_FSYNC, FK_KILL_AFTER_RENAME
    };
    static const enum fault_kind disk_full[] = {
        FK_ENOSPC_WRITE, FK_ENOSPC_FSYNC
    };
    char path[700];
    int i;

    if (snprintf(path, sizeof path, "%s/history.bin", scratch) >=
        (int)sizeof path) {
        MW_CHECK(0);
        return;
    }

    for (i = 0; i < 3; i++) {
        unsigned char old_bytes[8192], got[8192];
        int old_len, got_len, killed = 0, exited_ok = 0;

        (void)unlink(path);
        clean_temps(scratch);
        MW_CHECK(create_history_old(path) == MW_OK);
        MW_CHECK(history_unlock_ok(path, 1, "old.example"));
        old_len = read_raw(path, old_bytes, sizeof old_bytes);
        MW_CHECK(old_len > 0);
        MW_CHECK(run_history_child(path, kills[i], &killed, &exited_ok));
        MW_CHECK(killed && !exited_ok);
        if (i < 2) {
            got_len = read_raw(path, got, sizeof got);
            MW_CHECK(got_len == old_len &&
                     memcmp(got, old_bytes, (size_t)old_len) == 0);
            MW_CHECK(history_unlock_ok(path, 1, "old.example"));
        } else {
            MW_CHECK(history_unlock_ok(path, 2, "new.example"));
        }
        clean_temps(scratch);
    }

    for (i = 0; i < 2; i++) {
        unsigned char old_bytes[8192], got[8192];
        int old_len, got_len, killed = 0, exited_ok = 0;

        (void)unlink(path);
        clean_temps(scratch);
        MW_CHECK(create_history_old(path) == MW_OK);
        old_len = read_raw(path, old_bytes, sizeof old_bytes);
        MW_CHECK(old_len > 0);
        MW_CHECK(run_history_child(path, disk_full[i], &killed, &exited_ok));
        MW_CHECK(!killed && exited_ok);
        got_len = read_raw(path, got, sizeof got);
        MW_CHECK(got_len == old_len &&
                 memcmp(got, old_bytes, (size_t)old_len) == 0);
        MW_CHECK(history_unlock_ok(path, 1, "old.example"));
        MW_CHECK(!has_temp(scratch));
    }

    if (geteuid() != 0) {
        unsigned char old_bytes[8192], got[8192];
        int old_len, got_len;

        (void)unlink(path);
        clean_temps(scratch);
        MW_CHECK(create_history_old(path) == MW_OK);
        old_len = read_raw(path, old_bytes, sizeof old_bytes);
        MW_CHECK(old_len > 0);
        MW_CHECK(chmod(scratch, 0500) == 0);
        MW_CHECK(update_history_new(path) == MW_ERR_IO);
        MW_CHECK(chmod(scratch, 0700) == 0);
        got_len = read_raw(path, got, sizeof got);
        MW_CHECK(got_len == old_len &&
                 memcmp(got, old_bytes, (size_t)old_len) == 0);
        MW_CHECK(!has_temp(scratch));
    }
    (void)unlink(path);
    clean_temps(scratch);
}

static void test_corrupt_and_newer(const char *scratch)
{
    char path[700];
    mw_config *cfg = NULL;
    mw_profile_set profiles;
    mw_rule_set rules;
    mw_app_set apps;
    mw_history history;
    unsigned char valid[8192];
    int valid_len;

    if (snprintf(path, sizeof path, "%s/load.conf", scratch) >=
        (int)sizeof path) {
        MW_CHECK(0);
        return;
    }
    /* Config: corrupt/truncated mid-key fails; a newer file with an unknown
     * key loads known values and ignores the future key. */
    MW_CHECK(write_text(path, "broken\n"));
    MW_CHECK(mw_config_load(path, &cfg) == MW_ERR_PARSE && cfg == NULL);
    MW_CHECK(write_text(path, "int"));
    MW_CHECK(mw_config_load(path, &cfg) == MW_ERR_PARSE && cfg == NULL);
    MW_CHECK(write_text(path, "interval = 7\nfuture_key = future-value\n"));
    MW_CHECK(mw_config_load(path, &cfg) == MW_OK && cfg != NULL);
    if (cfg) {
        MW_CHECK_STR(mw_config_get(cfg, "interval"), "7");
        MW_CHECK_STR(mw_config_get(cfg, "future_key"), "future-value");
        mw_config_free(cfg);
    }

    /* Profiles/rules/apps: corrupt, truncated and extra-field (newer) files
     * are rejected as a whole. */
    MW_CHECK(write_text(path, "broken\n"));
    MW_CHECK(mw_profiles_load(path, &profiles) == MW_ERR_PARSE);
    MW_CHECK(write_text(path, "home|203.0.113.7|DE|follow"));
    MW_CHECK(mw_profiles_load(path, &profiles) == MW_ERR_PARSE);
    MW_CHECK(write_text(path,
                        "home|203.0.113.7|DE|follow-ip||en_US.UTF-8|extra\n"));
    MW_CHECK(mw_profiles_load(path, &profiles) == MW_ERR_PARSE);

    MW_CHECK(write_text(path, "broken\n"));
    MW_CHECK(mw_rules_load(path, &rules) == MW_ERR_PARSE);
    MW_CHECK(write_text(path, "site|example.com|block"));
    MW_CHECK(mw_rules_load(path, &rules) == MW_ERR_PARSE);
    MW_CHECK(write_text(path, "site|example.com|block||extra\n"));
    MW_CHECK(mw_rules_load(path, &rules) == MW_ERR_PARSE);

    MW_CHECK(write_text(path, "broken\n"));
    MW_CHECK(mw_apps_load(path, &apps) == MW_ERR_PARSE);
    MW_CHECK(write_text(path, "browser|/bin/true||home"));
    MW_CHECK(mw_apps_load(path, &apps) == MW_ERR_PARSE);
    MW_CHECK(write_text(path, "browser|/bin/true||home|0|extra\n"));
    MW_CHECK(mw_apps_load(path, &apps) == MW_ERR_PARSE);

    /* History: a newer magic, truncation and a flipped payload byte all
     * refuse to unlock. */
    (void)unlink(path);
    MW_CHECK(create_history_old(path) == MW_OK);
    valid_len = read_raw(path, valid, sizeof valid);
    MW_CHECK(valid_len > 32);
    if (valid_len > 32) {
        memcpy(valid, "MWHIST02", 8);
        MW_CHECK(write_raw_bytes(path, valid, (size_t)valid_len));
        MW_CHECK(mw_history_open(&history, path) == MW_OK);
        MW_CHECK(mw_history_unlock(&history, passphrase) == MW_ERR_PARSE);

        memcpy(valid, "MWHIST01", 8);
        MW_CHECK(write_raw_bytes(path, valid, 24));
        MW_CHECK(mw_history_open(&history, path) == MW_OK);
        MW_CHECK(mw_history_unlock(&history, passphrase) == MW_ERR_PARSE);

        (void)unlink(path);
        MW_CHECK(create_history_old(path) == MW_OK);
        valid_len = read_raw(path, valid, sizeof valid);
        MW_CHECK(valid_len > 32);
        valid[valid_len - 1] ^= 0x5a;
        MW_CHECK(write_raw_bytes(path, valid, (size_t)valid_len));
        MW_CHECK(mw_history_open(&history, path) == MW_OK);
        MW_CHECK(mw_history_unlock(&history, passphrase) == MW_ERR_INVALID);
    }
    (void)unlink(path);
}

int main(void)
{
    char scratch[512];
    int n;

    n = snprintf(scratch, sizeof scratch, "%s/durability-%ld",
                 MW_TEST_TMP_DIR, (long)getpid());
    MW_CHECK(n > 0 && (size_t)n < sizeof scratch);
    if (n <= 0 || (size_t)n >= sizeof scratch)
        return 1;
    MW_CHECK(mkdir(scratch, 0700) == 0);
    test_text_writers(scratch);
    test_history_writer(scratch);
    test_corrupt_and_newer(scratch);
    clean_temps(scratch);
    MW_CHECK(rmdir(scratch) == 0);
    return mw_test_failures ? 1 : 0;
}
