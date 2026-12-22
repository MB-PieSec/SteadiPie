/* Per-app launcher (M9.1): argument parsing and profile->environment mapping
 * (pure), plus an end-to-end run against a real daemon proving the child
 * actually receives the profile's TZ/LANG. Cgroup creation is best effort
 * and warns on this host; only its absence/failure path is exercised. */
#define main launcher_main_unused
#include "../src/launcher/main.c"
#undef main

#include "mw_test.h"
#include "test_sandbox.h"
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MW_DAEMON_PATH
#error MW_DAEMON_PATH must name the daemon executable
#endif
#ifndef MW_RUN_PATH
#error MW_RUN_PATH must name the launcher executable
#endif
#ifndef MW_TEST_TMP_DIR
#error MW_TEST_TMP_DIR must name a writable test directory
#endif

static void wait_ms(long ms)
{
    struct timespec delay;

    delay.tv_sec = ms / 1000;
    delay.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&delay, &delay) != 0 && errno == EINTR)
        ;
}

static void drain_fd(int fd, char *buf, size_t cap)
{
    size_t used = 0;

    for (;;) {
        ssize_t n;

        if (used + 1 >= cap)
            break;
        n = read(fd, buf + used, cap - 1 - used);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        used += (size_t)n;
    }
    if (cap > 0)
        buf[used] = '\0';
}

/* Runs the launcher with stdout and stderr captured. Returns the exit code
 * (128+sig when signalled, -1 on harness trouble). ignore_sigchld gives the
 * launcher process SIG_IGN for SIGCHLD before exec, testing its wait path. */
static int run_launcher_capture(char *const argv[], char *out, size_t cap,
                                char *err, size_t errcap, int ignore_sigchld)
{
    int out_pipe[2], err_pipe[2], status = 0;
    pid_t pid;

    if (cap == 0 || pipe(out_pipe) != 0)
        return -1;
    if (pipe(err_pipe) != 0) {
        (void)close(out_pipe[0]);
        (void)close(out_pipe[1]);
        return -1;
    }
    pid = fork();
    if (pid == 0) {
        (void)close(out_pipe[0]);
        (void)close(err_pipe[0]);
        (void)dup2(out_pipe[1], STDOUT_FILENO);
        (void)close(out_pipe[1]);
        (void)dup2(err_pipe[1], STDERR_FILENO);
        (void)close(err_pipe[1]);
        if (ignore_sigchld)
            (void)signal(SIGCHLD, SIG_IGN);
        execv(argv[0], argv);
        _exit(127);
    }
    (void)close(out_pipe[1]);
    (void)close(err_pipe[1]);
    if (pid < 0) {
        (void)close(out_pipe[0]);
        (void)close(err_pipe[0]);
        return -1;
    }
    drain_fd(out_pipe[0], out, cap);
    if (err && errcap > 0)
        drain_fd(err_pipe[0], err, errcap);
    else {
        char sink[256];

        drain_fd(err_pipe[0], sink, sizeof sink);
    }
    (void)close(out_pipe[0]);
    (void)close(err_pipe[0]);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    if (WIFSIGNALED(status))
        return 128 + WTERMSIG(status);
    return -1;
}

/* Runs the launcher with stdout captured. Returns the exit code (128+sig
 * when signalled, -1 on harness trouble) and the captured output. */
static int run_launcher(char *const argv[], char *out, size_t cap)
{
    return run_launcher_capture(argv, out, cap, NULL, 0, 0);
}

/* Calls join_cgroup in a child with stderr captured, so the /dev/full
 * write/close failure warning can be asserted (BUG-057). */
static int run_join_group(const char *group, char *err, size_t cap)
{
    int fds[2], status = 0;
    pid_t pid;

    if (pipe(fds) != 0)
        return -1;
    pid = fork();
    if (pid == 0) {
        (void)close(fds[0]);
        (void)dup2(fds[1], STDERR_FILENO);
        (void)close(fds[1]);
        join_cgroup(group);
        _exit(0);
    }
    (void)close(fds[1]);
    if (pid < 0) {
        (void)close(fds[0]);
        return -1;
    }
    drain_fd(fds[0], err, cap);
    (void)close(fds[0]);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* 1 when this host lets an unprivileged process create a user+net namespace
 * (some distros turn that off; the netns checks then skip instead of fail). */
static int netns_available(void)
{
    pid_t pid = fork();
    int status = 0;

    if (pid == 0)
        _exit(unshare(CLONE_NEWUSER | CLONE_NEWNET) == 0 ? 0 : 1);
    if (pid < 0)
        return 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main(int argc, char **argv)
{
    mw_test_sandbox_enter(argc, argv);

    /* Argument parsing. */
    {
        const char *socket_path, *cgroup_root, *profile;
        const char *browser_root;
        int cmd_at, netns, browser_kind;
        char *ok1[] = { "run", "work", "--", "/bin/true", NULL };
        char *ok2[] = { "run", "--socket", "/tmp/s.sock", "work", "--",
                        "cmd", "-x", NULL };
        char *ok3[] = { "run", "--cgroup-root", "/tmp/cg", "--socket",
                        "/tmp/s.sock", "work", "--", "cmd", NULL };
        char *ok4[] = { "run", "--netns", "work", "--", "cmd", NULL };
        char *bad_opt[] = { "run", "work", "--socket", "/tmp/s.sock", NULL };
        char *ns_late[] = { "run", "work", "--", "--netns", NULL };

        MW_CHECK(parse_run_args(5, ok1, &socket_path, &cgroup_root, &netns, &browser_kind, &browser_root,
                                &profile, &cmd_at));
        MW_CHECK(socket_path == NULL && cgroup_root == NULL && !netns &&
                 browser_kind == MW_BROWSER_NONE && browser_root == NULL &&
                 strcmp(profile, "work") == 0 && cmd_at == 3);
        MW_CHECK(parse_run_args(7, ok2, &socket_path, &cgroup_root, &netns, &browser_kind, &browser_root,
                                &profile, &cmd_at));
        MW_CHECK(strcmp(socket_path, "/tmp/s.sock") == 0 && cmd_at == 5);
        MW_CHECK(parse_run_args(9, ok3, &socket_path, &cgroup_root, &netns, &browser_kind, &browser_root,
                                &profile, &cmd_at));
        MW_CHECK(strcmp(cgroup_root, "/tmp/cg") == 0 && cmd_at == 7);
        MW_CHECK(parse_run_args(6, ok4, &socket_path, &cgroup_root, &netns, &browser_kind, &browser_root,
                                &profile, &cmd_at));
        MW_CHECK(netns && cmd_at == 4);
        /* After --, --netns is the command, not our flag. */
        MW_CHECK(parse_run_args(5, ns_late, &socket_path, &cgroup_root,
                                &netns, &browser_kind, &browser_root, &profile, &cmd_at));
        MW_CHECK(!netns && cmd_at == 3);
        /* Hardened browser mode (M10.5): kind/root parsing, bare profile
         * (no `--`, no extras) allowed only in browser mode. */
        {
            char *b_ff[] = { "run", "--browser", "firefox", "work", "--",
                             "-headless", NULL };
            char *b_ch[] = { "run", "--browser", "chromium",
                             "--browser-root", "/tmp/br", "work", NULL };
            char *b_bad[] = { "run", "--browser", "safari", "work", NULL };
            char *b_noval[] = { "run", "--browser", NULL };
            char *b_root_only[] = { "run", "--browser-root", "/tmp/br",
                                    "work", "--", "/bin/true", NULL };

            MW_CHECK(parse_run_args(6, b_ff, &socket_path, &cgroup_root,
                                    &netns, &browser_kind, &browser_root,
                                    &profile, &cmd_at));
            MW_CHECK(browser_kind == MW_BROWSER_FIREFOX && cmd_at == 5);
            MW_CHECK(parse_run_args(6, b_ch, &socket_path, &cgroup_root,
                                    &netns, &browser_kind, &browser_root,
                                    &profile, &cmd_at));
            MW_CHECK(browser_kind == MW_BROWSER_CHROMIUM &&
                     strcmp(browser_root, "/tmp/br") == 0 && cmd_at == 6);
            MW_CHECK(!parse_run_args(4, b_bad, &socket_path, &cgroup_root,
                                     &netns, &browser_kind, &browser_root,
                                     &profile, &cmd_at));
            MW_CHECK(!parse_run_args(2, b_noval, &socket_path, &cgroup_root,
                                     &netns, &browser_kind, &browser_root,
                                     &profile, &cmd_at));
            MW_CHECK(!parse_run_args(6, b_root_only, &socket_path,
                                     &cgroup_root, &netns, &browser_kind,
                                     &browser_root, &profile, &cmd_at));
        }
        MW_CHECK(!parse_run_args(1, ok1, &socket_path, &cgroup_root, &netns, &browser_kind, &browser_root,
                                 &profile, &cmd_at));
        MW_CHECK(!parse_run_args(3, ok1, &socket_path, &cgroup_root, &netns, &browser_kind, &browser_root,
                                 &profile, &cmd_at));
        MW_CHECK(!parse_run_args(5, bad_opt, &socket_path, &cgroup_root,
                                 &netns, &browser_kind, &browser_root, &profile, &cmd_at));
        {
            char *no_dash[] = { "run", "work", "/bin/true", NULL };
            char *no_cmd[] = { "run", "work", "--", NULL };
            char *empty_cmd[] = { "run", "work", "--", "", NULL };
            char *sock_no_val[] = { "run", "--socket", NULL };
            char *ns_no_profile[] = { "run", "--netns", NULL };

            MW_CHECK(!parse_run_args(3, no_dash, &socket_path, &cgroup_root,
                                     &netns, &browser_kind, &browser_root, &profile, &cmd_at));
            MW_CHECK(!parse_run_args(3, no_cmd, &socket_path, &cgroup_root,
                                     &netns, &browser_kind, &browser_root, &profile, &cmd_at));
            MW_CHECK(!parse_run_args(4, empty_cmd, &socket_path, &cgroup_root,
                                     &netns, &browser_kind, &browser_root, &profile, &cmd_at));
            MW_CHECK(!parse_run_args(2, sock_no_val, &socket_path,
                                     &cgroup_root, &netns, &browser_kind, &browser_root, &profile, &cmd_at));
            MW_CHECK(!parse_run_args(2, ns_no_profile, &socket_path,
                                     &cgroup_root, &netns, &browser_kind, &browser_root, &profile, &cmd_at));
        }
    }

    /* --browser-root without --browser is rejected before any daemon
     * connection (exit 2 with usage), never silently ignored. */
    {
        char *argv[] = { (char *)MW_RUN_PATH, "--browser-root", "/tmp/br",
                         "work", "--", "/bin/true", NULL };
        char out[1024], err[1024];
        int rc;

        out[0] = '\0';
        err[0] = '\0';
        rc = run_launcher_capture(argv, out, sizeof out, err, sizeof err, 0);
        MW_CHECK(rc == 2);
        MW_CHECK(strstr(err, "usage:") != NULL);
        MW_CHECK(strstr(out, "usage:") == NULL);
    }

    /* Profile -> TZ mapping. */
    {
        mw_profile p;
        char tz[MW_TZ_ID_MAX];

        memset(&p, 0, sizeof p);
        p.tz_mode = MW_TZ_CUSTOM;
        (void)snprintf(p.tz, sizeof p.tz, "%s", "Europe/Berlin");
        MW_CHECK(profile_tz(&p, "", tz, sizeof tz));
        MW_CHECK_STR(tz, "Europe/Berlin");

        (void)snprintf(p.tz, sizeof p.tz, "%s", "No/SuchZone");
        MW_CHECK(!profile_tz(&p, "", tz, sizeof tz));

        p.tz_mode = MW_TZ_SYSTEM;
        p.tz[0] = '\0';
        MW_CHECK(!profile_tz(&p, "Asia/Tehran", tz, sizeof tz));

        p.tz_mode = MW_TZ_FOLLOW_IP;
        MW_CHECK(profile_tz(&p, "Asia/Tehran", tz, sizeof tz));
        MW_CHECK_STR(tz, "Asia/Tehran");
        MW_CHECK(!profile_tz(&p, "", tz, sizeof tz));
        MW_CHECK(!profile_tz(&p, "weird zone!", tz, sizeof tz));
        MW_CHECK(!profile_tz(NULL, "UTC", tz, sizeof tz));
    }

    /* mkdir_p (BUG-056): regular files at the final component are refused,
     * loose existing directories are tightened to 0700, and a final symlink
     * is not followed. */
    {
        char dir[] = MW_TEST_TMP_DIR "/mkdirp-XXXXXX";
        char leaf[PATH_MAX], nested[PATH_MAX], target[PATH_MAX];
        char linkp[PATH_MAX], ab[PATH_MAX], a[PATH_MAX];
        struct stat st;
        FILE *fp;

        MW_CHECK(mkdtemp(dir) != NULL);
        (void)snprintf(leaf, sizeof leaf, "%s/leaf", dir);
        fp = fopen(leaf, "w");
        MW_CHECK(fp != NULL);
        if (fp)
            (void)fclose(fp);
        int fdx;

        errno = 0;
        MW_CHECK(mkdir_p(leaf) < 0);
        MW_CHECK(errno == ENOTDIR);
        MW_CHECK(unlink(leaf) == 0);
        MW_CHECK(mkdir(leaf, 0755) == 0);
        MW_CHECK(chmod(leaf, 01777) == 0);
        fdx = mkdir_p(leaf);
        MW_CHECK(fdx >= 0);
        if (fdx >= 0)
            (void)close(fdx);
        MW_CHECK(stat(leaf, &st) == 0 && (st.st_mode & 07777) == 0700);

        (void)snprintf(nested, sizeof nested, "%s/a/b/c", dir);
        fdx = mkdir_p(nested);
        MW_CHECK(fdx >= 0);
        if (fdx >= 0)
            (void)close(fdx);
        MW_CHECK(stat(nested, &st) == 0 && (st.st_mode & 07777) == 0700);

        (void)snprintf(target, sizeof target, "%s/target", dir);
        (void)snprintf(linkp, sizeof linkp, "%s/link", dir);
        MW_CHECK(mkdir(target, 0700) == 0);
        (void)unlink(linkp);
        MW_CHECK(symlink(target, linkp) == 0);
        MW_CHECK(mkdir_p(linkp) < 0);

        (void)unlink(linkp);
        (void)rmdir(nested);
        (void)snprintf(ab, sizeof ab, "%s/a/b", dir);
        (void)rmdir(ab);
        (void)snprintf(a, sizeof a, "%s/a", dir);
        (void)rmdir(a);
        (void)rmdir(target);
        (void)rmdir(leaf);
        (void)rmdir(dir);
    }

    /* BUG-056 regression: swapping the validated browser directory path
     * after mkdir_p returns cannot redirect the prefs write or the pinned
     * launch path to a different directory. */
    {
        char dir[] = MW_TEST_TMP_DIR "/swap-XXXXXX";
        char path[PATH_MAX], moved[PATH_MAX], evil[PATH_MAX];
        char proc[64], proc_file[96];
        char evil_file[PATH_MAX + 16], moved_file[PATH_MAX + 16];
        struct stat st_proc, st_moved, st_evil;
        int fd = -1;
        FILE *fp;

        MW_CHECK(mkdtemp(dir) != NULL);
        (void)snprintf(path, sizeof path, "%s/profile", dir);
        (void)snprintf(moved, sizeof moved, "%s/moved", dir);
        (void)snprintf(evil, sizeof evil, "%s/evil", dir);
        fd = mkdir_p(path);
        MW_CHECK(fd >= 0);
        if (fd >= 0) {
            MW_CHECK(mkdir(evil, 0700) == 0);
            MW_CHECK(rename(path, moved) == 0);
            MW_CHECK(symlink(evil, path) == 0);

            MW_CHECK(write_firefox_user_js(fd, "de-DE") == 0);
            (void)snprintf(moved_file, sizeof moved_file, "%s/user.js",
                           moved);
            (void)snprintf(evil_file, sizeof evil_file, "%s/user.js", evil);
            fp = fopen(moved_file, "r");
            MW_CHECK(fp != NULL);
            if (fp)
                (void)fclose(fp);
            MW_CHECK(access(evil_file, F_OK) != 0);

            MW_CHECK(browser_profile_path(fd, proc, sizeof proc) == 0);
            MW_CHECK(stat(proc, &st_proc) == 0);
            MW_CHECK(stat(moved, &st_moved) == 0);
            MW_CHECK(stat(evil, &st_evil) == 0);
            MW_CHECK(st_proc.st_ino == st_moved.st_ino &&
                     st_proc.st_dev == st_moved.st_dev);
            MW_CHECK(st_evil.st_ino != st_moved.st_ino ||
                     st_evil.st_dev != st_moved.st_dev);
            (void)snprintf(proc_file, sizeof proc_file, "%s/user.js", proc);
            fp = fopen(proc_file, "r");
            MW_CHECK(fp != NULL);
            if (fp)
                (void)fclose(fp);
            (void)close(fd);
        }
        (void)unlink(path);
        (void)snprintf(moved_file, sizeof moved_file, "%s/user.js", moved);
        (void)unlink(moved_file);
        (void)rmdir(moved);
        (void)rmdir(evil);
        (void)rmdir(dir);
    }

    /* join_cgroup (BUG-057): a successful open but failing write/close to
     * cgroup.procs must warn loudly and still let the launch continue. */
    {
        char dir[] = MW_TEST_TMP_DIR "/joinfull-XXXXXX";
        char group[PATH_MAX], procs[PATH_MAX + 32], err[512];

        MW_CHECK(mkdtemp(dir) != NULL);
        (void)snprintf(group, sizeof group, "%s/group", dir);
        (void)snprintf(procs, sizeof procs, "%s/group/cgroup.procs", dir);
        MW_CHECK(mkdir(group, 0700) == 0);
        MW_CHECK(symlink("/dev/full", procs) == 0);
        err[0] = '\0';
        MW_CHECK(run_join_group(group, err, sizeof err) == 0);
        MW_CHECK(strstr(err, "warning: cannot join cgroup") != NULL);
        MW_CHECK(strstr(err, "launching without grouping") != NULL);
        (void)unlink(procs);
        (void)rmdir(group);
        (void)rmdir(dir);
    }

    /* End-to-end against a real daemon with two seeded profiles. */
    {
        char dir[] = MW_TEST_TMP_DIR "/launcher-XXXXXX";
        char socket_path[256], log_path[256], profiles_path[256];
        char rules_path[256], history_path[256], config_path[256];
        char cgroup_root[256], work_group[384];
        char out[8192];
        pid_t pid;
        int status_code = 0, i, rc;

        MW_CHECK(mkdtemp(dir) != NULL);
        (void)snprintf(socket_path, sizeof socket_path, "%s/daemon.sock",
                       dir);
        (void)snprintf(log_path, sizeof log_path, "%s/events.log", dir);
        (void)snprintf(profiles_path, sizeof profiles_path, "%s/p.conf", dir);
        (void)snprintf(rules_path, sizeof rules_path, "%s/r.conf", dir);
        (void)snprintf(history_path, sizeof history_path, "%s/h.bin", dir);
        (void)snprintf(config_path, sizeof config_path, "%s/settings.conf",
                       dir);
        (void)snprintf(cgroup_root, sizeof cgroup_root, "%s/cgroup", dir);
        (void)snprintf(work_group, sizeof work_group,
                       "%s/steadipie-run/work", cgroup_root);
        {
            FILE *fp = fopen(profiles_path, "w");

            MW_CHECK(fp != NULL);
            if (fp) {
                (void)fputs("work||DE|custom|Europe/Berlin|de_DE.UTF-8\n"
                            "plain|||system||\n",
                            fp);
                (void)fclose(fp);
            }
        }
        pid = fork();
        if (pid == 0) {
            execl(MW_DAEMON_PATH, MW_DAEMON_PATH, "--socket", socket_path,
                  "--log", log_path, "--profiles", profiles_path, "--rules",
                  rules_path, "--history", history_path, "--config",
                  config_path, "--fw-backend", "mock", "--cgroup-root",
                  cgroup_root, (char *)NULL);
            _exit(127);
        }
        MW_CHECK(pid > 0);
        for (i = 0; i < 500 && access(socket_path, F_OK) != 0; i++)
            wait_ms(10);
        MW_CHECK(i < 500);

        /* custom + locale land in the child's environment, and the daemon
         * prepared the profile's cgroup group under the test root. */
        {
            char *argv[] = { MW_RUN_PATH, "--socket", socket_path,
                             "--cgroup-root", cgroup_root, "work", "--",
                             "/usr/bin/env", NULL };
            struct stat st;

            rc = run_launcher(argv, out, sizeof out);
            MW_CHECK(rc == 0);
            MW_CHECK(strstr(out, "\nTZ=Europe/Berlin\n") != NULL);
            MW_CHECK(strstr(out, "\nLANG=de_DE.UTF-8\n") != NULL);
            MW_CHECK(strstr(out, "\nLC_ALL=de_DE.UTF-8\n") != NULL);
            MW_CHECK(stat(work_group, &st) == 0 && S_ISDIR(st.st_mode));
            {
                char procs[512], line[64];
                unsigned long joined = 0;
                FILE *cf;

                (void)snprintf(procs, sizeof procs, "%s/cgroup.procs",
                               work_group);
                cf = fopen(procs, "r");
                MW_CHECK(cf != NULL);
                if (cf) {
                    if (fgets(line, sizeof line, cf) != NULL)
                        joined = strtoul(line, NULL, 10);
                    MW_CHECK(fclose(cf) == 0);
                }
                MW_CHECK(joined > 0);
            }
        }
        /* system unsets TZ even when the parent exported one. */
        {
            char *argv[] = { MW_RUN_PATH, "--socket", socket_path, "plain",
                             "--", "/usr/bin/env", NULL };

            (void)setenv("TZ", "Parent/Zone", 1);
            rc = run_launcher(argv, out, sizeof out);
            MW_CHECK(rc == 0);
            MW_CHECK(strstr(out, "TZ=Parent/Zone") == NULL);
            MW_CHECK(strstr(out, "\nTZ=") == NULL && strncmp(out, "TZ=", 3));
            (void)unsetenv("TZ");
        }
        /* Exit status propagates; unknown profile/command are errors. */
        {
            char *argv[] = { MW_RUN_PATH, "--socket", socket_path, "work",
                             "--", "/bin/false", NULL };
            char *argv2[] = { MW_RUN_PATH, "--socket", socket_path, "nope",
                              "--", "/bin/true", NULL };
            char *argv3[] = { MW_RUN_PATH, "--socket", socket_path, "work",
                              "--", "/no/such/command", NULL };

            MW_CHECK(run_launcher(argv, out, sizeof out) == 1);
            MW_CHECK(run_launcher(argv2, out, sizeof out) == 1);
            MW_CHECK(run_launcher(argv3, out, sizeof out) == 127);
        }
        /* BUG-058: if waitpid cannot report the child (SIGCHLD ignored in
         * this process), warn and fail, never fabricate status 0. */
        {
            char *argv[] = { MW_RUN_PATH, "--socket", socket_path, "work",
                             "--", "/bin/false", NULL };
            char err[512];

            err[0] = '\0';
            rc = run_launcher_capture(argv, out, sizeof out, err,
                                      sizeof err, 1);
            MW_CHECK(rc == 1);
            MW_CHECK(strstr(err, "cannot wait for child") != NULL);
        }
        /* Network namespace mode (M9.3): the profile environment still
         * applies, and the child can reach nothing (loopback only). */
        if (netns_available()) {
            char *argv[] = { MW_RUN_PATH, "--socket", socket_path,
                             "--cgroup-root", cgroup_root, "--netns", "work",
                             "--", "/usr/bin/env", NULL };
            char *argv_iso[] = {
                MW_RUN_PATH, "--socket", socket_path, "--netns", "work", "--",
                "python3", "-c",
                "import socket,sys\n"
                "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
                "try:\n"
                " s.sendto(b'x',('1.1.1.1',53))\n"
                "except OSError:\n"
                " sys.exit(0)\n"
                "sys.exit(1)\n",
                NULL
            };

            rc = run_launcher(argv, out, sizeof out);
            MW_CHECK(rc == 0);
            MW_CHECK(strstr(out, "\nTZ=Europe/Berlin\n") != NULL);
            MW_CHECK(run_launcher(argv_iso, out, sizeof out) == 0);
        } else {
            printf("launcher: netns unavailable on this host, skipped\n");
        }

        /* Hardened browser mode (M10.5): fake firefox/chromium binaries
         * record argv + the profile environment; the launcher must
         * create the dedicated profile dir, write firefox prefs, and
         * pass the preset flags. PATH is restored afterwards. */
        {
            char fakebin[256], fpath[320], browsers_root[256];
            char expect[512];
            char userjs[512];
            const char *orig_path = getenv("PATH");
            char saved_path[1024];
            FILE *fp;
            int k;

            (void)snprintf(fakebin, sizeof fakebin, "%s/fakebin", dir);
            (void)snprintf(browsers_root, sizeof browsers_root,
                           "%s/browsers", dir);
            MW_CHECK(mkdir(fakebin, 0755) == 0);
            for (k = 0; k < 2; k++) {
                const char *name = k == 0 ? "firefox" : "chromium";

                (void)snprintf(fpath, sizeof fpath, "%s/%s", fakebin, name);
                fp = fopen(fpath, "w");
                MW_CHECK(fp != NULL);
                if (fp) {
                    (void)fputs("#!/bin/sh\n"
                                "printf 'ARGS:%s\\n' \"$*\"\n"
                                "printf 'TZ=%s LANG=%s\\n' \"$TZ\" \"$LANG\"\n"
                                "exit 0\n", fp);
                    fclose(fp);
                    MW_CHECK(chmod(fpath, 0755) == 0);
                }
            }
            (void)snprintf(saved_path, sizeof saved_path, "%s",
                           orig_path ? orig_path : "");
            {
                char new_path[1400];
                int nn = snprintf(new_path, sizeof new_path, "%s:%s",
                                  fakebin, saved_path);

                MW_CHECK(nn > 0 && (size_t)nn < sizeof new_path);
                MW_CHECK(setenv("PATH", new_path, 1) == 0);
            }

            {
                char *argv[] = { MW_RUN_PATH, "--socket", socket_path,
                                 "--browser-root", browsers_root,
                                 "--browser", "firefox", "work", "--",
                                 "--headless", NULL };

                rc = run_launcher(argv, out, sizeof out);
                MW_CHECK(rc == 0);
                MW_CHECK(strstr(out, "ARGS:-profile /proc/self/fd/") !=
                         NULL);
                MW_CHECK(strstr(out, " --headless\n") != NULL);
                (void)snprintf(expect, sizeof expect, "%s", "");
                MW_CHECK(strstr(out, "TZ=Europe/Berlin") != NULL);
                MW_CHECK(strstr(out, "LANG=de_DE.UTF-8") != NULL);
                (void)snprintf(userjs, sizeof userjs,
                               "%s/work/firefox/user.js", browsers_root);
                fp = fopen(userjs, "r");
                MW_CHECK(fp != NULL);
                if (fp) {
                    char content[1024];
                    size_t got = fread(content, 1, sizeof content - 1, fp);

                    fclose(fp);
                    content[got] = '\0';
                    MW_CHECK(strstr(content,
                                    "\"de-DE,de\"") != NULL);
                    MW_CHECK(strstr(content, "ice.no_host") != NULL);
                    MW_CHECK(strstr(content,
                                    "resistFingerprinting") == NULL);
                }
            }
            {
                char chrome_dir[512], err[512];
                struct stat st;
                char *chromium_argv[] = {
                    MW_RUN_PATH, "--socket", socket_path,
                    "--browser-root", browsers_root,
                    "--browser", "chromium", "work", NULL };
                char bad_root[512], bad_work[600], bad_leaf[620];
                char *bad_argv[10];
                FILE *bfp;

                /* An existing loose Chromium profile dir is tightened. */
                (void)snprintf(chrome_dir, sizeof chrome_dir,
                               "%s/work/chromium", browsers_root);
                MW_CHECK(mkdir(chrome_dir, 0755) == 0);
                MW_CHECK(chmod(chrome_dir, 0777) == 0);
                rc = run_launcher(chromium_argv, out, sizeof out);
                MW_CHECK(rc == 0);
                MW_CHECK(strstr(out, "--user-data-dir=/proc/self/fd/") !=
                         NULL);
                MW_CHECK(strstr(out, "--lang=de-DE") != NULL);
                MW_CHECK(stat(chrome_dir, &st) == 0 &&
                         (st.st_mode & 07777) == 0700);

                /* A regular file at the browser dir is refused, no exec. */
                (void)snprintf(bad_root, sizeof bad_root, "%s/bad-browsers",
                               dir);
                (void)snprintf(bad_work, sizeof bad_work, "%s/work",
                               bad_root);
                (void)snprintf(bad_leaf, sizeof bad_leaf, "%s/chromium",
                               bad_work);
                MW_CHECK(mkdir(bad_root, 0700) == 0);
                MW_CHECK(mkdir(bad_work, 0700) == 0);
                bfp = fopen(bad_leaf, "w");
                MW_CHECK(bfp != NULL);
                if (bfp)
                    (void)fclose(bfp);
                bad_argv[0] = (char *)MW_RUN_PATH;
                bad_argv[1] = (char *)"--socket";
                bad_argv[2] = socket_path;
                bad_argv[3] = (char *)"--browser-root";
                bad_argv[4] = bad_root;
                bad_argv[5] = (char *)"--browser";
                bad_argv[6] = (char *)"chromium";
                bad_argv[7] = (char *)"work";
                bad_argv[8] = NULL;
                err[0] = '\0';
                rc = run_launcher_capture(bad_argv, out, sizeof out, err,
                                          sizeof err, 0);
                MW_CHECK(rc == 1);
                MW_CHECK(strstr(out, "ARGS:") == NULL);
                MW_CHECK(strstr(err, "cannot create browser profile dir") !=
                         NULL);
            }
            /* No browser on PATH: exit 127, never a silent fallback. */
            {
                char *argv[] = { MW_RUN_PATH, "--socket", socket_path,
                                 "--browser-root", browsers_root,
                                 "--browser", "firefox", "work", NULL };

                MW_CHECK(setenv("PATH", "/nonexistent", 1) == 0);
                rc = run_launcher(argv, out, sizeof out);
                MW_CHECK(rc == 127);
            }
            if (saved_path[0])
                (void)setenv("PATH", saved_path, 1);
            else
                (void)unsetenv("PATH");
        }

        (void)kill(pid, SIGTERM);
        MW_CHECK(waitpid(pid, &status_code, 0) == pid);
        MW_CHECK(WIFEXITED(status_code) && WEXITSTATUS(status_code) == 0);
    }

    if (mw_test_failures) {
        fprintf(stderr, "launcher: %d check(s) failed\n", mw_test_failures);
        return 1;
    }
    printf("launcher: all checks passed\n");
    return 0;
}
