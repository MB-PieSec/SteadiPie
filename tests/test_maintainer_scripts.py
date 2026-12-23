#!/usr/bin/env python3
"""D7 maintainer-script checks: run generated postinst/prerm/postrm against a
staging root with fake systemctl/control binaries. No host paths are touched.

Usage: test_maintainer_scripts.py <build-dir>
"""
import os
import pathlib
import pwd
import re
import stat
import subprocess
import sys
import tempfile

failures = 0


def check(cond, label):
    global failures
    if not cond:
        failures += 1
        print(f"FAIL: {label}")


def write_exec(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


def run_script(script, arg, root, fakebin, extra_env=None, version=None):
    env = {
        "PATH": f"{fakebin}:/usr/bin:/bin",
        "DPKG_ROOT": str(root),
        "HOME": str(root),
        "LC_ALL": "C",
    }
    if extra_env:
        env.update(extra_env)
    argv = ["sh", str(script), arg]
    if version is not None:
        argv.append(version)
    return subprocess.run(argv, capture_output=True,
                          text=True, env=env, timeout=20)


def has_repair_commands(stderr):
    return ("mv" in stderr and "users.conf.broken" in stderr and
            "tee" in stderr and "chown root:root" in stderr and
            "chmod 0644" in stderr)


def main():
    if len(sys.argv) != 2:
        print("usage: test_maintainer_scripts.py <build-dir>")
        return 2
    build = pathlib.Path(sys.argv[1])
    slug = "steadipie"
    scripts = {}
    for name in ("postinst", "prerm", "postrm"):
        path = build / name
        check(path.exists(), f"generated {name} missing")
        if not path.exists():
            continue
        text = path.read_text()
        scripts[name] = text
        check(path.stat().st_mode & 0o111, f"generated {name} executable")
        syntax = subprocess.run(["sh", "-n", str(path)], capture_output=True,
                                text=True)
        check(syntax.returncode == 0,
              f"generated {name} sh -n failed: {syntax.stderr.strip()}")

    m = re.search(r'^ctl_bin="\$root(/[^"]+)"$',
                  scripts.get("prerm", ""), re.M)
    check(m is not None, "prerm must derive ctl_bin from configured bindir")
    ctl_rel = (m.group(1) if m else "/usr/bin/${slug}ctl").replace(
        "${slug}", slug)

    with tempfile.TemporaryDirectory() as td:
        base = pathlib.Path(td)
        fakebin = base / "bin"
        fakebin.mkdir()
        calls = base / "calls.log"

        write_exec(fakebin / "systemctl",
                   "#!/bin/sh\n"
                   f"printf 'systemctl %s\\n' \"$*\" >> '{calls}'\n"
                   "exit 0\n")

        def fresh_root(name):
            root = base / name
            root.mkdir()
            if calls.exists():
                calls.unlink()
            return root

        # postinst: adds PKEXEC_UID safely, enables and starts in order.
        root = fresh_root("fresh")
        r = run_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1234"})
        check(r.returncode == 0, f"postinst configure failed: {r.stderr}")
        users = root / f"etc/{slug}/users.conf"
        check(users.exists(), "postinst must create users.conf for PKEXEC_UID")
        if users.exists():
            check(users.read_text().splitlines().count("1234") == 1,
                  "postinst users.conf must contain installing uid once")
            mode = stat.S_IMODE(users.stat().st_mode)
            check((mode & 0o022) == 0,
                  f"users.conf must not be group/world writable (mode {mode:o})")
            check(users.stat().st_uid in (0, os.geteuid()),
                  "users.conf must be root-owned (or test euid in staging)")
        log = calls.read_text() if calls.exists() else ""
        check(f"systemctl enable {slug}.service" in log,
              "postinst must enable the service")
        check(f"systemctl start {slug}.service" in log,
              "postinst must start the service")
        check(f"systemctl try-restart {slug}.service" in log,
              "postinst must retain try-restart for upgrades")
        reload_at = log.find("systemctl daemon-reload")
        try_at = log.find(f"systemctl try-restart {slug}.service")
        start_at = log.find(f"systemctl start {slug}.service")
        enable_at = log.find(f"systemctl enable {slug}.service")
        check(0 <= reload_at < try_at,
              "postinst must daemon-reload before try-restart")
        check(0 <= reload_at < enable_at < start_at,
              "postinst must daemon-reload/enable before start")
        etc_mode = stat.S_IMODE((root / f"etc/{slug}").stat().st_mode)
        check(etc_mode == 0o755,
              f"postinst must normalize /etc/{slug} to 0755 (got {etc_mode:o})")

        # Upgrade/reconfigure ($2 nonempty): reload + try-restart only;
        # never re-enable or start a service the administrator stopped.
        root = fresh_root("upgrade")
        r = run_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1234"}, version="0.2.0")
        check(r.returncode == 0, f"postinst upgrade failed: {r.stderr}")
        log = calls.read_text() if calls.exists() else ""
        check(f"systemctl daemon-reload" in log,
              "postinst upgrade must daemon-reload")
        check(f"systemctl try-restart {slug}.service" in log,
              "postinst upgrade must try-restart an active service")
        check(f"systemctl enable {slug}.service" not in log,
              "postinst upgrade must not re-enable a disabled service")
        check(f"systemctl start {slug}.service" not in log,
              "postinst upgrade must not start a stopped service")

        # Existing 0775 config directory from an older package is repaired.
        root = fresh_root("etcmode")
        etc = root / f"etc/{slug}"
        etc.mkdir(parents=True)
        etc.chmod(0o775)
        r = run_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1234"}, version="0.2.0")
        check(r.returncode == 0, f"postinst etcmode failed: {r.stderr}")
        mode = stat.S_IMODE(etc.stat().st_mode)
        check(mode == 0o755,
              f"postinst must normalize existing 0775 /etc/{slug} (got {mode:o})")

        # Idempotent second configure: no duplicate uid.
        before = users.read_text() if users.exists() else ""
        r = run_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1234"})
        check(r.returncode == 0, "second postinst configure must succeed")
        check(users.read_text() == before,
              "postinst must be idempotent for an existing authorized uid")

        # SUDO_USER path uses id -u for a real name and ignores PKEXEC_UID
        # when both are present; root is always allowed and skipped.
        me = pwd.getpwuid(os.geteuid()).pw_name
        my_uid = str(os.geteuid())
        if os.geteuid() != 0:
            root = fresh_root("sudouser")
            r = run_script(build / "postinst", "configure", root, fakebin,
                           {"SUDO_USER": me, "PKEXEC_UID": "99"})
            check(r.returncode == 0, "postinst SUDO_USER must succeed")
            users = root / f"etc/{slug}/users.conf"
            check(users.exists() and my_uid in users.read_text().splitlines(),
                  "postinst must authorize SUDO_USER's numeric uid")
            check("99" not in users.read_text().splitlines(),
                  "SUDO_USER must take precedence over PKEXEC_UID")
        else:
            root = fresh_root("sudouser-root")
            r = run_script(build / "postinst", "configure", root, fakebin,
                           {"SUDO_USER": "root", "PKEXEC_UID": "99"})
            check(r.returncode == 0,
                  "postinst with SUDO_USER=root must succeed")

        # Root install via SUDO_USER=root ignores PKEXEC_UID and leaves
        # users.conf to the printed commands (root is always allowed).
        root = fresh_root("sudouser-root")
        r = run_script(build / "postinst", "configure", root, fakebin,
                       {"SUDO_USER": "root", "PKEXEC_UID": "99"})
        check(r.returncode == 0,
              "postinst with SUDO_USER=root must succeed")
        check(not (root / f"etc/{slug}/users.conf").exists(),
              "postinst SUDO_USER=root must not add PKEXEC_UID")

        # SUDO_USER an unknown name falls back to the printed commands.
        root = fresh_root("nouser")
        r = run_script(build / "postinst", "configure", root, fakebin,
                       {"SUDO_USER": "no-such-user-d7"})
        check(r.returncode == 0, "postinst unknown SUDO_USER must succeed")
        check("tee -a" in r.stderr and f"/etc/{slug}/users.conf" in r.stderr,
              "postinst must print exact commands for an unknown user")
        check(not (root / f"etc/{slug}/users.conf").exists(),
              "postinst must not invent a uid for an unknown user")

        # No user env at all prints exact commands and creates no file.
        root = fresh_root("nouser2")
        r = run_script(build / "postinst", "configure", root, fakebin)
        check(r.returncode == 0, "postinst without user must succeed")
        check("tee -a" in r.stderr and f"/etc/{slug}/users.conf" in r.stderr,
              "postinst must print exact commands when no user is detected")
        check(not (root / f"etc/{slug}/users.conf").exists(),
              "postinst must not invent a uid when none is detected")
        check("install -d" in r.stderr,
              "no-user instructions must create the config directory")

        # No-user install with malformed/symlink users.conf prints repair
        # steps and does not touch the file.
        for tag, mode in (("nouser-malformed", "malformed"),
                          ("nouser-symlink", "symlink")):
            root = fresh_root(tag)
            etc = root / f"etc/{slug}"
            etc.mkdir(parents=True, exist_ok=True)
            users = etc / "users.conf"
            if mode == "malformed":
                users.write_text("not-a-uid-pair 12 34\n")
                users.chmod(0o644)
            else:
                target = root / "target"
                target.write_text("keep\n")
                users.symlink_to(target)
            r = run_script(build / "postinst", "configure", root, fakebin)
            check(r.returncode == 0, f"postinst no-user {mode} must succeed")
            check(has_repair_commands(r.stderr),
                  f"postinst no-user {mode} must print repair commands")
            if mode == "malformed":
                check(users.read_text() == "not-a-uid-pair 12 34\n",
                      "postinst no-user malformed must not modify file")
            else:
                check(users.is_symlink(),
                      "postinst no-user symlink must stay untouched")

        # Malformed file must not be clobbered.
        root = fresh_root("malformed")
        users = root / f"etc/{slug}/users.conf"
        users.parent.mkdir(parents=True)
        users.write_text("not-a-uid\n")
        users.chmod(0o644)
        r = run_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1234"})
        check(r.returncode == 0, "postinst on malformed file must succeed")
        check(users.read_text() == "not-a-uid\n",
              "postinst must not clobber malformed users.conf")
        check(has_repair_commands(r.stderr),
              "postinst must print repair/recreate commands for malformed users.conf")

        # Unsafe group-writable file must not be used/clobbered.
        root = fresh_root("unsafe")
        users = root / f"etc/{slug}/users.conf"
        users.parent.mkdir(parents=True)
        users.write_text("42\n")
        users.chmod(0o666)
        r = run_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1234"})
        check(r.returncode == 0, "postinst on unsafe file must succeed")
        check(users.read_text() == "42\n",
              "postinst must not modify group/world-writable users.conf")
        check(has_repair_commands(r.stderr),
              "postinst must print repair/recreate commands for unsafe users.conf")

        # Symlink and non-directory users.conf must not be followed/clobbered
        # and must print repair/recreate commands.
        root = fresh_root("symlink")
        users = root / f"etc/{slug}/users.conf"
        users.parent.mkdir(parents=True)
        target = root / "elsewhere"
        target.write_text("target\n")
        target.chmod(0o644)
        users.symlink_to(target)
        r = run_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1234"})
        check(r.returncode == 0, "postinst on symlink users.conf must succeed")
        check(users.is_symlink() and target.read_text() == "target\n",
              "postinst must not follow or modify symlink users.conf")
        check(has_repair_commands(r.stderr),
              "postinst must print repair/recreate commands for symlink users.conf")

        root = fresh_root("nondir")
        users = root / f"etc/{slug}/users.conf"
        users.mkdir(parents=True)
        r = run_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1234"})
        check(r.returncode == 0, "postinst on directory users.conf must succeed")
        check(users.is_dir(), "postinst must not remove directory users.conf")
        check(has_repair_commands(r.stderr),
              "postinst must print repair/recreate commands for non-file users.conf")

        if os.geteuid() == 0:
            root = fresh_root("wrongowner")
            users = root / f"etc/{slug}/users.conf"
            users.parent.mkdir(parents=True)
            users.write_text("42\n")
            users.chmod(0o644)
            os.chown(users, 65534, -1)
            r = run_script(build / "postinst", "configure", root, fakebin,
                           {"PKEXEC_UID": "1234"})
            check(r.returncode == 0,
                  "postinst on wrong-owner users.conf must succeed")
            check(users.read_text() == "42\n" and
                  users.stat().st_uid == 65534,
                  "postinst must not modify wrong-owner users.conf")
            check(has_repair_commands(r.stderr),
                  "postinst must print repair commands for wrong-owner users.conf")

        # Valid file without trailing newline gets the uid appended.
        root = fresh_root("append")
        users = root / f"etc/{slug}/users.conf"
        users.parent.mkdir(parents=True)
        users.write_text("# allow-list\n42")
        users.chmod(0o644)
        r = run_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "99"})
        check(r.returncode == 0, "postinst append must succeed")
        check(users.read_text() == "# allow-list\n42\n99\n",
              f"unexpected appended users.conf: {users.read_text()!r}")

        # Aborted upgrade keeps the running service untouched (only reload +
        # try-restart); aborted remove/deconfigure restore what prerm stopped.
        for action in ("abort-upgrade", "abort-remove", "abort-deconfigure"):
            root = fresh_root("postinst-" + action)
            r = run_script(build / "postinst", action, root, fakebin,
                           {"PKEXEC_UID": "1234"})
            check(r.returncode == 0, f"postinst {action} must succeed")
            log = calls.read_text() if calls.exists() else ""
            check("systemctl daemon-reload" in log,
                  f"postinst {action} must daemon-reload")
            check(f"systemctl try-restart {slug}.service" in log,
                  f"postinst {action} must try-restart the service")
            reload_at = log.find("systemctl daemon-reload")
            try_at = log.find(f"systemctl try-restart {slug}.service")
            check(0 <= reload_at < try_at,
                  f"postinst {action} must reload before restart")
            if action == "abort-upgrade":
                check(f"systemctl start {slug}.service" not in log,
                      "postinst abort-upgrade must not start a stopped service")
            else:
                check(f"systemctl start {slug}.service" in log,
                      f"postinst {action} must start the service")
                start_at = log.find(f"systemctl start {slug}.service")
                check(try_at < start_at,
                      f"postinst {action} must try-restart before start")
            check(f"systemctl enable {slug}.service" not in log,
                  f"postinst {action} must not re-enable")

        # prerm upgrade leaves the daemon/rules/DNS/timezone running so the
        # postinst restart has no unfiltered gap.
        root = fresh_root("prerm-upgrade")
        ctl = root / ctl_rel.lstrip("/")
        write_exec(ctl,
                   "#!/bin/sh\n"
                   f"printf 'ctl %s\\n' \"$*\" >> '{calls}'\n"
                   "exit 0\n")
        r = run_script(build / "prerm", "upgrade", root, fakebin)
        check(r.returncode == 0, f"prerm upgrade failed: {r.stderr}")
        log = calls.read_text() if calls.exists() else ""
        check(log == "", f"prerm upgrade must not stop/disarm/restore: {log!r}")

        # prerm remove/purge: stop, then disarm/dns-restore/tz-restore and
        # disable; missing tool safe.
        root = fresh_root("prerm-cleanup")
        ctl = root / ctl_rel.lstrip("/")
        write_exec(ctl,
                   "#!/bin/sh\n"
                   f"printf 'ctl %s\\n' \"$*\" >> '{calls}'\n"
                   "exit 0\n")
        r = run_script(build / "prerm", "deconfigure", root, fakebin)
        check(r.returncode == 0, f"prerm deconfigure failed: {r.stderr}")
        log = calls.read_text() if calls.exists() else ""
        check(f"systemctl stop {slug}.service" in log,
              "prerm deconfigure must stop the service")
        for action in ("disarm", "dns-restore", "tz-restore"):
            check(f"ctl {action}" in log,
                  f"prerm deconfigure must run {action}")
        stop_at = log.find(f"systemctl stop {slug}.service")
        disarm_at = log.find("ctl disarm")
        check(0 <= stop_at < disarm_at,
              "prerm must stop before running local control commands")
        check(f"systemctl disable {slug}.service" not in log,
              "prerm deconfigure must keep the unit enabled")
        # remove/purge disables the unit after stopping it.
        for action in ("remove", "purge"):
            root_d = fresh_root("prerm-" + action)
            ctl_d = root_d / ctl_rel.lstrip("/")
            write_exec(ctl_d,
                       "#!/bin/sh\n"
                       f"printf 'ctl %s\\n' \"$*\" >> '{calls}'\n"
                       "exit 0\n")
            r = run_script(build / "prerm", action, root_d, fakebin)
            check(r.returncode == 0, f"prerm {action} must succeed")
            log_d = calls.read_text() if calls.exists() else ""
            check(f"systemctl stop {slug}.service" in log_d,
                  f"prerm {action} must stop the service")
            check(f"systemctl disable {slug}.service" in log_d,
                  f"prerm {action} must disable the unit")
            stop_p = log_d.find(f"systemctl stop {slug}.service")
            dis_p = log_d.find(f"systemctl disable {slug}.service")
            check(0 <= stop_p < dis_p,
                  f"prerm {action} must stop before disabling")
        # second run of upgrade remains clean, and missing control binary
        # / systemctl failure must not fail script.
        r = run_script(build / "prerm", "upgrade", root, fakebin)
        check(r.returncode == 0, "idempotent prerm upgrade must succeed")
        root2 = fresh_root("prerm-missing")
        r = run_script(build / "prerm", "remove", root2, fakebin)
        check(r.returncode == 0, "prerm without control binary must succeed")

        # postrm: remove keeps state; purge deletes state and users.conf.
        root = fresh_root("postrm")
        state = root / f"var/lib/{slug}/history.bin"
        logs = root / f"var/log/{slug}/events.log"
        users = root / f"etc/{slug}/users.conf"
        daemon_conf = root / f"etc/{slug}/daemon.conf"
        temp_conf = root / f"etc/{slug}/.users.conf.abc123"
        for p in (state, logs, users, daemon_conf, temp_conf):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x")
        r = run_script(build / "postrm", "remove", root, fakebin)
        check(r.returncode == 0, "postrm remove must succeed")
        check(state.exists() and logs.exists() and users.exists(),
              "postrm remove must keep state")
        check(f"systemctl daemon-reload" in calls.read_text(),
              "postrm remove must daemon-reload after unit removal")
        r = run_script(build / "postrm", "purge", root, fakebin)
        check(r.returncode == 0, "postrm purge must succeed")
        check(not (root / f"var/lib/{slug}").exists(),
              "postrm purge must remove state directory")
        check(not (root / f"var/log/{slug}").exists(),
              "postrm purge must remove log directory")
        check(not users.exists(), "postrm purge must remove users.conf")
        check(not daemon_conf.exists(),
              "postrm purge must remove operator daemon.conf")
        check(not temp_conf.exists(),
              "postrm purge must remove stale users.conf temp files")
        check(not (root / f"run/{slug}").exists(),
              "postrm purge must remove runtime directory")
        r = run_script(build / "postrm", "purge", root, fakebin)
        check(r.returncode == 0, "postrm purge must be idempotent")

    if failures:
        print(f"maintainer scripts: {failures} check(s) failed")
        return 1
    print("maintainer scripts: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
