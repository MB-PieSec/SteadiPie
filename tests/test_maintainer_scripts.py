#!/usr/bin/env python3
"""D7 maintainer-script checks: run generated Debian postinst/prerm/postrm
against a staging root, plus path-staged copies of the RPM scriptlets and Arch
.install hooks, with fake systemctl/control binaries. No host paths are touched.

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


def script_env(root, fakebin, extra_env=None):
    env = {
        "PATH": f"{fakebin}:/usr/bin:/bin",
        "HOME": str(root),
        "LC_ALL": "C",
    }
    if extra_env:
        env.update(extra_env)
    return env


def run_script(script, arg, root, fakebin, extra_env=None, version=None):
    env = script_env(root, fakebin, extra_env)
    argv = ["sh", str(script), arg]
    if version is not None:
        argv.append(version)
    return subprocess.run(argv, capture_output=True,
                          text=True, env=env, timeout=20)


def run_debian_script(script, arg, root, fakebin, extra_env=None,
                      version=None, rootless=False):
    """Run a generated Debian script against its staged root. Normally the
    file-root assignment is rewritten to the temp root (DPKG_ROOT unset) so
    dynamic service actions run with fake helpers; rootless=True keeps
    DPKG_ROOT set to exercise the --force-script-chrootless skip path."""
    env = script_env(root, fakebin, extra_env)
    text = script.read_text()
    path_marker = "PATH=/usr/sbin:/usr/bin:/sbin:/bin"
    if path_marker in text:
        text = text.replace(
            path_marker,
            f"PATH='{fakebin}:/usr/sbin:/usr/bin:/sbin:/bin'", 1)
    if rootless:
        env["DPKG_ROOT"] = str(root)
    else:
        text = text.replace("root=${DPKG_ROOT:-}", f"root='{root}'", 1)
    staged = root / (".staged-" + script.name)
    staged.write_text(text)
    staged.chmod(0o755)
    argv = ["sh", str(staged), arg]
    if version is not None:
        argv.append(version)
    return subprocess.run(argv, capture_output=True,
                          text=True, env=env, timeout=20)


def run_arch_hook(script, hook, root, fakebin, extra_env=None):
    return subprocess.run(
        ["bash", "-c", '. "$1"; "$2"', "arch-hook", str(script), hook],
        capture_output=True, text=True,
        env=script_env(root, fakebin, extra_env), timeout=20)


def stage_script(source, root, bindir):
    """Copy a packaged hook with /etc and the configured bindir redirected
    under a temporary root; production scripts keep real system paths."""
    dest = root / ("staged-" + source.name)
    text = source.read_text()
    text = text.replace("/etc/", f"{root}/etc/")
    if bindir:
        text = text.replace(bindir + "/", f"{root}{bindir}/")
    dest.write_text(text)
    dest.chmod(0o755)
    return dest


def script_bindir(text):
    m = re.search(r'^ctl_bin="([^"]*)/\$\{slug\}ctl"$', text, re.M)
    return m.group(1) if m else "/usr/bin"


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
        helper_log = base / "helpers.log"

        write_exec(fakebin / "systemctl",
                   "#!/bin/sh\n"
                   f"printf 'systemctl %s\\n' \"$*\" >> '{calls}'\n"
                   "exit 0\n")
        write_exec(fakebin / "deb-systemd-invoke",
                   "#!/bin/sh\n"
                   f"printf 'deb-systemd-invoke %s\\n' \"$*\" >> '{helper_log}'\n"
                   f"printf 'systemctl %s\\n' \"$*\" >> '{calls}'\n"
                   "exit 0\n")
        write_exec(fakebin / "deb-systemd-helper",
                   "#!/bin/sh\n"
                   f"printf 'deb-systemd-helper %s\\n' \"$*\" >> '{helper_log}'\n"
                   "action=$1; shift\n"
                   f"printf 'systemctl %s %s\\n' \"$action\" \"$*\" >> '{calls}'\n"
                   "exit 0\n")

        def fresh_root(name):
            root = base / name
            root.mkdir()
            if calls.exists():
                calls.unlink()
            if helper_log.exists():
                helper_log.unlink()
            return root

        # postinst: adds PKEXEC_UID safely, enables and starts in order.
        root = fresh_root("fresh")
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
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
        hlog = helper_log.read_text() if helper_log.exists() else ""
        check("deb-systemd-invoke daemon-reload" in hlog and
              "deb-systemd-helper enable " in hlog and
              "deb-systemd-invoke try-restart " in hlog and
              "deb-systemd-invoke start " in hlog,
              f"postinst must use Debian systemd helpers: {hlog!r}")
        etc_mode = stat.S_IMODE((root / f"etc/{slug}").stat().st_mode)
        check(etc_mode == 0o755,
              f"postinst must normalize /etc/{slug} to 0755 (got {etc_mode:o})")

        # Non-root DPKG_ROOT (--force-script-chrootless): file/allowlist work
        # still targets the staged root, but host systemd/CLI actions are
        # skipped instead of touching the host bus.
        root = fresh_root("rootless")
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
                              {"PKEXEC_UID": "1234"}, rootless=True)
        check(r.returncode == 0, f"postinst rootless failed: {r.stderr}")
        log = calls.read_text() if calls.exists() else ""
        check("systemctl start" not in log and
              "systemctl try-restart" not in log and
              "systemctl daemon-reload" not in log and
              "systemctl enable" not in log and
              not helper_log.exists(),
              f"postinst rootless must skip dynamic host actions: {log!r}")
        check("non-root DPKG_ROOT" in r.stderr,
              "postinst rootless must warn about skipped service actions")
        check((root / f"etc/{slug}/users.conf").exists(),
              "postinst rootless must still write target-root users.conf")

        root = fresh_root("prerm-rootless")
        r = run_debian_script(build / "prerm", "remove", root, fakebin,
                              rootless=True)
        log = calls.read_text() if calls.exists() else ""
        check(r.returncode == 0 and log == "" and
              not helper_log.exists() and "non-root DPKG_ROOT" in r.stderr,
              f"prerm rootless must skip host actions: {r.stderr!r} {log!r}")

        # Upgrade/reconfigure ($2 nonempty): reload + try-restart only;
        # never re-enable or start a service the administrator stopped.
        root = fresh_root("upgrade")
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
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

        # Remove followed by reinstall (same version, no purge) is fresh:
        # prerm writes a removal marker and postinst enables/starts again.
        root = fresh_root("reinstall")
        ctl_m = root / ctl_rel.lstrip("/")
        write_exec(ctl_m,
                   "#!/bin/sh\n"
                   f"printf 'ctl %s\\n' \"$*\" >> '{calls}'\n"
                   "exit 0\n")
        r = run_debian_script(build / "prerm", "remove", root, fakebin)
        check(r.returncode == 0, f"prerm remove reinstall setup: {r.stderr}")
        check((root / f"var/lib/{slug}/removed-by-package").exists(),
              "prerm remove must record removal state for reinstall")
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
                              {"PKEXEC_UID": "1234"}, version="0.4.2")
        check(r.returncode == 0, f"postinst reinstall failed: {r.stderr}")
        log = calls.read_text() if calls.exists() else ""
        check(f"systemctl enable {slug}.service" in log and
              f"systemctl start {slug}.service" in log,
              f"postinst reinstall after remove must enable/start: {log!r}")
        check(not (root / f"var/lib/{slug}/removed-by-package").exists(),
              "postinst reinstall must clear the removal marker")

        # Existing 0775 config directory from an older package is repaired.
        root = fresh_root("etcmode")
        etc = root / f"etc/{slug}"
        etc.mkdir(parents=True)
        etc.chmod(0o775)
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1234"}, version="0.2.0")
        check(r.returncode == 0, f"postinst etcmode failed: {r.stderr}")
        mode = stat.S_IMODE(etc.stat().st_mode)
        check(mode == 0o755,
              f"postinst must normalize existing 0775 /etc/{slug} (got {mode:o})")

        # Idempotent second configure: no duplicate uid.
        before = users.read_text() if users.exists() else ""
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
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
            r = run_debian_script(build / "postinst", "configure", root, fakebin,
                           {"SUDO_USER": me, "PKEXEC_UID": "99"})
            check(r.returncode == 0, "postinst SUDO_USER must succeed")
            users = root / f"etc/{slug}/users.conf"
            check(users.exists() and my_uid in users.read_text().splitlines(),
                  "postinst must authorize SUDO_USER's numeric uid")
            check("99" not in users.read_text().splitlines(),
                  "SUDO_USER must take precedence over PKEXEC_UID")
        else:
            root = fresh_root("sudouser-root")
            r = run_debian_script(build / "postinst", "configure", root, fakebin,
                           {"SUDO_USER": "root", "PKEXEC_UID": "99"})
            check(r.returncode == 0,
                  "postinst with SUDO_USER=root must succeed")

        # Root install via SUDO_USER=root ignores PKEXEC_UID and leaves
        # users.conf to the printed commands (root is always allowed).
        root = fresh_root("sudouser-root-2")
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
                       {"SUDO_USER": "root", "PKEXEC_UID": "99"})
        check(r.returncode == 0,
              "postinst with SUDO_USER=root must succeed")
        check(not (root / f"etc/{slug}/users.conf").exists(),
              "postinst SUDO_USER=root must not add PKEXEC_UID")

        # SUDO_USER an unknown name falls back to the printed commands.
        root = fresh_root("nouser")
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
                       {"SUDO_USER": "no-such-user-d7"})
        check(r.returncode == 0, "postinst unknown SUDO_USER must succeed")
        check("tee -a" in r.stderr and f"/etc/{slug}/users.conf" in r.stderr,
              "postinst must print exact commands for an unknown user")
        check(not (root / f"etc/{slug}/users.conf").exists(),
              "postinst must not invent a uid for an unknown user")

        # No user env at all prints exact commands and creates no file.
        root = fresh_root("nouser2")
        r = run_debian_script(build / "postinst", "configure", root, fakebin)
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
            r = run_debian_script(build / "postinst", "configure", root, fakebin)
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
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1234"})
        check(r.returncode == 0, "postinst on malformed file must succeed")
        check(users.read_text() == "not-a-uid\n",
              "postinst must not clobber malformed users.conf")
        check(has_repair_commands(r.stderr),
              "postinst must print repair/recreate commands for malformed users.conf")

        # Parser limits match the daemon load_users() grammar.
        bad_users = (
            ("debian-dupe", "1000\n1000\n"),
            ("debian-dupe-plus", "1000\n+01000\n"),
            ("debian-overflow", "4294967295\n"),
            ("debian-longline", "#" + "a" * 201 + "\n"),
            ("debian-toomany", "".join(f"{u}\n" for u in range(1, 258))),
        )
        for tag, content in bad_users:
            root = fresh_root(tag)
            users = root / f"etc/{slug}/users.conf"
            users.parent.mkdir(parents=True)
            users.write_text(content)
            users.chmod(0o644)
            r = run_debian_script(build / "postinst", "configure", root, fakebin,
                           {"PKEXEC_UID": "1234"})
            check(r.returncode == 0, f"postinst {tag} must succeed")
            check(users.read_text() == content and
                  has_repair_commands(r.stderr),
                  f"postinst must reject {tag} users.conf and print repair steps")
        root = fresh_root("debian-plus-uid")
        users = root / f"etc/{slug}/users.conf"
        users.parent.mkdir(parents=True)
        users.write_text("+1000\n")
        users.chmod(0o644)
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1000"})
        check(r.returncode == 0 and users.read_text() == "+1000\n" and
              "already allowed" in r.stdout and
              not has_repair_commands(r.stderr),
              "postinst must accept +1000 as the same UID")

        root = fresh_root("debian-full")
        users = root / f"etc/{slug}/users.conf"
        users.parent.mkdir(parents=True)
        full = "".join(f"{u}\n" for u in range(1, 257))
        users.write_text(full)
        users.chmod(0o644)
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1000"})
        check(r.returncode == 0 and users.read_text() == full and
              has_repair_commands(r.stderr) and "maximum of 256" in r.stderr,
              "postinst must not append a 257th uid to a full users.conf")

        root = fresh_root("debian-utf8")
        users = root / f"etc/{slug}/users.conf"
        users.parent.mkdir(parents=True)
        utf8 = "#" + "é" * 80 + "\n"
        users.write_text(utf8)
        users.chmod(0o644)
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1234", "LC_ALL": "C.UTF-8"})
        check(r.returncode == 0 and users.read_text() == utf8 and
              has_repair_commands(r.stderr),
              "postinst must reject overlong UTF-8 users.conf line by bytes")

        root = fresh_root("debian-unreadable")
        users = root / f"etc/{slug}/users.conf"
        users.parent.mkdir(parents=True)
        users.write_text("42\n")
        users.chmod(0o200)
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1234"})
        users.chmod(0o600)
        check(r.returncode == 0 and users.read_text() == "42\n" and
              "not owner-readable" in r.stderr and
              has_repair_commands(r.stderr),
              "postinst must reject owner-unreadable users.conf")

        # Unsafe group-writable file must not be used/clobbered.
        root = fresh_root("unsafe")
        users = root / f"etc/{slug}/users.conf"
        users.parent.mkdir(parents=True)
        users.write_text("42\n")
        users.chmod(0o666)
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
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
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "1234"})
        check(r.returncode == 0, "postinst on symlink users.conf must succeed")
        check(users.is_symlink() and target.read_text() == "target\n",
              "postinst must not follow or modify symlink users.conf")
        check(has_repair_commands(r.stderr),
              "postinst must print repair/recreate commands for symlink users.conf")

        root = fresh_root("nondir")
        users = root / f"etc/{slug}/users.conf"
        users.mkdir(parents=True)
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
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
            r = run_debian_script(build / "postinst", "configure", root, fakebin,
                           {"PKEXEC_UID": "1234"})
            check(r.returncode == 0,
                  "postinst on wrong-owner users.conf must succeed")
            check(users.read_text() == "42\n" and
                  users.stat().st_uid == 65534,
                  "postinst must not modify wrong-owner users.conf")
            check(has_repair_commands(r.stderr),
                  "postinst must print repair commands for wrong-owner users.conf")

            root = fresh_root("etcdir-wrongowner")
            etc = root / f"etc/{slug}"
            etc.mkdir(parents=True)
            etc.chmod(0o777)
            os.chown(etc, 65534, -1)
            r = run_debian_script(build / "postinst", "configure", root,
                                  fakebin, {"PKEXEC_UID": "1234"})
            log = calls.read_text() if calls.exists() else ""
            check(r.returncode == 0,
                  "postinst on wrong-owner etc dir must succeed")
            check(not (etc / "users.conf").exists() and
                  "not owned by root" in r.stderr and
                  has_repair_commands(r.stderr) and
                  "skipping service actions" in r.stderr and
                  "systemctl start" not in log and
                  "systemctl enable" not in log,
                  "postinst must reject unsafe wrong-owner /etc dir and skip "
                  "service actions")

        # Valid file without trailing newline gets the uid appended.
        root = fresh_root("append")
        users = root / f"etc/{slug}/users.conf"
        users.parent.mkdir(parents=True)
        users.write_text("# allow-list\n42")
        users.chmod(0o644)
        r = run_debian_script(build / "postinst", "configure", root, fakebin,
                       {"PKEXEC_UID": "99"})
        check(r.returncode == 0, "postinst append must succeed")
        check(users.read_text() == "# allow-list\n42\n99\n",
              f"unexpected appended users.conf: {users.read_text()!r}")

        # Aborted upgrade keeps the running service untouched (only reload +
        # try-restart); aborted remove/deconfigure restore what prerm stopped.
        for action in ("abort-upgrade", "abort-remove", "abort-deconfigure"):
            root = fresh_root("postinst-" + action)
            r = run_debian_script(build / "postinst", action, root, fakebin,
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
        r = run_debian_script(build / "prerm", "upgrade", root, fakebin)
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
        r = run_debian_script(build / "prerm", "deconfigure", root, fakebin)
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
            r = run_debian_script(build / "prerm", action, root_d, fakebin)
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
        r = run_debian_script(build / "prerm", "upgrade", root, fakebin)
        check(r.returncode == 0, "idempotent prerm upgrade must succeed")
        root2 = fresh_root("prerm-missing")
        r = run_debian_script(build / "prerm", "remove", root2, fakebin)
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
        r = run_debian_script(build / "postrm", "remove", root, fakebin)
        check(r.returncode == 0, "postrm remove must succeed")
        check(state.exists() and logs.exists() and users.exists(),
              "postrm remove must keep state")
        check(f"systemctl daemon-reload" in calls.read_text(),
              "postrm remove must daemon-reload after unit removal")
        r = run_debian_script(build / "postrm", "purge", root, fakebin)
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
        r = run_debian_script(build / "postrm", "purge", root, fakebin)
        check(r.returncode == 0, "postrm purge must be idempotent")

        # Failed cleanup records recovery state; purge preserves /run and
        # /var/lib instead of deleting the files needed to recover.
        root = fresh_root("prerm-fail")
        ctl_f = root / ctl_rel.lstrip("/")
        write_exec(ctl_f,
                   "#!/bin/sh\n"
                   f"printf 'ctl %s\\n' \"$*\" >> '{calls}'\n"
                   "echo 'simulated cleanup failure' >&2\n"
                   "exit 1\n")
        r = run_debian_script(build / "prerm", "remove", root, fakebin)
        check(r.returncode == 0 and "cleanup failed" in r.stderr and
              "simulated cleanup failure" in r.stderr,
              f"prerm must report cleanup failure: {r.stderr!r}")
        marker = root / f"run/{slug}/cleanup-pending"
        check(marker.exists(), "prerm must record cleanup-pending marker")
        state_f = root / f"var/lib/{slug}/history.bin"
        logs_f = root / f"var/log/{slug}/events.log"
        users_f = root / f"etc/{slug}/users.conf"
        for p in (state_f, logs_f, users_f):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x")
        r = run_debian_script(build / "postrm", "purge", root, fakebin)
        check(r.returncode == 0 and "still pending" in r.stderr,
              f"postrm purge with pending cleanup must warn: {r.stderr!r}")
        check(state_f.exists() and marker.exists(),
              "postrm purge must preserve recovery state when cleanup pending")
        check(not logs_f.exists() and not users_f.exists(),
              "postrm purge may still remove logs/users.conf")

        # RPM scriptlets: stage copies under a temp root and run with fake
        # systemctl/ctl so the shell logic (not only syntax) is exercised.
        rpm = {}
        for name in ("postinstall", "preuninstall", "postuninstall"):
            path = build / name
            check(path.exists(), f"generated RPM {name} missing")
            if path.exists():
                rpm[name] = path
        rpm_bindir = script_bindir(rpm["preuninstall"].read_text()) \
            if "preuninstall" in rpm else "/usr/bin"

        if len(rpm) == 3:
            root = fresh_root("rpm-fresh")
            post = stage_script(rpm["postinstall"], root, rpm_bindir)
            r = run_script(post, "1", root, fakebin, {"PKEXEC_UID": "1234"})
            check(r.returncode == 0, f"RPM postinstall fresh failed: {r.stderr}")
            users = root / f"etc/{slug}/users.conf"
            check(users.exists() and
                  users.read_text().splitlines().count("1234") == 1,
                  "RPM postinstall must create users.conf for PKEXEC_UID")
            if users.exists():
                check((stat.S_IMODE(users.stat().st_mode) & 0o022) == 0,
                      "RPM users.conf must not be group/world writable")
            log = calls.read_text() if calls.exists() else ""
            reload_at = log.find("systemctl daemon-reload")
            enable_at = log.find(f"systemctl enable {slug}.service")
            start_at = log.find(f"systemctl start {slug}.service")
            check(0 <= reload_at < enable_at < start_at,
                  "RPM fresh postinstall must reload/enable/start in order")
            check("try-restart" not in log,
                  "RPM fresh postinstall must not try-restart")
            check(not list((root / f"etc/{slug}").glob(".users.conf.*")),
                  "RPM postinstall left a temporary users.conf")

            root = fresh_root("rpm-upgrade")
            post = stage_script(rpm["postinstall"], root, rpm_bindir)
            r = run_script(post, "2", root, fakebin, {"PKEXEC_UID": "1234"})
            check(r.returncode == 0, f"RPM postinstall upgrade failed: {r.stderr}")
            log = calls.read_text() if calls.exists() else ""
            check("systemctl daemon-reload" in log and
                  f"systemctl try-restart {slug}.service" in log,
                  "RPM upgrade postinstall must reload and try-restart")
            check("systemctl enable" not in log and "systemctl start" not in log,
                  "RPM upgrade postinstall must not enable or start")

            root = fresh_root("rpm-malformed")
            users = root / f"etc/{slug}/users.conf"
            users.parent.mkdir(parents=True)
            users.write_text("not-a-uid\n")
            users.chmod(0o644)
            post = stage_script(rpm["postinstall"], root, rpm_bindir)
            r = run_script(post, "1", root, fakebin, {"PKEXEC_UID": "1234"})
            check(r.returncode == 0, "RPM postinstall malformed must succeed")
            check(users.read_text() == "not-a-uid\n" and
                  has_repair_commands(r.stderr),
                  "RPM postinstall must preserve malformed users.conf "
                  "and print repair steps")

            # Parser limits match the daemon load_users() grammar: reject
            # duplicates, out-of-range UIDs, overlong lines and >256 entries
            # instead of appending a UID that makes the daemon refuse to start.
            bad_users = (
                ("rpm-dupe", "1000\n1000\n"),
                ("rpm-dupe-plus", "1000\n+01000\n"),
                ("rpm-overflow", "4294967295\n"),
                ("rpm-longline", "#" + "a" * 201 + "\n"),
                ("rpm-toomany", "".join(f"{u}\n" for u in range(1, 258))),
            )
            for tag, content in bad_users:
                root = fresh_root(tag)
                users = root / f"etc/{slug}/users.conf"
                users.parent.mkdir(parents=True)
                users.write_text(content)
                users.chmod(0o644)
                post = stage_script(rpm["postinstall"], root, rpm_bindir)
                r = run_script(post, "1", root, fakebin,
                               {"PKEXEC_UID": "1234"})
                check(r.returncode == 0, f"RPM {tag} must exit 0")
                check(users.read_text() == content and
                      has_repair_commands(r.stderr),
                      f"RPM postinstall must reject {tag} users.conf and "
                      "print repair steps")

            root = fresh_root("rpm-plus-uid")
            users = root / f"etc/{slug}/users.conf"
            users.parent.mkdir(parents=True)
            users.write_text("+1000\n")
            users.chmod(0o644)
            post = stage_script(rpm["postinstall"], root, rpm_bindir)
            r = run_script(post, "1", root, fakebin, {"PKEXEC_UID": "1000"})
            check(r.returncode == 0 and users.read_text() == "+1000\n" and
                  "already allowed" in r.stdout and
                  not has_repair_commands(r.stderr),
                  "RPM postinstall must accept +1000 as the same UID")

            root = fresh_root("rpm-full")
            users = root / f"etc/{slug}/users.conf"
            users.parent.mkdir(parents=True)
            full = "".join(f"{u}\n" for u in range(1, 257))
            users.write_text(full)
            users.chmod(0o644)
            post = stage_script(rpm["postinstall"], root, rpm_bindir)
            r = run_script(post, "1", root, fakebin, {"PKEXEC_UID": "1000"})
            check(r.returncode == 0 and users.read_text() == full and
                  has_repair_commands(r.stderr) and
                  "maximum of 256" in r.stderr,
                  "RPM postinstall must not append a 257th uid")

            root = fresh_root("rpm-utf8")
            users = root / f"etc/{slug}/users.conf"
            users.parent.mkdir(parents=True)
            utf8 = "#" + "é" * 80 + "\n"
            users.write_text(utf8)
            users.chmod(0o644)
            post = stage_script(rpm["postinstall"], root, rpm_bindir)
            r = run_script(post, "1", root, fakebin,
                           {"PKEXEC_UID": "1234", "LC_ALL": "C.UTF-8"})
            check(r.returncode == 0 and users.read_text() == utf8 and
                  has_repair_commands(r.stderr),
                  "RPM postinstall must reject overlong UTF-8 line by bytes")

            root = fresh_root("rpm-unreadable")
            users = root / f"etc/{slug}/users.conf"
            users.parent.mkdir(parents=True)
            users.write_text("42\n")
            users.chmod(0o200)
            post = stage_script(rpm["postinstall"], root, rpm_bindir)
            r = run_script(post, "1", root, fakebin,
                           {"PKEXEC_UID": "1234"})
            users.chmod(0o600)
            check(r.returncode == 0 and users.read_text() == "42\n" and
                  "not owner-readable" in r.stderr and
                  has_repair_commands(r.stderr),
                  "RPM postinstall must reject owner-unreadable users.conf")

            root = fresh_root("rpm-preun")
            ctl = root / rpm_bindir.lstrip("/") / f"{slug}ctl"
            write_exec(ctl, "#!/bin/sh\n"
                       f"printf 'ctl %s\\n' \"$*\" >> '{calls}'\n"
                       "exit 0\n")
            pre = stage_script(rpm["preuninstall"], root, rpm_bindir)
            r = run_script(pre, "1", root, fakebin)
            check(r.returncode == 0 and
                  not (calls.exists() and calls.read_text()),
                  "RPM preuninstall upgrade must do nothing")
            r = run_script(pre, "0", root, fakebin)
            check(r.returncode == 0, f"RPM preuninstall failed: {r.stderr}")
            log = calls.read_text() if calls.exists() else ""
            check(f"systemctl stop {slug}.service" in log and
                  f"systemctl disable {slug}.service" in log,
                  "RPM final preuninstall must stop and disable")
            for action in ("disarm", "dns-restore", "tz-restore"):
                check(f"ctl {action}" in log,
                      f"RPM final preuninstall must run {action}")
            check(0 <= log.find(f"systemctl stop {slug}.service") <
                  log.find("ctl disarm") <
                  log.find(f"systemctl disable {slug}.service"),
                  "RPM preuninstall must stop, clean up, then disable")

            root = fresh_root("rpm-postun")
            state = root / f"var/lib/{slug}/history.bin"
            logs = root / f"var/log/{slug}/events.log"
            for p in (state, logs):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("keep")
            postun = stage_script(rpm["postuninstall"], root, rpm_bindir)
            r = run_script(postun, "0", root, fakebin)
            check(r.returncode == 0, f"RPM postuninstall failed: {r.stderr}")
            check("systemctl daemon-reload" in
                  (calls.read_text() if calls.exists() else ""),
                  "RPM postuninstall final removal must reload systemd")
            check(state.exists() and logs.exists(),
                  "RPM postuninstall must keep state and logs")

        # Arch .install hooks: sourced under bash after path staging.
        arch_install = build / f"{slug}.install"
        check(arch_install.exists(), f"generated Arch {slug}.install missing")
        if arch_install.exists():
            arch_text = arch_install.read_text()
            arch_bindir = script_bindir(arch_text)

            root = fresh_root("arch-fresh")
            staged = stage_script(arch_install, root, arch_bindir)
            r = run_arch_hook(staged, "post_install", root, fakebin,
                              {"PKEXEC_UID": "1234"})
            check(r.returncode == 0, f"Arch post_install failed: {r.stderr}")
            users = root / f"etc/{slug}/users.conf"
            check(users.exists() and
                  users.read_text().splitlines().count("1234") == 1,
                  "Arch post_install must create users.conf")
            log = calls.read_text() if calls.exists() else ""
            reload_at = log.find("systemctl daemon-reload")
            enable_at = log.find(f"systemctl enable {slug}.service")
            start_at = log.find(f"systemctl start {slug}.service")
            check(0 <= reload_at < enable_at < start_at,
                  "Arch post_install must reload/enable/start in order")
            check("try-restart" not in log,
                  "Arch fresh post_install must not try-restart")

            root = fresh_root("arch-upgrade")
            staged = stage_script(arch_install, root, arch_bindir)
            r = run_arch_hook(staged, "post_install", root, fakebin,
                              {"PKEXEC_UID": "1234"})
            check(r.returncode == 0, f"Arch post_install failed: {r.stderr}")
            if calls.exists():
                calls.unlink()
            r = run_arch_hook(staged, "post_upgrade", root, fakebin,
                              {"PKEXEC_UID": "1234"})
            check(r.returncode == 0, f"Arch post_upgrade failed: {r.stderr}")
            log = calls.read_text() if calls.exists() else ""
            check("systemctl daemon-reload" in log and
                  f"systemctl try-restart {slug}.service" in log,
                  "Arch post_upgrade must reload and try-restart")
            check("systemctl enable" not in log and "systemctl start" not in log,
                  "Arch post_upgrade must not enable or start")

            root = fresh_root("arch-symlink")
            etc = root / f"etc/{slug}"
            etc.mkdir(parents=True)
            target = root / "keep-target"
            target.write_text("keep\n")
            target.chmod(0o644)
            (etc / "users.conf").symlink_to(target)
            staged = stage_script(arch_install, root, arch_bindir)
            r = run_arch_hook(staged, "post_install", root, fakebin,
                              {"PKEXEC_UID": "1234"})
            check(r.returncode == 0, "Arch post_install symlink must succeed")
            check((etc / "users.conf").is_symlink() and
                  target.read_text() == "keep\n" and
                  has_repair_commands(r.stderr),
                  "Arch post_install must leave symlink users.conf untouched "
                  "and print repair steps")

            bad_users = (
                ("arch-dupe", "1000\n1000\n"),
                ("arch-dupe-plus", "1000\n+01000\n"),
                ("arch-overflow", "4294967295\n"),
                ("arch-longline", "#" + "a" * 201 + "\n"),
                ("arch-toomany", "".join(f"{u}\n" for u in range(1, 258))),
            )
            for tag, content in bad_users:
                root = fresh_root(tag)
                users = root / f"etc/{slug}/users.conf"
                users.parent.mkdir(parents=True)
                users.write_text(content)
                users.chmod(0o644)
                staged = stage_script(arch_install, root, arch_bindir)
                r = run_arch_hook(staged, "post_install", root, fakebin,
                                  {"PKEXEC_UID": "1234"})
                check(r.returncode == 0, f"Arch {tag} must succeed")
                check(users.read_text() == content and
                      has_repair_commands(r.stderr),
                      f"Arch post_install must reject {tag} users.conf and "
                      "print repair steps")

            root = fresh_root("arch-full")
            users = root / f"etc/{slug}/users.conf"
            users.parent.mkdir(parents=True)
            full = "".join(f"{u}\n" for u in range(1, 257))
            users.write_text(full)
            users.chmod(0o644)
            staged = stage_script(arch_install, root, arch_bindir)
            r = run_arch_hook(staged, "post_install", root, fakebin,
                              {"PKEXEC_UID": "1000"})
            check(r.returncode == 0 and users.read_text() == full and
                  has_repair_commands(r.stderr) and
                  "maximum of 256" in r.stderr,
                  "Arch post_install must not append a 257th uid")

            root = fresh_root("arch-utf8")
            users = root / f"etc/{slug}/users.conf"
            users.parent.mkdir(parents=True)
            utf8 = "#" + "é" * 80 + "\n"
            users.write_text(utf8)
            users.chmod(0o644)
            staged = stage_script(arch_install, root, arch_bindir)
            r = run_arch_hook(staged, "post_install", root, fakebin,
                              {"PKEXEC_UID": "1234", "LC_ALL": "C.UTF-8"})
            check(r.returncode == 0 and users.read_text() == utf8 and
                  has_repair_commands(r.stderr),
                  "Arch post_install must reject overlong UTF-8 line by bytes")

            root = fresh_root("arch-unreadable")
            users = root / f"etc/{slug}/users.conf"
            users.parent.mkdir(parents=True)
            users.write_text("42\n")
            users.chmod(0o200)
            staged = stage_script(arch_install, root, arch_bindir)
            r = run_arch_hook(staged, "post_install", root, fakebin,
                              {"PKEXEC_UID": "1234"})
            users.chmod(0o600)
            check(r.returncode == 0 and users.read_text() == "42\n" and
                  "not owner-readable" in r.stderr and
                  has_repair_commands(r.stderr),
                  "Arch post_install must reject owner-unreadable users.conf")

            root = fresh_root("arch-remove")
            ctl = root / arch_bindir.lstrip("/") / f"{slug}ctl"
            write_exec(ctl, "#!/bin/sh\n"
                       f"printf 'ctl %s\\n' \"$*\" >> '{calls}'\n"
                       "exit 0\n")
            state = root / f"var/lib/{slug}/history.bin"
            state.parent.mkdir(parents=True)
            state.write_text("keep")
            staged = stage_script(arch_install, root, arch_bindir)
            r = run_arch_hook(staged, "pre_remove", root, fakebin)
            check(r.returncode == 0, f"Arch pre_remove failed: {r.stderr}")
            log = calls.read_text() if calls.exists() else ""
            check(f"systemctl stop {slug}.service" in log and
                  f"systemctl disable {slug}.service" in log,
                  "Arch pre_remove must stop and disable")
            for action in ("disarm", "dns-restore", "tz-restore"):
                check(f"ctl {action}" in log,
                      f"Arch pre_remove must run {action}")
            check(0 <= log.find(f"systemctl stop {slug}.service") <
                  log.find("ctl disarm") <
                  log.find(f"systemctl disable {slug}.service"),
                  "Arch pre_remove must stop, clean up, then disable")
            if calls.exists():
                calls.unlink()
            r = run_arch_hook(staged, "post_remove", root, fakebin)
            check(r.returncode == 0, f"Arch post_remove failed: {r.stderr}")
            check("systemctl daemon-reload" in
                  (calls.read_text() if calls.exists() else ""),
                  "Arch post_remove must reload systemd")
            check(state.exists() and state.read_text() == "keep",
                  "Arch post_remove must keep state")

    if failures:
        print(f"maintainer scripts: {failures} check(s) failed")
        return 1
    print("maintainer scripts: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
