#!/usr/bin/env python3
"""Packaging generation checks (Batch B): the generated systemd unit, the
CPack DEB metadata and the maintainer script must match what the daemon
and the install actually need.

Usage: test_packaging.py <build-dir>
Exits nonzero with FAIL lines when a check does not hold.
"""
import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

failures = 0


def check(cond, label):
    global failures
    if not cond:
        failures += 1
        print(f"FAIL: {label}")


def cmd_order(text):
    # Line-anchored command order (BUG-117): a comment mentioning
    # daemon-reload must not satisfy the upgrade-path order check.
    reload_m = re.search(
        r"^\s*(?:systemctl|systemd_invoke) daemon-reload\b", text, re.M)
    restart_m = re.search(
        r"^\s*(?:systemctl|systemd_invoke) try-restart\b", text, re.M)
    return (reload_m is not None and restart_m is not None
            and restart_m.start() > reload_m.start())


def cpack_var(text, name):
    m = re.search(rf'^set\({re.escape(name)} "(.*)"\)\s*$', text, re.M)
    if m:
        return m.group(1)
    return None


def cache_var(build, name):
    cache = build / "CMakeCache.txt"
    if not cache.exists():
        return None
    m = re.search(rf"^{re.escape(name)}:[^=]*=(.*)$", cache.read_text(),
                  re.M)
    return m.group(1).strip() if m else None


def shell_function(text, name):
    m = re.search(rf'^{re.escape(name)}\s*\(\)\s*\{{', text, re.M)
    if not m:
        return ""
    depth = 0
    for idx in range(m.end() - 1, len(text)):
        if text[idx] == "{":
            depth += 1
        elif text[idx] == "}":
            depth -= 1
            if depth == 0:
                return text[m.start():idx + 1]
    return ""


def main():
    if len(sys.argv) != 2:
        print("usage: test_packaging.py <build-dir>")
        return 2
    build = pathlib.Path(sys.argv[1])

    unit_path = build / "steadipie.service"
    check(unit_path.exists(), f"generated unit missing: {unit_path}")
    unit = unit_path.read_text() if unit_path.exists() else ""

    # BUG-073/D7: MW_DAEMON_ARGS must survive configure_file (@ONLY), use the
    # unbraced systemd form so it word-splits into argv words, and the unit
    # must NOT hardcode --kill-switch: fresh service starts are disarmed by
    # default (TD4); arm-at-startup is the persisted ks_arm_at_startup setting.
    check(re.search(r"^ExecStart=.*daemon \$MW_DAEMON_ARGS$",
                    unit, re.M) is not None,
          "unit ExecStart must retain unbraced $MW_DAEMON_ARGS")
    check("--kill-switch" not in re.search(r"^ExecStart=.*$", unit, re.M).group(0)
          if re.search(r"^ExecStart=.*$", unit, re.M) else False,
          "unit ExecStart must not hardcode --kill-switch (default disarmed)")
    check("${" not in re.search(r"^ExecStart=.*$", unit, re.M).group(0)
          if re.search(r"^ExecStart=.*$", unit, re.M) else False,
          "unit ExecStart must not contain braced ${MW_DAEMON_ARGS}")
    check("ExecStart=" in unit and "--kill-switch \n" not in unit
          and not unit.rstrip().endswith("daemon"),
          "unit ExecStart must not end at the daemon path")

    # BUG-074/D7: sandbox + directory provisioning and watchdog/restart policy.
    for line in ("StateDirectory=steadipie", "StateDirectoryMode=0700",
                 "RuntimeDirectory=steadipie", "RuntimeDirectoryMode=0755",
                 "RuntimeDirectoryPreserve=yes",
                 "ConfigurationDirectory=steadipie",
                 "ConfigurationDirectoryMode=0755",
                 "ProtectSystem=yes", "ProtectHome=yes", "PrivateTmp=yes",
                 "NoNewPrivileges=yes"):
        check(re.search(r"^" + re.escape(line) + r"$", unit, re.M) is not None,
              f"unit must declare {line}")
    check(re.search(r"^ProtectControlGroups=yes$", unit, re.M) is None,
          "unit must not set ProtectControlGroups=yes (cgroup tree)")
    after_line = re.search(r"^After=(.*)$", unit, re.M)
    wants_line = re.search(r"^Wants=(.*)$", unit, re.M)
    after_units = after_line.group(1).split() if after_line else []
    wants_units = wants_line.group(1).split() if wants_line else []
    check("dbus.socket" in after_units and "dbus.socket" in wants_units and
          "network-pre.target" in wants_units and
          "local-fs.target" in after_units,
          "unit must wait for dbus.socket before early-boot timezone restore "
          "while still ordering before network-pre.target")
    check(re.search(r"^Restart=on-failure$", unit, re.M) is not None,
          "unit must declare Restart=on-failure")
    check("Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin" in unit,
          "unit must use a root-safe helper PATH without /usr/local")
    check(re.search(r"^WatchdogSec=[0-9]+$", unit, re.M) is not None,
          "unit must declare WatchdogSec for hung daemon restarts")
    check(re.search(r"^NotifyAccess=main$", unit, re.M) is not None and
          re.search(r"^Type=notify$", unit, re.M) is not None,
          "unit must use Type=notify with NotifyAccess=main")
    for line in ("ProtectKernelTunables=yes", "ProtectKernelModules=yes",
                 "ProtectKernelLogs=yes", "ProtectClock=yes",
                 "RestrictRealtime=yes", "LockPersonality=yes",
                 "MemoryDenyWriteExecute=yes"):
        check(re.search(r"^" + re.escape(line) + r"$", unit, re.M) is not None,
              f"unit must declare {line}")
    check(re.search(r"^ProtectSystem=(full|strict)$", unit, re.M) is None,
          "unit must not use ProtectSystem=full/strict (/etc must stay writable)")
    check(re.search(
        r"^ExecStartPre=-\+/usr/bin/mkdir -p -m 0755 "
        r"/sys/fs/cgroup/steadipie-run$", unit, re.M) is not None,
        "unit must create the shared cgroup subtree before dropping caps")
    check(re.search(r"^PrivateNetwork=yes$", unit, re.M) is None,
          "unit must not isolate network (nft/DNS/netlink)")
    m = re.search(r"^CapabilityBoundingSet=(.*)$", unit, re.M)
    caps = sorted(m.group(1).split()) if m else []
    check(caps == ["CAP_CHOWN", "CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE"],
          "unit CapabilityBoundingSet must be exactly CAP_NET_ADMIN,"
          " CAP_NET_BIND_SERVICE and CAP_CHOWN, got " + repr(caps))
    m = re.search(r"^RestrictAddressFamilies=(.*)$", unit, re.M)
    afs = sorted(m.group(1).split()) if m else []
    check(afs == ["AF_INET", "AF_INET6", "AF_NETLINK", "AF_UNIX"],
          "unit RestrictAddressFamilies must allow UNIX/INET/INET6/NETLINK")

    # BUG-109 (supersedes the BUG-021 group gate): any local user may reach
    # the socket; SO_PEERCRED + users.conf is the sole authorization gate.
    check(re.search(r"^Group=", unit, re.M) is None,
          "unit must not use a socket Group= gate")
    check("RuntimeDirectoryMode=0755" in unit,
          "unit RuntimeDirectoryMode must be 0755 (reachable, not writable)")

    # BUG-075/D7: DEB metadata must declare runtime dependencies derived from
    # the linked libraries plus nftables and systemd, sensible Recommends,
    # and the config files must be conffiles.
    cpack_path = build / "CPackConfig.cmake"
    check(cpack_path.exists(), f"CPackConfig missing: {cpack_path}")
    cpack = cpack_path.read_text() if cpack_path.exists() else ""
    for lib in ("libcurl4", "libssl3", "libsodium23", "libmaxminddb0",
                "libx11-6", "nftables", "systemd", "mawk | gawk",
                "libc6 (>= 2.36)"):
        check("CPACK_DEBIAN_PACKAGE_DEPENDS" in cpack and lib in cpack,
              f"CPack DEB Depends must include {lib}")
    check("CPACK_DEBIAN_PACKAGE_RECOMMENDS" in cpack and
          "ca-certificates" in cpack and "logrotate" in cpack,
          "CPack DEB Recommends must include ca-certificates and logrotate")
    check('CPACK_DEBIAN_PACKAGE_SECTION "net"' in cpack,
          "CPack DEB Section must be net")
    check("prerm" in cpack.split("CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA", 1)[-1]
          and "postrm" in cpack.split("CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA", 1)[-1]
          and "conffiles" in cpack.split("CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA", 1)[-1],
          "CPack control archive must include postinst/prerm/postrm/conffiles")

    # D7: postinst adds the installing user safely, enables and starts the
    # service (safe because the daemon starts disarmed), retaining upgrade
    # reload-before-try-restart. BUG-109: no socket group/sysusers step.
    postinst_path = build / "postinst"
    check(postinst_path.exists(), f"generated postinst missing: {postinst_path}")
    postinst = postinst_path.read_text() if postinst_path.exists() else ""
    check("systemd-sysusers" not in postinst,
          "postinst must not create a socket group (BUG-109)")
    check(cmd_order(postinst),
          "postinst must daemon-reload before try-restart (upgrade path)")
    check(re.search(r"^\s*systemd_enable_unit\b", postinst, re.M) is not None
          or re.search(r"^\s*systemctl enable ", postinst, re.M) is not None,
          "postinst must enable the service")
    check(re.search(r"^\s*systemd_invoke start ", postinst, re.M) is not None
          or re.search(r"^\s*systemctl start ", postinst, re.M) is not None,
          "postinst must start the service")
    check("deb-systemd-invoke" in postinst and
          "deb-systemd-helper" in postinst,
          "postinst must use Debian systemd helpers (policy-rc.d/chroot aware)")
    check("PKEXEC_UID" in postinst and "SUDO_USER" in postinst and
          "users.conf" in postinst,
          "postinst must add SUDO_USER/PKEXEC_UID to users.conf safely")
    for script_name in ("postinst", "prerm", "postrm"):
        spath = build / script_name
        check(spath.exists(), f"generated {script_name} missing: {spath}")
        if spath.exists():
            mode = spath.stat().st_mode
            check(mode & 0o111,
                  f"generated {script_name} must be executable")
    prerm = (build / "prerm").read_text() if (build / "prerm").exists() else ""
    postrm = (build / "postrm").read_text() if (build / "postrm").exists() else ""
    for action in ("disarm", "dns-restore", "tz-restore"):
        check(action in prerm, f"prerm must invoke {action}")
    check("systemd_invoke stop" in prerm or "systemctl stop" in prerm,
          "prerm must stop the service")
    check("systemd_disable_unit" in prerm or "systemctl disable" in prerm,
          "prerm must disable the unit on remove/purge")
    check("deb-systemd-invoke" in prerm and "deb-systemd-helper" in prerm,
          "prerm must use Debian systemd helpers")
    check("cleanup-pending" in prerm and "cleanup-pending" in postrm,
          "prerm/postrm must preserve recovery state on failed cleanup")
    check('"purge"' in postrm or "purge)" in postrm,
          "postrm must handle purge")
    conffiles = (build / "conffiles").read_text() if (build / "conffiles").exists() else ""
    for path in ("/etc/steadipie/users.conf.example",
                 "/etc/logrotate.d/steadipie",
                 "/etc/opt/chrome/native-messaging-hosts/steadipie_native_host.json",
                 "/etc/chromium/native-messaging-hosts/steadipie_native_host.json"):
        check(path in conffiles, f"conffiles must list {path}")

    repo = pathlib.Path(__file__).resolve().parents[1]
    cmake_text = (repo / "CMakeLists.txt").read_text()
    slug_m = re.search(r'^set\(MW_PRODUCT_SLUG "([^"]+)"\)', cmake_text, re.M)
    name_m = re.search(r'^set\(MW_PRODUCT_NAME "([^"]+)"\)', cmake_text, re.M)
    product_slug = slug_m.group(1) if slug_m else ""
    product_name = name_m.group(1) if name_m else ""
    check(bool(product_slug and product_name),
          "CMakeLists.txt must define MW_PRODUCT_NAME and MW_PRODUCT_SLUG")

    # BUG-071: extension templates use branding placeholders, not literals;
    # generated copies must have the placeholders substituted.
    extension_sources = (
        "background.js.in", "content.js.in", "interstitial.html.in",
        "interstitial.js", "overrides.js", "README.md",
        "popup.html.in", "popup.css", "popup.js",
        "manifest.chromium.json.in", "manifest.firefox.json.in",
    )
    for rel in extension_sources:
        path = repo / "extension" / rel
        check(path.exists(), f"extension source missing: {rel}")
        if path.exists() and product_name and product_slug:
            text = path.read_text()
            check(product_name not in text and product_slug not in text,
                  f"extension/{rel} hardcodes the product name or slug")
    # Minimal owner logo marks are templates so their accessible labels keep
    # the product name from the branding variables.
    for rel in ("logo-mark-dark.svg.in", "logo-mark-light.svg.in"):
        path = repo / "packaging" / "desktop" / rel
        check(path.exists(), f"logo mark template missing: {rel}")
        if path.exists():
            text = path.read_text()
            check(text.lstrip().startswith("<svg") and "</svg>" in text,
                  f"packaging/desktop/{rel} must be a valid SVG")
            if product_name and product_slug:
                check(product_name not in text and product_slug not in text,
                      f"packaging/desktop/{rel} hardcodes the product name/slug")
                check("@MW_PRODUCT_NAME@" in text,
                      f"packaging/desktop/{rel} missing branding placeholder")
    for size in (16, 32, 48, 128):
        icon = repo / "extension" / "icons" / f"icon{size}.png"
        check(icon.exists(), f"extension icon missing: {icon}")
        if icon.exists():
            data = icon.read_bytes()
            check(data[:8] == b"\x89PNG\r\n\x1a\n",
                  f"extension/icons/icon{size}.png must be a PNG")
            if len(data) >= 24:
                w, h = struct.unpack(">II", data[16:24])
                check((w, h) == (size, size),
                      f"extension/icons/icon{size}.png is {w}x{h}")
    for browser in ("chromium", "firefox"):
        for rel, needle in (
                ("content.js", f"{product_slug}: "),
                ("interstitial.html",
                 f"<title>Blocked — {product_name}</title>"),
                ("interstitial.html", 'srcset="logo-mark-dark.svg"'),
                ("interstitial.html", 'src="logo-mark-light.svg"'),
                ("popup.html", f"<title>{product_name}</title>"),
                ("popup.html", f'<h1 class="brand-name">{product_name}</h1>'),
                ("background.js", f"{product_slug}: ")):
            gen = build / "extension" / browser / rel
            check(gen.exists(), f"generated {browser}/{rel} missing: {gen}")
            if gen.exists() and product_slug and product_name:
                text = gen.read_text()
                check(needle in text,
                      f"{browser}/{rel} missing substituted branding")
                check("@MW_PRODUCT" not in text,
                      f"{browser}/{rel} left a branding placeholder")
        for rel in ("logo-mark-dark.svg", "logo-mark-light.svg"):
            logo = build / "extension" / browser / rel
            check(logo.exists(), f"generated {browser}/{rel} missing: {logo}")
            if logo.exists():
                text = logo.read_text()
                check(text.lstrip().startswith("<svg") and "</svg>" in text,
                      f"generated {browser}/{rel} must be valid SVG")
                if product_name:
                    check(product_name in text and "@MW_PRODUCT" not in text,
                          f"generated {browser}/{rel} missing substituted brand")
        manifest_path = build / "extension" / browser / "manifest.json"
        check(manifest_path.exists(),
              f"generated {browser} manifest missing: {manifest_path}")
        if manifest_path.exists():
            m = json.loads(manifest_path.read_text())
            icons = m.get("icons", {})
            action = m.get("action", {})
            check(action.get("default_popup") == "popup.html",
                  f"{browser} manifest must open popup.html")
            check(action.get("default_title") == product_name,
                  f"{browser} manifest popup title missing product name")
            for size, rel in (("16", "icons/icon16.png"),
                              ("32", "icons/icon32.png"),
                              ("48", "icons/icon48.png"),
                              ("128", "icons/icon128.png")):
                check(icons.get(size) == rel,
                      f"{browser} manifest icons[{size}] != {rel}")
                check(action.get("default_icon", {}).get(size) == rel,
                      f"{browser} action.default_icon[{size}] != {rel}")
                check((build / "extension" / browser / rel).exists(),
                      f"generated {browser}/{rel} missing")
            for rel in ("popup.html", "popup.css", "popup.js"):
                check((build / "extension" / browser / rel).exists(),
                      f"generated {browser}/{rel} missing")

    # BUG-079: the screenshot script derives the binary name from CMake;
    # verify its shell syntax and that it resolves the product-slug binary.
    shots = repo / "scripts" / "ui_shots.sh"
    shots_text = shots.read_text()
    check("MW_PRODUCT_SLUG" in shots_text and
          f"bin=$build/{product_slug}" not in shots_text,
          "ui_shots.sh must derive the binary name from CMakeLists.txt")
    if shutil.which("bash"):
        syntax = subprocess.run(["bash", "-n", str(shots)],
                                capture_output=True, text=True)
        check(syntax.returncode == 0, "ui_shots.sh has a shell syntax error")
        with tempfile.TemporaryDirectory() as td:
            fake_bin = pathlib.Path(td) / product_slug
            fake_bin.write_text("#!/bin/sh\nexit 0\n")
            fake_bin.chmod(0o755)
            env = dict(os.environ)
            env.pop("DISPLAY", None)
            probe = subprocess.run(["bash", str(shots), td],
                                   capture_output=True, text=True,
                                   env=env, timeout=10)
            check(probe.returncode != 0 and
                  "DISPLAY is not set" in probe.stderr,
                  "ui_shots.sh did not resolve the product-slug binary")

    # BUG-004: every Linux binary's --help/-h exits 0 with usage text.
    if (build / "steadipie-daemon").exists():
        for flag in ("--help", "-h"):
            help_cases = [
                ("steadipie", [flag], "Opens the"),
                ("steadipie-daemon", [flag], "--config"),
                ("steadipiectl", [flag], "--socket"),
                ("steadipiectl", ["fw", "dry-run", flag],
                 "--allow-ipv6-tunnel"),
                ("steadipiectl", ["disarm", flag], "disarm"),
                ("steadipiectl", ["dns-restore", flag], "dns-restore"),
                ("steadipiectl", ["tz-restore", flag], "tz-restore"),
                ("steadipie-run", [flag], "--browser"),
                ("steadipie-hotkey", [flag], "--combo"),
                ("steadipie-native-host", [flag], "--socket"),
            ]
            for exe, args, needle in help_cases:
                exe_path = build / exe
                if not exe_path.exists():
                    check(False, f"help test missing binary: {exe}")
                    continue
                try:
                    run = subprocess.run([str(exe_path), *args],
                                         capture_output=True, text=True,
                                         timeout=10, input="")
                    output = run.stderr + run.stdout
                    check(run.returncode == 0 and "usage:" in output and
                          needle in output,
                          f"{exe} {' '.join(args)} help failed: "
                          f"rc={run.returncode} output={output!r}")
                except subprocess.TimeoutExpired:
                    check(False, f"{exe} {' '.join(args)} help timed out")

    # BUG-022: background.js configure_file must use @ONLY so JS template
    # literals survive in the generated browser copies.
    for browser in ("chromium", "firefox"):
        bg_path = build / "extension" / browser / "background.js"
        check(bg_path.exists(), f"generated background missing: {bg_path}")
        bg = bg_path.read_text() if bg_path.exists() else ""
        for literal in ("${current.levelOfControl}", "${current.value}",
                        "${applied.value}"):
            check(literal in bg,
                  f"{browser} background lost JS template literal {literal}")
        check("(levelOfControl=, value=)" not in bg,
              f"{browser} background has blanked template literal")

    # BUG-076: Chromium extension key must derive the native-manifest origin.
    derived_chromium_id = None
    chromium_manifest_path = build / "extension" / "chromium" / "manifest.json"
    check(chromium_manifest_path.exists(),
          f"generated Chromium manifest missing: {chromium_manifest_path}")
    if chromium_manifest_path.exists():
        try:
            cm = json.loads(chromium_manifest_path.read_text())
            key = cm.get("key", "")
            der = base64.b64decode(key, validate=True)
            digest = hashlib.sha256(der).digest()[:16]
            derived_chromium_id = "".join(
                chr(ord("a") + (b >> 4)) + chr(ord("a") + (b & 15))
                for b in digest)
        except Exception as exc:  # noqa: BLE001 - test reports failure
            check(False, f"Chromium manifest key invalid: {exc}")
    check(derived_chromium_id is not None and
          derived_chromium_id != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "Chromium extension id must derive from a fixed non-placeholder key")
    native_chromium_path = (build / "steadipie-native-host.chromium.json")
    check(native_chromium_path.exists(),
          f"generated Chromium native manifest missing: "
          f"{native_chromium_path}")
    native_firefox_path = (build / "steadipie-native-host.firefox.json")
    check(native_firefox_path.exists(),
          f"generated Firefox native manifest missing: "
          f"{native_firefox_path}")
    native_helper = build / "steadipie-native-host"
    for label, npath in (("Chromium", native_chromium_path),
                         ("Firefox", native_firefox_path)):
        if npath.exists():
            try:
                nm = json.loads(npath.read_text())
                path_val = nm.get("path", "")
                check(path_val.endswith("/libexec/steadipie-native-host") or
                      path_val.endswith("/lib/steadipie-native-host") or
                      path_val.endswith("/steadipie-native-host"),
                      f"{label} native manifest path must name the helper: "
                      f"{path_val!r}")
                if native_helper.exists() and path_val:
                    # The build tree's configured path may use a prefix
                    # other than this build dir; the packaged deb check
                    # below validates against the extracted install tree.
                    check(path_val.startswith("/"),
                          f"{label} native manifest path must be absolute")
                if label == "Chromium" and derived_chromium_id:
                    expected = f"chrome-extension://{derived_chromium_id}/"
                    check(nm.get("allowed_origins") == [expected],
                          "Chromium native manifest origin must match "
                          "key-derived id "
                          f"({nm.get('allowed_origins')} != [{expected}])")
            except Exception as exc:  # noqa: BLE001
                check(False, f"{label} native manifest invalid JSON: {exc}")

    # BUG-077: desktop entry and icon.
    desktop_path = build / "steadipie.desktop"
    check(desktop_path.exists(), f"generated desktop entry missing: {desktop_path}")
    desktop_text = desktop_path.read_text() if desktop_path.exists() else ""
    for line in ("Type=Application", "Name=SteadiPie", "Exec=steadipie",
                 "TryExec=steadipie", "Icon=steadipie", "Terminal=false",
                 "Categories=Network;Security;Utility;"):
        check(re.search(rf"^{re.escape(line)}$", desktop_text, re.M) is not None,
              f"desktop entry missing {line}")
    icon_path = repo / "packaging" / "desktop" / "icon.svg"
    check(icon_path.exists(), f"icon asset missing: {icon_path}")
    if icon_path.exists():
        icon = icon_path.read_text()
        check(icon.lstrip().startswith("<svg") and "</svg>" in icon,
              "icon asset must be a valid SVG document")

    # BUG-080: logrotate snippet for the append-only daemon event log.
    logrotate_path = build / "steadipie.logrotate"
    check(logrotate_path.exists(),
          f"generated logrotate snippet missing: {logrotate_path}")
    logrotate_text = logrotate_path.read_text() if logrotate_path.exists() else ""
    for needle in ("/var/log/steadipie/events.log", "weekly", "rotate 8",
                   "missingok", "notifempty", "compress", "delaycompress",
                   "copytruncate", "su root root"):
        check(needle in logrotate_text,
              f"logrotate snippet missing {needle}")

    # BUG-113/BUG-116: inspect the actual .deb from a built tree. A cpack
    # or dpkg-deb failure is a test failure, never a skip; stale debs are
    # deleted first so they cannot pass in place of a fresh one.
    deb = None
    if (build / "steadipie-daemon").exists():
        check(shutil.which("cpack") is not None,
              "cpack required when daemon is built (deb checks must not skip)")
        check(shutil.which("dpkg-deb") is not None,
              "dpkg-deb required when daemon is built (deb checks must not skip)")
        for stale in build.glob("*.deb"):
            stale.unlink()
        if shutil.which("cpack"):
            run = subprocess.run(["cpack", "-G", "DEB"], cwd=build,
                                 capture_output=True, text=True, timeout=300)
            check(run.returncode == 0,
                  f"cpack DEB generation must succeed (rc={run.returncode})")
        deb_files = sorted(build.glob("*.deb"))
        check(len(deb_files) >= 1,
              "cpack must produce a .deb when daemon is built")
        if deb_files:
            deb = str(deb_files[0])
    if deb is not None:
        out = subprocess.run(["dpkg-deb", "-f", deb], capture_output=True,
                             text=True)
        check(out.returncode == 0,
              f"dpkg-deb -f must succeed (rc={out.returncode})")
        check("Depends:" in out.stdout and "libcurl4" in out.stdout
              and "libsodium23" in out.stdout
              and "libmaxminddb0" in out.stdout
              and "libssl3" in out.stdout
              and "libx11-6" in out.stdout
              and "nftables" in out.stdout
              and "systemd" in out.stdout
              and "mawk | gawk" in out.stdout
              and "init-system-helpers" not in out.stdout
              and "libc6 (>= 2.36)" in out.stdout,
              "deb Depends must declare runtime libraries, tools and baseline")
        check(re.search(r"^Recommends: .*ca-certificates", out.stdout, re.M)
              is not None and
              re.search(r"^Recommends: .*logrotate", out.stdout, re.M)
              is not None,
              "deb Recommends must include ca-certificates and logrotate")
        check(re.search(r"^Section: net$", out.stdout, re.M) is not None,
              "deb Section must be net")
        check(re.search(r"^Maintainer: .+ <[^>]+>$", out.stdout, re.M)
              is not None,
              "deb Maintainer must be 'Name <email>'")
        with tempfile.TemporaryDirectory() as td:
            ctl = pathlib.Path(td) / "ctl"
            ext = subprocess.run(["dpkg-deb", "-e", deb, str(ctl)],
                                 capture_output=True, text=True)
            check(ext.returncode == 0,
                  f"dpkg-deb -e must succeed (rc={ext.returncode})")
            for name in ("postinst", "prerm", "postrm"):
                packaged = ctl / name
                check(packaged.exists(),
                      f"deb control archive must contain {name}")
                if packaged.exists():
                    check(packaged.stat().st_mode & 0o111,
                          f"packaged {name} must be executable")
                    check(packaged.read_text() ==
                          (build / name).read_text(),
                          f"packaged {name} must match generated {name}")
            pkg_postinst = ctl / "postinst"
            if pkg_postinst.exists():
                # BUG-117: the shipped script itself, not just the
                # generated copy in the build tree, must carry the
                # ordered upgrade commands.
                pkg_text = pkg_postinst.read_text()
                check(cmd_order(pkg_text),
                      "packaged postinst must daemon-reload before try-restart")
            pkg_conffiles = ctl / "conffiles"
            check(pkg_conffiles.exists(),
                  "deb control archive must contain conffiles")
            if pkg_conffiles.exists():
                ct = pkg_conffiles.read_text()
                for path in ("/etc/steadipie/users.conf.example",
                             "/etc/logrotate.d/steadipie",
                             "/etc/opt/chrome/native-messaging-hosts/"
                             "steadipie_native_host.json",
                             "/etc/chromium/native-messaging-hosts/"
                             "steadipie_native_host.json"):
                    check(path in ct, f"conffiles must list {path}")
        cache_now = (build / "CMakeCache.txt").read_text()
        prefix_m = re.search(r"^CMAKE_INSTALL_PREFIX:PATH=(.*)$",
                             cache_now, re.M)
        libdir_m = re.search(r"^CMAKE_INSTALL_LIBDIR:PATH=(.*)$",
                             cache_now, re.M)
        prefix = prefix_m.group(1).strip() if prefix_m else "/usr"
        libdir = libdir_m.group(1).strip() if libdir_m else "lib"
        if re.match(r"^lib/[^/]+-linux-gnu$", libdir):
            firefox_libdir = "lib"
        else:
            firefox_libdir = libdir
        firefox_rel = (prefix.lstrip("/") + "/" + firefox_libdir +
                       "/mozilla/native-messaging-hosts/"
                       "steadipie_native_host.json").lstrip("/")
        listing = subprocess.run(["dpkg-deb", "-c", deb], capture_output=True,
                                 text=True)
        check(listing.returncode == 0,
              f"dpkg-deb -c must succeed (rc={listing.returncode})")
        for suffix in (
                "share/applications/steadipie.desktop",
                "share/icons/hicolor/scalable/apps/steadipie.svg",
                "share/steadipie/extension/chromium/logo-mark-dark.svg",
                "share/steadipie/extension/chromium/logo-mark-light.svg",
                "share/steadipie/extension/firefox/logo-mark-dark.svg",
                "share/steadipie/extension/firefox/logo-mark-light.svg",
                "share/doc/steadipie/LICENSE",
                "share/doc/steadipie/SECURITY.md",
                "share/doc/steadipie/third-party/cui/LICENSE",
                "share/doc/steadipie/third-party/cui/THIRD_PARTY.md",
                "share/doc/steadipie/third-party/cui/LICENSE-Inter.txt",
                "share/doc/steadipie/third-party/cui/LICENSE-Geist.txt",
                "share/doc/steadipie/third-party/cui/LICENSE-Lucide.txt",
                "share/doc/steadipie/third-party/cui/LICENSE-Unicode.txt",
                "share/doc/steadipie/SHUTDOWN.md",
                "/etc/logrotate.d/steadipie",
                "/etc/opt/chrome/native-messaging-hosts/steadipie_native_host.json",
                "/etc/chromium/native-messaging-hosts/steadipie_native_host.json",
                firefox_rel):
            check(suffix in listing.stdout,
                  f"deb must install {suffix}")
        expected_ext = {
            "manifest.json", "background.js", "content.js", "overrides.js",
            "interstitial.html", "interstitial.js", "popup.html",
            "popup.css", "popup.js", "logo-mark-dark.svg",
            "logo-mark-light.svg", "icons/icon16.png", "icons/icon32.png",
            "icons/icon48.png", "icons/icon128.png",
        }
        for browser in ("chromium", "firefox"):
            for rel in ("popup.html", "popup.css", "popup.js",
                        "icons/icon16.png", "icons/icon32.png",
                        "icons/icon48.png", "icons/icon128.png"):
                expected = f"share/steadipie/extension/{browser}/{rel}"
                check(expected in listing.stdout,
                      f"deb must install {expected}")
            marker = f"share/{product_slug}/extension/{browser}/"
            actual_ext = set()
            for line in listing.stdout.splitlines():
                fields = line.split()
                if not fields:
                    continue
                path = fields[-1]
                idx = path.find(marker)
                if idx >= 0 and not path.endswith("/"):
                    actual_ext.add(path[idx + len(marker):])
            check(actual_ext == expected_ext,
                  f"deb extension/{browser} must contain exactly the "
                  f"expected generated files (got {sorted(actual_ext)})")
        check("overrides-main.js" not in listing.stdout,
              "deb must not package stale overrides-main.js")
        for path in ("share/doc/steadipie/copyright",
                     "share/doc/steadipie/changelog.gz",
                     "share/doc/steadipie/changelog.Debian.gz",
                     "share/doc/steadipie/docs/FIREWALL.md",
                     "share/doc/steadipie/docs/DNS.md",
                     "share/doc/steadipie/extension/README.md"):
            check(path in listing.stdout,
                  f"deb must install {path}")
        check("share/doc/steadipie/FIREWALL.md" in listing.stdout and
              "share/doc/steadipie/WINDOWS_VM.md" in listing.stdout,
              "deb must install the full flat docs set")
        check("/mozilla/native-messaging-hosts/steadipie_native_host.json"
              not in listing.stdout.replace(firefox_rel, ""),
              "deb must install only the canonical Firefox manifest path")
        with tempfile.TemporaryDirectory() as td:
            ext = subprocess.run(["dpkg-deb", "-x", deb, td],
                                 capture_output=True, text=True)
            check(ext.returncode == 0,
                  f"dpkg-deb -x must succeed (rc={ext.returncode})")
            root = pathlib.Path(td)
            # E5: release package hygiene: only production binaries, stripped
            # ELF sections, no demo/debug hooks in Release, no secrets or
            # developer paths in binary strings.
            cache_path = build / "CMakeCache.txt"
            check(cache_path.exists(), f"CMakeCache missing: {cache_path}")
            cache = cache_path.read_text() if cache_path.exists() else ""
            bt = re.search(r"^CMAKE_BUILD_TYPE:STRING=(.*)$", cache, re.M)
            build_type = bt.group(1).strip() if bt else ""
            check(bool(build_type),
                  "CMakeCache must define CMAKE_BUILD_TYPE for release checks")
            is_release = build_type == "Release"
            elf_bins = sorted(
                (p for p in root.rglob("*")
                 if p.is_file() and p.read_bytes()[:4] == b"\x7fELF"),
                key=lambda p: p.relative_to(root).as_posix())
            elf_set = set(elf_bins)
            expected_bins = {
                "steadipie", "steadipie-daemon", "steadipiectl",
                "steadipie-run", "steadipie-hotkey",
                "steadipie-native-host",
            }
            actual_bins = {p.name for p in elf_bins}
            check(actual_bins == expected_bins,
                  "deb ELF binaries must be exactly the six release binaries "
                  f"(got {sorted(actual_bins)})")
            check(not any("tests/" in p.relative_to(root).as_posix()
                          for p in root.rglob("*")),
                  "deb must not package a tests directory")
            have_readelf = shutil.which("readelf") is not None
            check(have_readelf,
                  "readelf required for release ELF symbol checks")
            repo = pathlib.Path(__file__).resolve().parents[1]
            dev_patterns = [
                b"/home/", b"/root/", b"/Users/", b"\\Users\\",
                b"/tmp/opencode", b"MaskWright",
                str(repo).encode(), str(build.resolve()).encode(),
            ]
            secret_patterns = [
                (rb"(?<![A-Za-z0-9_])TOKEN\s*=", "TOKEN="),
                (rb"(?<![A-Za-z0-9_])PASSWORD\s*=", "PASSWORD="),
                (rb"(?<![A-Za-z0-9_])SECRET\s*=", "SECRET="),
                (rb"ghp_[A-Za-z0-9]{20,}", "GitHub token"),
                (rb"github_pat_[A-Za-z0-9_]{20,}", "GitHub PAT"),
                (rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
                 "private key"),
                (rb"(?<![A-Za-z0-9_])\.env(?![A-Za-z0-9_])",
                 ".env reference"),
            ]
            for p in sorted(root.rglob("*")):
                if not p.is_file():
                    continue
                rel = p.relative_to(root).as_posix()
                data = p.read_bytes()
                secrets = [label for regex, label in secret_patterns
                           if re.search(regex, data)]
                check(not secrets,
                      f"packaged {rel} contains secret pattern(s): {secrets}")
                if is_release:
                    leaks = [pat.decode("ascii", "replace")
                             for pat in dev_patterns if pat and pat in data]
                    check(not leaks,
                          f"Release packaged {rel} contains developer path(s): "
                          f"{leaks}")
                if p not in elf_set:
                    continue
                if have_readelf:
                    sec = subprocess.run(["readelf", "-S", "-W", str(p)],
                                         capture_output=True, text=True)
                    check(sec.returncode == 0,
                          f"readelf -S failed for packaged {rel}")
                    check(".symtab" not in sec.stdout and
                          ".debug_" not in sec.stdout,
                          f"packaged {rel} must be stripped of symbols/debug "
                          "info")
                if is_release:
                    hooks = [hook for hook in
                             (b"MW_UI_DEMO_STATE", b"MW_UI_WINDOW_SIZE")
                             if hook in data]
                    check(not hooks,
                          f"Release packaged {rel} contains debug/demo hook(s): "
                          f"{[h.decode() for h in hooks]}")
            manifests = list(root.rglob("steadipie_native_host.json"))
            chrome = next((p for p in manifests
                           if "opt/chrome" in p.as_posix()), None)
            chromium = next((p for p in manifests
                             if "/etc/chromium/" in p.as_posix()), None)
            firefox = next((p for p in manifests
                            if "mozilla" in p.as_posix()), None)
            check(chrome is not None and chromium is not None and
                  firefox is not None,
                  "deb must contain Chrome, Chromium and Firefox native manifests")
            check(firefox is not None and
                  firefox.relative_to(root).as_posix() == firefox_rel,
                  "packaged Firefox manifest must be at canonical path "
                  f"{firefox_rel}, got "
                  f"{firefox.relative_to(root).as_posix() if firefox else None}")
            for label, path in (("Chrome", chrome), ("Chromium", chromium),
                                ("Firefox", firefox)):
                if path is not None:
                    try:
                        data = json.loads(path.read_text())
                        helper_path = root / str(data.get("path", "")).lstrip("/")
                        check(helper_path.is_file() and
                              os.access(helper_path, os.X_OK),
                              f"packaged {label} native manifest path must "
                              f"point at installed executable helper "
                              f"({data.get('path')!r})")
                        if label in ("Chrome", "Chromium") and derived_chromium_id:
                            expected = f"chrome-extension://{derived_chromium_id}/"
                            check(data.get("allowed_origins") == [expected],
                                  f"packaged {label} native manifest origin mismatch")
                    except Exception as exc:  # noqa: BLE001
                        check(False, f"packaged {label} manifest invalid: {exc}")
            dlist = list(root.rglob("steadipie.desktop"))
            check(len(dlist) == 1 and dlist[0].read_text() == desktop_text,
                  "packaged desktop entry must match generated desktop entry")
            ilist = list(root.rglob("steadipie.svg"))
            check(len(ilist) == 1, "packaged icon missing")
            etc_dir = root / "etc/steadipie"
            check(etc_dir.is_dir() and
                  stat.S_IMODE(etc_dir.stat().st_mode) == 0o755,
                  "packaged /etc/steadipie must be mode 0755")
            llist = list(root.rglob("logrotate.d/steadipie"))
            check(len(llist) == 1 and llist[0].read_text() == logrotate_text,
                  "packaged logrotate snippet must match generated snippet")
            doc_roots = [p for p in root.rglob("share/doc/steadipie")
                         if p.is_dir()]
            check(len(doc_roots) == 1,
                  "deb must install one /usr/share/doc/steadipie tree")
            if doc_roots:
                broken_links = []
                for md in sorted(doc_roots[0].rglob("*.md")):
                    text = md.read_text(errors="replace")
                    for target in re.findall(
                            r'\]\(([^)\s]+)(?:\s+"[^"]*")?\)', text):
                        if target.startswith(("http://", "https://",
                                              "mailto:", "#")):
                            continue
                        rel = target.split("#", 1)[0].split("?", 1)[0]
                        if not rel:
                            continue
                        target_path = (root / rel.lstrip("/")
                                       if rel.startswith("/")
                                       else md.parent / rel)
                        if not target_path.exists():
                            broken_links.append(
                                (md.relative_to(doc_roots[0]).as_posix(),
                                 target))
                check(not broken_links,
                      "installed Markdown local links must resolve: "
                      f"{broken_links[:8]}")
    elif not (build / "steadipie-daemon").exists():
        print("packaging: no built daemon (deb checks skipped)")

    # RPM packaging generation checks (CPackRPM variables confirmed against
    # the local CPackRPM module docs/implementation). Building the actual RPM
    # additionally needs rpmbuild/rpm from the target RPM distro.
    license_m = re.search(
        r"^MW_PACKAGE_LICENSE:STRING=(.*)$",
        (build / "CMakeCache.txt").read_text()
        if (build / "CMakeCache.txt").exists() else "", re.M)
    license_value = license_m.group(1).strip() if license_m else \
        "GPL-3.0-or-later"
    check(re.search(
        r'set\(MW_PACKAGE_LICENSE\s+"GPL-3\.0-or-later"\s+CACHE\s+STRING',
        cmake_text) is not None,
          "CMakeLists.txt must default MW_PACKAGE_LICENSE to GPL-3.0-or-later")
    check("POSITION_INDEPENDENT_CODE ON" in cmake_text,
          "CUI static library must be position-independent for PIE links "
          "on Fedora/Arch toolchains")
    check(re.search(
        r"FetchContent_Declare\(cui\b.*?\bGIT_TAG\s+[0-9a-f]{40}\b",
        cmake_text, re.S) is not None,
        "CUI FetchContent must pin an immutable full commit SHA")
    toolchain_text = (repo / "cmake" /
                      "mingw-w64-x86_64.toolchain.cmake").read_text()
    check(cmake_text.count("_WIN32_WINNT=0x0A00") >= 2 and
          "0x0600" not in cmake_text,
          "Windows targets must use the Windows 10/11 _WIN32_WINNT=0x0A00 floor")
    check("enable_language(RC)" in cmake_text,
          "Windows build must enable the RC language for resources")
    check("mw_win_hardening" in cmake_text and
          "--dynamicbase" in cmake_text and "--nxcompat" in cmake_text and
          "--high-entropy-va" in cmake_text,
          "Windows targets must use the Win32 hardening interface")
    check("mw_win_deps" in cmake_text and
          "CURL::libcurl" in cmake_text and
          "MW_MINGW_PREFIX" in toolchain_text and
          "CMAKE_CROSSCOMPILING_EMULATOR" in cmake_text,
          "Windows build must wire the dependency interface and Wine emulator")
    for win_test in ("win_wfp_rules", "win_wfp_backend", "win_svc",
                     "win_runtime", "win_core", "win_http", "win_net",
                     "win_ipc", "win_service", "win_dns",
                     "win_dns_takeover", "win_svc_dns_restore",
                     "win_daemon", "win_packaging"):
        check(f"add_test(NAME {win_test}" in cmake_text,
              f"Windows build must register CTest test {win_test}")
    ci_text = (repo / ".github" / "workflows" / "ci.yml").read_text()
    check("windows-msys2:" in ci_text and "windows-cross-wine:" in ci_text,
          "CI must define MSYS2 and Linux-cross/Wine Windows jobs")
    check("msys2/setup-msys2" in ci_text and
          "scripts/fetch_windows_cross_deps.py" in ci_text,
          "Windows CI must install MSYS2 deps and fetch cross-build libraries")
    check("xvfb-run" in ci_text and " wine " in ci_text and
          "wine64" not in ci_text and " nsis" in ci_text,
          "Linux-cross Wine CI must install wine, xvfb, nsis and run under Xvfb")
    release_wf = (repo / ".github" / "workflows" /
                  "release-windows.yml").read_text()
    check("workflow_dispatch" in release_wf and
          "actions/upload-artifact" in release_wf and
          "build_package.py" in release_wf and
          "build_setup.py" in release_wf and
          "nsis" in release_wf and
          "*-setup.exe" in release_wf and
          "sha256sum -c" in release_wf,
          "Windows release workflow must build/verify/upload ZIP and setup artifacts")
    pages_text = (repo / ".github" / "workflows" / "pages.yml").read_text()
    check("packaging/windows/release.sha256" in pages_text,
          "Pages workflow paths must include the tracked Windows release hash")
    check("gh release" not in release_wf and
          "action-gh-release" not in release_wf,
          "Windows release workflow must not publish an external release")
    fetch_script = repo / "scripts" / "fetch_windows_cross_deps.py"
    fetch_text = fetch_script.read_text() if fetch_script.is_file() else ""
    check(fetch_script.is_file() and os.access(fetch_script, os.X_OK) and
          "PACKAGES" in fetch_text and "SHA256_RE" in fetch_text and
          "zstd" in fetch_text,
          "scripts/fetch_windows_cross_deps.py must fetch pinned MSYS2 packages")
    if fetch_script.is_file():
        spec = importlib.util.spec_from_file_location(
            "fetch_windows_cross_deps", fetch_script)
        fetch_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fetch_mod)
        packages = fetch_mod.PACKAGES
        check(len(packages) >= 4 and all(
            isinstance(name, str) and isinstance(digest, str) and
            re.fullmatch(r"[0-9a-f]{64}", digest) and
            fetch_mod.package_filename_ok(name)
            for name, digest in packages.items()),
            "fetch_windows_cross_deps.py must pin filenames and SHA-256 for every package")
        bad_names = (
            "../mingw-w64-x86_64-curl-8.24.0-1-any.pkg.tar.zst",
            "/tmp/mingw-w64-x86_64-curl-8.24.0-1-any.pkg.tar.zst",
            "sub/mingw-w64-x86_64-curl-8.24.0-1-any.pkg.tar.zst",
            "mingw-w64-x86_64-curl-8.24.0-1-any.pkg.tar.zst/../x",
            "packages/mingw-w64-x86_64-curl-8.24.0-1-any.pkg.tar.zst",
        )
        check(all(not fetch_mod.package_filename_ok(name) for name in bad_names),
              "fetch_windows_cross_deps.py must reject non-basename package paths")
        with tempfile.TemporaryDirectory() as td:
            bad_parent = pathlib.Path(td) / "msys2"
            bad_parent.mkdir()
            bad_parent.chmod(0o777)
            run = subprocess.run(
                [sys.executable, str(fetch_script), "--prefix",
                 str(bad_parent / "mingw64")],
                capture_output=True, text=True)
            check(run.returncode != 0 and
                  "group/world-writable" in run.stderr,
                  "fetch_windows_cross_deps.py must reject group/world-writable prefix parent")
            link_parent = pathlib.Path(td) / "link"
            link_parent.symlink_to(bad_parent)
            run = subprocess.run(
                [sys.executable, str(fetch_script), "--prefix",
                 str(link_parent / "mingw64")],
                capture_output=True, text=True)
            check(run.returncode != 0 and "symlink" in run.stderr,
                  "fetch_windows_cross_deps.py must reject a symlink prefix parent")
    for wf_path in sorted((repo / ".github" / "workflows").glob("*.yml")):
        wf_text = wf_path.read_text()
        for use in re.findall(r"uses:\s+([^\s#]+)", wf_text):
            check(re.fullmatch(r"[^@]+@[0-9a-f]{40}", use) is not None,
                  f"{wf_path.name}: action ref must be pinned to a full commit SHA: {use}")
        check(re.search(r"^permissions:", wf_text, re.M) is None,
              f"{wf_path.name}: permissions must be scoped per job, not workflow-wide")
        check(re.search(r"persist-credentials:\s*true", wf_text) is None,
              f"{wf_path.name}: checkout must not persist credentials")
    linux_packages_text = (repo / ".github" / "workflows" /
                           "linux-packages.yml").read_text()
    linux_builds, linux_publish = linux_packages_text.split("  publish:\n", 1)
    check("contents: write" not in linux_builds and
          "contents: write" in linux_publish and
          "contents: read" in linux_builds,
          "linux-packages.yml must grant contents:write only to publish")
    check(linux_builds.count("ref: ${{ inputs.tag || github.ref }}") == 3 and
          "ref: ${{ inputs.tag || github.ref }}" in linux_publish,
          "linux-packages.yml checkouts must select the release tag")
    check("Verify release tag matches source" in linux_publish and
          "branches: [main]" not in linux_packages_text and
          "'v0.4.1'" not in linux_publish,
          "linux-packages.yml publish must be tag-gated and version-verified")
    deb_job = linux_builds.split("  rpm:\n", 1)[0]
    check("container: debian:12" in deb_job and
          "Verify Debian 12 glibc baseline" in deb_job,
          "linux-packages.yml .deb build must run and check the Debian 12 baseline")
    pages_workflow_text = (repo / ".github" / "workflows" / "pages.yml").read_text()
    pages_build, pages_deploy = pages_workflow_text.split("  deploy:\n", 1)
    check("pages: write" not in pages_build and
          "id-token: write" not in pages_build and
          "pages: write" in pages_deploy and
          "id-token: write" in pages_deploy,
          "pages.yml must grant pages/id-token write only to deploy")
    for cmd_name, ps_name in (("install.cmd.in", "install.ps1"),
                              ("uninstall.cmd.in", "uninstall.ps1")):
        cmd_text = (repo / "packaging" / "windows" / cmd_name).read_text()
        check('"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"'
              in cmd_text and ps_name in cmd_text,
              f"{cmd_name} must invoke PowerShell by absolute System32 path")
    tests_cmake = (repo / "tests" / "CMakeLists.txt").read_text()
    check("MW_FORTIFY_SOURCE_FLAG" in cmake_text and
          "MW_FORTIFY_SOURCE_FLAG" in tests_cmake and
          "check_c_source_compiles" in cmake_text and
          "MW_FORTIFY_SOURCE_2_COMPILES" in cmake_text,
          "CMake must detect existing _FORTIFY_SOURCE instead of redefining it")
    dns_src = (repo / "src" / "net" / "dns.c").read_text()
    check("SSL_set1_dnsname" in dns_src and "0x40000000L" in dns_src and
          "SSL_set1_host" in dns_src,
          "DoT hostname verification must support OpenSSL 4 while retaining "
          "the OpenSSL 3 API")
    license_path = repo / "LICENSE"
    check(license_path.exists(), "LICENSE file missing")
    if license_path.exists():
        license_text = license_path.read_text()
        check("GNU GENERAL PUBLIC LICENSE" in license_text and
              "Version 3, 29 June 2007" in license_text,
              "LICENSE must contain GPLv3 text")
    for var in ("MW_RPM_PACKAGE_REQUIRES", "MW_RPM_PACKAGE_RECOMMENDS"):
        check(re.search(rf'set\({var}\b.*?CACHE\s+STRING', cmake_text,
                        re.S) is not None,
              f"CMakeLists.txt must expose {var} as a cache override")
    proj_version_m = re.search(r"^project\([^)]*\bVERSION\s+([0-9.]+)",
                               cmake_text, re.M)
    project_version = proj_version_m.group(1) if proj_version_m else ""
    check(bool(project_version), "CMakeLists.txt must declare project VERSION")
    if project_version:
        release_path = repo / "packaging" / "windows" / "release.sha256"
        release_text = release_path.read_text() if release_path.is_file() else ""
        check(re.match(
            rf"^[0-9a-f]{{64}}  {re.escape(product_name)}-"
            rf"{re.escape(project_version)}-windows-x64\.zip\n$",
            release_text) is not None,
            "packaging/windows/release.sha256 must name current Windows ZIP and hash")

    rpm_metadata = {
        "CPACK_RPM_PACKAGE_NAME": product_slug,
        "CPACK_RPM_PACKAGE_VENDOR": f"{product_name} contributors",
        "CPACK_RPM_PACKAGE_SUMMARY":
            "Keeps network identity consistent and leak-free around the "
            "current public IP",
        "CPACK_RPM_PACKAGE_URL":
            f"https://github.com/MB-PieSec/{product_name}",
        "CPACK_RPM_PACKAGE_GROUP": "Applications/System",
        "CPACK_RPM_PACKAGE_LICENSE": license_value,
    }
    for var, expected in rpm_metadata.items():
        got = cpack_var(cpack, var)
        check(got == expected,
              f"CPack RPM metadata {var} must be {expected!r} (got {got!r})")
    check(product_name in (cpack_var(cpack, "CPACK_RPM_PACKAGE_DESCRIPTION")
                           or ""),
          "CPACK_RPM_PACKAGE_DESCRIPTION must describe the product")
    check(cpack_var(cpack, "CPACK_RPM_COMPONENT_INSTALL") == "ON" and
          cpack_var(cpack, "CPACK_RPM_MAIN_COMPONENT") == "Runtime",
          "CPack RPM must package only the Runtime component unsuffixed")
    check((cpack_var(cpack, "CPACK_PACKAGE_RELOCATABLE") or "").upper() in
          ("OFF", "FALSE", "0") and
          (cpack_var(cpack, "CPACK_RPM_PACKAGE_RELOCATABLE") or "").upper() in
          ("OFF", "FALSE", "0"),
          "CPack RPM package must not be relocatable (fixed /usr prefix)")
    check("CPACK_RPM_PACKAGE_RECOMMENDS" in cmake_text and
          "if(CMAKE_VERSION VERSION_LESS 4.1)" in cmake_text and
          "CPACK_RPM_SPEC_MORE_DEFINE" in cmake_text,
          "CMakeLists.txt must fall back to CPACK_RPM_SPEC_MORE_DEFINE for "
          "Recommends on CMake < 4.1")

    default_rpm_requires = ", ".join(sorted((
        "coreutils", "gawk", "libcurl", "openssl-libs", "libsodium",
        "libmaxminddb", "libX11", "nftables", "systemd")))
    default_rpm_recommends = (
        "ca-certificates, logrotate, (systemd-resolved or NetworkManager), "
        "polkit")
    configured_requires = cache_var(build, "MW_RPM_PACKAGE_REQUIRES")
    if configured_requires is None:
        configured_requires = default_rpm_requires
    configured_recommends = cache_var(build, "MW_RPM_PACKAGE_RECOMMENDS")
    if configured_recommends is None:
        configured_recommends = default_rpm_recommends
    rpm_requires = cpack_var(cpack, "CPACK_RPM_PACKAGE_REQUIRES") or ""
    check(rpm_requires == configured_requires,
          "CPACK_RPM_PACKAGE_REQUIRES must match configured "
          f"MW_RPM_PACKAGE_REQUIRES ({configured_requires!r}, got "
          f"{rpm_requires!r})")
    rpm_recommends = cpack_var(cpack, "CPACK_RPM_PACKAGE_RECOMMENDS") or ""
    check(rpm_recommends == configured_recommends,
          "CPACK_RPM_PACKAGE_RECOMMENDS must match configured "
          f"MW_RPM_PACKAGE_RECOMMENDS ({configured_recommends!r}, got "
          f"{rpm_recommends!r})")
    if configured_requires == default_rpm_requires:
        for req in ("coreutils", "gawk", "libcurl", "openssl-libs",
                    "libsodium", "libmaxminddb", "libX11", "nftables",
                    "systemd"):
            check(re.search(rf'(^|,\s*){re.escape(req)}(\s*,|$)',
                            rpm_requires) is not None,
                  f"CPACK_RPM_PACKAGE_REQUIRES must include {req}")
        for deb_only in ("libcurl4", "libssl3", "libsodium23"):
            check(deb_only not in rpm_requires,
                  f"CPACK_RPM_PACKAGE_REQUIRES must not use Debian name "
                  f"{deb_only}")
    if configured_recommends == default_rpm_recommends:
        for rec in ("ca-certificates", "logrotate"):
            check(re.search(rf'(^|,\s*){re.escape(rec)}(\s*,|$)',
                            rpm_recommends) is not None,
                  f"CPACK_RPM_PACKAGE_RECOMMENDS must include {rec}")
        check("(systemd-resolved or NetworkManager)" in rpm_recommends,
              "CPACK_RPM_PACKAGE_RECOMMENDS must offer systemd-resolved or "
              "NetworkManager")
        check("polkit" in rpm_recommends,
              "CPACK_RPM_PACKAGE_RECOMMENDS must offer polkit for the "
              "Dashboard service start")

    rpm_filelist = cpack_var(cpack, "CPACK_RPM_USER_FILELIST") or ""
    rpm_filelist_rt = cpack_var(cpack, "CPACK_RPM_RUNTIME_USER_FILELIST") or ""
    for path in (f"/etc/{product_slug}/users.conf.example",
                 f"/etc/logrotate.d/{product_slug}",
                 f"/etc/opt/chrome/native-messaging-hosts/"
                 f"{product_slug}_native_host.json",
                 f"/etc/chromium/native-messaging-hosts/"
                 f"{product_slug}_native_host.json"):
        check(f"%config(noreplace) {path}" in rpm_filelist and
              f"%config(noreplace) {path}" in rpm_filelist_rt,
              f"CPack RPM config filelist must mark {path} %config(noreplace)")

    rpm_script_vars = (
        ("CPACK_RPM_POST_INSTALL_SCRIPT_FILE", "postinstall"),
        ("CPACK_RPM_PRE_UNINSTALL_SCRIPT_FILE", "preuninstall"),
        ("CPACK_RPM_POST_UNINSTALL_SCRIPT_FILE", "postuninstall"),
    )
    for var, name in rpm_script_vars:
        val = cpack_var(cpack, var)
        check(val is not None and pathlib.Path(val).name == name and
              (build / name).exists(),
              f"{var} must point to generated {name}")

    for name in ("postinstall.in", "preuninstall.in", "postuninstall.in"):
        tpath = repo / "packaging" / "rpm" / name
        check(tpath.exists(), f"RPM template missing: {name}")
        if not tpath.exists():
            continue
        text = tpath.read_text()
        check(text.startswith("#!/bin/sh\n"),
              f"RPM template {name} must start with #!/bin/sh")
        for placeholder in ("@MW_PRODUCT_SLUG@", "@MW_PRODUCT_NAME@",
                            "@CMAKE_INSTALL_FULL_BINDIR@"):
            check(placeholder in text,
                  f"RPM template {name} missing {placeholder}")
        if product_name and product_slug:
            check(product_name not in text and product_slug not in text,
                  f"RPM template {name} hardcodes product name or slug")

    rpm_scripts = {}
    for name in ("postinstall", "preuninstall", "postuninstall"):
        spath = build / name
        check(spath.exists(), f"generated RPM {name} missing: {spath}")
        text = spath.read_text() if spath.exists() else ""
        rpm_scripts[name] = text
        if spath.exists():
            check(bool(spath.stat().st_mode & 0o111),
                  f"generated RPM {name} must be executable")
        check(text.startswith("#!/bin/sh\n"),
              f"generated RPM {name} must start with #!/bin/sh")
        check(re.search(r"@[A-Z][A-Z0-9_]*@", text) is None,
              f"generated RPM {name} left a configure placeholder")
        for shell in ("sh", "bash"):
            if spath.exists() and shutil.which(shell):
                syntax = subprocess.run([shell, "-n", str(spath)],
                                        capture_output=True, text=True)
                check(syntax.returncode == 0,
                      f"generated RPM {name} {shell} -n failed: "
                      f"{syntax.stderr.strip()}")

    rpm_post = rpm_scripts.get("postinstall", "")
    for needle in ("SUDO_USER", "PKEXEC_UID", "users.conf", "mktemp",
                   "mv -f", "chmod 0755", "chown root:root",
                   "systemctl daemon-reload", "systemctl enable",
                   "systemctl start", "systemctl try-restart", "-gt 1",
                   '-L "$etc_dir"'):
        check(needle in rpm_post, f"RPM postinstall missing {needle}")
    check(re.search(r'^count=\$\{1:-0\}$', rpm_post, re.M) is not None and
          'if [ "$count" = "1" ]' in rpm_post and
          '[ "$count" -gt 1 ]' in rpm_post,
          "RPM postinstall must branch on $1=1 fresh and $1>1 upgrade")
    check(cmd_order(rpm_post),
          "RPM postinstall must daemon-reload before try-restart")
    reload_m = re.search(r"^\s*systemctl daemon-reload\b", rpm_post, re.M)
    enable_m = re.search(r"^\s*systemctl enable\b", rpm_post, re.M)
    start_m = re.search(r"^\s*systemctl start\b", rpm_post, re.M)
    check(bool(reload_m and enable_m and start_m and
               reload_m.start() < enable_m.start() < start_m.start()),
          "RPM postinstall must daemon-reload then enable then start fresh")

    rpm_pre = rpm_scripts.get("preuninstall", "")
    for needle in ("disarm", "dns-restore", "tz-restore", "systemctl stop",
                   "systemctl disable", '"$count" = "0"'):
        check(needle in rpm_pre, f"RPM preuninstall missing {needle}")
    rpm_ctl_m = re.search(r'^ctl_bin="([^"]*)/\$\{slug\}ctl"$', rpm_pre, re.M)
    check(rpm_ctl_m is not None and rpm_ctl_m.group(1).startswith("/"),
          "RPM preuninstall must call ${bindir}/${slug}ctl")

    rpm_postun = rpm_scripts.get("postuninstall", "")
    check("systemctl daemon-reload" in rpm_postun and
          '"$count" = "0"' in rpm_postun,
          "RPM postuninstall must daemon-reload on final removal")
    check(re.search(r"\brm\s+-[rf]", rpm_postun) is None,
          "RPM postuninstall must preserve /var/lib, /etc and logs")

    if (shutil.which("rpmbuild") and shutil.which("rpm") and
            shutil.which("cpack") and
            (build / f"{product_slug}-daemon").exists()):
        for stale in build.glob("*.rpm"):
            stale.unlink()
        run = subprocess.run(["cpack", "-G", "RPM"], cwd=build,
                             capture_output=True, text=True, timeout=300)
        check(run.returncode == 0,
              f"cpack RPM generation must succeed (rc={run.returncode})")
        rpms = sorted(build.glob("*.rpm"))
        check(len(rpms) >= 1,
              "cpack must produce an .rpm when rpmbuild is available")
        if rpms:
            rpm_file = str(rpms[0])
            qf = subprocess.run(
                ["rpm", "-qp", "--qf",
                 "%{NAME}\n%{VENDOR}\n%{LICENSE}\n%{URL}\n%{GROUP}\n"
                 "%{SUMMARY}\n", rpm_file],
                capture_output=True, text=True)
            check(qf.returncode == 0,
                  f"rpm metadata query failed: {qf.stderr.strip()}")
            lines = qf.stdout.splitlines()
            if len(lines) >= 6:
                check(lines[0] == product_slug, "RPM Name mismatch")
                check(lines[1] == f"{product_name} contributors",
                      "RPM Vendor mismatch")
                check(lines[2] == license_value, "RPM License mismatch")
                check(lines[3] == f"https://github.com/MB-PieSec/{product_name}",
                      "RPM URL mismatch")
                check(lines[4] == "Applications/System", "RPM Group mismatch")
                check(bool(lines[5].strip()), "RPM Summary missing")
            req_q = subprocess.run(["rpm", "-qp", "--requires", rpm_file],
                                   capture_output=True, text=True)
            check(req_q.returncode == 0, "rpm --requires query failed")
            for req in (x.strip() for x in configured_requires.split(",")):
                if req:
                    check(re.search(rf"^\s*{re.escape(req)}(\s|$)",
                                    req_q.stdout, re.M) is not None,
                          f"built RPM must explicitly require {req}")
            rec_q = subprocess.run(["rpm", "-qp", "--recommends", rpm_file],
                                   capture_output=True, text=True)
            check(rec_q.returncode == 0, "rpm --recommends query failed")
            for rec in (x.strip() for x in configured_recommends.split(",")):
                if rec:
                    check(re.search(rf"^\s*{re.escape(rec)}(\s|$)",
                                    rec_q.stdout, re.M) is not None,
                          f"built RPM must explicitly recommend {rec}")
            cfg_q = subprocess.run(["rpm", "-qp", "--configfiles", rpm_file],
                                   capture_output=True, text=True)
            if cfg_q.returncode == 0:
                for path in (f"/etc/{product_slug}/users.conf.example",
                             f"/etc/logrotate.d/{product_slug}",
                             f"/etc/opt/chrome/native-messaging-hosts/"
                             f"{product_slug}_native_host.json",
                             f"/etc/chromium/native-messaging-hosts/"
                             f"{product_slug}_native_host.json"):
                    check(path in cfg_q.stdout.splitlines(),
                          f"built RPM config files must include {path}")
            scr_q = subprocess.run(["rpm", "-qp", "--scripts", rpm_file],
                                   capture_output=True, text=True)
            check(scr_q.returncode == 0 and "systemctl" in scr_q.stdout and
                  "disarm" in scr_q.stdout,
                  "built RPM must carry the systemd/cleanup scriptlets")
    else:
        if not (shutil.which("rpmbuild") and shutil.which("rpm")):
            print("packaging: rpmbuild/rpm not available; "
                  "RPM package build skipped")
        else:
            print("packaging: daemon not built; RPM package build skipped")

    # Arch Linux PKGBUILD + .install generation checks (makepkg is not
    # invoked here; makepkg/Arch install is verified on an Arch VM).
    arch_pkg_tpl = repo / "packaging" / "arch" / "PKGBUILD.in"
    arch_inst_tpl = repo / "packaging" / "arch" / "install.in"
    for tpath in (arch_pkg_tpl, arch_inst_tpl):
        check(tpath.exists(), f"Arch template missing: {tpath}")
        if tpath.exists():
            text = tpath.read_text()
            if product_name and product_slug:
                check(product_name not in text and product_slug not in text,
                      f"Arch template {tpath.name} hardcodes product name/slug")
    if arch_pkg_tpl.exists():
        tpl = arch_pkg_tpl.read_text()
        for placeholder in ("@MW_PRODUCT_SLUG@", "@MW_PRODUCT_NAME@",
                            "@PROJECT_VERSION@", "@MW_PACKAGE_LICENSE@",
                            "@MW_ARCH_SOURCE_SHA256@"):
            check(placeholder in tpl,
                  f"PKGBUILD.in missing {placeholder}")
    if arch_inst_tpl.exists():
        tpl = arch_inst_tpl.read_text()
        for placeholder in ("@MW_PRODUCT_SLUG@", "@MW_PRODUCT_NAME@",
                            "@CMAKE_INSTALL_FULL_BINDIR@"):
            check(placeholder in tpl,
                  f"arch install.in missing {placeholder}")

    arch_pkg = build / "PKGBUILD"
    arch_install = build / f"{product_slug}.install"
    check(arch_pkg.exists(), f"generated PKGBUILD missing: {arch_pkg}")
    check(arch_install.exists(),
          f"generated {product_slug}.install missing: {arch_install}")
    pkg_text = arch_pkg.read_text() if arch_pkg.exists() else ""
    inst_text = arch_install.read_text() if arch_install.exists() else ""
    for label, text in (("PKGBUILD", pkg_text),
                        (f"{product_slug}.install", inst_text)):
        check(re.search(r"@[A-Z][A-Z0-9_]*@", text) is None,
              f"generated {label} left a configure placeholder")

    for line in (f"pkgname={product_slug}",
                 f"pkgver={project_version}",
                 "pkgrel=1",
                 "arch=('x86_64' 'aarch64')",
                 f'url="https://github.com/MB-PieSec/{product_name}"',
                 f"license=('{license_value}')",
                 "makedepends=('cmake' 'git')",
                 f"install={product_slug}.install",
                 "options=('!debug')",
                 "optdepends=('polkit: start the background service from the app (pkexec)')"):
        check(re.search(rf"^{re.escape(line)}$", pkg_text, re.M) is not None,
              f"generated PKGBUILD missing line {line}")
    check('source=("$pkgname-$pkgver.tar.gz"' in pkg_text and
          'cui-$_cui_commit.tar.gz::https://github.com/yappologistic/CUI/'
          'archive/$_cui_commit.tar.gz' in pkg_text,
          "generated PKGBUILD must include pinned CUI source")
    check("sha256sums=('SKIP'" not in pkg_text and
          "c03f673f9ab6e01ad8f8a7c5e0877775a96c514beb95653934ddf1a2502cc221"
          in pkg_text,
          "generated PKGBUILD must checksum CUI and not SKIP the source")
    check(re.search(r"^pkgdesc=\S", pkg_text, re.M) is not None,
          "generated PKGBUILD missing pkgdesc")
    dep_m = re.search(r"^depends=\((.*)\)$", pkg_text, re.M)
    depends = dep_m.group(1) if dep_m else ""
    for dep in ("curl", "openssl", "libsodium", "libmaxminddb", "libx11",
                "nftables", "systemd", "ca-certificates", "logrotate",
                "gawk", "coreutils", "hicolor-icon-theme"):
        check(f"'{dep}'" in depends,
              f"PKGBUILD depends must include {dep}")
    backup_m = re.search(r"^backup=\((.*)\)$", pkg_text, re.M)
    backup = backup_m.group(1) if backup_m else ""
    for rel in (f"etc/{product_slug}/users.conf.example",
                f"etc/logrotate.d/{product_slug}",
                f"etc/opt/chrome/native-messaging-hosts/"
                f"{product_slug}_native_host.json",
                f"etc/chromium/native-messaging-hosts/"
                f"{product_slug}_native_host.json"):
        check(f"'{rel}'" in backup, f"PKGBUILD backup must list {rel}")
        check(f"'/{rel}'" not in backup,
              f"PKGBUILD backup path must not have a leading slash: {rel}")

    arch_build = shell_function(pkg_text, "build")
    arch_package = shell_function(pkg_text, "package")
    check('cd "$srcdir/$pkgname-$pkgver"' in arch_build and
          "cmake -S . -B build" in arch_build and
          "-DCMAKE_BUILD_TYPE=Release" in arch_build and
          "-DCMAKE_INSTALL_PREFIX=/usr" in arch_build and
          '-DFETCHCONTENT_SOURCE_DIR_CUI="$srcdir/CUI-$_cui_commit"' in
          arch_build and
          'cmake --build build -j"$(nproc)"' in arch_build,
          "PKGBUILD build() must configure Release with /usr, use pinned "
          "local CUI source, and build")
    check('cd "$srcdir/$pkgname-$pkgver"' in arch_package and
          'DESTDIR="$pkgdir" cmake --install build --prefix /usr' in
          arch_package,
          "PKGBUILD package() must install with DESTDIR=$pkgdir")
    check("--component Runtime" in arch_package,
          "PKGBUILD package() must install only the Runtime component "
          "(CUI's own install rules must stay out of the package)")

    if arch_pkg.exists() and shutil.which("bash"):
        syntax = subprocess.run(["bash", "-n", str(arch_pkg)],
                                capture_output=True, text=True)
        check(syntax.returncode == 0,
              f"PKGBUILD bash -n failed: {syntax.stderr.strip()}")
    for shell in ("bash", "sh"):
        if arch_install.exists() and shutil.which(shell):
            syntax = subprocess.run([shell, "-n", str(arch_install)],
                                    capture_output=True, text=True)
            check(syntax.returncode == 0,
                  f"{product_slug}.install {shell} -n failed: "
                  f"{syntax.stderr.strip()}")

    for fn in ("post_install", "post_upgrade", "pre_remove", "post_remove"):
        check(bool(shell_function(inst_text, fn)),
              f"{product_slug}.install missing {fn}()")
    for needle in ("SUDO_USER", "PKEXEC_UID", "users.conf", "mktemp",
                   "mv -f", "chmod 0755", "chown root:root",
                   "systemctl daemon-reload", "systemctl enable",
                   "systemctl start", "systemctl try-restart",
                   "systemctl stop", "systemctl disable", "disarm",
                   "dns-restore", "tz-restore", '-L "$etc_dir"'):
        check(needle in inst_text,
              f"{product_slug}.install missing {needle}")
    post_install_body = shell_function(inst_text, "post_install")
    post_upgrade_body = shell_function(inst_text, "post_upgrade")
    pre_remove_body = shell_function(inst_text, "pre_remove")
    post_remove_body = shell_function(inst_text, "post_remove")
    check("systemctl daemon-reload" in post_install_body and
          "systemctl enable" in post_install_body and
          "systemctl start" in post_install_body and
          "try-restart" not in post_install_body,
          "Arch post_install must reload, enable and start")
    check("systemctl daemon-reload" in post_upgrade_body and
          "systemctl try-restart" in post_upgrade_body and
          "systemctl enable" not in post_upgrade_body and
          "systemctl start" not in post_upgrade_body,
          "Arch post_upgrade must reload and try-restart only")
    check("systemctl stop" in pre_remove_body and
          "systemctl disable" in pre_remove_body and
          "disarm" in pre_remove_body and
          "dns-restore" in pre_remove_body and
          "tz-restore" in pre_remove_body,
          "Arch pre_remove must stop, disarm/restore and disable")
    check("systemctl daemon-reload" in post_remove_body and
          "systemctl stop" not in post_remove_body and
          "rm -rf" not in post_remove_body,
          "Arch post_remove must reload and preserve state/logs")
    check("rm -rf" not in inst_text,
          "Arch install script must not delete user state/logs")
    arch_ctl_m = re.search(r'^ctl_bin="([^"]*)/\$\{slug\}ctl"$', inst_text,
                           re.M)
    check(arch_ctl_m is not None and arch_ctl_m.group(1).startswith("/"),
          "Arch install script must call ${bindir}/${slug}ctl")

    if failures:
        print(f"packaging: {failures} check(s) failed")
        return 1
    print("packaging: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
