#!/usr/bin/env python3
"""WP17 Windows package checks: run the packaging script on a cross/native
Windows build tree, inspect the produced ZIP, hashes, installer/uninstaller
templates, bundled DLL closure and embedded PE resources."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True

failures = 0


def check(cond, label):
    global failures
    if not cond:
        failures += 1
        print("FAIL: " + label)


def identity(repo):
    text = (repo / "CMakeLists.txt").read_text()
    name = re.search(r'^set\(MW_PRODUCT_NAME "([^"]+)"\)', text, re.M).group(1)
    slug = re.search(r'^set\(MW_PRODUCT_SLUG "([^"]+)"\)', text, re.M).group(1)
    version = re.search(r'^project\([^\n]*\bVERSION\s+([0-9][^ )\s]*)',
                        text, re.M).group(1)
    return name, slug, version


def load_builder(repo):
    path = repo / "packaging" / "windows" / "build_package.py"
    spec = importlib.util.spec_from_file_location("windows_build_package", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build-dir", required=True, type=Path)
    args = ap.parse_args()
    repo = Path(__file__).resolve().parents[1]
    build = args.build_dir.resolve()
    name, slug, version = identity(repo)
    build_py = repo / "packaging" / "windows" / "build_package.py"
    if not build_py.exists():
        check(False, "packaging/windows/build_package.py missing")
        return 1
    builder = load_builder(repo)

    # Every Windows resource/template source must use branding variables.
    for tpl in sorted((repo / "packaging" / "windows").glob("*.in")):
        text = tpl.read_text()
        check(name not in text and slug not in text,
              f"template {tpl.name} hardcodes product name/slug")
        if tpl.name.endswith(".ps1.in"):
            check("@MW_PRODUCT_NAME@" in text and "@MW_PRODUCT_SLUG@" in text,
                  f"template {tpl.name} missing branding placeholders")
        if tpl.name.endswith(".nsi.in"):
            check("@MW_PRODUCT_NAME@" in text and "@MW_PRODUCT_SLUG@" in text and
                  "@PROJECT_VERSION@" in text,
                  f"template {tpl.name} missing branding/version placeholders")

    # Embedded version/icon resources on every production executable.
    objdump = shutil.which("x86_64-w64-mingw32-objdump") or shutil.which("objdump")
    targets = [
        f"{slug}-win", f"{slug}-win-svc", f"{slug}-win-fw",
        f"{slug}-win-run", f"{slug}-win-hotkey", f"{slug}-win-native-host",
    ]
    for target in targets:
        exe = build / (target + ".exe")
        check(exe.is_file(), f"build output missing: {exe.name}")
        rc = build / (target + ".rc")
        check(rc.is_file(), f"generated resource missing: {rc.name}")
        description = ""
        if rc.is_file():
            text = rc.read_text()
            check(f'OriginalFilename", "{target}.exe"' in text,
                  f"{rc.name} OriginalFilename mismatch")
            check('FileDescription"' in text and "@MW_" not in text,
                  f"{rc.name} description missing/unsubstituted")
            check(text.count(" ICON ") == 2,
                  f"{rc.name} must embed both icon resource ids")
            dm = re.search(r'VALUE "FileDescription", "([^"]+)"', text)
            if dm:
                description = dm.group(1)
        if exe.is_file():
            data = exe.read_bytes()
            check(data[:2] == b"MZ", f"{exe.name} is not a PE file")
            check(target.encode("utf-16le") in data,
                  f"{exe.name} lacks embedded OriginalFilename UTF-16 value")
            check(description and description.encode("utf-16le") in data,
                  f"{exe.name} lacks embedded FileDescription UTF-16 value")
            check(version.encode("utf-16le") in data,
                  f"{exe.name} lacks embedded FileVersion UTF-16 value")
            if objdump:
                hdr = subprocess.run([objdump, "-h", str(exe)],
                                     capture_output=True, text=True).stdout
                check(".rsrc" in hdr, f"{exe.name} lacks .rsrc section")

    # Build the real ZIP in a temporary output directory.
    with tempfile.TemporaryDirectory() as td:
        out = Path(td)
        run = subprocess.run(
            [sys.executable, str(build_py), "--build-dir", str(build),
             "--output-dir", str(out)],
            capture_output=True, text=True)
        check(run.returncode == 0,
              "build_package.py failed: " + run.stderr.strip()[:400])
        zips = sorted(out.glob("*-windows-x64.zip"))
        check(len(zips) == 1, "expected one windows-x64 zip")
        if len(zips) != 1:
            return 1
        zip_path = zips[0]
        expected_zip = f"{name}-{version}-windows-x64.zip"
        check(zip_path.name == expected_zip,
              f"zip name {zip_path.name} != {expected_zip}")
        sidecar = out / (zip_path.name + ".sha256")
        check(sidecar.is_file(), "zip .sha256 sidecar missing")
        if sidecar.is_file():
            digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
            check(sidecar.read_text().strip() ==
                  f"{digest}  {zip_path.name}",
                  "zip sidecar hash mismatch")

        # Build the NSIS setup wrapper around the same ZIP payload when
        # makensis is available (Linux cross/release jobs install NSIS).
        setup_py = repo / "packaging" / "windows" / "build_setup.py"
        makensis = shutil.which("makensis")
        check(setup_py.is_file(), "packaging/windows/build_setup.py missing")
        if makensis is None:
            print("windows packaging: setup wrapper skipped "
                  "(makensis not installed)")
        else:
            run = subprocess.run(
                [sys.executable, str(setup_py), "--zip", str(zip_path),
                 "--output-dir", str(out), "--makensis", makensis],
                capture_output=True, text=True)
            check(run.returncode == 0,
                  "build_setup.py failed: " + run.stderr.strip()[:400])
            setup_name = f"{name}-{version}-windows-x64-setup.exe"
            setup_path = out / setup_name
            check(setup_path.is_file(), "setup .exe missing")
            setup_sidecar = out / (setup_name + ".sha256")
            check(setup_sidecar.is_file(), "setup .exe .sha256 sidecar missing")
            if setup_path.is_file():
                setup_data = setup_path.read_bytes()
                check(setup_data[:2] == b"MZ", "setup .exe is not a PE file")
                check(b"requireAdministrator" in setup_data,
                      "setup .exe lacks requireAdministrator manifest")
                check(name.encode("utf-16le") in setup_data,
                      "setup .exe lacks embedded product name")
                check(version.encode("utf-16le") in setup_data,
                      "setup .exe lacks embedded product version")
                if setup_sidecar.is_file():
                    digest = hashlib.sha256(setup_data).hexdigest()
                    check(setup_sidecar.read_text().strip() ==
                          f"{digest}  {setup_name}",
                          "setup .exe sidecar hash mismatch")
                sevenzip = shutil.which("7z") or shutil.which("7za")
                if sevenzip:
                    ex = out / "setup-extracted"
                    ex.mkdir(exist_ok=True)
                    seven = subprocess.run(
                        [sevenzip, "x", "-y", "-o" + str(ex), str(setup_path)],
                        capture_output=True, text=True)
                    check(seven.returncode == 0,
                          "7z could not unpack setup .exe")
                    scripts = list(ex.rglob("install.ps1"))
                    check(len(scripts) == 1,
                          "setup .exe payload install.ps1 not found")
                    packed = (scripts[0].parent if len(scripts) == 1
                              else ex)
                    expected = f"{name}-{version}-windows-x64"
                    with zipfile.ZipFile(zip_path) as zf:
                        zipped = sorted(
                            n[len(expected) + 1:] for n in zf.namelist()
                            if n.startswith(expected + "/"))
                        actual = sorted(
                            p.relative_to(packed).as_posix()
                            for p in packed.rglob("*") if p.is_file())
                        check(actual == zipped,
                              "setup .exe payload file list differs from ZIP")
                        for rel in zipped:
                            p = packed / rel
                            if not p.is_file() or p.read_bytes() != zf.read(
                                    f"{expected}/{rel}"):
                                check(False,
                                      f"setup .exe payload mismatch: {rel}")
                                break

        root = f"{name}-{version}-windows-x64"
        with zipfile.ZipFile(zip_path) as zf:
            names = set(zf.namelist())
            for suffix in (
                "install.ps1", "uninstall.ps1", "install.cmd",
                "uninstall.cmd", "SHA256SUMS.txt", "README-Windows.md",
                "LICENSE", "SECURITY.md", "CHANGELOG.md",
                "docs/WINDOWS_INSTALL.md", "docs/WINDOWS.md",
                "docs/RECOVERY.md", "docs/WINDOWS_VM.md",
                "tools/sign.ps1", "tools/vm-check.ps1",
                "licenses/third-party/runtime-libraries.md",
                "licenses/third-party/cui/LICENSE",
                "extension/README.md",
                "extension/chromium/manifest.json",
                "extension/firefox/manifest.json",
                "extension/chromium/icons/icon128.png",
                "extension/firefox/icons/icon128.png",
                f"bin/{slug}-win.exe", f"bin/{slug}-win-svc.exe",
                f"bin/{slug}-win-fw.exe", f"bin/{slug}-win-run.exe",
                f"bin/{slug}-win-hotkey.exe",
                f"bin/{slug}-win-native-host.exe",
            ):
                check(f"{root}/{suffix}" in names, f"zip missing {suffix}")

            # Verify SHA256SUMS covers and matches every packaged payload file.
            sums = zf.read(f"{root}/SHA256SUMS.txt").decode()
            manifest = {}
            for line in sums.splitlines():
                m = re.match(r"^([0-9a-f]{64})  (.+)$", line)
                check(m is not None, f"malformed SHA256SUMS line: {line!r}")
                if m:
                    manifest[m.group(2)] = m.group(1)
            payload = sorted(n[len(root) + 1:] for n in names
                             if n.startswith(root + "/") and
                             n != f"{root}/SHA256SUMS.txt")
            check(sorted(manifest) == payload,
                  "SHA256SUMS must cover all packaged files except itself")
            for rel in payload:
                digest = hashlib.sha256(
                    zf.read(f"{root}/{rel}")).hexdigest()
                check(manifest.get(rel) == digest,
                      f"SHA256 mismatch for {rel}")

            # Bundled runtime DLL closure (shared with build_package resolver,
            # which also handles native MSYS2 PATH builds without a CMake cache).
            if objdump:
                dll_dir = None
                cache = build / "CMakeCache.txt"
                if cache.exists():
                    mm = re.search(r"^MW_MINGW_PREFIX(?::[A-Z]+)?=(.+)$",
                                   cache.read_text(), re.M)
                    if mm and mm.group(1).strip():
                        dll_dir = Path(mm.group(1).strip()) / "bin"
                if dll_dir is None or not dll_dir.is_dir():
                    env_prefix = os.environ.get("MW_MINGW_PREFIX", "")
                    dll_dir = (Path(env_prefix) / "bin") if env_prefix else None
                if dll_dir is not None and not dll_dir.is_dir():
                    dll_dir = None
                runtime = builder.resolve_runtime(
                    build, objdump, dll_dir, [t + ".exe" for t in targets])
                check(len(runtime) >= 5, "expected bundled runtime DLL closure")
                zipped_dlls = {
                    n[len(root) + 1 + len("bin/"):]
                    for n in names
                    if n.startswith(f"{root}/bin/") and
                    n.lower().endswith(".dll")
                }
                for dll in sorted(runtime):
                    check(f"{root}/bin/{dll}" in names,
                          f"zip missing bundled runtime DLL {dll}")
                check(zipped_dlls == {d.lower() for d in runtime},
                      "bundled DLLs must match resolved runtime closure "
                      f"(extra={sorted(zipped_dlls - {d.lower() for d in runtime})}, "
                      f"missing={sorted({d.lower() for d in runtime} - zipped_dlls)})")
            else:
                check(False, "objdump not found; cannot verify runtime closure")

            def text(rel):
                return zf.read(f"{root}/{rel}").decode("utf-8-sig")

            install = text("install.ps1")
            uninstall = text("uninstall.ps1")
            cmd = text("install.cmd")
            sign = text("tools/sign.ps1")
            vmcheck = text("tools/vm-check.ps1")
            for label, body in (("install.ps1", install),
                                ("uninstall.ps1", uninstall),
                                ("install.cmd", cmd),
                                ("sign.ps1", sign),
                                ("vm-check.ps1", vmcheck)):
                check("@MW_" not in body and "@PROJECT_" not in body,
                      f"{label} has unresolved placeholder")
            bool_checks = [
                ("install.ps1", install, "RunAsAdministrator"),
                ("install.ps1", install, "SHA256SUMS.txt"),
                ("install.ps1", install, "ProgramFiles"),
                ("install.ps1", install, "ProgramData"),
                ("install.ps1", install, f'$ProductSlug = "{slug}"'),
                ("install.ps1", install, "-win-svc.exe"),
                ("install.ps1", install, '"install"'),
                ("install.ps1", install, '"start"'),
                ("install.ps1", install, '"disarm"'),
                ("install.ps1", install, "users.conf"),
                ("install.ps1", install, "setowner"),
                ("install.ps1", install, "--register"),
                ("install.ps1", install, "CreateShortcut"),
                ("install.ps1", install, "Uninstall\\"),
                ("install.ps1", install, "Start Menu"),
                ("install.ps1", install, "Get-FileHash"),
                ("install.ps1", install, "Package file failed SHA256 verification"),
                ("install.ps1", install, "Staged file failed SHA256 verification"),
                ("install.ps1", install, "Installation failed and was rolled back"),
                ("install.ps1", install, "Set-PrivateDataAcl"),
                ("install.ps1", install, "Set-LockedInstallAcl"),
                ("install.ps1", install, "Verb RunAs"),
                ("install.ps1", install, "Stop-ProductProcesses"),
                ("uninstall.ps1", uninstall, "RunAsAdministrator"),
                ("uninstall.ps1", uninstall, f'$ProductSlug = "{slug}"'),
                ("uninstall.ps1", uninstall, "-win-svc.exe"),
                ("uninstall.ps1", uninstall, '"stop"'),
                ("uninstall.ps1", uninstall, '"disarm"'),
                ("uninstall.ps1", uninstall, '"uninstall"'),
                ("uninstall.ps1", uninstall, "--unregister"),
                ("uninstall.ps1", uninstall, "Purge"),
                ("uninstall.ps1", uninstall, "Uninstall\\"),
                ("uninstall.ps1", uninstall, "Assert-NotReparseTree"),
                ("uninstall.ps1", uninstall, "refusing to remove payload"),
                ("install.cmd", cmd, "install.ps1"),
                ("uninstall.cmd", text("uninstall.cmd"), "uninstall.ps1"),
                ("sign.ps1", sign, "Set-AuthenticodeSignature"),
                ("sign.ps1", sign, "TimestampServer"),
                ("sign.ps1", sign, "-win*.exe"),
                ("vm-check.ps1", vmcheck, "Get-Service"),
                ("vm-check.ps1", vmcheck, "NativeMessagingHosts"),
                ("vm-check.ps1", vmcheck, "users.conf"),
                ("vm-check.ps1", vmcheck, "FileVersion"),
            ]
            for label, body, needle in bool_checks:
                check(needle in body, f"{label} missing {needle!r}")

    if failures:
        print(f"windows packaging: {failures} check(s) failed")
        return 1
    print("windows packaging: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
