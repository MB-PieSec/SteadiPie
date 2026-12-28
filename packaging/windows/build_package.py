#!/usr/bin/env python3
"""Build the Windows x64 ZIP artifact from a cross/native MinGW build tree.

The script collects the six production executables, resolves their bundled
MinGW/MSYS2 runtime DLL closure, adds the generated browser extension and
licenses/docs, renders the PowerShell installer/uninstaller/signing/VM-check
templates with the CMake branding/version values, writes SHA256SUMS.txt, and
creates <ProductName>-<Version>-windows-x64.zip plus a .sha256 sidecar.

This is deliberately packaging-only: it never runs the Windows binaries or
touches the host system.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

SYSTEM_DLLS = {
    "advapi32.dll", "bcrypt.dll", "comctl32.dll", "comdlg32.dll",
    "crypt32.dll", "dbghelp.dll", "dnsapi.dll", "dwmapi.dll", "fwpuclnt.dll",
    "gdi32.dll", "imm32.dll", "iphlpapi.dll", "kernel32.dll", "msvcrt.dll",
    "mswsock.dll", "netapi32.dll", "ntdll.dll", "ole32.dll", "oleaut32.dll",
    "opengl32.dll", "psapi.dll", "rpcrt4.dll", "secur32.dll", "shell32.dll",
    "shlwapi.dll", "user32.dll", "userenv.dll", "uxtheme.dll", "version.dll",
    "winhttp.dll", "winmm.dll", "wldap32.dll", "ws2_32.dll",
}

TEMPLATES = [
    ("install.ps1.in", "install.ps1", True),
    ("uninstall.ps1.in", "uninstall.ps1", True),
    ("install.cmd.in", "install.cmd", True),
    ("uninstall.cmd.in", "uninstall.cmd", True),
    ("sign.ps1.in", "tools/sign.ps1", True),
    ("vm-check.ps1.in", "tools/vm-check.ps1", True),
]

RUNTIME_NOTES = {
    "libcurl-4.dll": "libcurl (curl license)",
    "libssl-4-x64.dll": "OpenSSL (Apache-2.0)",
    "libcrypto-4-x64.dll": "OpenSSL (Apache-2.0)",
    "libsodium-26.dll": "libsodium (ISC)",
    "libmaxminddb.dll": "libmaxminddb (Apache-2.0)",
    "libpsl-5.dll": "libpsl (MIT)",
    "libidn2-0.dll": "libidn2 (LGPL-3.0-or-later / GPL-3.0-or-later)",
    "libunistring-5.dll": "libunistring (LGPL-3.0-or-later / GPL-2.0-or-later)",
    "libiconv-2.dll": "libiconv (LGPL-2.1-or-later)",
    "libintl-8.dll": "gettext runtime (LGPL-2.1-or-later)",
    "libssh2-1.dll": "libssh2 (BSD-3-Clause)",
    "libnghttp2-14.dll": "nghttp2 (MIT)",
    "libnghttp3-9.dll": "nghttp3 (MIT)",
    "libngtcp2-16.dll": "ngtcp2 (MIT)",
    "libngtcp2_crypto_ossl-0.dll": "ngtcp2 crypto OpenSSL helper (MIT)",
    "libbrotlicommon.dll": "Brotli (MIT)",
    "libbrotlidec.dll": "Brotli (MIT)",
    "libbrotlienc.dll": "Brotli (MIT)",
    "libzstd.dll": "zstd (BSD-3-Clause)",
    "zlib1.dll": "zlib (zlib license)",
    "libz-1.dll": "zlib (zlib license)",
    "libwinpthread-1.dll": "mingw-w64 winpthreads (MIT)",
    "libgcc_s_seh-1.dll": "GCC runtime (GPL-3.0-or-later with GCC exception)",
}


def fail(msg):
    print("build_package: ERROR: " + msg, file=sys.stderr)
    sys.exit(1)


def read_cmake_value(text, pattern, name):
    m = re.search(pattern, text, re.M)
    if not m:
        fail(f"cannot read {name} from CMakeLists.txt")
    return m.group(1)


def project_identity(repo):
    cmake = (repo / "CMakeLists.txt").read_text()
    name = read_cmake_value(
        cmake, r'^set\(MW_PRODUCT_NAME "([^"]+)"\)', "MW_PRODUCT_NAME")
    slug = read_cmake_value(
        cmake, r'^set\(MW_PRODUCT_SLUG "([^"]+)"\)', "MW_PRODUCT_SLUG")
    version = read_cmake_value(
        cmake, r'^project\([^\n]*\bVERSION\s+([0-9][^ )\s]*)', "version")
    return name, slug, version


def find_objdump(requested):
    candidates = []
    if requested:
        candidates.append(requested)
    candidates.extend(["x86_64-w64-mingw32-objdump", "objdump"])
    for c in candidates:
        path = shutil.which(c)
        if path:
            return path
    fail("objdump not found; pass --objdump or install binutils-mingw-w64")


def pe_imports(objdump, path):
    try:
        out = subprocess.run([objdump, "-p", str(path)], check=True,
                             capture_output=True, text=True).stdout
    except subprocess.CalledProcessError as exc:
        fail(f"objdump failed for {path}: {exc}")
    names = []
    for line in out.splitlines():
        if "DLL Name:" in line:
            dll = line.split("DLL Name:", 1)[1].strip()
            if dll:
                names.append(dll)
    return names


def resolve_runtime(build_dir, objdump, dll_dir, exes):
    queue = []
    for exe in exes:
        queue.extend(pe_imports(objdump, build_dir / exe))
    found = {}
    seen = set()
    while queue:
        dll = queue.pop(0)
        key = dll.lower()
        if key in seen:
            continue
        seen.add(key)
        local = build_dir / dll
        if local.exists():
            found[dll] = local
            queue.extend(pe_imports(objdump, local))
            continue
        if dll_dir:
            candidate = dll_dir / dll
            if candidate.exists():
                found[dll] = candidate
                queue.extend(pe_imports(objdump, candidate))
                continue
        if key in SYSTEM_DLLS:
            continue
        which = shutil.which(dll)
        if not which:
            for entry in os.environ.get("PATH", "").split(os.pathsep):
                if not entry:
                    continue
                candidate = Path(entry) / dll
                if candidate.is_file():
                    which = str(candidate)
                    break
        if which:
            found[dll] = Path(which)
            queue.extend(pe_imports(objdump, Path(which)))
            continue
        fail(f"runtime DLL not found in build dir, {dll_dir} or PATH: {dll}")
    return found


def render_template(path, name, slug, version, crlf=False):
    text = path.read_text(encoding="utf-8")
    text = (text.replace("@MW_PRODUCT_NAME@", name)
                .replace("@MW_PRODUCT_SLUG@", slug)
                .replace("@PROJECT_VERSION@", version))
    if "@MW_" in text or "@PROJECT_" in text:
        fail(f"unresolved template placeholder in {path}")
    if crlf:
        text = text.replace("\r\n", "\n").replace("\n", "\r\n")
    return text


def copy_if_exists(src, dst):
    if src.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(src, dst)


def write_text(path, text, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="")
    os.chmod(path, mode)


def hash_tree(root):
    entries = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if rel == "SHA256SUMS.txt":
            continue
        entries.append((rel, hashlib.sha256(p.read_bytes()).hexdigest()))
    return entries


def zip_tree(root, package_dir_name, zip_path):
    # Deterministic-ish timestamps; file modes are recorded for portability.
    fixed = (2026, 1, 1, 0, 0, 0)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=9) as zf:
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            info = zipfile.ZipInfo(f"{package_dir_name}/{rel}", fixed)
            info.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if (p.suffix.lower() in {".exe", ".dll", ".ps1",
                                                   ".cmd"} or
                             os.access(p, os.X_OK)) else 0o644
            info.external_attr = (0o100000 | mode) << 16
            zf.writestr(info, p.read_bytes())


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build-dir", required=True, type=Path)
    ap.add_argument("--output-dir", required=True, type=Path)
    ap.add_argument("--dll-dir", type=Path, default=None)
    ap.add_argument("--objdump", default=None)
    ap.add_argument("--version", default=None)
    ap.add_argument("--keep-staging", action="store_true")
    args = ap.parse_args()

    repo = Path(__file__).resolve().parents[2]
    name, slug, cmake_version = project_identity(repo)
    version = args.version or cmake_version
    build_dir = args.build_dir.resolve()
    if not build_dir.is_dir():
        fail(f"build directory not found: {build_dir}")

    dll_dir = args.dll_dir
    if dll_dir is None:
        cache = build_dir / "CMakeCache.txt"
        mw_prefix = None
        if cache.exists():
            m = re.search(r"^MW_MINGW_PREFIX:PATH=(.+)$", cache.read_text(),
                          re.M)
            if m:
                mw_prefix = m.group(1).strip()
        if not mw_prefix:
            mw_prefix = os.environ.get("MW_MINGW_PREFIX", "")
        if mw_prefix:
            dll_dir = Path(mw_prefix) / "bin"
    if dll_dir is not None and not dll_dir.is_dir():
        fail("runtime DLL directory not found; pass --dll-dir or set MW_MINGW_PREFIX")
    if dll_dir is not None:
        dll_dir = dll_dir.resolve()
    objdump = find_objdump(args.objdump)

    exes = [
        f"{slug}-win.exe",
        f"{slug}-win-svc.exe",
        f"{slug}-win-fw.exe",
        f"{slug}-win-run.exe",
        f"{slug}-win-hotkey.exe",
        f"{slug}-win-native-host.exe",
    ]
    for exe in exes:
        if not (build_dir / exe).is_file():
            fail(f"required build output missing: {build_dir / exe}")
    for browser in ("chromium", "firefox"):
        manifest = build_dir / "extension" / browser / "manifest.json"
        if not manifest.is_file():
            fail(f"generated extension missing: {manifest}")

    runtime = resolve_runtime(build_dir, objdump, dll_dir, exes)
    package_dir_name = f"{name}-{version}-windows-x64"
    args.output_dir.mkdir(parents=True, exist_ok=True)
    staging_parent = Path(tempfile.mkdtemp(prefix=".staging-",
                                           dir=args.output_dir))
    root = staging_parent / package_dir_name
    try:
        # Payload.
        (root / "bin").mkdir(parents=True)
        for exe in exes:
            shutil.copy2(build_dir / exe, root / "bin" / exe)
        for dll in sorted(runtime):
            shutil.copy2(runtime[dll], root / "bin" / dll)
        shutil.copytree(build_dir / "extension", root / "extension",
                        ignore=shutil.ignore_patterns("README.md"))
        copy_if_exists(repo / "extension" / "README.md",
                       root / "extension" / "README.md")
        # Docs/licenses.
        root_docs = root / "docs"
        root_docs.mkdir(parents=True, exist_ok=True)
        for rel in ("LICENSE", "SECURITY.md", "CHANGELOG.md"):
            copy_if_exists(repo / rel, root / rel)
        copy_if_exists(repo / "docs" / "WINDOWS_INSTALL.md",
                       root / "README-Windows.md")
        for rel in ("WINDOWS_INSTALL.md", "WINDOWS.md", "RECOVERY.md",
                    "WINDOWS_VM.md", "THREAT_MODEL.md"):
            copy_if_exists(repo / "docs" / rel, root_docs / rel)
        licenses = root / "licenses"
        licenses.mkdir(parents=True, exist_ok=True)
        copy_if_exists(repo / "LICENSE", licenses / "LICENSE")
        copy_if_exists(repo / "SECURITY.md", licenses / "SECURITY.md")
        cui_src = build_dir / "_deps" / "cui-src"
        for rel, dst in (
            ("LICENSE", "LICENSE"),
            ("THIRD_PARTY.md", "THIRD_PARTY.md"),
            ("assets/fonts/LICENSE-Inter.txt", "LICENSE-Inter.txt"),
            ("assets/fonts/LICENSE-Geist.txt", "LICENSE-Geist.txt"),
            ("assets/fonts/LICENSE-Lucide.txt", "LICENSE-Lucide.txt"),
            ("third_party/LICENSE-Unicode.txt", "LICENSE-Unicode.txt"),
        ):
            copy_if_exists(cui_src / rel, licenses / "third-party" / "cui" / dst)
        share_root = None
        if dll_dir is not None:
            share_root = dll_dir.parent / "share" / "licenses"
        elif runtime:
            share_root = (next(iter(runtime.values())).parent.parent /
                          "share" / "licenses")
        if share_root is not None and share_root.is_dir():
            shutil.copytree(share_root, licenses / "third-party" / "msys2",
                            dirs_exist_ok=True)
        notes = ["# Bundled Windows runtime libraries", "",
                 "The package bundles the following MinGW/MSYS2 runtime DLLs:",
                 ""]
        for dll in sorted(runtime):
            notes.append(f"- `{dll}` — {RUNTIME_NOTES.get(dll, 'see upstream license')}")
        notes += ["", "Upstream license texts available in the build environment "
                  "are included under `licenses/third-party/`; project license "
                  "is `LICENSE` (GPL-3.0-or-later)."]
        write_text(licenses / "third-party" / "runtime-libraries.md",
                   "\n".join(notes) + "\n")
        # Scripts/tools.
        for src_name, dst_name, crlf in TEMPLATES:
            text = render_template(repo / "packaging" / "windows" / src_name,
                                   name, slug, version, crlf=crlf)
            write_text(root / dst_name, text,
                       0o755 if dst_name.endswith((".ps1", ".cmd")) else 0o644)
        # Hash manifest covers every payload file.
        sums = hash_tree(root)
        write_text(root / "SHA256SUMS.txt",
                   "".join(f"{h}  {rel}\n" for rel, h in sums))
        zip_path = args.output_dir / (package_dir_name + ".zip")
        if zip_path.exists():
            zip_path.unlink()
        zip_tree(root, package_dir_name, zip_path)
        digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        (args.output_dir / (zip_path.name + ".sha256")).write_text(
            f"{digest}  {zip_path.name}\n", encoding="ascii")
        print(f"build_package: {zip_path}")
        print(f"build_package: {len(exes)} executables, {len(runtime)} runtime DLLs")
        print(f"build_package: sha256 {digest}")
        if args.keep_staging:
            print(f"build_package: staging kept at {root}")
            staging_parent = None
    finally:
        if staging_parent and staging_parent.exists():
            shutil.rmtree(staging_parent, ignore_errors=True)


if __name__ == "__main__":
    main()
