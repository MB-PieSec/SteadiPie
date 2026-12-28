#!/usr/bin/env python3
"""Build the unsigned Windows setup .exe wrapper around a package ZIP.

Extracts the already-built package ZIP, renders installer.nsi.in with the
CMake branding/version values, compiles it with NSIS (makensis), and writes
<name>-<version>-windows-x64-setup.exe plus its .sha256 sidecar.

The wrapper embeds the same package files as the ZIP, extracts them to a
temporary directory, and runs the bundled install.ps1 from 64-bit PowerShell
with the installer's admin elevation.
"""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_package import project_identity, render_template


def fail(msg):
    print("build_setup: ERROR: " + msg, file=sys.stderr)
    sys.exit(1)


def extract_package(zip_path, package_dir_name, dest):
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            name = info.filename
            if name.startswith("/") or "\\" in name or ".." in name.split("/"):
                fail(f"unsafe path in package zip: {name!r}")
            if not name.startswith(package_dir_name + "/"):
                fail(f"unexpected path outside package root: {name!r}")
        zf.extractall(dest)
    root = dest / package_dir_name
    for required in ("install.ps1", "SHA256SUMS.txt"):
        if not (root / required).is_file():
            fail(f"package zip is missing {required}")
    return root


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--zip", required=True, type=Path)
    ap.add_argument("--output-dir", required=True, type=Path)
    ap.add_argument("--makensis", default=None)
    ap.add_argument("--icon", type=Path, default=None)
    args = ap.parse_args()

    repo = Path(__file__).resolve().parents[2]
    name, slug, version = project_identity(repo)
    package_dir_name = f"{name}-{version}-windows-x64"
    zip_path = args.zip.resolve()
    if zip_path.name != package_dir_name + ".zip":
        fail(f"expected {package_dir_name}.zip, got {zip_path.name}")
    if not zip_path.is_file():
        fail(f"package zip not found: {zip_path}")
    makensis = args.makensis or shutil.which("makensis")
    if not makensis:
        fail("makensis not found; install nsis (Ubuntu: sudo apt install nsis)")
    icon = (args.icon or (repo / "packaging" / "desktop" / "app.ico")).resolve()
    if not icon.is_file():
        fail(f"installer icon not found: {icon}")

    setup_name = f"{package_dir_name}-setup.exe"
    out_dir = args.output_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    setup_path = out_dir / setup_name
    if setup_path.exists():
        setup_path.unlink()

    template = repo / "packaging" / "windows" / "installer.nsi.in"
    nsi_text = render_template(template, name, slug, version)
    with tempfile.TemporaryDirectory(prefix="setup-build-") as td:
        tmp = Path(td)
        package_root = extract_package(zip_path, package_dir_name, tmp)
        nsi_path = tmp / "installer.nsi"
        nsi_path.write_text(nsi_text, encoding="utf-8", newline="")
        opt = "/D" if os.name == "nt" else "-D"
        cmd = [
            makensis,
            f"{opt}PACKAGE_DIR={package_root}",
            f"{opt}OUT_FILE={setup_path}",
            f"{opt}OUT_NAME={setup_name}",
            f"{opt}ICON_FILE={icon}",
            str(nsi_path),
        ]
        run = subprocess.run(cmd, capture_output=True, text=True)
        if run.returncode != 0:
            sys.stderr.write(run.stdout)
            sys.stderr.write(run.stderr)
            fail(f"makensis failed with exit code {run.returncode}")
    if not setup_path.is_file():
        fail(f"makensis did not create {setup_path}")
    digest = hashlib.sha256(setup_path.read_bytes()).hexdigest()
    (out_dir / (setup_name + ".sha256")).write_text(
        f"{digest}  {setup_name}\n", encoding="ascii")
    print(f"build_setup: {setup_path}")
    print(f"build_setup: sha256 {digest}")


if __name__ == "__main__":
    main()
