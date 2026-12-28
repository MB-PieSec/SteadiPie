#!/usr/bin/env python3
"""Fetch MSYS2 mingw64 runtime/development packages for the Linux MinGW
cross-build (and the CI cross/Wine job).

Downloads the MSYS2 mingw64 package database, resolves the dependency closure
of the approved Windows libraries (curl, OpenSSL, libsodium, libmaxminddb),
verifies package SHA-256 checksums from the database where present, downloads
the matching .pkg.tar.zst archives into a private user-owned cache, extracts
them from verified file descriptors into a staging directory and swaps that
tree into the requested mingw64 prefix (for example /tmp/msys2/mingw64) with
rollback on failure.

This only downloads MSYS2 packages; it does not run Windows binaries.
"""
import argparse
import hashlib
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request
import uuid

BASE_URL = "https://repo.msys2.org/mingw/mingw64/"
SEEDS = [
    "mingw-w64-x86_64-curl",
    "mingw-w64-x86_64-openssl",
    "mingw-w64-x86_64-libsodium",
    "mingw-w64-x86_64-libmaxminddb",
]
# Seeds absent from the current database mirror are resolved from the package
# directory listing; libsodium's only runtime dependency is cc-libs. Their
# archive checksum is cached on first download because the mirror has no
# per-file checksum sidecar; TLS protects the transfer and the private cache's
# cached hash catches later corruption.
MISSING_DEPS = {
    "mingw-w64-x86_64-libsodium": ["mingw-w64-x86_64-cc-libs"],
    "mingw-w64-x86_64-libmaxminddb": [],
}
REQUIRED = [
    "include/curl/curl.h",
    "include/openssl/ssl.h",
    "include/sodium.h",
    "include/maxminddb.h",
    "bin/libcurl-4.dll",
    "bin/libssl-4-x64.dll",
    "bin/libcrypto-4-x64.dll",
    "bin/libsodium-26.dll",
    "bin/libmaxminddb.dll",
]


def fail(message):
    print(f"fetch_windows_cross_deps: ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_private_file(path, label):
    if path.is_symlink():
        fail(f"{label} must not be a symlink: {path}")
    if path.exists():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            fail(f"{label} is not a regular file: {path}")
        if info.st_uid != os.geteuid():
            fail(f"{label} must be owned by the current user: {path}")


def prepare_private_cache(path):
    path = pathlib.Path(path)
    if path.is_symlink():
        fail(f"cache path must not be a symlink: {path}")
    if path.exists():
        info = path.stat()
        if not stat.S_ISDIR(info.st_mode):
            fail(f"cache path is not a directory: {path}")
        if info.st_uid != os.geteuid():
            fail(f"cache path must be owned by the current user: {path}")
        if info.st_mode & 0o022:
            fail(f"cache path must not be group/world-writable: {path}")
    else:
        path.mkdir(parents=True, mode=0o700)
        path.chmod(0o700)
    return path.resolve()


def download(url, dest, expected_sha256=None, refresh=False, retries=3):
    dest = pathlib.Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    check_private_file(dest, "cached file")
    if not refresh and dest.is_file() and dest.stat().st_size > 0:
        if expected_sha256 is None:
            return
        if sha256_file(dest) == expected_sha256:
            return
    tmp = dest.with_name(dest.name + ".part")
    last = None
    for _ in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "SteadiPie-ci"})
            with urllib.request.urlopen(req, timeout=120) as response, \
                    open(tmp, "wb") as out:
                shutil.copyfileobj(response, out)
            if expected_sha256 is not None:
                actual = sha256_file(tmp)
                if actual != expected_sha256:
                    last = f"SHA-256 mismatch (got {actual}, want {expected_sha256})"
                    tmp.unlink(missing_ok=True)
                    continue
            tmp.replace(dest)
            return
        except Exception as exc:  # noqa: BLE001 - retry network failures
            last = exc
            if tmp.exists():
                tmp.unlink()
    if tmp.exists():
        tmp.unlink()
    if dest.exists() and expected_sha256 is not None:
        dest.unlink(missing_ok=True)
    fail(f"cannot download {url}: {last}")


def fetch_package(cache, filename, expected_sha256):
    dest = cache / filename
    record = cache / (filename + ".sha256")
    check_private_file(dest, "cached package")
    check_private_file(record, "cached record")
    if expected_sha256 is None:
        if record.is_file():
            value = record.read_text().strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", value):
                expected_sha256 = value
            else:
                record.unlink(missing_ok=True)
        if expected_sha256 is None and dest.exists():
            dest.unlink(missing_ok=True)
    download(BASE_URL + filename, dest, expected_sha256=expected_sha256)
    actual = sha256_file(dest)
    if expected_sha256 is not None and actual != expected_sha256:
        fail(f"SHA-256 mismatch for cached {filename}")
    record.write_text(actual + "\n", encoding="ascii")
    return actual


def extract_zst(archive, dest_dir, expected_sha256=None):
    try:
        fd = os.open(archive, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        fail(f"cannot open {archive}: {exc}")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            fail(f"archive is not a regular file: {archive}")
        if info.st_uid != os.geteuid():
            fail(f"archive is not owned by the current user: {archive}")
        if expected_sha256 is not None:
            digest = hashlib.sha256()
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
            actual = digest.hexdigest()
            if actual != expected_sha256:
                fail(f"SHA-256 mismatch before extraction: {archive.name}")
            os.lseek(fd, 0, os.SEEK_SET)
        if not os.path.isdir("/proc/self/fd"):
            fail("extracting verified archives requires /proc/self/fd")
        result = subprocess.run(
            ["tar", "--zstd", "-xf", f"/proc/self/fd/{fd}",
             "-C", str(dest_dir)],
            pass_fds=(fd,), capture_output=True, text=True)
        if result.returncode != 0:
            fail(f"cannot extract {archive.name}: {result.stderr.strip()}")
    finally:
        os.close(fd)


def parse_db(db_dir):
    packages = {}
    for entry in sorted(db_dir.iterdir()):
        desc = entry / "desc"
        if not desc.is_file():
            continue
        sections = {}
        current = None
        for line in desc.read_text(errors="replace").splitlines():
            if line.startswith("%") and line.endswith("%"):
                current = line.strip("%")
                sections[current] = []
            elif line and current:
                sections[current].append(line)
        if "NAME" not in sections:
            continue
        name = sections["NAME"][0]
        depends = [dep.split(">")[0].split("=")[0].split("<")[0]
                   for dep in sections.get("DEPENDS", [])]
        sha = sections.get("SHA256SUM", [""])[0].strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            fail(f"package database entry {name} has no valid SHA256SUM")
        packages[name] = {
            "filename": sections.get("FILENAME", [""])[0],
            "version": sections.get("VERSION", [""])[0],
            "depends": depends,
            "sha256": sha,
        }
    return packages


def version_key(value):
    parts = re.split(r"(\d+)", value)
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts if p)


def latest_seed_filename(html_text, name):
    prefix = name + "-"
    best = None
    for match in re.finditer(
            r'(mingw-w64-x86_64-[a-z0-9_+.-]+-[^"/]*?\.pkg\.tar\.zst)',
            html_text):
        filename = match.group(1)
        if not filename.startswith(prefix):
            continue
        base = filename[:-len(".pkg.tar.zst")]
        if base.endswith("-any"):
            version = base[len(prefix):-len("-any")]
        elif base.endswith("-x86_64"):
            version = base[len(prefix):-len("-x86_64")]
        else:
            continue
        if best is None or version_key(version) > version_key(best[0]):
            best = (version, filename)
    if best is None:
        fail(f"cannot locate {name} in {BASE_URL}")
    return best[1]


def resolve_packages(packages, html_text):
    needed = set()
    queue = list(SEEDS)
    missing_info = {}
    while queue:
        name = queue.pop(0)
        if name in needed:
            continue
        needed.add(name)
        if name in packages:
            for dep in packages[name]["depends"]:
                if dep not in needed:
                    queue.append(dep)
        elif name in MISSING_DEPS:
            filename = latest_seed_filename(html_text, name)
            missing_info[name] = filename
            for dep in MISSING_DEPS[name]:
                if dep not in needed:
                    queue.append(dep)
        else:
            fail(f"package {name} unavailable")
    entries = []
    for name in sorted(needed):
        if name in packages:
            entries.append((packages[name]["filename"],
                            packages[name]["sha256"]))
        else:
            entries.append((missing_info[name], None))
    return needed, entries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", required=True, type=pathlib.Path,
                        help="mingw64 prefix directory to populate")
    parser.add_argument("--cache-dir", type=pathlib.Path, default=None,
                        help="private download cache directory (default: a "
                             "fresh user-private temporary directory)")
    args = parser.parse_args()
    if shutil.which("tar") is None or shutil.which("zstd") is None:
        fail("tar and zstd are required (install the zstd package)")
    prefix = args.prefix.resolve()
    cache_ctx = None
    if args.cache_dir is None:
        cache_ctx = tempfile.TemporaryDirectory(prefix="steadipie-msys2-pkgs-")
        cache = pathlib.Path(cache_ctx.name)
        cache.chmod(0o700)
    else:
        cache = prepare_private_cache(args.cache_dir)

    try:
        with tempfile.TemporaryDirectory(prefix="msys2-db-") as td:
            db_archive = pathlib.Path(td) / "mingw64.db.tar.zst"
            download(BASE_URL + "mingw64.db.tar.zst", db_archive, refresh=True)
            db_dir = pathlib.Path(td) / "db"
            db_dir.mkdir()
            extract_zst(db_archive, db_dir)
            packages = parse_db(db_dir)

        html_file = cache / "mingw64-index.html"
        download(BASE_URL, html_file, refresh=True)
        html_text = html_file.read_text(errors="replace")
        names, entries = resolve_packages(packages, html_text)
        print(f"fetch_windows_cross_deps: {len(names)} packages from {BASE_URL}")
        verified = []
        for filename, expected in entries:
            verified.append((filename,
                             fetch_package(cache, filename, expected)))

        parent = prefix.parent
        parent.mkdir(parents=True, exist_ok=True)
        stage = pathlib.Path(tempfile.mkdtemp(prefix=".msys2-extract-",
                                               dir=str(parent)))
        backup = None
        try:
            for filename, expected in verified:
                extract_zst(cache / filename, stage,
                            expected_sha256=expected)
            inner = stage / "mingw64"
            if not inner.is_dir():
                fail("extracted package tree has no mingw64 directory")
            for rel in REQUIRED:
                if not (inner / rel).is_file():
                    fail(f"extracted package tree missing required file: {rel}")
            if prefix.exists():
                backup = parent / (".msys2-backup-" + prefix.name + "-" +
                                   uuid.uuid4().hex[:8])
                prefix.rename(backup)
            try:
                inner.rename(prefix)
            except Exception:
                if backup is not None and backup.exists() and not prefix.exists():
                    backup.rename(prefix)
                raise
            if backup is not None:
                shutil.rmtree(backup, ignore_errors=True)
                backup = None
        finally:
            shutil.rmtree(stage, ignore_errors=True)
        print(f"fetch_windows_cross_deps: ready at {prefix}")
    finally:
        if cache_ctx is not None:
            cache_ctx.cleanup()


if __name__ == "__main__":
    main()
